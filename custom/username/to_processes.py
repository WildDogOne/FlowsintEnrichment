"""[Microsoft Defender XDR] Processes an account executed (DeviceProcessEvents).

Aggregated KQL per COMBINED chunk of accounts (same account matching as
username_to_devices: bare name, DOMAIN\\user variants, tolower) — aggregated
per LOWERCASED process filename server-side, never raw exec rows.

There is no `Process` type upstream, so processes are represented as `File`
nodes (filename primary; folder/hashes ride along) plus a
`Username -[EXECUTED]-> File` edge (curated vocabulary). Devices the execs
were seen on are evidence on the File node (`xdr_exec_devices`, capped by the
query), not separate nodes — the fan-out Username→File→Device for every
binary a service account touches would drown the graph.

NODE IDENTITY (same trap as the CVE ids): File nodes are MERGEd on their
`nodeLabel` = filename, and this enricher writes **lowercase** filenames
(aggregation runs on `tolower(FileName)`). A hand-typed node `Notepad.exe`
from the add-node picker will NOT merge with the enriched `notepad.exe` —
the EXECUTED edges land on the lowercase node. Create/keep process File nodes
lowercase. Also: exec evidence props (`xdr_exec_count`, first/last seen,
`xdr_exec_devices`, `xdr_account_variants`) are per QUERY window and account
— a File node touched by several scanned accounts keeps the last writer's
values; `xdr_account_variants` lists casing/domain variants of the QUERIED
account, not every account that ran the binary.

Hash back-fill on the File node is ambiguity-gated: the query collects
`make_set(SHA256, 2)` etc., so two distinct hashes for one filename are
visible and nothing is stamped (same binary name, different versions is the
normal case on a fleet).

Caveats verified live against the tenant schema:
- The executing account column is `AccountName` (NOT InitiatingProcessAccountName
  — that is the PARENT process's account).
- Empty `FileName` rows exist — filtered with isnotempty().
- Aggregation by a computed column needs `extend fname = tolower(FileName)`
  first (`summarize ... by tolower(FileName)` names the output column
  `tolower(FileName)`).
- Graph hunting rejects word-form operators (`eq` -> 400); matching uses ==
  on lowered values.

Query economy (15.12): selected accounts are queried in COMBINED chunks —
one `in~`/`partition by acct` hunting query per MAX_TARGETS_PER_QUERY (50)
bare usernames (design pattern + live-probed shape constraints:
custom/xdr/batch.py). The combined shape extracts the bare account in KQL
(`split(AccountName, '\\')[-1]` — exactly the fallback query's matching
semantics). A failed chunk query falls back to per-account queries for
exactly that chunk, keeping the FAILED-vs-negative evidence gate per account.
"""

from typing import Any, Dict, List, Optional

from flowsint_core.core.enricher_base import Enricher
from flowsint_core.core.logger import Logger
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.file import File
from flowsint_types.username import Username

from ..username.to_devices import UsernameToDevicesEnricher
from ..xdr.batch import run_chunked_queries
from ..xdr.client import MsXdrClient, kql_str
from ..xdr.params import xdr_params
from ..xdr.vault import (
    missing_vault_keys,
    missing_vault_keys_message,
    resolve_xdr_creds,
)

# Defender advanced hunting retention.
MAX_RETENTION_DAYS = 30
# Bare usernames per COMBINED hunting query (`partition by` hard-caps at 64
# distinct partition keys, live-probed — 50 keeps the margin).
MAX_TARGETS_PER_QUERY = 50

QUERY_TEMPLATE = r"""DeviceProcessEvents
| where Timestamp > ago({days}d)
| where tolower(AccountName) == target
     or tolower(AccountName) endswith strcat("\\", target)
| extend fname = tolower(FileName)
| where isnotempty(fname)
| summarize execs=count(), first_seen=min(Timestamp), last_seen=max(Timestamp), folders=make_set(FolderPath, 5), devices=make_set(DeviceName, {devcap}), accounts=make_set(AccountName, 5), sha256=make_set(SHA256, 2), sha1=make_set(SHA1, 2), md5=make_set(MD5, 2) by fname
| top {top} by execs desc
| project fname, execs, first_seen, last_seen, folders, devices, accounts, sha256, sha1, md5"""

# Combined shape (live-probed 15.12): bare-account extraction via
# split(AccountName, '\\')[-1], `in~` filter, `partition by acct (top N by
# execs desc)` keeps the per-account process cap. Accounts ABSENT from the
# rows are the validated negatives.
BATCH_QUERY_TEMPLATE = r"""DeviceProcessEvents
| where Timestamp > ago({days}d)
| extend acct = tolower(tostring(split(AccountName, '\\')[-1]))
| where acct in~ ({targets})
| extend fname = tolower(FileName)
| where isnotempty(fname)
| summarize execs=count(), first_seen=min(Timestamp), last_seen=max(Timestamp), folders=make_set(FolderPath, 5), devices=make_set(DeviceName, {devcap}), accounts=make_set(AccountName, 5), sha256=make_set(SHA256, 2), sha1=make_set(SHA1, 2), md5=make_set(MD5, 2) by acct, fname
| partition by acct (top {top} by execs desc)
| project acct, fname, execs, first_seen, last_seen, folders, devices, accounts, sha256, sha1, md5"""

# make_set cap for the devices evidence list — the graph message says "N+"
# when it saturates, never a silently undercounted exact number.
DEVICES_SET_CAP = 25


@flowsint_enricher
class UsernameToProcessesEnricher(Enricher):
    """[Microsoft Defender XDR] Find which processes an account executed."""

    InputType = Username
    OutputType = File

    def __init__(
        self,
        sketch_id: Optional[str] = None,
        scan_id: Optional[str] = None,
        vault=None,
        params: Optional[Dict[str, Any]] = None,
        graph_service=None,
    ):
        # Production instantiates enrichers through the registry WITHOUT
        # params_schema; upstream param-carrying enrichers inject their own
        # schema here. Without it async_init() resets params to {}.
        super().__init__(
            sketch_id=sketch_id,
            scan_id=scan_id,
            params_schema=self.get_params_schema(),
            vault=vault,
            params=params,
            graph_service=graph_service,
        )

    @classmethod
    def required_params(cls) -> bool:
        # All launch-form params have defaults; vault keys resolve by name and
        # are not form params (see custom/xdr/params.py).
        return False

    @classmethod
    def name(cls) -> str:
        return "username_to_processes"

    @classmethod
    def category(cls) -> str:
        return "Username"

    @classmethod
    def key(cls) -> str:
        return "value"

    @classmethod
    def icon(cls) -> Optional[str]:
        return "file"  # TYPE_TO_ICON key - output type (File glyph)

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return xdr_params(
            [
                {
                    "name": "days",
                    "type": "number",
                    "required": False,
                    "default": "30",
                    "description": f"Hunting window in days (max {MAX_RETENTION_DAYS}, Defender retention limit).",
                },
                {
                    "name": "max_files",
                    "type": "number",
                    "required": False,
                    "default": "100",
                    "description": "Max distinct process filenames per account (top by exec count). Service accounts touch hundreds of binaries.",
                },
            ]
        )

    async def scan(self, data: List[InputType]) -> List[OutputType]:  # noqa: F821
        days = self._bounded_int("days", default=30, low=1, high=MAX_RETENTION_DAYS)
        top = self._bounded_int("max_files", default=100, low=1, high=1000)

        # Rows per username; postprocess() turns them into nodes/edges.
        # None marks a failed query (distinct from a genuine zero-hit list).
        self._execs: Dict[str, Optional[List[Dict[str, Any]]]] = {}
        # inputs from which no account name could be extracted (no query run
        # — must not be reported as "query FAILED")
        self._invalid: set = set()
        results: List[OutputType] = []

        # Pre-flight: vault keys resolve by name, NOT from the launch form;
        # validate before ANY token/HTTP call so a misconfigured vault is
        # reported as FAILED, not zero executions.
        creds = resolve_xdr_creds(
            self.sketch_id, self.vault, self.get_secret, "username_to_processes"
        )
        missing = missing_vault_keys(creds)
        if missing:
            msg = missing_vault_keys_message(missing)
            Logger.error(self.sketch_id, {"message": f"username_to_processes: {msg}"})
            self.log_graph_message(f"username_to_processes FAILED: {msg}")
            for username in data:
                self._execs[username.value] = None
            return results

        client = MsXdrClient(
            creds["XDR_TENANT_ID"], creds["XDR_CLIENT_ID"], creds["XDR_CLIENT_SECRET"]
        )

        # Bare lowercase username -> input values sharing it (same query
        # target and row set, but each keeps its own node/edges).
        targets: Dict[str, List[str]] = {}
        for username in data:
            # Same bare-name extraction as username_to_devices (DOMAIN\user,
            # UPN, case variants).
            bare = UsernameToDevicesEnricher._bare_username(username.value)
            if not bare:
                Logger.error(
                    self.sketch_id,
                    {"message": f"username_to_processes: cannot extract a username from '{username.value}'."},
                )
                self._invalid.add(username.value)
                continue
            targets.setdefault(bare.lower(), []).append(username.value)

        rows_by_target = run_chunked_queries(
            client,
            self.sketch_id,
            "username_to_processes",
            sorted(targets),  # deterministic order, reproducible queries
            MAX_TARGETS_PER_QUERY,
            lambda chunk: BATCH_QUERY_TEMPLATE.format(
                days=days,
                top=top,
                devcap=DEVICES_SET_CAP,
                targets=", ".join(kql_str(t) for t in chunk),
            ),
            lambda bare: self._build_query(bare, days, top),
            # `partition by acct` keys the rows; acct is KQL-lowercased.
            lambda row: [str(row.get("acct") or "").strip()],
        )

        for bare, values in targets.items():
            rows = rows_by_target.get(bare)
            for value in values:
                self._execs[value] = rows
                for row in rows or []:
                    process = self._to_file(row)
                    if process:
                        results.append(process)

        return results

    def postprocess(
        self, results: List[OutputType], input_data: Optional[List[InputType]] = None  # noqa: F821
    ) -> List[OutputType]:
        """Create File (process) nodes and EXECUTED edges per searched account."""
        execs: Dict[str, Optional[List[Dict[str, Any]]]] = getattr(self, "_execs", {})
        invalid = getattr(self, "_invalid", set())
        days = self._bounded_int("days", default=30, low=1, high=MAX_RETENTION_DAYS)

        for username in input_data or []:
            self.create_node(username)
            if username.value in invalid:
                self.log_graph_message(
                    f"username_to_processes: cannot extract an account name from "
                    f"'{username.value}' — no query run."
                )
                continue
            rows = execs.get(username.value)
            if rows is None:
                self.log_graph_message(
                    f"XDR hunting query FAILED for '{username.value}' — "
                    "no statement about executed processes (see worker log for the error)."
                )
                continue
            if not rows:
                self.log_graph_message(
                    f"No process executions by '{username.value}' in the last {days} days "
                    "— validated negative."
                )
                continue

            for row in rows:
                process = self._to_file(row)
                if not process:
                    continue
                self.create_node(process)
                self.create_relationship(username, process, "EXECUTED")
                devices = row.get("devices") or []
                # make_set cap: say "N+" when saturated, never a silently
                # undercounted exact number.
                dev_note = (
                    f"{len(devices)}+ device(s)"
                    if len(devices) >= DEVICES_SET_CAP
                    else f"{len(devices)} device(s)"
                )
                self.log_graph_message(
                    f"{username.value} executed {process.filename} "
                    f"{row.get('execs', '?')} times on {dev_note} "
                    f"({row.get('first_seen', '?')} – {row.get('last_seen', '?')})."
                )

        return results

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _build_query(bare: str, days: int, top: int) -> str:
        # `let` must come first; keep the target literal out of f-string interpolation.
        query = QUERY_TEMPLATE.format(days=days, top=top, devcap=DEVICES_SET_CAP)
        return f"let target = {kql_str(bare.lower())};\n{query}"

    @staticmethod
    def _to_file(row: Dict[str, Any]) -> Optional[File]:
        # Aggregated on the LOWERCASED FileName — File nodeLabel is the
        # filename, so lowercase here prevents per-casing duplicate nodes.
        filename = str(row.get("fname") or "").strip()
        if not filename:
            return None

        folders = [str(p) for p in (row.get("folders") or []) if p]
        devices = [str(d) for d in (row.get("devices") or []) if d]
        accounts = sorted({str(a) for a in (row.get("accounts") or []) if a})

        # Only pass values the row actually carries (serializer writes every
        # SET field — explicit Nones clobber props on re-MERGE).
        data: Dict[str, Any] = {"filename": filename}
        for column in ("first_seen", "last_seen"):
            v = str(row.get(column) or "")
            if v:
                data[column] = v
        # File.path is a single-path field: only a single observed folder
        # goes there; the (up to 5) folder list rides as an extra.
        if len(folders) == 1:
            data["path"] = folders[0]
        if folders:
            data["xdr_exec_folders"] = ", ".join(folders)
        # Ambiguity-gated hashes: make_set cap is 2, so len>1 means the
        # name maps to several binaries — stamp nothing.
        for column, field in (("sha256", "hash_sha256"), ("sha1", "hash_sha1"), ("md5", "hash_md5")):
            values = sorted({str(v) for v in (row.get(column) or []) if v})
            if len(values) == 1:
                data[field] = values[0]
        # File has no fields for exec evidence in 1.2.14; FlowsintType allows
        # extra properties, so they ride along. NOTE: these are PER QUERY
        # (one account's window) — a shared File node re-MERGEd by several
        # accounts keeps the last run's counts (last writer wins).
        data["xdr_exec_count"] = int(row.get("execs") or 0)
        if devices:
            data["xdr_exec_devices"] = ", ".join(devices)
        if accounts:
            # casing/domain variants of the QUERIED account (make_set over
            # one account's rows) — NOT "all accounts that ran this file".
            data["xdr_account_variants"] = ", ".join(accounts)
        return File(**data)

    def _bounded_int(self, name: str, default: int, low: int, high: int) -> int:
        raw = self.params.get(name, default)
        try:
            value = int(str(raw))
        except (TypeError, ValueError):
            value = default
        return max(low, min(value, high))


InputType = UsernameToProcessesEnricher.InputType
OutputType = UsernameToProcessesEnricher.OutputType

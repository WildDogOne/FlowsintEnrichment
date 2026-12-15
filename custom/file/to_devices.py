"""[Microsoft Defender XDR] Which devices a file/hash was seen on (DeviceFileEvents).

Backlog name: `filehash_to_xdr_hits`. Input is a `File` node; the enricher
queries by the best hash it carries (SHA256 > SHA1 > MD5 — one aggregated
query, never raw rows) and falls back to a filename match only when the node
has no hash at all (noisier: common names hit everywhere — the `max_devices`
cap and the match mode in every graph message keep that honest).

Output: one `Device` node per hit plus a `File -[OBSERVED_ON]-> Device` edge
(our curated vocabulary). Evidence rides on the Device node
(`xdr_file_hits`/`xdr_file_names`/`xdr_file_paths`/`xdr_file_actions`/
`xdr_file_accounts`). The File node itself is re-MERGEd and, in HASH mode
only, the *other* hash fields are back-filled from telemetry when the node
was missing them (every matched row carries that file's hashes) — never
overwritten. In filename-fallback mode NO hash back-fill happens: same-name
different-file collisions are exactly what fallback mode hits, and
`make_set(col, 1)` truncation would make a wrong hash look unambiguous.

Zero hits are a validated negative ("no file hits in window X" — the
StyleSmuggler 16-samples case), a failed query stays FAILED.

Caveats verified live against the tenant schema:
- Hash columns are `SHA256`, `SHA1`, `MD5` (case-sensitive identifiers).
- Matching uses `=~` (case-insensitive equals): users paste hashes in any
  casing and the Graph parser rejects word-form operators (`eq` -> 400).
- Filename fallback uses `FileName =~` — exact name, any case.

Query economy (15.12): files are queried in COMBINED chunks — one
`in~`/`partition by <column>` hunting query per MAX_TARGETS_PER_QUERY (50)
targets, not one per file (design pattern + live-probed shape constraints:
custom/xdr/batch.py). Chunking happens WITHIN a match-column group (a
query can only filter one column at a time), so a mixed selection of
SHA256/SHA1/MD5/filename files costs one combined query per 50 files PER
column. A failed chunk query falls back to per-file queries for exactly
that chunk, keeping the FAILED-vs-negative evidence gate per file.
"""

from typing import Any, Dict, List, Optional

from flowsint_core.core.enricher_base import Enricher
from flowsint_core.core.logger import Logger
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.device import Device
from flowsint_types.file import File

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
# Files per COMBINED hunting query (`partition by` hard-caps at 64 distinct
# partition keys, live-probed — 50 keeps the margin).
MAX_TARGETS_PER_QUERY = 50

# File model field -> DeviceFileEvents column, best hash first.
HASH_FIELDS = (
    ("hash_sha256", "SHA256"),
    ("hash_sha1", "SHA1"),
    ("hash_md5", "MD5"),
)

QUERY_TEMPLATE = r"""DeviceFileEvents
| where Timestamp > ago({days}d)
| where {column} =~ target
| summarize hits=count(), first_seen=min(Timestamp), last_seen=max(Timestamp), names=make_set(FileName, 5), folders=make_set(FolderPath, 5), actions=make_set(ActionType, 5), accounts=make_set(InitiatingProcessAccountName, 5), sha1=make_set(SHA1, 1), md5=make_set(MD5, 1), sha256=make_set(SHA256, 1) by DeviceName
| top {top} by hits desc
| project DeviceName, hits, first_seen, last_seen, names, folders, actions, accounts, sha1, md5, sha256"""

# Combined shape (live-probed 15.12): `in~` is case-insensitive like the
# fallback's `=~`; `partition by {column} (top N by hits desc)` keeps the
# per-file device cap. Target values ABSENT from the rows are the validated
# negatives.
BATCH_QUERY_TEMPLATE = r"""DeviceFileEvents
| where Timestamp > ago({days}d)
| where {column} in~ ({targets})
| summarize hits=count(), first_seen=min(Timestamp), last_seen=max(Timestamp), names=make_set(FileName, 5), folders=make_set(FolderPath, 5), actions=make_set(ActionType, 5), accounts=make_set(InitiatingProcessAccountName, 5), sha1=make_set(SHA1, 1), md5=make_set(MD5, 1), sha256=make_set(SHA256, 1) by {column}, DeviceName
| partition by {column} (top {top} by hits desc)
| project {column}, DeviceName, hits, first_seen, last_seen, names, folders, actions, accounts, sha1, md5, sha256"""


@flowsint_enricher
class FileToDevicesEnricher(Enricher):
    """[Microsoft Defender XDR] Find which devices a file/hash was seen on."""

    InputType = File
    OutputType = Device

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
        return "file_to_devices"

    @classmethod
    def category(cls) -> str:
        # list_by_input_type matches the lowercased InputType class name
        # ("File" -> "file" == the built-in node type key).
        return "File"

    @classmethod
    def key(cls) -> str:
        return "filename"

    @classmethod
    def icon(cls) -> Optional[str]:
        return "device"  # TYPE_TO_ICON key (enricher sidebar) - output type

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
                    "name": "max_devices",
                    "type": "number",
                    "required": False,
                    "default": "200",
                    "description": "Max devices per file (top by hit count). Caps common filenames when no hash is available.",
                },
            ]
        )

    async def scan(self, data: List[InputType]) -> List[OutputType]:  # noqa: F821
        days = self._bounded_int("days", default=30, low=1, high=MAX_RETENTION_DAYS)
        top = self._bounded_int("max_devices", default=200, low=1, high=1000)

        # Rows per file (keyed by filename — the File primary); postprocess()
        # turns them into nodes/edges. None marks a failed query, {} -style
        # empty list a genuine zero-hit negative.
        self._hits: Dict[str, Optional[List[Dict[str, Any]]]] = {}
        # match mode per file, for honest graph messages
        self._mode: Dict[str, str] = {}
        results: List[OutputType] = []

        # Pre-flight: vault keys resolve by name, NOT from the launch form;
        # validate before ANY token/HTTP call so a misconfigured vault is
        # reported as FAILED, not zero hits.
        creds = resolve_xdr_creds(
            self.sketch_id, self.vault, self.get_secret, "file_to_devices"
        )
        missing = missing_vault_keys(creds)
        if missing:
            msg = missing_vault_keys_message(missing)
            Logger.error(self.sketch_id, {"message": f"file_to_devices: {msg}"})
            self.log_graph_message(f"file_to_devices FAILED: {msg}")
            for f in data:
                self._hits[f.filename] = None
            return results

        client = MsXdrClient(
            creds["XDR_TENANT_ID"], creds["XDR_CLIENT_ID"], creds["XDR_CLIENT_SECRET"]
        )

        # Dedupe by filename — the File primary IS the nodeLabel, so two
        # File nodes with the same name are the same graph node upstream;
        # querying twice would only let the second input overwrite the
        # first's rows in _hits/_mode (first occurrence wins).
        unique: Dict[str, InputType] = {}
        for f in data:
            unique.setdefault(f.filename, f)
        files = list(unique.values())

        # Group by match column: one combined query can only filter ONE
        # column, so SHA256/SHA1/MD5/filename selections get one chunked
        # pass each. Target key = lowercased literal (in`=~` is
        # case-insensitive, like the fallback's `=~`).
        groups: Dict[str, Dict[str, List[str]]] = {}
        for f in files:
            column, value, mode = self._match_target(f)
            self._mode[f.filename] = mode
            if not value:
                Logger.error(
                    self.sketch_id,
                    {"message": f"file_to_devices: '{f.filename}' has no hash and no filename."},
                )
                self._hits[f.filename] = None
                continue
            groups.setdefault(column, {}).setdefault(value.lower(), []).append(f.filename)

        for column, targets in groups.items():
            rows_by_target = run_chunked_queries(
                client,
                self.sketch_id,
                "file_to_devices",
                sorted(targets),  # deterministic order, reproducible queries
                MAX_TARGETS_PER_QUERY,
                lambda chunk, column=column: BATCH_QUERY_TEMPLATE.format(
                    column=column,
                    days=days,
                    top=top,
                    targets=", ".join(kql_str(t) for t in chunk),
                ),
                lambda target, column=column: self._build_query(column, target, days, top),
                # `partition by {column}` keys the rows; lowered (telemetry
                # casing drifts, the targets are lowercase literals).
                lambda row, column=column: [str(row.get(column) or "").strip().lower()],
            )
            for target, filenames in targets.items():
                rows = rows_by_target.get(target)
                for filename in filenames:
                    self._hits[filename] = rows
                    for row in rows or []:
                        device = self._to_device(row)
                        if device:
                            results.append(device)

        return results

    def postprocess(
        self, results: List[OutputType], input_data: Optional[List[InputType]] = None  # noqa: F821
    ) -> List[OutputType]:
        """Create Device nodes and OBSERVED_ON edges per searched file."""
        hits: Dict[str, Optional[List[Dict[str, Any]]]] = getattr(self, "_hits", {})
        modes: Dict[str, str] = getattr(self, "_mode", {})
        days = self._bounded_int("days", default=30, low=1, high=MAX_RETENTION_DAYS)

        for f in input_data or []:
            rows = hits.get(f.filename)
            mode = modes.get(f.filename, "?")
            # Re-MERGE the file node; hash back-fill only in hash mode (see
            # module docstring — filename mode cannot prove WHICH file a
            # truncated make_set value belongs to).
            backfill = bool(rows) and mode != "filename"
            self.create_node(self._with_hashes(f, rows) if backfill else f)
            if rows is None:
                self.log_graph_message(
                    f"XDR hunting query FAILED for '{f.filename}' — "
                    "no statement about file hits (see worker log for the error)."
                )
                continue
            if not rows:
                self.log_graph_message(
                    f"No XDR file hits for '{f.filename}' ({mode}) in the last {days} days "
                    "— validated negative."
                )
                continue

            for row in rows:
                device = self._to_device(row)
                if not device:
                    continue
                self.create_node(device)
                self.create_relationship(f, device, "OBSERVED_ON")
                names = ", ".join(str(n) for n in (row.get("names") or []) if n)
                actions = ", ".join(
                    sorted({str(a) for a in (row.get("actions") or []) if a})
                )
                detail = ", ".join(
                    part
                    for part in (
                        f"as {names}" if names and names != f.filename else None,
                        f"actions {actions}" if actions else None,
                    )
                    if part
                )
                self.log_graph_message(
                    f"{f.filename} ({mode}) seen on {device.device_id} "
                    f"{row.get('hits', '?')} times "
                    f"({row.get('first_seen', '?')} – {row.get('last_seen', '?')})"
                    + (f" ({detail})." if detail else ".")
                )

        return results

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _match_target(f: File) -> tuple:
        """(KQL column, literal, mode) — best available hash, else filename."""
        for field, column in HASH_FIELDS:
            value = str(getattr(f, field, "") or "").strip()
            if value:
                return column, value.lower(), f"{column.lower()} hash"
        name = str(f.filename or "").strip()
        if name:
            return "FileName", name, "filename"
        return "", "", "none"

    @staticmethod
    def _build_query(column: str, value: str, days: int, top: int) -> str:
        # `let` must come first; keep the target literal out of f-string interpolation.
        query = QUERY_TEMPLATE.format(column=column, days=days, top=top)
        return f"let target = {kql_str(value)};\n{query}"

    @staticmethod
    def _to_device(row: Dict[str, Any]) -> Optional[Device]:
        # Normalize to lowercase FQDN, otherwise every case variant becomes a
        # duplicate Device node (device_id is the primary/MERGE key).
        device_id = str(row.get("DeviceName") or "").strip().lower()
        if not device_id:
            return None

        names = [str(n) for n in (row.get("names") or []) if n]
        folders = [str(p) for p in (row.get("folders") or []) if p]
        actions = sorted({str(a) for a in (row.get("actions") or []) if a})
        accounts = sorted({str(a) for a in (row.get("accounts") or []) if a})

        # Only pass values the row actually carries (serializer writes every
        # SET field — explicit Nones would clobber props from other enrichers
        # sharing this Device identity).
        data: Dict[str, Any] = {
            "device_id": device_id,
            "source": "Defender XDR",
            "xdr_file_hits": int(row.get("hits") or 0),
        }
        for column in ("first_seen", "last_seen"):
            v = str(row.get(column) or "")
            if v:
                data[column] = v
        for key, values in (
            ("xdr_file_names", names),
            ("xdr_file_paths", folders),
            ("xdr_file_actions", actions),
            ("xdr_file_accounts", accounts),
        ):
            if values:
                data[key] = ", ".join(values)
        return Device(**data)

    @staticmethod
    def _with_hashes(f: File, rows: List[Dict[str, Any]]) -> File:
        """Back-fill missing hash fields from the matched rows' make_set
        columns (single unambiguous value only; existing values win)."""
        data = f.model_dump(exclude={"nodeLabel"}, exclude_none=True)
        changed = False
        for field, column in HASH_FIELDS:
            # summarize aliases these lowercase (sha1/md5/sha256) — the row
            # keys are NOT the DeviceFileEvents column identifiers.
            values = sorted(
                {str(v) for row in rows for v in (row.get(column.lower()) or []) if v}
            )
            if len(values) == 1 and not data.get(field):
                data[field] = values[0]
                changed = True
        if not changed:
            return f
        return File(**data)

    def _bounded_int(self, name: str, default: int, low: int, high: int) -> int:
        raw = self.params.get(name, default)
        try:
            value = int(str(raw))
        except (TypeError, ValueError):
            value = default
        return max(low, min(value, high))


InputType = FileToDevicesEnricher.InputType
OutputType = FileToDevicesEnricher.OutputType

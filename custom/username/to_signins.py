"""[Microsoft Defender XDR] Sign-in graph for an account (IdentityLogonEvents + CloudAppEvents).

The Token-Replay sweep, reproducible: one Username node in, out come the
source IPs, the applications signed in to, and the User-Agent strings seen —
with the identity-wave edge vocabulary from the graph conventions:

  Username -[ROAMED_FROM]-> Ip            (source IP; neutral watch edge —
                                           the enricher never asserts ATTACKED,
                                           attribution is a human call)
  Username -[SIGNED_IN_VIA]-> Application (successful logons)
  Username -[TRIED_LOGON]-> Application   (failed logons, reason in the message)
  Username -[USES_UA]-> UserAgent         (from CloudAppEvents M365 traffic)

`Application` and `UserAgent` are code-defined entity types
(custom/application/, custom/useragent/) shadowing the old UI custom types —
which is what makes inverse enrichers (useragent_to_users) possible later.

Two aggregated queries per account (throttled): IdentityLogonEvents grouped
by (IPAddress, Application, failed-flag), CloudAppEvents grouped by UserAgent.
Tenant schema facts, verified live:
- IdentityLogonEvents has NO `Account`/`UserAgent`/`ResultType` columns —
  account is `AccountName`/`AccountUpn`, failures are flagged by a non-empty
  `FailureReason` (`extend failed = isnotempty(FailureReason)` arrives as
  0/1 int), geo is `Location`/`ISP` (no CountryCode here).
- CloudAppEvents accounts are `AccountId` (UPN) — matched by exact lowercase
  or `startswith target + "@"` (bare input user matches user@domain, never
  user2@domain).
- Empty `IPAddress` values occur and are skipped (no bogus Ip nodes).
- Graph hunting rejects word-form operators (`eq` -> 400).
"""

import time
from typing import Any, Dict, List, Optional

from flowsint_core.core.enricher_base import Enricher
from flowsint_core.core.logger import Logger
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.ip import Ip
from flowsint_types.username import Username
from pydantic import ValidationError

from ..application.application_type import Application
from ..username.to_devices import UsernameToDevicesEnricher
from ..useragent.useragent_type import UserAgent
from ..xdr.client import MsXdrClient, XdrError, kql_str
from ..xdr.params import xdr_params
from ..xdr.vault import (
    missing_vault_keys,
    missing_vault_keys_message,
    resolve_xdr_creds,
)

# Defender advanced hunting retention.
MAX_RETENTION_DAYS = 30
# Two queries per account — stay well below the ~45 hunting calls/min limit.
MIN_QUERY_INTERVAL_SECONDS = 1.5

IDENTITY_QUERY_TEMPLATE = r"""IdentityLogonEvents
| where Timestamp > ago({days}d)
| where tolower(AccountName) == target or tolower(AccountName) endswith strcat("\\", target)
| extend failed = isnotempty(FailureReason)
| summarize logons=count(), first_seen=min(Timestamp), last_seen=max(Timestamp), reasons=make_set(FailureReason, 3), locations=make_set(Location, 4), isps=make_set(ISP, 2) by IPAddress, Application, failed
| top {top} by logons desc
| project IPAddress, Application, failed, logons, first_seen, last_seen, reasons, locations, isps"""

CLOUDAPP_QUERY_TEMPLATE = r"""CloudAppEvents
| where Timestamp > ago({days}d)
| where tolower(AccountId) == target or tolower(AccountId) startswith strcat(target, "@")
| summarize events=count(), first_seen=min(Timestamp), last_seen=max(Timestamp), countries=make_set(CountryCode, 3), isps=make_set(ISP, 2), ips=make_set(IPAddress, 10) by UserAgent
| top {top} by events desc
| project UserAgent, events, first_seen, last_seen, countries, isps, ips"""


@flowsint_enricher
class UsernameToSigninsEnricher(Enricher):
    """[Microsoft Defender XDR] Build the sign-in graph (IPs, apps, UAs) for an account."""

    InputType = Username
    # Mixed write set (Ip + Application + UserAgent); Ip is the primary
    # output for the UI. postprocess() creates every node type from rows.
    OutputType = Ip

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
        return "username_to_signins"

    @classmethod
    def category(cls) -> str:
        return "Username"

    @classmethod
    def key(cls) -> str:
        return "value"

    @classmethod
    def icon(cls) -> Optional[str]:
        return "session"  # TYPE_TO_ICON key - sign-ins as sessions (Clock glyph)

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
                    "name": "max_signin_rows",
                    "type": "number",
                    "required": False,
                    "default": "100",
                    "description": "Max (IP, application, success/fail) groups per account, top by logon count.",
                },
                {
                    "name": "max_user_agents",
                    "type": "number",
                    "required": False,
                    "default": "50",
                    "description": "Max distinct User-Agent strings per account (CloudAppEvents), top by event count.",
                },
            ]
        )

    async def scan(self, data: List[InputType]) -> List[OutputType]:  # noqa: F821
        days = self._bounded_int("days", default=30, low=1, high=MAX_RETENTION_DAYS)
        top_signins = self._bounded_int("max_signin_rows", default=100, low=1, high=500)
        top_uas = self._bounded_int("max_user_agents", default=50, low=1, high=200)

        # Rows per username; None marks a FAILED query (distinct from a
        # genuine zero-hit list). Two row sets per account.
        self._signins: Dict[str, Optional[List[Dict[str, Any]]]] = {}
        self._agents: Dict[str, Optional[List[Dict[str, Any]]]] = {}
        self._invalid: set = set()
        results: List[Any] = []  # mixed: Ip / Application / UserAgent

        # Pre-flight: vault keys resolve by name, NOT from the launch form;
        # validate before ANY token/HTTP call so a misconfigured vault is
        # reported as FAILED, not "no sign-ins".
        creds = resolve_xdr_creds(
            self.sketch_id, self.vault, self.get_secret, "username_to_signins"
        )
        missing = missing_vault_keys(creds)
        if missing:
            msg = missing_vault_keys_message(missing)
            Logger.error(self.sketch_id, {"message": f"username_to_signins: {msg}"})
            self.log_graph_message(f"username_to_signins FAILED: {msg}")
            for username in data:
                self._signins[username.value] = None
                self._agents[username.value] = None
            return results

        client = MsXdrClient(
            creds["XDR_TENANT_ID"], creds["XDR_CLIENT_ID"], creds["XDR_CLIENT_SECRET"]
        )

        # Dedupe by username value — same value means the same graph node
        # (nodeLabel), and the per-account dicts are value-keyed; a second
        # copy would overwrite the first's rows.
        unique: Dict[str, InputType] = {}
        for username in data:
            unique.setdefault(username.value, username)
        users = list(unique.values())

        for index, username in enumerate(users):
            bare = UsernameToDevicesEnricher._bare_username(username.value)
            if not bare:
                Logger.error(
                    self.sketch_id,
                    {"message": f"username_to_signins: cannot extract a username from '{username.value}'."},
                )
                self._invalid.add(username.value)
                continue

            queries = [
                self._build(IDENTITY_QUERY_TEMPLATE, bare, days, top_signins),
                self._build(CLOUDAPP_QUERY_TEMPLATE, bare, days, top_uas),
            ]
            for position, query in enumerate(queries):
                try:
                    rows = client.hunting_query(query)
                except XdrError as e:
                    Logger.error(
                        self.sketch_id,
                        {"message": f"username_to_signins: hunting query failed for '{username.value}': {e}"},
                    )
                    rows = None
                if position == 0:
                    self._signins[username.value] = rows
                    for row in rows or []:
                        for obj in (self._to_ip(row), self._to_application(row)):
                            if obj:
                                results.append(obj)
                else:
                    self._agents[username.value] = rows
                    for row in rows or []:
                        ua = self._to_useragent(row)
                        if ua:
                            results.append(ua)
                # Throttle BETWEEN the two queries of one account; none after
                # the account's last query (the inter-account sleep covers it).
                if position == 0:
                    time.sleep(MIN_QUERY_INTERVAL_SECONDS)

            if index < len(users) - 1:
                time.sleep(MIN_QUERY_INTERVAL_SECONDS)

        return results

    def postprocess(
        self, results: List[OutputType], input_data: Optional[List[InputType]] = None  # noqa: F821
    ) -> List[OutputType]:
        """Create Ip/Application/UserAgent nodes and the identity-wave edges."""
        signins: Dict[str, Optional[List[Dict[str, Any]]]] = getattr(self, "_signins", {})
        agents: Dict[str, Optional[List[Dict[str, Any]]]] = getattr(self, "_agents", {})
        invalid = getattr(self, "_invalid", set())
        days = self._bounded_int("days", default=30, low=1, high=MAX_RETENTION_DAYS)

        for username in input_data or []:
            self.create_node(username)
            if username.value in invalid:
                self.log_graph_message(
                    f"username_to_signins: cannot extract an account name from "
                    f"'{username.value}' — no query run."
                )
                continue

            rows = signins.get(username.value)
            if rows is None:
                self.log_graph_message(
                    f"XDR identity hunting query FAILED for '{username.value}' — "
                    "no statement about sign-ins (see worker log for the error)."
                )
            elif not rows:
                self.log_graph_message(
                    f"No identity sign-ins for '{username.value}' in the last {days} days "
                    "— validated negative."
                )
            else:
                self._write_signins(username, rows)

            ua_rows = agents.get(username.value)
            if ua_rows is None:
                self.log_graph_message(
                    f"XDR CloudAppEvents query FAILED for '{username.value}' — "
                    "no statement about User-Agents (see worker log for the error)."
                )
            elif not ua_rows:
                self.log_graph_message(
                    f"No CloudAppEvents traffic for '{username.value}' in the last {days} days "
                    "(M365 telemetry only, not a global negative)."
                )
            else:
                self._write_agents(username, ua_rows)

        return results

    # -- writers -----------------------------------------------------------

    def _write_signins(self, username: Username, rows: List[Dict[str, Any]]) -> None:
        for row in rows:
            app_name = str(row.get("Application") or "").strip()
            app = None
            if app_name:
                app = self._to_application(row)
                self.create_node(app)
                failed = bool(row.get("failed"))
                self.create_relationship(
                    username, app, "TRIED_LOGON" if failed else "SIGNED_IN_VIA"
                )

            address = str(row.get("IPAddress") or "").strip()
            if address:
                ip = self._to_ip(row)
                self.create_node(ip)
                self.create_relationship(username, ip, "ROAMED_FROM")

            reasons = ", ".join(str(r) for r in (row.get("reasons") or []) if r)
            locations = ", ".join(str(l) for l in (row.get("locations") or []) if l)
            failed = bool(row.get("failed"))
            self.log_graph_message(
                f"{username.value} {'failed to log on to' if failed else 'signed in via'} "
                f"{app_name or '<no app>'} from {address or '<no ip>'} "
                f"{row.get('logons', '?')} times "
                f"({row.get('first_seen', '?')} – {row.get('last_seen', '?')})"
                + (f" (reasons: {reasons})" if failed and reasons else "")
                + (f" [locations: {locations}]" if locations else "")
                + "."
            )

    def _write_agents(self, username: Username, rows: List[Dict[str, Any]]) -> None:
        for row in rows:
            ua_string = str(row.get("UserAgent") or "").strip()
            if not ua_string:
                continue
            ua = self._to_useragent(row)
            self.create_node(ua)
            self.create_relationship(username, ua, "USES_UA")
            countries = ", ".join(str(c) for c in (row.get("countries") or []) if c)
            self.log_graph_message(
                f"{username.value} used User-Agent '{ua_string[:80]}' "
                f"{row.get('events', '?')} times "
                f"({row.get('first_seen', '?')} – {row.get('last_seen', '?')})"
                + (f" [countries: {countries}]" if countries else "")
                + "."
            )

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _build(template: str, bare: str, days: int, top: int) -> str:
        # `let` must come first; keep the target literal out of f-string interpolation.
        query = template.format(days=days, top=top)
        return f"let target = {kql_str(bare.lower())};\n{query}"

    @staticmethod
    def _to_application(row: Dict[str, Any]) -> Optional[Application]:
        name = str(row.get("Application") or "").strip()
        if not name:
            return None
        data: Dict[str, Any] = {
            "application": name,
            "source": "Defender XDR",
            "xdr_logon_count": int(row.get("logons") or 0),
        }
        for column in ("first_seen", "last_seen"):
            v = str(row.get(column) or "")
            if v:
                data[column] = v
        failed = [str(r) for r in (row.get("reasons") or []) if r]
        if failed:
            data["xdr_failure_reasons"] = ", ".join(failed)
        # already in the query result — persist, don't just print to chat
        locations = [str(l) for l in (row.get("locations") or []) if l]
        if locations:
            data["xdr_signin_locations"] = ", ".join(locations)
        isps = [str(i) for i in (row.get("isps") or []) if i]
        if isps:
            data["xdr_signin_isps"] = ", ".join(isps)
        return Application(**data)

    @staticmethod
    def _to_ip(row: Dict[str, Any]) -> Optional[Ip]:
        address = str(row.get("IPAddress") or "").strip()
        if not address:
            return None
        # Omit-absent-fields rule: never write explicit Nones over existing
        # node props. Geo (country/city/isp) is deliberately NOT touched —
        # that is ip_to_geo's job with its "existing values win" rule.
        #
        # Guarded constructor: telemetry can carry non-parseable IPAddress
        # values, and the Ip validator raises — an uncaught ValidationError
        # in scan() makes execute() return [] for the WHOLE batch (no nodes,
        # no FAILED marker). One junk row must only cost its own edge.
        try:
            return Ip(
                address=address,
                xdr_signin_count=int(row.get("logons") or 0),
            )
        except ValidationError:
            return None

    @staticmethod
    def _to_useragent(row: Dict[str, Any]) -> Optional[UserAgent]:
        ua_string = str(row.get("UserAgent") or "").strip()
        if not ua_string:
            return None
        data: Dict[str, Any] = {
            "user_agent": ua_string,
            "source": "Defender XDR",
            "xdr_ua_events": int(row.get("events") or 0),
        }
        for column in ("first_seen", "last_seen"):
            v = str(row.get(column) or "")
            if v:
                data[column] = v
        countries = sorted({str(c) for c in (row.get("countries") or []) if c})
        if countries:
            data["xdr_ua_countries"] = ", ".join(countries)
        # already in the query result — persist, don't just print to chat
        isps = [str(i) for i in (row.get("isps") or []) if i]
        if isps:
            data["xdr_ua_isps"] = ", ".join(isps)
        ips = [str(i) for i in (row.get("ips") or []) if i]
        if ips:
            data["xdr_ua_source_ips"] = ", ".join(ips)
        return UserAgent(**data)

    def _bounded_int(self, name: str, default: int, low: int, high: int) -> int:
        raw = self.params.get(name, default)
        try:
            value = int(str(raw))
        except (TypeError, ValueError):
            value = default
        return max(low, min(value, high))


InputType = UsernameToSigninsEnricher.InputType
OutputType = UsernameToSigninsEnricher.OutputType

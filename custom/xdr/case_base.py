"""Shared base for the `*_to_xdr_case` enricher family.

One alerts_v2 window per scan (NOT per node — the OData list endpoint is
paged, not parameterized by indicator), then each input node is matched
against the alerts' evidence entities in Python. Thin per-type subclasses
(custom/ip/to_xdr_case.py etc.) only declare InputType/name/category/key
and pick their matcher.

Graph shape (edge vocabulary from the graph-conventions note):

  <IoC> -[DETECTED_IN]-> Alert        (severity color-coded node)
  Alert -[PART_OF_CASE]-> Case        (Case = Defender incident, colored by
                                       the highest severity of its matched alerts)

Honesty rules (repo contract): the window fetch is ONE query — FAILED (API
error) vs validated negative (window empty) vs "no evidence match in N
scanned alerts" are distinct messages; if the fetch saturated at
`max_alerts`, no negative is ever claimed (the window was truncated).

Live-verified API facts (probed against the tenant before shipping):
- v1.0 alerts_v2: filter property is `createdDateTime` (NOT eventDateTime,
  which is the beta schema); `$select` incl. evidence 400s — fetch whole
  alerts; the endpoint NEVER returns `@odata.nextLink` and silently
  truncates, so the client pages via `$skip` with
  `$orderby=createdDateTime desc` (default order is ASCENDING — a capped
  window would otherwise keep only the oldest alerts); every alert in the
  sample carried an incidentId; severities seen: informational/low/medium/high.
- Evidence entity shapes (@odata.type discriminators, value fields):
  ipEvidence.ipAddress, analyzedMessageEvidence.senderIp,
  deviceEvidence.lastExternalIpAddress,
  fileEvidence.fileDetails.{sha256,sha1,md5,fileName},
  processEvidence.imageFile.{same}, urlEvidence.url,
  userEvidence.userAccount, mailboxEvidence.{userAccount,upn},
  processEvidence.userAccount, cloudLogonSessionEvidence.account,
  analyzedMessageEvidence.{p1Sender,p2Sender,recipientEmailAddress,urls}.
"""

import ipaddress
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from flowsint_core.core.enricher_base import Enricher
from flowsint_core.core.logger import Logger
from flowsint_types.ip import Ip
from pydantic import ValidationError

from ..cve.cve_type import severity_to_color
from .case_types import Alert, Case, create_colored_node, max_severity
from .client import MsXdrClient, XdrError
from .params import xdr_params
from .vault import missing_vault_keys, missing_vault_keys_message, resolve_xdr_creds

# Defender keeps alerts well beyond the 30d hunting retention; the cap is
# our own paging budget.
MAX_WINDOW_DAYS = 90


def canon_ip(value: Any) -> str:
    """Canonical lowercase IP form, '' for anything unparseable."""
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return ""


def host_of(url: Any) -> str:
    """Lowercase hostname of a URL string, '' if unparseable."""
    text = str(url or "").strip()
    if not text:
        return ""
    try:
        return (urlsplit(text).hostname or "").lower()
    except ValueError:
        return ""


def norm_url(url: Any) -> str:
    """Comparable URL form: lowercase, no trailing slash."""
    return str(url or "").strip().lower().rstrip("/")


def evidence_entries(alert: Dict[str, Any]) -> List[Dict[str, Any]]:
    ev = alert.get("evidence")
    return [e for e in ev if isinstance(e, dict)] if isinstance(ev, list) else []


def odata_type(alert: Dict[str, Any]) -> str:
    return str(alert.get("@odata.type", ""))


def file_details(entry: Dict[str, Any]) -> Dict[str, Any]:
    """fileDetails/imageFile dict of a file/process evidence entry."""
    details = entry.get("fileDetails") or entry.get("imageFile")
    return details if isinstance(details, dict) else {}


class XdrCaseEnricherBase(Enricher):
    """Shared scan/match/write logic; subclasses declare the input type."""

    InputType = Ip  # overridden per subclass (never used by the base itself)
    OutputType = Case  # primary output for the UI; writes are Alert+Case mix

    def __init__(
        self,
        sketch_id: Optional[str] = None,
        scan_id: Optional[str] = None,
        vault=None,
        params: Optional[Dict[str, Any]] = None,
        graph_service=None,
    ):
        # Production instantiates enrichers through the registry WITHOUT
        # params_schema; inject our own or async_init() resets params to {}.
        super().__init__(
            sketch_id=sketch_id,
            scan_id=scan_id,
            params_schema=self.get_params_schema(),
            vault=vault,
            params=params,
            graph_service=graph_service,
        )

    # -- metadata (subclasses set name/category/key/icon) ------------------

    @classmethod
    def required_params(cls) -> bool:
        return False

    @classmethod
    def get_params_schema(cls) -> List[Dict[str, Any]]:
        return xdr_params(
            [
                {
                    "name": "days",
                    "type": "number",
                    "required": False,
                    "default": "30",
                    "description": f"Alert window in days (max {MAX_WINDOW_DAYS}).",
                },
                {
                    "name": "max_alerts",
                    "type": "number",
                    "required": False,
                    "default": "500",
                    "description": (
                        "Max alerts to page through (newest first). If the cap is hit "
                        "the window is truncated and no 'no alerts' negative is claimed."
                    ),
                },
            ]
        )

    # -- scan: one alerts window per batch ---------------------------------

    async def scan(self, data: List[Any]) -> List[Any]:
        """Fetch the alert window once, return typed Alert/Case objects for
        every input that matched (mixed list — the serializer handles it)."""
        days = self._bounded_int("days", default=30, low=1, high=MAX_WINDOW_DAYS)
        max_alerts = self._bounded_int("max_alerts", default=500, low=50, high=2000)

        # None = FAILED fetch (distinct from a genuine empty window).
        self._alerts: Optional[List[Dict[str, Any]]] = None
        self._saturated = False
        results: List[Any] = []

        creds = resolve_xdr_creds(
            self.sketch_id, self.vault, self.get_secret, self.name()
        )
        missing = missing_vault_keys(creds)
        if missing:
            msg = missing_vault_keys_message(missing)
            Logger.error(self.sketch_id, {"message": f"{self.name()}: {msg}"})
            self.log_graph_message(f"{self.name()} FAILED: {msg}")
            return results

        client = MsXdrClient(
            creds["XDR_TENANT_ID"], creds["XDR_CLIENT_ID"], creds["XDR_CLIENT_SECRET"]
        )
        since_iso = self._since_iso(days)
        try:
            self._alerts, exhausted = client.alerts_window(since_iso, max_alerts)
            # exhausted=False means the range held more than max_alerts and
            # the window is truncated — never a validated negative then.
            self._saturated = not exhausted
        except XdrError as e:
            Logger.error(self.sketch_id, {"message": f"{self.name()}: alerts fetch failed: {e}"})
            self._alerts = None

        # Dedupe by node value: matching is value-derived, identical inputs
        # would duplicate every edge write.
        unique: Dict[Any, Any] = {}
        for item in data:
            unique.setdefault(self._identity(item), item)

        if self._alerts:
            for item in unique.values():
                for alert in self._alerts:
                    kind = self._match_alert(item, alert)
                    if kind is None:
                        continue
                    obj = self._to_alert(alert)
                    if obj:
                        results.append(obj)
                    case = self._to_case(alert)
                    if case:
                        results.append(case)
        return results

    # -- postprocess: nodes + DETECTED_IN / PART_OF_CASE edges --------------

    def postprocess(
        self, results: List[Any], input_data: Optional[List[Any]] = None
    ) -> List[Any]:
        alerts = getattr(self, "_alerts", None)
        saturated = getattr(self, "_saturated", False)
        days = self._bounded_int("days", default=30, low=1, high=MAX_WINDOW_DAYS)

        seen_inputs = set()
        for item in input_data or []:
            self.create_node(item)
            identity = self._identity(item)
            if identity in seen_inputs:
                continue  # duplicate value = identical writes; say it once
            seen_inputs.add(identity)

            if not self._matchable(item):
                self.log_graph_message(
                    f"{self.name()}: cannot extract a matchable value from "
                    f"'{identity}' — not matched against the alert window."
                )
                continue
            if alerts is None:
                self.log_graph_message(
                    f"XDR alerts fetch FAILED — no statement about alerts/cases "
                    f"(see worker log for the error)."
                )
                continue
            if not alerts:
                self.log_graph_message(
                    f"No XDR alerts in the last {days} days at all — validated "
                    "negative for every indicator."
                )
                continue

            matched = [
                (alert, self._match_alert(item, alert))
                for alert in alerts
            ]
            matched = [(a, k) for a, k in matched if k is not None]
            if not matched:
                qualifier = (
                    f"window truncated to the {len(alerts)} most recent alerts "
                    "— NOT a validated negative"
                    if saturated
                    else f"validated negative across {len(alerts)} scanned alerts"
                )
                self.log_graph_message(
                    f"No alert evidence references '{identity}' in the last {days} days "
                    f"({qualifier})."
                )
                continue

            self._write_matches(item, matched)

        return results

    def _write_matches(self, item: Any, matched: List[Any]) -> None:
        identity = self._display(item)
        incident_stats: Dict[str, Dict[str, Any]] = {}
        for alert, kind in matched:
            alert_obj = self._to_alert(alert)
            if alert_obj is None:
                continue
            create_colored_node(
                self.graph_service,
                alert_obj,
                "alert",
                alert_obj.nodeLabel or alert_obj.alert_id,
                severity_to_color(alert_obj.severity),
            )
            self.create_relationship(item, alert_obj, "DETECTED_IN")

            title = (alert_obj.title or alert_obj.alert_id).strip()
            self.log_graph_message(
                f"'{identity}' referenced by alert '{title}' "
                f"(severity {alert_obj.severity or '?'}, {alert_obj.product_name or '?'}, "
                f"evidence: {kind})"
                + (f" — incident {alert_obj.incident_id}" if alert_obj.incident_id else "")
                + "."
            )

            incident = str(alert.get("incidentId") or "").strip()
            if incident:
                stats = incident_stats.setdefault(
                    incident, {"severities": [], "count": 0, "times": []}
                )
                stats["severities"].append(alert_obj.severity)
                stats["count"] += 1
                created = str(alert.get("createdDateTime") or "")
                if created:
                    stats["times"].append(created)

        for incident, stats in incident_stats.items():
            case = Case(
                incident_id=incident,
                severity=max_severity(stats["severities"]),
                alert_count=stats["count"],
                source="Defender XDR",
                **self._time_bounds(stats["times"]),
            )
            create_colored_node(
                self.graph_service,
                case,
                "case",
                case.nodeLabel or incident,
                severity_to_color(case.severity),
            )
            # Actor-first: the alert belongs to the case.
            for alert, _ in matched:
                alert_obj = self._to_alert(alert)
                if alert_obj and str(alert.get("incidentId") or "").strip() == incident:
                    self.create_relationship(alert_obj, case, "PART_OF_CASE")
            self.log_graph_message(
                f"Alert(s) for '{identity}' belong to case (incident) {incident} "
                f"— {stats['count']} matched alert(s), highest severity {case.severity}."
            )

    # -- matchers (subclass picks one) --------------------------------------

    def _match_alert(self, item: Any, alert: Dict[str, Any]) -> Optional[str]:
        """Return a human-readable evidence kind when this node matches the
        alert's evidence, else None. Never raises on malformed evidence."""
        raise NotImplementedError

    # -- shared helpers ------------------------------------------------------

    def _identity(self, item: Any) -> Any:
        """Hashable dedup key for an input node."""
        return getattr(item, "value", None) or getattr(item, "address", None) or \
            getattr(item, "domain", None) or getattr(item, "url", None) or \
            getattr(item, "filename", None)

    def _display(self, item: Any) -> str:
        return str(self._identity(item) or "")

    def _matchable(self, item: Any) -> bool:
        """Inputs with no usable value (empty filename/address/...) must not
        be reported as validated negatives — the matchers would never fire
        and the message would quote '' as if it had been searched for."""
        return bool(str(self._identity(item) or "").strip())

    @staticmethod
    def _time_bounds(times: List[str]) -> Dict[str, str]:
        if not times:
            return {}
        return {
            "first_alert_date_time": min(times),
            "last_alert_date_time": max(times),
        }

    @staticmethod
    def _since_iso(days: int) -> str:
        return (datetime.now(timezone.utc) - timedelta(days=days)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )

    def _bounded_int(self, name: str, default: int, low: int, high: int) -> int:
        raw = self.params.get(name, default)
        try:
            value = int(str(raw))
        except (TypeError, ValueError):
            value = default
        return max(low, min(value, high))

    # -- row -> typed objects -------------------------------------------------

    @staticmethod
    def _to_alert(alert: Dict[str, Any]) -> Optional[Alert]:
        alert_id = str(alert.get("id") or "").strip()
        if not alert_id:
            return None
        data: Dict[str, Any] = {"alert_id": alert_id, "source": "Defender XDR"}
        for column, field in (
            ("title", "title"),
            ("severity", "severity"),
            ("category", "category"),
            ("productName", "product_name"),
            ("detectionSource", "detection_source"),
            ("status", "status"),
            ("incidentId", "incident_id"),
            ("createdDateTime", "created_date_time"),
            ("lastUpdateDateTime", "last_update_date_time"),
            ("threatFamilyName", "threat_family"),
        ):
            value = str(alert.get(column) or "").strip()
            if value:
                data[field] = value
        # Live-probed payload fields: description (plain text, observed
        # <=500 chars — cap guards the graph UI), mitreTechniques (list of
        # technique-id strings, often empty — omit when empty).
        description = str(alert.get("description") or "").strip()
        if description:
            if len(description) > 500:
                description = description[:499].rstrip() + "…"
            data["description"] = description
        techniques = [str(t).strip() for t in (alert.get("mitreTechniques") or []) if t and str(t).strip()]
        if techniques:
            data["mitre_techniques"] = ", ".join(techniques)
        try:
            return Alert(**data)
        except ValidationError:
            return None

    @staticmethod
    def _to_case(alert: Dict[str, Any]) -> Optional[Case]:
        incident = str(alert.get("incidentId") or "").strip()
        if not incident:
            return None
        try:
            return Case(
                incident_id=incident,
                source="Defender XDR",
                severity=str(alert.get("severity") or "").strip() or None,
            )
        except ValidationError:
            return None

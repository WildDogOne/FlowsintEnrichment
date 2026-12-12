"""Alert and Case entity classes — XDR detection/case types defined IN CODE.

Same playbook as `Cve`/`Application`/`UserAgent` (see custom/cve/cve_type.py
for the full rationale): @flowsint_type classes shadow any UI-created DB
custom types of the same name for type resolution; deploy the image with
these registrations BEFORE archiving DB rows; the picker patch
(custom/patches/type_picker.py) lists both exactly once before AND after.
Class names must stay `Alert`/`Case` — the Neo4j label is derived from
`__class__.__name__.lower()` ("alert"/"case").

Colors: alert nodes are color-coded by Defender severity, reusing the exact
palette of the CVE coding (custom/cve/cve_type.SEVERITY_COLORS — critical
red, high orange, medium yellow, low green, informational grey), so the
graph reads as one consistent severity language.
"""

from typing import Optional, Self

from pydantic import Field, model_validator

from flowsint_core.core.graph.types import GraphNode, NodeMetadata
from flowsint_types.flowsint_base import FlowsintType
from flowsint_types.registry import flowsint_type

from ..cve.cve_type import severity_to_color

# For rolling a Case node's color up from its matched alerts.
SEVERITY_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def max_severity(severities) -> Optional[str]:
    """Highest-ranked severity of an iterable (None/unranked entries ignored)."""
    ranked = [s for s in severities if str(s or "").strip().lower() in SEVERITY_RANK]
    if not ranked:
        return None
    return max(ranked, key=lambda s: SEVERITY_RANK[str(s).strip().lower()])


def create_colored_node(
    graph_service, node_props: FlowsintType, node_type: str, node_label: str, color: Optional[str]
) -> None:
    """MERGE a node with an explicit nodeColor (severity coding).

    Why not plain create_node: create_node_from_flowsint_type hardcodes
    nodeColor=null and the repository's `SET n += props` would erase an
    existing color on every re-merge — so the color rides on a GraphNode
    wrapper passed to GraphService.create_node (same mechanism as the CVE
    coding). Without a known color we read the node's CURRENT color and
    preserve it; only a colorless node anywhere takes the plain path.
    """
    if color is None:
        color = _existing_node_color(graph_service, node_type, node_label)
    if color is None:
        graph_service.create_node_from_flowsint_type(node_props)
        return
    graph_service.create_node(
        GraphNode(
            id="",
            nodeLabel=node_label,
            nodeType=node_type,
            nodeColor=color,
            nodeShape="circle",
            nodeMetadata=NodeMetadata(),
            nodeProperties=node_props,
        )
    )


def _existing_node_color(graph_service, node_type: str, node_label: str) -> Optional[str]:
    """nodeColor currently stored on this node in the sketch. Read failure
    degrades to None, never to a failed scan."""
    try:
        graph = graph_service.get_sketch_graph()
    except Exception:
        return None
    for node in getattr(graph, "nodes", None) or []:
        if (
            str(getattr(node, "nodeType", "") or "").lower() == node_type
            and str(getattr(node, "nodeLabel", "") or "") == node_label
        ):
            return getattr(node, "nodeColor", None) or None
    return None


@flowsint_type
class Alert(FlowsintType):
    """A Microsoft Defender XDR alert that referenced this indicator."""

    alert_id: str = Field(
        ...,
        description="Alert id from the Microsoft Graph alerts_v2 API",
        title="Alert ID",
        json_schema_extra={"primary": True},
    )
    title: Optional[str] = Field(None, description="Alert title", title="Title")
    severity: Optional[str] = Field(
        None, description="Defender alert severity (informational…critical)", title="Severity"
    )
    category: Optional[str] = Field(None, description="Alert category", title="Category")
    product_name: Optional[str] = Field(
        None, description="Producing product (Defender for Endpoint/Identity/…)",
        title="Product",
    )
    detection_source: Optional[str] = Field(
        None, description="Detection source", title="Detection Source"
    )
    status: Optional[str] = Field(
        None, description="Alert status (new/inProgress/resolved)", title="Status"
    )
    incident_id: Optional[str] = Field(
        None, description="Incident id the alert belongs to", title="Incident ID"
    )
    created_date_time: Optional[str] = Field(
        None, description="Alert creation time (UTC)", title="Created"
    )
    last_update_date_time: Optional[str] = Field(
        None, description="Last alert update (UTC)", title="Last Update"
    )
    description: Optional[str] = Field(
        None,
        description="Alert description from Defender (truncated to 500 chars)",
        title="Description",
    )
    mitre_techniques: Optional[str] = Field(
        None,
        description="ATT&CK technique ids Defender mapped to this alert",
        title="MITRE Techniques",
    )
    threat_family: Optional[str] = Field(
        None,
        description="Threat family name (e.g. a malware family), when Defender classified one",
        title="Threat Family",
    )
    source: Optional[str] = Field(None, description="Source of the alert data", title="Source")

    @model_validator(mode="after")
    def normalize_and_label(self) -> Self:
        # Identity is the alert id (stable, unique per tenant). The LABEL must
        # carry it too: Neo4j identity is (label, nodeLabel, sketch_id) and
        # edges MATCH endpoints by nodeLabel — Defender titles repeat heavily
        # across a tenant ("Malware execution blocked", …), so a title-only
        # label would collapse distinct alerts into one node and cross-link
        # their incidents. `title (id)` keeps the graph legible AND unique.
        self.alert_id = self.alert_id.strip()
        title = (self.title or "").strip()
        self.nodeLabel = f"{title} ({self.alert_id})" if title else self.alert_id
        return self

    @classmethod
    def detect(cls, line: str) -> bool:
        # Alert ids are tenant-internal opaque strings — nothing to paste-detect.
        return False

    @classmethod
    def from_string(cls, line: str) -> "Alert":
        return cls(alert_id=line.strip())


@flowsint_type
class Case(FlowsintType):
    """A Defender XDR incident (case) that contains alerts about this indicator."""

    incident_id: str = Field(
        ...,
        description="Incident id from the Microsoft Graph alerts_v2 API",
        title="Incident ID",
        json_schema_extra={"primary": True},
    )
    severity: Optional[str] = Field(
        None,
        description="Highest severity among the alerts seen for this incident",
        title="Severity",
    )
    alert_count: Optional[int] = Field(
        None,
        description=(
            "Alerts referencing the MOST RECENTLY enriched indicator in this "
            "incident (Case nodes are shared across indicators; last write wins)"
        ),
        title="Alert Count",
    )
    first_alert_date_time: Optional[str] = Field(
        None,
        description="Earliest matched alert creation time (last enriched indicator)",
        title="First Alert",
    )
    last_alert_date_time: Optional[str] = Field(
        None,
        description="Latest matched alert creation time (last enriched indicator)",
        title="Last Alert",
    )
    source: Optional[str] = Field(None, description="Source of the case data", title="Source")

    @model_validator(mode="after")
    def normalize_and_label(self) -> Self:
        # Incident ids are numeric strings; they are the identity AND the
        # label (no incident title in the alerts_v2 payload — a future
        # incidents-API enricher can back-fill a title).
        self.incident_id = self.incident_id.strip()
        self.nodeLabel = self.incident_id
        return self

    @classmethod
    def detect(cls, line: str) -> bool:
        # Numeric ids are far too generic to route pastes on.
        return False

    @classmethod
    def from_string(cls, line: str) -> "Case":
        return cls(incident_id=line.strip())

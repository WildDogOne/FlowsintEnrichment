"""CVE entity class — the `cve` entity type defined IN CODE.

The write path derives the Neo4j label from `__class__.__name__.lower()` ==
"cve", so the class name must stay `Cve`.

Registered with @flowsint_type (decision: code-defined type, not a UI-created
custom type). Consequences, verified against upstream 1.2.14:
- TypeRegistryService.resolve_type checks TYPE_REGISTRY before the DB, so a
  published DB custom type named "cve" is shadowed by this class — node
  deserialization keeps working whether or not the DB row still exists.
- While the DB custom type row still exists, EnricherService.get_enrichers
  still short-circuits the node context menu to [] for the category "Cve"
  (it checks the DB, not the code registry) — custom/patches/
  enricher_listing.py covers that window; deleting the DB row (operator's
  side) removes the need for it but does not break anything.
- Rollout order matters: deploy the image containing this registration
  BEFORE deleting the DB custom type, otherwise old processes hit
  "Unknown type: cve" on existing CVE nodes (1.2.14 has no referential
  check — affected sketches 500).
- The add-node picker (get_types_list) lists only hardcoded categories +
  published DB custom types, never code-registered types:
  custom/patches/type_picker.py surfaces `cve` there with a duplicate
  guard, so it shows exactly once before AND after the DB row is deleted.
"""

import re
from typing import Optional, Self

from pydantic import Field, model_validator

from flowsint_core.core.graph.types import GraphNode, NodeMetadata
from flowsint_types.flowsint_base import FlowsintType
from flowsint_types.registry import flowsint_type

CVE_ID_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,7}$")

# The TVM KB has no title column — VulnerabilityDescription opens with a
# "Summary: ..." sentence, which we lift into a short title. Cap keeps the
# graph UI legible.
TITLE_MAX_CHARS = 140


def title_from_description(description: Optional[str]) -> Optional[str]:
    """First sentence of the KB description, 'Summary:' prefix stripped."""
    text = str(description or "").strip()
    if not text:
        return None
    if text.lower().startswith("summary:"):
        text = text[len("summary:"):].strip()
    sentence = re.split(r"(?<=[.!?])\s", text, maxsplit=1)[0].strip()
    if len(sentence) > TITLE_MAX_CHARS:
        sentence = sentence[: TITLE_MAX_CHARS - 1].rstrip() + "…"
    return sentence or None

# Graph color coding by Defender TVM severity (UI reads the nodeColor node
# property). Critical uses the same red the old CVE custom type had.
SEVERITY_COLORS = {
    "critical": "#b02525",
    "high": "#e8590c",
    "medium": "#e6a700",
    "low": "#2f9e44",
    "informational": "#868e96",
}


def severity_to_color(severity: Optional[str]) -> Optional[str]:
    return SEVERITY_COLORS.get(str(severity or "").strip().lower())


def _existing_node_color(graph_service, node_label: str) -> Optional[str]:
    """nodeColor currently stored on this CVE node in the sketch (the plain
    create path writes nodeColor=null, so re-MERGEd nodes would otherwise
    lose their color). Read failure degrades to None, never to a failed scan."""
    try:
        graph = graph_service.get_sketch_graph()
    except Exception:
        return None
    for node in getattr(graph, "nodes", None) or []:
        if (
            str(getattr(node, "nodeType", "") or "").lower() == "cve"
            and str(getattr(node, "nodeLabel", "") or "") == node_label
        ):
            return getattr(node, "nodeColor", None) or None
    return None


def create_cve_node(graph_service, cve: "Cve") -> None:
    """MERGE a CVE node, color-coded by its rolled-up severity.

    Enricher.create_node (create_node_from_flowsint_type) hardcodes
    nodeColor=None and the repository's `SET n += props` would therefore
    erase an existing color — so the color rides on a GraphNode wrapper
    passed to GraphService.create_node (nodeColor is a top-level flattened
    property, read back on deserialization). Without a known severity the
    node's current color is preserved as-is; only a node with no color
    anywhere takes the plain path.
    """
    color = severity_to_color(cve.severity)
    if color is None:
        color = _existing_node_color(graph_service, cve.nodeLabel or cve.cve_id)
    if color is None:
        graph_service.create_node_from_flowsint_type(cve)
        return
    graph_service.create_node(
        GraphNode(
            id="",
            nodeLabel=cve.nodeLabel or cve.cve_id,
            nodeType="cve",
            nodeColor=color,
            nodeShape="circle",
            nodeMetadata=NodeMetadata(),
            nodeProperties=cve,
        )
    )


@flowsint_type
class Cve(FlowsintType):
    """A Common Vulnerabilities and Exposures identifier."""

    cve_id: str = Field(
        ...,
        description="CVE identifier, e.g. CVE-2021-34527",
        title="CVE ID",
        json_schema_extra={"primary": True},
    )
    severity: Optional[str] = Field(
        None, description="Highest Defender TVM severity seen in tenant", title="Severity"
    )
    cvss_score: Optional[str] = Field(
        None, description="CVSS score from the Defender TVM KB", title="CVSS Score"
    )
    exploit_available: Optional[bool] = Field(
        None,
        description="Whether public exploit code exists (Defender TVM KB)",
        title="Exploit Available",
    )
    title: Optional[str] = Field(
        None,
        description="Short vulnerability title (first sentence of the TVM KB description)",
        title="Title",
    )
    description: Optional[str] = Field(
        None,
        description="Vulnerability description from the TVM KB (truncated to 800 chars)",
        title="Description",
    )
    epss_score: Optional[str] = Field(
        None,
        description="EPSS exploit-prediction probability, 0..1 (TVM KB) — complements CVSS severity",
        title="EPSS Score",
    )
    cvss_vector: Optional[str] = Field(
        None, description="CVSS vector string from the TVM KB", title="CVSS Vector"
    )
    published_date: Optional[str] = Field(
        None, description="CVE publication date (TVM KB)", title="Published"
    )
    source: Optional[str] = Field(
        None, description="Source of the CVE information", title="Source"
    )

    @model_validator(mode="after")
    def normalize_and_label(self) -> Self:
        # Node identity in Neo4j is (label, nodeLabel, sketch_id) — the label
        # must be the canonical uppercase CVE id or case variants duplicate the
        # node and the AFFECTS edges never attach to the user's original node.
        # NOTE: this only canonicalizes OUR writes. The add-node UI stores the
        # raw typed value as nodeLabel, so a CVE node created as
        # "cve-2021-34527" (lowercase) will get a duplicate uppercase node —
        # create CVE nodes with the canonical uppercase id (see README).
        self.cve_id = self.cve_id.strip().upper()
        self.nodeLabel = self.cve_id
        return self

    @property
    def is_well_formed(self) -> bool:
        return bool(CVE_ID_PATTERN.match(self.cve_id))

    # Upstream type contract (same pattern as built-in types): detect() marks
    # this class paste-detectable. NOTE: upstream detect_type() iterates the
    # registry in registration order and Phone.detect is greedy enough to
    # match "CVE-..." first, so paste routing still lands on Phone — the
    # picker entry (patches/type_picker.py) is the reliable creation path.
    @classmethod
    def detect(cls, line: str) -> bool:
        return bool(CVE_ID_PATTERN.match(line.strip()))

    @classmethod
    def from_string(cls, line: str) -> "Cve":
        return cls(cve_id=line.strip())

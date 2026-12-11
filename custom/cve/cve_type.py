"""CVE entity class matching the published custom entity type `cve`.

The DB custom type (created in the Flowsint UI) has exactly one required
field, `cve_id`; the write path derives the Neo4j label from
`__class__.__name__.lower()` == "cve", so the class name must stay `Cve`.

Deliberately NOT decorated with @flowsint_type: registering it would put
"cve" into the process-wide TYPE_REGISTRY, where it shadows the DB custom
type in TypeRegistryService.resolve_type (registry wins over DB) and risks
duplicate entries in the type pickers. Everything the enricher needs works
without registration — preprocess() validates input dicts against this
class directly, and input_schema() derives the type name from the class.
"""

import re
from typing import Optional, Self

from pydantic import Field, model_validator

from flowsint_types.flowsint_base import FlowsintType

CVE_ID_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,7}$")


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

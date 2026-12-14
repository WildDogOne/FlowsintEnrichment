"""Country entity class — the `country` entity type defined IN CODE.

Minted for `ip_to_geo`'s Country-node mode: CloudAppEvents telemetry only
carries an ISO country CODE (`CountryCode`), and the built-in `Location`
type demands street address + ZIP we can never fill — a `Country` keyed by
the code matches exactly what the evidence supports (approximate location).

The write path derives the Neo4j label from `__class__.__name__.lower()` ==
"country", so the class name must stay `Country`. Node identity in Neo4j is
(label, nodeLabel, sketch_id), so the code is canonicalized UPPERCASE in the
model validator — `ch` and `CH` must not duplicate the node and split the
GEOLOCATED_IN edges.

Same code-defined-type rollout rule as `mfamethod` (see custom/cve/cve_type.py
for the full playbook, and README "Traps"): there is no DB custom-type row
being shadowed here, so the rule is **deploy the image containing this
registration BEFORE running `ip_to_geo` with country nodes enabled** — the
first `country` node in a sketch whose API/worker image lacks the class makes
that sketch unrenderable ("Unknown type: country", 1.2.14 has no referential
check).

Picker: surfaced via custom/patches/type_picker.py (code-registered types are
never in upstream's hardcoded add-node tree). Paste-detect is deliberately
off: every two-letter word would match an alpha-2 code.
"""

import re
from typing import Optional, Self

from pydantic import Field, model_validator

from flowsint_types.flowsint_base import FlowsintType
from flowsint_types.registry import flowsint_type

COUNTRY_CODE_PATTERN = re.compile(r"^[A-Z]{2}$")


@flowsint_type
class Country(FlowsintType):
    """A country identified by its ISO 3166-1 alpha-2 code."""

    country_code: str = Field(
        ...,
        description="ISO 3166-1 alpha-2 code, e.g. CH (uppercase — it is the MERGE key)",
        title="Country Code",
        json_schema_extra={"primary": True},
    )
    name: Optional[str] = Field(
        None,
        description="Human-readable country name — analyst annotation; "
        "telemetry only ever carries the code",
        title="Name",
    )

    @model_validator(mode="after")
    def normalize_and_label(self) -> Self:
        # Canonical uppercase code doubles as the nodeLabel (see module
        # docstring). Not hard-rejecting non-alpha-2 values: Defender
        # telemetry occasionally carries odd codes, and a graph node that
        # records what the telemetry SAID beats a dropped observation —
        # is_well_formed flags the suspicious ones for the graph message.
        self.country_code = self.country_code.strip().upper()
        self.nodeLabel = self.country_code
        return self

    @property
    def is_well_formed(self) -> bool:
        return bool(COUNTRY_CODE_PATTERN.match(self.country_code))

    @classmethod
    def detect(cls, line: str) -> bool:
        # Alpha-2 codes are indistinguishable from ordinary two-letter words
        # in pasted text — paste routing would create a Country node out of
        # "hi". The picker entry (patches/type_picker.py) is the creation path.
        return False

    @classmethod
    def from_string(cls, line: str) -> "Country":
        return cls(country_code=line.strip())

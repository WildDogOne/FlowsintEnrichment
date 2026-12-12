"""UserAgent entity class — the `useragent` entity type defined IN CODE.

Migration note (same playbook as `Cve`): the graph-conventions work created a
UI/DB custom type `UserAgent` (id c698b20b, required field `user_agent`).
This class SHADOWS it for type resolution (TypeRegistryService.resolve_type
checks TYPE_REGISTRY before the DB), so node deserialization keeps working
whether or not the DB row exists. Rollout order: deploy the image containing
this registration BEFORE archiving the DB row. The picker patch
(custom/patches/type_picker.py) lists it exactly once before AND after the
migration. The class name must stay `UserAgent` — the write path derives the
Neo4j label from `__class__.__name__.lower()` == "useragent", matching the
nodeType the DB-typed nodes already carry.

Being code-defined (not a DB custom type) is what unlocks inverse enrichers
later (e.g. useragent_to_users): upstream hides Python enrichers for
categories that match published DB custom types.
"""

from typing import Optional, Self

from pydantic import Field, model_validator

from flowsint_types.flowsint_base import FlowsintType
from flowsint_types.registry import flowsint_type


@flowsint_type
class UserAgent(FlowsintType):
    """A browser/client User-Agent string."""

    user_agent: str = Field(
        ...,
        description="User-Agent string as seen in authentication telemetry",
        title="User Agent",
        json_schema_extra={"primary": True},
    )
    first_seen: Optional[str] = Field(
        None, description="First telemetry sighting", title="First Seen"
    )
    last_seen: Optional[str] = Field(
        None, description="Last telemetry sighting", title="Last Seen"
    )
    source: Optional[str] = Field(
        None, description="Source of the User-Agent information", title="Source"
    )

    @model_validator(mode="after")
    def normalize_and_label(self) -> Self:
        # Node identity is (label, nodeLabel, sketch_id). UA strings are kept
        # VERBATIM apart from surrounding whitespace — the telemetry value is
        # the identity; case-normalizing would merge distinct clients.
        self.user_agent = self.user_agent.strip()
        self.nodeLabel = self.user_agent
        return self

    @classmethod
    def detect(cls, line: str) -> bool:
        # Too greedy to route pastes: almost any text could be a UA string.
        # The add-node picker entry (patches/type_picker.py) is the creation path.
        return False

    @classmethod
    def from_string(cls, line: str) -> "UserAgent":
        return cls(user_agent=line.strip())

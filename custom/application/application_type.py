"""Application entity class — the `application` entity type defined IN CODE.

Migration note (same playbook as `Cve`): a UI/DB custom type `Application`
(id 4cb42009, required field `application`) exists; this class shadows it for
type resolution. Deploy the registration BEFORE archiving the DB row; the
picker patch lists it once before AND after. Class name must stay
`Application` — Neo4j label = `__class__.__name__.lower()` == "application",
matching the nodeType of existing DB-typed nodes.
"""

from typing import Optional, Self

from pydantic import Field, model_validator

from flowsint_types.flowsint_base import FlowsintType
from flowsint_types.registry import flowsint_type


@flowsint_type
class Application(FlowsintType):
    """An application/service an identity signed in to (Entra AppIdentity)."""

    application: str = Field(
        ...,
        description="Application display name from identity sign-in telemetry",
        title="Application",
        json_schema_extra={"primary": True},
    )
    first_seen: Optional[str] = Field(
        None, description="First telemetry sighting", title="First Seen"
    )
    last_seen: Optional[str] = Field(
        None, description="Last telemetry sighting", title="Last Seen"
    )
    source: Optional[str] = Field(
        None, description="Source of the application information", title="Source"
    )

    @model_validator(mode="after")
    def normalize_and_label(self) -> Self:
        self.application = self.application.strip()
        self.nodeLabel = self.application
        return self

    @classmethod
    def detect(cls, line: str) -> bool:
        # Too greedy to route pastes; the picker entry is the creation path.
        return False

    @classmethod
    def from_string(cls, line: str) -> "Application":
        return cls(application=line.strip())

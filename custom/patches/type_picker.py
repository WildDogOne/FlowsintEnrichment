"""Picker patch: keep code-defined entity types in the UI type list.

Upstream 1.2.14 builds the add-node type picker
(TypeRegistryService.get_types_list) from a HARDCODED category tree plus
published DB custom types — a @flowsint_type-registered class that is not
in the hardcoded tree is never listed. So once the operator deletes the old
`cve` DB custom-type row (the code-defined-type migration), CVE nodes would
become un-creatable in the UI even though the type resolves fine everywhere
else.

This patch appends our code-defined types to the "Custom types" bucket of
the picker, but only when no entry with the same lowercase key is already
present — so while the DB row still exists the picker shows `cve` exactly
once (from the DB), and after the row is deleted exactly once (from here).

Same import-time application pattern as enricher_listing.py (load_all_enrichers
walks every module under flowsint_enrichers.custom.* in API and worker).
Re-evaluate on upstream bumps; if upstream ever lists code-registered types
natively, the duplicate guard makes this a no-op.
"""

from uuid import uuid4

from flowsint_core.core.services.type_registry_service import TypeRegistryService

from ..application.application_type import Application
from ..cve.cve_type import Cve
from ..entra.mfa_method_type import MFA_NODE_ICON, MfaMethod
from ..ip.country_type import Country
from ..useragent.useragent_type import UserAgent
from ..xdr.case_types import Alert, Case

# (model, label_key, icon) for each code-defined type to surface in the picker.
# The icon string is handed to the UI as nodeIcon (add-item-dialog.tsx /
# draggable-item.tsx call useIcon(icon, { nodeIcon: icon })), and use-icon.tsx
# only accepts it when it is a lucide-react EXPORT name — PascalCase. The
# kebab-case slugs that were here first ("bug", "globe", …) are not lucide keys,
# so the picker silently showed the FileQuestion fallback instead.
CODE_DEFINED_TYPES = [
    (Cve, "cve_id", "Bug"),
    (UserAgent, "user_agent", "Globe"),
    (Application, "application", "Box"),
    (MfaMethod, "method_type", MFA_NODE_ICON),
    (Alert, "alert_id", "Siren"),
    (Case, "incident_id", "Folder"),
    (Country, "country_code", "MapPin"),
]


def _apply_type_picker_patch() -> None:
    if getattr(TypeRegistryService.get_types_list, "_code_defined_types_patch", False):
        return  # idempotent: never double-wrap

    original = TypeRegistryService.get_types_list

    def get_types_list(self, user_id):
        types = original(self, user_id)
        for model, label_key, icon in CODE_DEFINED_TYPES:
            key = model.__name__.lower()
            if any(
                str(child.get("key", "")).lower() == key
                for category in types
                for child in category.get("children") or []
            ):
                continue  # already listed (DB custom type or hardcoded category)
            child = self._extract_input_schema(model, label_key=label_key, icon=icon)
            bucket = next(
                (t for t in types if t.get("key") == "custom_types"), None
            )
            if bucket is None:
                bucket = {
                    "id": uuid4(),
                    "type": "custom_types_category",
                    "key": "custom_types",
                    "icon": "custom",
                    "label": "Custom types",
                    "fields": [],
                    "children": [],
                }
                types.append(bucket)
            bucket["children"].append(child)
        return types

    get_types_list._code_defined_types_patch = True
    TypeRegistryService.get_types_list = get_types_list


_apply_type_picker_patch()

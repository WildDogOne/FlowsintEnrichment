"""Node-icon stamping patch: make nodes PLACED from the UI carry an icon.

Upstream's add-node dialog (flowsint-app components/sketches/add-item-dialog.tsx)
stores `nodeIcon: null` for EVERY node it creates — the icon shown in the type
picker is only a preview glyph and never reaches the node. Built-in types still
render fine because the graph renderer falls back to TYPE_TO_ICON[nodeType],
but that map is a hardcoded upstream list: our code-defined types (mfamethod,
cve, alert, case, ...) are not in it, so a placed node silently renders the
FileQuestion default. (The per-type icon setting cannot help either: the
settings panel only lists the same hardcoded upstream type list.)

Fix on the write path instead: when the API's SketchService.add_node receives
a node with no nodeIcon whose nodeType is one of our code-defined types, stamp
the icon from the SAME table the picker patch advertises (CODE_DEFINED_TYPES),
so picker preview and placed node agree. Enricher-written nodes are untouched —
they already set nodeIcon explicitly (and create_node is NOT patched, only the
UI placement path).

Same import-time application pattern as enricher_listing.py / type_picker.py
(load_all_enrichers walks every module under flowsint_enrichers.custom.* in
API and worker). Re-evaluate on upstream bumps: if the app ever stores the
picker icon on the node, this becomes a no-op (it only fills null).
"""

import functools

from flowsint_core.core.services.sketch_service import SketchService

from .type_picker import CODE_DEFINED_TYPES

# nodeType (lowercase class name) -> lucide EXPORT name, from the picker table
DEFAULT_NODE_ICONS = {model.__name__.lower(): icon for model, _, icon in CODE_DEFINED_TYPES}


def _apply_node_icon_patch() -> None:
    if getattr(SketchService.add_node, "_node_icon_patch", False):
        return  # idempotent: never double-wrap

    original = SketchService.add_node

    @functools.wraps(original)
    def add_node(self, sketch_id, user_id, node):
        if not node.nodeIcon:
            icon = DEFAULT_NODE_ICONS.get((node.nodeType or "").lower())
            if icon:
                node.nodeIcon = icon
        return original(self, sketch_id, user_id, node)

    add_node._node_icon_patch = True
    SketchService.add_node = add_node


_apply_node_icon_patch()

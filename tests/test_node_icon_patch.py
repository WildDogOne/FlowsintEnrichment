"""The node-icon stamping patch (custom/patches/node_icons.py).

Root cause it fixes: the add-node dialog stores nodeIcon=null for every placed
node; built-in types then render via TYPE_TO_ICON[nodeType], but code-defined
types (mfamethod, cve, ...) are not in that hardcoded map and render the
FileQuestion default. The patch stamps the picker's icon at write time.
"""

from unittest.mock import MagicMock
from uuid import uuid4

from flowsint_core.core.graph.types import GraphNode
from flowsint_core.core.services import sketch_service as sketch_service_mod
from flowsint_core.core.services.sketch_service import SketchService
from flowsint_enrichers.custom.patches import node_icons  # applies the patch


def make_service():
    service = SketchService(
        db=MagicMock(),
        custom_type_repo=MagicMock(),
        enricher_template_repo=MagicMock(),
        sketch_repo=MagicMock(),
        investigation_repo=MagicMock(),
    )
    graph = MagicMock()
    graph.create_node.return_value = "node-1"
    return service, graph


def placed(node_type: str, icon=None) -> GraphNode:
    return GraphNode(
        id=None, nodeLabel="x", nodeType=node_type, nodeIcon=icon,
        nodeProperties={}, nodeMetadata={},
    )


def test_code_defined_type_gets_the_picker_icon_stamped(monkeypatch):
    """A placed mfamethod node (nodeIcon null, as the dialog sends it) must
    carry the same lucide name the picker previewed, or the renderer falls
    back to FileQuestion."""
    service, graph = make_service()
    monkeypatch.setattr(sketch_service_mod, "create_graph_service", lambda **_: graph)
    service._get_sketch_with_permission = MagicMock()

    result = service.add_node(uuid4(), uuid4(), placed("mfamethod"))

    assert graph.create_node.call_args.args[0].nodeIcon == node_icons.DEFAULT_NODE_ICONS["mfamethod"]
    assert result["node"].nodeIcon == "ScanFace"


def test_builtin_and_explicit_icons_untouched(monkeypatch):
    service, graph = make_service()
    monkeypatch.setattr(sketch_service_mod, "create_graph_service", lambda **_: graph)
    service._get_sketch_with_permission = MagicMock()

    service.add_node(uuid4(), uuid4(), placed("ip"))  # built-in: renderer handles it
    assert graph.create_node.call_args.args[0].nodeIcon is None

    service.add_node(uuid4(), uuid4(), placed("mfamethod", icon="Fingerprint"))
    assert graph.create_node.call_args.args[0].nodeIcon == "Fingerprint"  # never overwrite


def test_table_matches_the_picker_and_is_lucide_cased():
    """Same source as the picker, and PascalCase lucide EXPORT names (the
    node-icon contract; kebab slugs silently fall back)."""
    from flowsint_enrichers.custom.patches.type_picker import CODE_DEFINED_TYPES

    assert node_icons.DEFAULT_NODE_ICONS == {
        model.__name__.lower(): icon for model, _, icon in CODE_DEFINED_TYPES
    }
    assert node_icons.DEFAULT_NODE_ICONS["mfamethod"] == "ScanFace"
    assert all(icon.isidentifier() and "-" not in icon for icon in
               node_icons.DEFAULT_NODE_ICONS.values())


def test_patch_is_idempotent():
    first = SketchService.add_node
    node_icons._apply_node_icon_patch()
    node_icons._apply_node_icon_patch()
    assert SketchService.add_node is first  # never double-wrapped
    assert getattr(SketchService.add_node, "_node_icon_patch", False) is True

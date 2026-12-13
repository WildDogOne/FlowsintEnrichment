"""The listing patch (custom/patches/enricher_listing.py) restores Python
enrichers on nodes of published custom types (upstream 1.2.14 hides them).
"""

from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from flowsint_core.core.services.enricher_service import EnricherService
from flowsint_enrichers import ENRICHER_REGISTRY
from flowsint_enrichers.custom.patches import enricher_listing  # applies the patch


def make_service(custom_type):
    custom_type_repo = MagicMock()
    custom_type_repo.get_published_by_name_and_owner.return_value = custom_type
    service = EnricherService(
        db=MagicMock(),
        custom_type_repo=custom_type_repo,
        enricher_template_repo=MagicMock(),
        sketch_repo=MagicMock(),
        investigation_repo=MagicMock(),
    )
    return service


def test_custom_type_category_no_longer_hides_python_enrichers():
    """Upstream returns [] here (published custom type short-circuit); the
    patch must fall through to the registry's input-type match."""
    service = make_service(custom_type=MagicMock())  # custom type 'cve' exists
    registry = MagicMock()
    registry.list_by_input_type.return_value = [{"name": "cve_to_devices"}]

    result = service.get_enrichers("Cve", uuid4(), registry)

    assert result == [{"name": "cve_to_devices"}]
    registry.list_by_input_type.assert_called_once_with(
        "Cve", exclude=["n8n_connector"]
    )


def test_real_registry_end_to_end():
    """With the real ENRICHER_REGISTRY, a 'Cve' category on a custom-type
    node now lists our enricher (this is the exact UI call that was empty)."""
    service = make_service(custom_type=MagicMock())
    names = [e["name"] for e in service.get_enrichers("Cve", uuid4(), ENRICHER_REGISTRY)]
    assert "cve_to_devices" in names


def test_builtin_category_path_unchanged():
    service = make_service(custom_type=None)  # 'Username' is built-in
    registry = MagicMock()
    registry.list_by_input_type.return_value = [{"name": "username_to_devices"}]

    result = service.get_enrichers("Username", uuid4(), registry)

    assert result == [{"name": "username_to_devices"}]
    registry.list_by_input_type.assert_called_once_with(
        "Username", exclude=["n8n_connector"]
    )


def test_no_category_returns_full_list_untouched():
    service = make_service(custom_type=None)
    registry = MagicMock()
    registry.list.return_value = [{"name": "a"}, {"name": "b"}]

    result = service.get_enrichers(None, uuid4(), registry)

    assert result == [{"name": "a"}, {"name": "b"}]
    registry.list_by_input_type.assert_not_called()


def test_empty_result_for_custom_type_stays_empty_not_error():
    """Custom type with no matching enricher: still [], no exception."""
    service = make_service(custom_type=MagicMock())
    registry = MagicMock()
    registry.list_by_input_type.return_value = []

    assert service.get_enrichers("Somecustomtype", uuid4(), registry) == []


def test_patch_is_idempotent():
    first = EnricherService.get_enrichers
    enricher_listing._apply_listing_patch()
    enricher_listing._apply_listing_patch()
    assert EnricherService.get_enrichers is first  # never double-wrapped
    assert getattr(first, "_custom_type_listing_patch", False) is True


# ---------------------------------------------------------------------------
# Type picker patch (custom/patches/type_picker.py)
# ---------------------------------------------------------------------------
from types import SimpleNamespace  # noqa: E402

from flowsint_core.core.services.type_registry_service import TypeRegistryService
from flowsint_enrichers.custom.patches import type_picker  # applies the patch


def make_type_service(db_custom_cve_row=None):
    repo = MagicMock()
    repo.get_by_owner.return_value = (
        [db_custom_cve_row] if db_custom_cve_row else []
    )
    return TypeRegistryService(db=MagicMock(), custom_type_repo=repo)


def fake_db_cve_row():
    return SimpleNamespace(
        id="row-1",
        name="cve",
        schema={"properties": {"cve_id": {"title": "CVE ID"}}, "required": ["cve_id"]},
        icon=None,
        color=None,
        description="",
        category="custom_types_category",
    )


def cve_entries(types_list):
    return [
        child
        for category in types_list
        for child in category.get("children") or []
        if str(child.get("key", "")).lower() == "cve"
    ]


def test_cve_listed_after_db_row_deleted():
    """The migration end-state: no DB row, picker still offers CVE (this is
    what would silently break the add-node workflow without the patch)."""
    service = make_type_service(db_custom_cve_row=None)
    entries = cve_entries(service.get_types_list(uuid4()))
    assert len(entries) == 1
    assert entries[0]["label_key"] == "cve_id"
    assert any(f["name"] == "cve_id" and f["required"] for f in entries[0]["fields"])


def test_cve_listed_exactly_once_while_db_row_exists():
    """Duplicate guard: DB row present -> the patch must not append a second."""
    service = make_type_service(db_custom_cve_row=fake_db_cve_row())
    entries = cve_entries(service.get_types_list(uuid4()))
    assert len(entries) == 1


@pytest.mark.parametrize(
    "type_name,label_key",
    [
        ("useragent", "user_agent"),
        ("application", "application"),
        ("mfamethod", "method_type"),
        ("alert", "alert_id"),
        ("case", "incident_id"),
    ],
)
def test_code_defined_identity_types_listed_once_before_and_after_migration(
    type_name, label_key
):
    """Same picker protection as cve, for the UserAgent/Application DB-row
    migration: exactly one entry with the DB row present (duplicate guard)
    and exactly one after it is archived. Also covers types that never had a
    DB row at all (mfamethod) — the patch is what makes them creatable."""
    def entries_of(types_list):
        return [
            child
            for category in types_list
            for child in category.get("children") or []
            if str(child.get("key", "")).lower() == type_name
        ]

    after = entries_of(make_type_service(db_custom_cve_row=None).get_types_list(uuid4()))
    assert len(after) == 1
    assert after[0]["label_key"] == label_key

    db_row = fake_db_cve_row()
    db_row.name = type_name
    during = entries_of(make_type_service(db_custom_cve_row=db_row).get_types_list(uuid4()))
    assert len(during) == 1


def test_builtin_types_unaffected_by_picker_patch():
    service = make_type_service()
    types_list = service.get_types_list(uuid4())
    keys = {
        str(child.get("key", "")).lower()
        for category in types_list
        for child in category.get("children") or []
    }
    assert {"ip", "domain", "username", "device"} <= keys


# ---------------------------------------------------------------------------
# Cve type contract (paste detection)
# ---------------------------------------------------------------------------
def test_cve_paste_detection():
    from flowsint_enrichers.custom.cve.cve_type import Cve

    assert Cve.detect("  CVE-2021-34527 ")
    assert not Cve.detect("1.2.3.4")
    assert Cve.from_string("cve-2021-34527").cve_id == "CVE-2021-34527"

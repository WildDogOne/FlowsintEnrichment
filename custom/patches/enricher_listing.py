"""Listing patch: make Python enrichers visible for custom entity types.

Upstream 1.2.14 hides code enrichers on nodes of published custom types:
`EnricherService.get_enrichers()` (flowsint-core .../services/enricher_service.py)
short-circuits to `[]` whenever the requested category matches a custom type
created in the UI — only template enrichers survive (appended separately by
get_all_enrichers). So `cve_to_devices` (InputType Cve, matching the `cve`
custom type) never appears in the node context menu even though it is
registered and importable.

Fixing it via type registration instead would NOT work: the short-circuit
queries the DB custom-type row, which stays published; and deleting that row
to "promote" the type to code risks the 1.2.14 referential hole — existing
CVE nodes would fail deserialization (`Unknown type: cve`) and break whole
sketches until every process resolves the type from code.

So we patch the listing instead. Applied at import time, which happens in
both the API and the celery worker because load_all_enrichers() walks every
module under flowsint_enrichers.custom.* (routes/enrichers.py and
tasks/enricher.py both call it).

Behavior change is minimal and additive: only when the original returned an
empty list for a concrete category do we retry the registry's input-type
match. For built-in categories the original already does exactly that, so
the retry just repeats a proven-empty lookup. Template enrichers are
unaffected (get_all_enrichers appends them regardless).

Re-evaluate on every upstream bump: if a future version drops the
custom-type short-circuit, this patch degrades to a harmless no-op.
"""

from typing import Any, Dict, List

from flowsint_core.core.services.enricher_service import EnricherService


def _apply_listing_patch() -> None:
    if getattr(EnricherService.get_enrichers, "_custom_type_listing_patch", False):
        return  # idempotent: never double-wrap

    original = EnricherService.get_enrichers

    def get_enrichers(
        self: EnricherService,
        category: Any,
        user_id: Any,
        enricher_registry: Any,
    ) -> List[Dict[str, Any]]:
        result = original(self, category, user_id, enricher_registry)
        if not result and category and category.lower() != "undefined":
            result = enricher_registry.list_by_input_type(
                category, exclude=["n8n_connector"]
            )
        return result

    get_enrichers._custom_type_listing_patch = True
    EnricherService.get_enrichers = get_enrichers


_apply_listing_patch()

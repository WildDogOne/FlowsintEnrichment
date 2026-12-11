# Changelog

Overlay versions follow `<upstream-version>-custom.N`; the upstream part must match
the deployed Flowsint version. Format: [Keep a Changelog](https://keepachangelog.com/).

## Unreleased

Initial overlay repo (upstream 1.2.14):

- **`username_to_devices`** enricher — one aggregated `DeviceLogonEvents` hunting
  query per username → `Device` nodes + `LOGGED_ON_TO` edges. Case/domain-variant
  matching, lowercase `device_id` (MERGE key), retention cap (30 d), rate limiting,
  `max_devices` top-N, logon counts as extra node properties.
- **`MsXdrClient`** (`custom/xdr/`) — plain-requests Graph client: cached Entra
  client-credentials token, 429/5xx backoff, one-shot 401 refresh, `XdrError`
  envelope; shared `vaultSecret` params (`XDR_TENANT_ID/_CLIENT_ID/_CLIENT_SECRET`).
- Overlay `Dockerfile` (upstream image + `COPY custom/`), Makefile, README.
- 30 tests — mocked client + graph service, incl. end-to-end `execute()` with a
  fake vault (production-style construction).

- **Vault keys no longer appear in the launch form at all.** The UI renders a
  vault KeySelector for every `vaultSecret` param, which forced a manual
  selection on every run even though the vault entries are named exactly like
  the params. The three `XDR_*` params were removed from the schema; the
  enricher resolves them by key name directly against the starting user's
  vault (`Vault.get_secret` supports name lookup). Pre-flight validation and
  the FAILED-not-zero-logons behavior are unchanged.

Added (verified live against the tenant's TVM data):

- **`cve_to_devices`** enricher — input is the `cve` entity type (required
  field `cve_id`); one aggregated `DeviceTvmSoftwareVulnerabilities`
  query per CVE (`CveId =~`, summarize by device, `take` cap — a single common
  CVE has tens of thousands of raw rows) plus a `join kind=leftouter` against
  `DeviceTvmSoftwareVulnerabilitiesKB` for CVSS score and exploit availability.
  Output: `Device` nodes + `CVE -[AFFECTS]-> Device` edges; severity/CVSS/
  exploit stamped onto the CVE node (only when the query returned evidence),
  affected software/versions/KB ids and OS version onto the Device nodes.
  State table — no time-window param (`TimeGenerated` does not exist there
  and 400s the query); Graph's parser also rejects bare `sort` — the query
  uses `sort by`. Create CVE nodes with the canonical uppercase id
  (nodeLabel is the MERGE key; the UI stores what is typed).
- **`custom/xdr/vault.py`** — shared vault-credential resolution + missing-key
  pre-flight, now used by both XDR enrichers (behavior unchanged).
- 52 tests (17 new for cve_to_devices).

Fixed after deployment testing (the enricher was registered but the UI never
listed it on CVE nodes — upstream hides Python enrichers for categories that
match a published DB custom type):

- **`Cve` is now a code-defined entity type** (`@flowsint_type`-registered).
  `resolve_type` checks `TYPE_REGISTRY` before the DB, so node
  deserialization survives the operator deleting the old DB custom-type row.
  **Rollout order: deploy this image BEFORE deleting that row** (1.2.14 has
  no referential check — old processes + missing row = "Unknown type: cve"
  breaking whole sketches). During the transition the type pickers may show
  `cve` twice.
- **`custom/patches/enricher_listing.py`** — applied at enricher load (API
  and worker): when upstream's listing short-circuits to `[]` for a
  category, retries the registry's input-type match. Covers the window
  while the DB row still exists; no-op afterward. Kept as belt-and-braces.
- **`custom/patches/type_picker.py`** — upstream's add-node picker lists
  only hardcoded categories + DB custom types, so after the row deletion
  `cve` would vanish from the UI. The patch appends code-defined types to
  the "Custom types" bucket with a duplicate guard (picker shows `cve`
  exactly once before AND after the migration). `Cve` also gained
  `detect()`/`from_string()` (type contract), though upstream paste
  routing still lands on `Phone` (greedy detect, registration order).
- 62 tests total (pyyaml added to dev-setup deps — import-time requirement
  of `flowsint_core.core.services`).

Fixed after the first live test on the deployment (flowsint 1.2.14):

- **Hunting endpoint was wrong** — `/v1.0/security/hunting/query` does not exist
  (HTTP 400 "Resource not found for the segment 'hunting'"). Corrected to
  `POST /v1.0/security/runHuntingQuery` with body key `Query`
  ([MS docs](https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery)).
  The client tests mocked `requests.post` without asserting URL/body, which is why
  this passed — they now pin the endpoint URL and the `{"Query": ...}` body.
- **Permission was wrong in all docs** — a Graph token for `runHuntingQuery` needs
  the Graph app permission **`ThreatHunting.Read.All`** (admin consent);
  `AdvancedHunting.Read.All` belongs to the legacy Defender API.
- **Vault keys auto-resolve by name** — `XDR_TENANT_ID`/`XDR_CLIENT_ID`/
  `XDR_CLIENT_SECRET` are now `required: False` in the schema (superseded by the
  entry above; the UI form no
  longer forces a selection on every launch; Flowsint's `resolve_params` falls
  back to the vault entry named like the param). The enricher validates the
  resolved values pre-flight: missing keys are reported as FAILED with
  "Missing vault key(s): …" before any token/HTTP call, never as zero logons.

Fixed after live KQL probes against the tenant schema (found by probing, not
from docs — see AGENTS.md directive):

- `username_to_devices` query failed with HTTP 400: KQL string concat requires
  `strcat()` (`+` is arithmetic → "Arithmetic expression cannot be carried-out
  between StringBuffer"), and `DeviceLogonEvents` has no `AccountUpn` column in
  the real schema (referencing it fails the whole query). UPN-style inputs are
  handled via bare-username extraction against `AccountName` instead.

Fixed during pre-release review against upstream v1.2.14:

- Inject `params_schema` via `__init__` override + `required_params() → True` —
  the registry builds enrichers without it, so vault secrets would never resolve.
- Wrap transport errors as `XdrError` — an uncaught exception in `scan()` makes
  `execute()` skip `postprocess()` and lose every prior result.
- Failed query is distinct from a genuine zero-hit; 401 refreshes the token at
  most once; raw-string KQL template (the backslash escape collapsed and would
  have broken query parsing).

## Planned

- `username_to_processes` (via `DeviceProcessEvents`)
- `ip_to_xdr_contacts` (via `DeviceNetworkEvents` per IOC-IP)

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

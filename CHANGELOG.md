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
- 26 tests — mocked client + graph service, incl. end-to-end `execute()` with a
  fake vault (production-style construction).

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

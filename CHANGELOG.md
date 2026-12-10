# Changelog

All notable changes to this project. Format follows [Keep a Changelog](https://keepachangelog.com/);
versioning follows the overlay scheme `<upstream-version>-custom.<N>` (the upstream
part must match the deployed upstream Flowsint version — see README).

## Unreleased

### Added

- Repo scaffold as an overlay for Flowsint:
  - `Dockerfile` — overlay on `ghcr.io/flowsint/flowsint-api:1.2.14`, copies `custom/`
    into the editable-installed `flowsint_enrichers` package (no pip at runtime needed).
  - `Makefile` — `dev-setup` (venv + upstream v1.2.14 packages editable, `--no-deps`
    because upstream pulls git-only deps), `test`, `image` (build + push, tag
    `1.2.14-custom.N`).
  - `README.md` — layout, adding-new-enricher guide, vault keys, rollout notes,
    import-warning checks, smoke test procedure.
- `custom/xdr/client.py` — `MsXdrClient`: Microsoft Graph advanced-hunting client on
  plain `requests` (image has no MSAL/azure-identity): Entra client-credentials token
  with expiry caching, `POST /security/hunting/query`, retry with exponential backoff
  on 429 (honours `Retry-After`) and 5xx, one-shot token refresh on 401, `XdrError`
  carrying the API error body, KQL string-literal escaping helper.
- `custom/xdr/params.py` — shared `vaultSecret` param schema for all XDR enrichers
  (`XDR_TENANT_ID`, `XDR_CLIENT_ID`, `XDR_CLIENT_SECRET`; vault is per Flowsint user).
- Enricher `username_to_devices` (`custom/username/to_devices.py`):
  - Input `Username` → output `Device` + `LOGGED_ON_TO` edge, via one aggregated
    `DeviceLogonEvents` hunting query per username (never raw event rows).
  - Matches `DOMAIN\user`, `MACHINE\user`, UPN and case variants (bare username
    extracted, matched with `tolower()` + suffix/prefix anchors — no substring noise).
  - Params: `days` (default 30, hard-capped at Defender's 30-day retention),
    `max_devices` (default 200, keeps chatty service accounts out of the graph),
    `logon_types` (all / interactive / interactive+remote).
  - `device_id` normalized to lowercase (primary/MERGE key — case variants would
    create duplicate nodes); `first_seen`/`last_seen` from the logon window,
    `source="Defender XDR"`, `associated_users` set; logon count and logon types
    stored as extra node properties and echoed via `log_graph_message`.
  - Rate limiting (1.5 s between usernames, stays under the ~45 calls/min tenant
    limit); per-user query failures are logged and never abort the batch.
- Test suite (`tests/`, 26 tests): client token caching, 429/401/5xx handling,
  credential errors, KQL construction incl. injection escaping, username
  normalization, scan/postprocess with mocked client + mocked graph service,
  full `execute()` through production-style construction (registry-style
  vault + params), registry + metadata wiring (upstream test pattern). Test
  conftest exposes the repo root on `flowsint_enrichers.__path__` so `custom/`
  imports resolve exactly as inside the image.
- `.dockerignore` — keeps `.venv`/`.upstream`/tests/`__pycache__` out of the
  build context and image.

### Fixed

Pre-release review findings (fresh-eyes diff review against upstream v1.2.14):

- `username_to_devices` now injects `params_schema=self.get_params_schema()` via
  an `__init__` override and reports `required_params() → True`. The production
  registry instantiates enrichers **without** `params_schema`; without this the
  base `async_init()` wipes params and vault secrets never resolve (upstream
  param-carrying enrichers use the same override). Covered by an end-to-end
  `execute()` test with a fake vault.
- Transport failures (`requests.ConnectionError`/`Timeout`/`SSLError`) are wrapped
  as `XdrError` inside the client; an uncaught exception in `scan()` makes
  `execute()` skip `postprocess()` entirely, discarding all prior usernames'
  results.
- A failed query is now distinct from a genuine zero-hit: the graph message says
  the query FAILED instead of falsely claiming "No XDR logons …".
- 401 handling refreshes the token at most once, then raises (no repeated
  client-credentials calls against Entra).
- KQL backslash escaping in the `DeviceLogonEvents` account match: a normal Python
  string literal collapsed `"\\"` to `"\"` and would have broken query parsing;
  the query template is a raw string and a test asserts the two-character sequence.

## Planned

- `username_to_processes` (via `DeviceProcessEvents`).
- `ip_to_xdr_contacts` (via `DeviceNetworkEvents` per IOC-IP — IOC contact proof in one click).

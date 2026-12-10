# FlowsintEnrichment

Custom Flowsint enrichers, shipped as an **overlay image** on top of the upstream
`ghcr.io/flowsint/flowsint-api` image — never fork upstream. Pinned to upstream
**v1.2.14**; bump `FLOWSINT_VERSION` deliberately on every upstream upgrade and rebuild.

First integration: **Microsoft Defender XDR** (advanced hunting). Since these
enrichers only talk to your own tenant's API, no IOC data leaves your network.

## Layout

```
custom/                    # copied into flowsint_enrichers/custom/ inside the image
├── xdr/
│   ├── client.py          # MsXdrClient: Entra client-credentials token + hunting queries
│   └── params.py          # shared vaultSecret param schema for all XDR enrichers
└── username/
    └── to_devices.py      # username_to_devices — LOGGED_ON_TO edges via DeviceLogonEvents
tests/                     # pytest, mocked client + mocked graph service
Dockerfile                 # FROM upstream image + COPY custom/
```

Directory naming follows upstream: `<input_type>/to_<output>.py`, enricher name
`<input>_to_<output>`. Auto-discovery (`load_all_enrichers`, `os.walk`) picks up
any file under `custom/` decorated with `@flowsint_enricher` — no registration step.

## Enrichers

### `username_to_devices`

Input `Username` → output `Device` + `LOGGED_ON_TO` edge.

- One Microsoft Graph advanced-hunting query per username (`DeviceLogonEvents`),
  always aggregated server-side (`summarize … by DeviceName | top N`), never raw rows.
- Matches `DOMAIN\user`, `MACHINE\user`, UPN and case variants
  (bare username extracted from the input, matched via `tolower()`).
- Params: `days` (default 30, capped at Defender's 30-day retention),
  `max_devices` (default 200), `logon_types` (all / interactive / interactive+remote).
- `device_id` normalized to lowercase FQDN — otherwise every case variant becomes a
  duplicate node (primary key = MERGE key, and missing primary fields kill the whole
  sketch render).
- Logon counts / logon types ride along as extra node properties (FlowsintType
  allows extras; `Device` has no dedicated field in 1.2.14) and are echoed via
  `log_graph_message`. A failed query is reported as FAILED, never as "zero logons".

Required vault keys (per Flowsint user — the vault is per user, whoever starts the
scan): `XDR_TENANT_ID`, `XDR_CLIENT_ID`, `XDR_CLIENT_SECRET` of an app registration
with **`AdvancedHunting.Read.All`**. Use a dedicated app registration with a
short-lived secret. If the instance is not hosted on your corporate infrastructure,
clear the data residency implications (tenant credentials + login data leaving the
corporate boundary) with your security team before putting real creds in the vault.

## Adding a new enricher

1. New file `custom/<input_type>/to_<output>.py`, class extends `Enricher`,
   decorated with `@flowsint_enricher`. Reuse `custom/xdr/` for XDR-backed ones.
2. Check field availability against upstream `flowsint-types` (read the model file,
   don't guess) — primary fields are mandatory.
3. Add a test under `tests/` (mock the client + graph service).
4. Rebuild the overlay image, bump the `-custom.N` suffix.

## Local development

```bash
make dev-setup   # venv + upstream v1.2.14 packages editable (cloned to .upstream/)
make test        # pytest
```

The test conftest appends the repo root to `flowsint_enrichers.__path__` so
`flowsint_enrichers.custom.*` resolves exactly as it will inside the image
(where the Dockerfile copies `custom/` into the package directory).

## Build & rollout

```bash
make image IMAGE=<your-registry>/flowsint-api:1.2.14-custom.1
```

Point both the **api** and the **celery worker** deployments at the new tag through
whatever config management owns your deployment — they must run identical enricher
code, or the worker reports "Enricher not found" / the UI misses the entry. Never
use `:latest`; rebuild the overlay on every upstream version bump.

After every rollout, check for the silent-import failure mode (a broken module only
logs a warning and the enricher is missing):

```bash
kubectl -n flowsint logs deploy/api | grep -i "failed to import"
kubectl -n flowsint logs deploy/celery -c celery | grep -i "failed to import"
```

## Smoke test (throwaway sketch)

- An **active** service account that authenticates to many hosts → expect a fan of
  `LOGGED_ON_TO` edges.
- A **dormant** account (no logons in the retention window) → expect zero hits and
  the graph message "No XDR logons …".
- Clean up the sketch afterwards.

## Upstream references

- Enricher docs: https://flowsint.io/docs/developers/managing-enrichers
- Upstream skill `.claude/skills/flowsint-enricher-builder/SKILL.md` (conventions this repo follows)

# FlowsintEnrichment

Custom [Flowsint](https://flowsint.io) enrichers, shipped as an **overlay image** on
the upstream `ghcr.io/flowsint/flowsint-api` (pinned **1.2.14** — bump
`FLOWSINT_VERSION` and rebuild on every upstream bump, never fork upstream). First integration: **Microsoft Defender XDR**
advanced hunting — it only talks to your own tenant's API, so no data leaves your
network.

## Quick start

```bash
make dev-setup   # venv + upstream 1.2.14 packages editable (cloned to .upstream/)
make test        # 52 tests, client + graph service mocked
```

## Enrichers

| Name | Graph result | Method |
|---|---|---|
| `username_to_devices` | `Username` → `Device` + `LOGGED_ON_TO` | one aggregated `DeviceLogonEvents` hunting query per username (never raw rows) |
| `cve_to_devices` | `CVE` → `Device` + `AFFECTS` | one aggregated `DeviceTvmSoftwareVulnerabilities` query per CVE + leftouter join to the TVM KB (CVSS, exploit availability) |

**`username_to_devices` params:** `days` (default 30, hard-capped at Defender's
30-day retention), `max_devices` (200, keeps chatty service accounts out of the
graph), `logon_types` (all / interactive / interactive+remote).

Handles `DOMAIN\user`, `MACHINE\user`, UPN and case variants; normalizes
`device_id` to lowercase (it is the MERGE key — variants would duplicate nodes);
a failed query is reported as FAILED, never as "zero logons".

**`cve_to_devices` params:** `max_devices` (200 — one common CVE can have tens of
thousands of raw vulnerability rows, everything is aggregated per device
server-side). No time-window param: `DeviceTvmSoftwareVulnerabilities` is a
state table (no `TimeGenerated`), rows reflect the current TVM snapshot.

Input is the **`cve` entity type, defined in code** (required field
`cve_id`). CVE ids are
normalized to uppercase (node identity is label + `nodeLabel`), **so create CVE
nodes with the canonical uppercase id** — the add-node dialog stores whatever
was typed, and a lowercase `cve-2021-34527` node would get a duplicate
uppercase node from the enricher with the edges on the duplicate. CVSS score,
exploit availability and rolled-up severity are stamped onto the CVE node
itself (only when the query actually returned evidence), affected software/
versions/KB ids and OS version onto the `Device` nodes. A failed query is
FAILED, never "zero affected devices".

The `cve` entity type is **defined in code** (`custom/cve/cve_type.py`,
`@flowsint_type`) — not a UI-created custom type. Upstream 1.2.14 hides
Python enrichers in the node context menu whenever the node's type matches a
published **DB** custom type, so:

- **Rollout order:** deploy the image containing the code registration
  **before** deleting the old `cve` custom-type row (1.2.14 has no
  referential check — with only the DB row gone and old processes still
  running, existing CVE nodes 500 the sketch).
- While the DB row still exists, `custom/patches/enricher_listing.py`
  (applied automatically at enricher load, API and worker) restores the
  context-menu listing. After the DB row is deleted the patch is a no-op.
- The add-node type picker lists only hardcoded categories + DB custom
  types, so `custom/patches/type_picker.py` surfaces the code-defined
  `cve` type there (duplicate-guarded: it shows exactly once before AND
  after the migration). Paste auto-detection stays unreliable upstream
  (`Phone.detect` matches `CVE-…` first), so the picker entry is the
  creation path.

**Vault keys** (per Flowsint user — whoever starts the scan): create
`XDR_TENANT_ID`, `XDR_CLIENT_ID`, `XDR_CLIENT_SECRET` under **Vault with exactly
these names**. They are intentionally absent from the launch form (the UI would
render a vault picker per param and force a manual selection on every run);
the enricher resolves them by name from the starting user's vault. A missing
key fails the scan as FAILED before any HTTP call, never as "zero logons".
Creds come from a dedicated app registration with the **Microsoft Graph
application permission `ThreatHunting.Read.All`** (admin consent; the legacy
`AdvancedHunting.Read.All` belongs to the Defender API
`api.security.microsoft.com`, not Graph) and a short-lived secret. If the
Flowsint instance is not on corporate infrastructure, clear the
data-residency implications (tenant creds + login data) with your security
team first.

## Layout

```
custom/                    # COPY'd into flowsint_enrichers/custom/ inside the image
├── xdr/                   # MsXdrClient (token + hunting query) + vault key convention + shared cred resolver
├── cve/                   # Cve type class (code-defined entity type) + cve_to_devices
├── patches/               # import-time monkeypatches of upstream behavior (see module docstrings)
└── username/to_devices.py
tests/                     # pytest; conftest puts the repo root on flowsint_enrichers.__path__
Dockerfile                 # FROM upstream:1.2.14 + COPY custom/  (editable install → no pip needed)
```

### Adding an enricher

1. `custom/<input_type>/to_<output>.py`, enricher `name()` `<input>_to_<output>`,
   class extends `Enricher`, decorated with `@flowsint_enricher` — auto-discovered,
   no registration step.
2. Read the upstream `flowsint-types` model before using it; primary fields are
   mandatory and missing ones break the whole sketch render.
3. Add a test (mock client + graph service), bump `-custom.N`, rebuild.

## Build & rollout

```bash
make image IMAGE=<your-registry>/flowsint-api:1.2.14-custom.1
```

Point **both the api and the celery worker** deployments at the tag — they must run
identical enricher code ("Enricher not found" otherwise). Never `:latest`. After
each rollout check the silent-import failure mode (a broken module just logs a
warning and the enricher disappears):

```bash
kubectl -n flowsint logs deploy/api            | grep -i "failed to import"
kubectl -n flowsint logs deploy/celery -c celery | grep -i "failed to import"
```

## Smoke test

On a throwaway sketch: an **active** service account → a fan of `LOGGED_ON_TO`
edges; a **dormant** one → zero hits with the "No XDR logons …" message. For
`cve_to_devices`: a CVE known to hit your estate (check the TVM dashboard) →
`AFFECTS` fan-out with CVSS/exploit on the CVE node; an unknown CVE → "No
affected devices …" message. Delete the sketch afterwards.

# FlowsintEnrichment

Custom [Flowsint](https://flowsint.io) enrichers, shipped as an **overlay image** on
the upstream `ghcr.io/flowsint/flowsint-api` (pinned **1.2.14** — bump
`FLOWSINT_VERSION` and rebuild on every upstream bump, never fork upstream). First integration: **Microsoft Defender XDR**
advanced hunting — it only talks to your own tenant's API, so no data leaves your
network. Second integration: **Microsoft Entra ID** (the `username_to_reset_evidence` /
`username_to_mfa_methods` pair — password-reset and MFA evidence on Username nodes).

## Quick start

```bash
make dev-setup   # venv + upstream 1.2.14 packages editable (cloned to .upstream/)
make test        # 272 tests, client + graph service mocked
```

## Enrichers

| Name | Input | Output | Method |
|---|---|---|---|
| `username_to_devices` | `Username` (UPN, `DOMAIN\user`, case variants) | `Device` nodes + `LOGGED_ON_TO` (logon evidence on the device nodes) | one aggregated `DeviceLogonEvents` hunting query per username (never raw rows) |
| `cve_to_devices` | `CVE` (canonical uppercase id — it is the MERGE key) | `Device` nodes + `AFFECTS`; CVE node stamped CVSS/EPSS/KB metadata, severity color-coded | one aggregated `DeviceTvmSoftwareVulnerabilities` query per CVE + leftouter join to the TVM KB (CVSS, EPSS, exploit availability, title/description, vector, published date) |
| `device_to_users` | `Device` (FQDN or short hostname) | `Username` nodes + `LOGGED_ON_TO` (existing Username nodes reused, not duplicated) | inverse of `username_to_devices`: same table/query shape, aggregated per account |
| `device_to_cve` | `Device` (FQDN or short hostname) | `CVE` nodes + `AFFECTS` (severity color-coded, CVSS desc); `os`/`os_version` back-filled on the device | inverse of `cve_to_devices`: same tables/join, aggregated per CVE, highest CVSS first |
| `ip_to_devices` | `Ip` | `Device` nodes + `CONTACTED` (contact count/ports/protocols/accounts on the device nodes) | one aggregated `DeviceNetworkEvents` hunting query per IP — which internal devices actually talked to it (beacons out AND connection attempts in) |
| `ip_to_geo` | `Ip` | back-fills `country`/`city`/`isp` on the `Ip` node (no new nodes/edges) | one aggregated `CloudAppEvents` query per IP — geo/ISP from OUR OWN tenant's M365 telemetry, no third-party geo, no IOC exposure |
| `file_to_devices` | `File` (best hash SHA256 > SHA1 > MD5, filename fallback only when hashless) | `Device` nodes + `OBSERVED_ON`; missing hash fields back-filled on the File node | one aggregated `DeviceFileEvents` query per file; every message states the match mode (hash vs filename) |
| `username_to_processes` | `Username` (UPN/AccountName) | `File` nodes + `EXECUTED` (lowercase filename = MERGE key; ambiguity-gated hash back-fill) | one aggregated `DeviceProcessEvents` query per account, grouped by lowercased process filename (no `Process` type upstream — processes are `File` nodes; exec evidence + devices ride on the node) |
| `username_to_signins` | `Username` (UPN/AccountName) | `Ip`/`Application`/`UserAgent` nodes + `ROAMED_FROM`/`SIGNED_IN_VIA`/`TRIED_LOGON`/`USES_UA` | two aggregated queries per account (`IdentityLogonEvents` by IP×app×success/fail + `CloudAppEvents` by User-Agent) — the Token-Replay graph in one click; enricher never writes `ATTACKED` (attribution is a human call) |
| `*_to_xdr_case` (5: `ip_`, `file_`, `domain_`, `website_`, `username_`) | `Ip` / `File` / `Domain` / `Website` / `Username` | `Alert` + `Case` nodes via `DETECTED_IN` / `PART_OF_CASE`, severity color-coded; alerts carry title/severity/MITRE/threat family | ONE `alerts_v2` window per scan (newest-first `$skip` paging), per-type evidence matchers in Python (hash-first for files, subdomain rule for domains, bare-name guard for accounts) |
| `username_to_reset_evidence` | `Username` (UPN or `fqdn\user`; bare `DOMAIN\user` reported unresolvable) | the SAME username node: Entra facts as properties — force-change flag, last admin/SSPR password reset + initiator, session revocations, `reset_method`, MFA inventory incl. phone country codes; explicit validated negatives | three Entra Graph calls per account (user by UPN, `signInActivity` by object Guid — UPN key 400s, `directoryAudits` target-guid filtered); facts as node PROPERTIES only, never colors/judgement |
| `username_to_mfa_methods` | `Username` (UPN or `fqdn\user`) | the SAME username node: MFA inventory (method types, fido2/passkey, masked phones + country codes, authenticator devices) + registration/unregistration lifecycle events with initiator IPs | methods endpoint + lifecycle pre-filtered `directoryAudits` per account; inventory parsing shared with `username_to_reset_evidence` (`custom/entra/mfa_facts.py`) so overlapping props never drift |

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
versions/KB ids and OS version onto the `Device` nodes. The CVE node also
carries the TVM KB metadata: **title** (first sentence of the KB description —
the KB has no title column), full description (truncated to 800 chars), **EPSS
score** (exploit-prediction probability, complements CVSS), CVSS vector and
publication date. A failed query is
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

**Inverse enrichers** (`device_to_users`, `device_to_cve`) start from a `Device`
node and produce the same graph shape as their forward counterparts — identical
edge direction (`Username -[LOGGED_ON_TO]-> Device`, `CVE -[AFFECTS]-> Device`),
so both directions converge on one node/edge set instead of parallel graphs.

**`device_to_users` params:** `days` (30, Defender retention cap), `max_users`
(200, top by logon count), `logon_types` (same options as the forward enricher).
Existing Username nodes are **reused, not duplicated**: discovered accounts are
matched against the sketch's Username nodes by bare lowercase name, so a node
labeled `user@corp.example` absorbs XDR AccountName `user` (nodeLabel is the
MERGE key). Case variants of one account are merged into a single node.

**`device_to_cve` params:** `max_cves` (200 — a typical endpoint carries
hundreds of open CVEs; the query sorts by CVSS desc so the cap keeps the most
dangerous), `min_severity` (all / medium+ / high+ / critical). CVE ids come
back canonical uppercase from the TVM data and merge with what `cve_to_devices`
wrote; KB metadata (severity/CVSS/exploit + title/description/EPSS/vector/
published date) is stamped on the CVE nodes and
`os`/`os_version` are back-filled on the device node — only when the query
returned evidence.

Both CVE enrichers **color-code CVE nodes by severity** (`nodeColor`: Critical
red `#b02525`, High orange, Medium amber, Low green, Informational grey) —
combined with the CVSS-desc query order, capped exports and dense graphs
surface the critical findings first.

Both match the device by lowercase FQDN **plus a short-hostname fallback**
(`srv01` also matches `srv01.corp.example` in XDR).

**`ip_to_devices` params:** `days` (30, Defender retention cap), `max_devices`
(200, top by contact count). `RemoteIP == <ip>` covers both directions an
endpoint sees — outbound connections/beacons to the IP and inbound attempts
from it — so one query answers "who actually talked to this IOC". Device
nodes carry the evidence (`xdr_contact_count`, `xdr_remote_ports`,
`xdr_protocols`, `xdr_initiating_accounts`); the IP node itself is only
re-MERGEd, never stamped (geo is not evidence from this table). Zero hits are
reported as a **validated negative** over the window, not silence.

**`ip_to_geo` params:** `days` (30, Defender retention cap). A pure back-fill
enricher — no new nodes/edges. Stamping is evidence-gated: a field is written
only when the telemetry shows EXACTLY ONE distinct value (a country mix is
"roaming", reported in the graph message, not flattened into the node) and
only if the node's field is still empty (user data always wins). Zero hits
says "not seen in M365 telemetry" — explicitly not a global negative.

**`file_to_devices` params:** `days` (30, Defender retention cap), `max_devices`
(200, top by hit count — caps common filenames in fallback mode). Every graph
message states the match mode (`sha256 hash` / `filename`), so a filename-mode
result is never mistaken for a hash-exact hit. Zero hits = validated negative
(the StyleSmuggler "0 hits, window X" case).

**`username_to_processes` params:** `days` (30, Defender retention cap),
`max_files` (100 distinct process filenames per account, top by exec count —
service accounts touch hundreds of binaries). Hash back-fill on the File node
is ambiguity-gated (`make_set(…, 2)`: same name, different versions → stamp
nothing). Devices are evidence (`xdr_exec_devices`), not extra nodes — the
full Username→File→Device fan-out drowns the graph. Same identity trap as the
CVE ids: process File nodes are MERGEd on **lowercase** filenames — a
hand-typed `Notepad.exe` node will not merge with the enriched `notepad.exe`,
keep process nodes lowercase.

**`username_to_signins` params:** `days` (30, Defender retention cap),
`max_signin_rows` (100 (IP, app, success/fail) groups per account),
`max_user_agents` (50 distinct UAs). `Application` and `UserAgent` are
**code-defined entity types** (`custom/application/`, `custom/useragent/`)
shadowing the old UI custom types `Application`/`UserAgent` — same migration
playbook as `cve`: deploy the image with the code registration **before**
archiving the two DB rows; the picker patch lists them once before AND after.
Being code-defined is what makes inverse enrichers (`useragent_to_users`)
possible later. UA strings are node identity VERBATIM (trimmed, no case
fold — case-normalizing would merge distinct clients). The nodes carry the
roll-ups the queries already aggregate: logon counts + failure reasons +
sign-in locations/ISPs on `Application`, event counts + countries + source
IPs + ISPs on `UserAgent`.

**`*_to_xdr_case` params** (all five): `days` (30, max 90), `max_alerts`
(500, newest first). Not hunting — this family reads the Graph
`security/alerts_v2` API. Live-probed quirk: the endpoint never returns
`@odata.nextLink` and silently truncates, and its default order is
createdDateTime ASCENDING — the client therefore pages via `$skip` with
`$orderby=createdDateTime desc`, so a capped window always holds the most
RECENT alerts; a saturated window is flagged and never reported as a
validated negative. `Alert` and `Case` are **code-defined entity types**
(`custom/xdr/case_types.py`) — same migration playbook as `cve`/
`application`/`useragent`: if UI custom types with these names exist,
archive their DB rows only AFTER the image with the code registration is
live; the picker patch lists both once before AND after. Case nodes roll
up the highest severity of their matched alerts (same color palette as
the CVE coding). Alert node labels are `"title (alert_id)"` — Neo4j
identity IS the nodeLabel and Defender titles repeat across a tenant, so
the id must be part of the label or distinct alerts would merge.

**Vault keys** (per Flowsint user — whoever starts the scan): create
`XDR_TENANT_ID`, `XDR_CLIENT_ID`, `XDR_CLIENT_SECRET` under **Vault with exactly
these names**. They are intentionally absent from the launch form (the UI would
render a vault picker per param and force a manual selection on every run);
the enricher resolves them by name from the starting user's vault. A missing
key fails the scan as FAILED before any HTTP call, never as "zero logons".
Creds come from a dedicated app registration with the **Microsoft Graph
application permissions `ThreatHunting.Read.All`** (admin consent; the legacy
`AdvancedHunting.Read.All` belongs to the Defender API
`api.security.microsoft.com`, not Graph) **and `SecurityAlert.Read.All`**
(the `*_to_xdr_case` family reads `security/alerts_v2`) and a short-lived
secret. If the Flowsint instance is not on corporate infrastructure, clear the
data-residency implications (tenant creds + login data) with your security
team first.

The two Entra enrichers (`username_to_reset_evidence`,
`username_to_mfa_methods`) follow the same convention with vault keys
**`ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, `ENTRA_CLIENT_SECRET`** — an app
registration carrying `User.Read.All`, `UserAuthenticationMethod.Read.All`
and `AuditLog.Read.All` (admin consent; `AuditLog.Read.All` also powers
`directoryAudits` and the `signInActivity` property, which additionally
needs Entra P1/P2). Same rule: missing vault key = FAILED before any HTTP
call, never a fake negative.

## Layout

```
custom/                    # COPY'd into flowsint_enrichers/custom/ inside the image
├── xdr/                   # MsXdrClient (token + hunting + alerts paging), vault convention,
│                          # case_types.py (Alert/Case code-defined types), case_base.py (shared *_to_xdr_case base)
├── entra/                 # MsEntraClient (Graph GET + paging + encode_path), vault convention,
│                          # mfa_facts.py (shared MFA inventory builder), normalize.py (UPN input)
├── cve/                   # Cve type class (code-defined entity type) + cve_to_devices
├── device/                # inverse enrichers: device_to_users, device_to_cve
├── application/           # Application type class (code-defined, shadows old DB type)
├── useragent/             # UserAgent type class (code-defined, shadows old DB type)
├── domain/to_xdr_case.py  # domain_to_xdr_case (alerts_v2 evidence matcher)
├── file/to_devices.py     # file_to_devices (DeviceFileEvents hash/name hits)
├── file/to_xdr_case.py    # file_to_xdr_case (hash-first alert matcher)
├── ip/to_devices.py       # ip_to_devices (DeviceNetworkEvents contacts)
├── ip/to_geo.py           # ip_to_geo (CloudAppEvents geo/ISP back-fill)
├── ip/to_xdr_case.py      # ip_to_xdr_case (alerts_v2 evidence matcher)
├── website/to_xdr_case.py # website_to_xdr_case (URL alert matcher)
├── patches/               # import-time monkeypatches of upstream behavior (see module docstrings)
└── username/              # username_to_devices, username_to_processes, username_to_signins,
                           # username_to_reset_evidence, username_to_mfa_methods, username_to_xdr_case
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

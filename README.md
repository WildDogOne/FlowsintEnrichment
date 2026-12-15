# FlowsintEnrichment

Custom [Flowsint](https://flowsint.io) enrichers shipped as an **overlay image** on the
upstream `ghcr.io/flowsint/flowsint-api` — **Microsoft Defender XDR** and **Microsoft
Entra ID** integrations that only ever talk to your own tenant's API, so no IOC or
login data leaves your network.

Upstream is pinned to **1.2.14** (`FLOWSINT_VERSION` in the Makefile): bump it and
rebuild on every upstream bump — never fork upstream.

## Quick start

```bash
make dev-setup   # venv + upstream 1.2.14 packages editable (cloned to .upstream/)
make test        # 353 tests, fully offline (client + graph service mocked)
make image IMAGE=<your-registry>/flowsint-api:1.2.14-custom.1
```

1. Point **both the api and the celery worker** deployments at the same tag — they
   must run identical enricher code ("Enricher not found" otherwise). Never `:latest`.
2. After rollout, check the silent-import failure mode (a broken module only logs a
   warning and the enricher just disappears):
   `kubectl -n flowsint logs deploy/api | grep -i "failed to import"` (same for the
   celery container).
3. Create the vault keys (table below) under **Vault**, exactly those names, for the
   user who will launch.
4. Launch an enricher from a node and smoke-test on a throwaway sketch: an **active**
   service account → a fan of `LOGGED_ON_TO` edges; a **dormant** one → zero hits with
   the "No XDR logons …" validated-negative message; `cve_to_devices` with a CVE known
   to hit your estate → `AFFECTS` fan-out with CVSS/exploit on the CVE node. Delete
   the sketch afterwards.

## Enrichers

| Name | Input | Output | Method |
|---|---|---|---|
| `username_to_devices` | `Username` (UPN, `DOMAIN\user`, case variants) | `Device` nodes + `LOGGED_ON_TO` (logon evidence on the device nodes) | aggregated `DeviceLogonEvents` hunting query per **chunk of 50 accounts** (`in~` + `partition by acct`; never raw rows; failed chunk falls back per-account) |
| `cve_to_devices` | `CVE` (canonical uppercase id — it is the MERGE key) | `Device` nodes + `AFFECTS`; CVE node stamped CVSS/EPSS/KB metadata, severity color-coded | `DeviceTvmSoftwareVulnerabilities` query per **chunk of 10 CVEs** + leftouter join to the TVM KB (CVSS, EPSS, exploit availability, title/description, vector, published date); failed chunk falls back per-CVE |
| `device_to_users` | `Device` (FQDN or short hostname) | `Username` nodes + `LOGGED_ON_TO` (existing Username nodes reused, not duplicated) | inverse of `username_to_devices`: same table, aggregated per account, **chunk of 25 devices** (fuzzy hostname matcher bounds the `partition by` key set) |
| `device_to_cve` | `Device` (FQDN or short hostname) | `CVE` nodes + `AFFECTS` (severity color-coded, CVSS desc); `os`/`os_version` back-filled on the device | inverse of `cve_to_devices`: same tables/join, aggregated per CVE, **chunk of 10 devices**, deterministic `cvss desc, CveId asc` cap in Python |
| `ip_to_devices` | `Ip` | `Device` nodes + `CONTACTED` (contact count/ports/protocols/accounts on the device nodes) | aggregated `DeviceNetworkEvents` hunting query per **chunk of 50 IPs** — which internal devices actually talked to it (beacons out AND connection attempts in); failed chunk falls back per-IP |
| `ip_to_geo` | `Ip` | back-fills `country`/`city`/`isp` on the `Ip` node; `create_country_node` toggle (default on) also creates MapPin-icon `Country` nodes (label `"Name (CODE)"`, name + approximate centroid from an embedded generated table) + `GEOLOCATED_IN`, one per DISTINCT CountryCode | one aggregated `CloudAppEvents` query per **chunk of 50 IPs** (`in~` + `summarize by IPAddress`; failed chunk falls back per-IP) — geo/ISP from OUR OWN tenant's M365 telemetry, no third-party geo, no IOC exposure |
| `file_to_devices` | `File` (best hash SHA256 > SHA1 > MD5, filename fallback only when hashless) | `Device` nodes + `OBSERVED_ON`; missing hash fields back-filled on the File node | aggregated `DeviceFileEvents` query per **chunk of 50 files per match column** (SHA256/SHA1/MD5/FileName each get one combined pass); every message states the match mode (hash vs filename) |
| `username_to_processes` | `Username` (UPN/AccountName) | `File` nodes + `EXECUTED` (lowercase filename = MERGE key; ambiguity-gated hash back-fill) | aggregated `DeviceProcessEvents` query per **chunk of 50 accounts**, grouped by lowercased process filename (no `Process` type upstream — processes are `File` nodes; exec evidence + devices ride on the node) |
| `username_to_signins` | `Username` (UPN/AccountName) | `Ip`/`Application`/`UserAgent` nodes + `ROAMED_FROM`/`SIGNED_IN_VIA`/`TRIED_LOGON`/`USES_UA` | two combined passes (`IdentityLogonEvents` by IP×app×success/fail + `CloudAppEvents` by User-Agent), each per **chunk of 50 accounts** — the Token-Replay graph in one click; enricher never writes `ATTACKED` (attribution is a human call) |
| `*_to_xdr_case` (5: `ip_`, `file_`, `domain_`, `website_`, `username_`) | `Ip` / `File` / `Domain` / `Website` / `Username` | `Alert` + `Case` nodes via `DETECTED_IN` / `PART_OF_CASE`, severity color-coded; alerts carry title/severity/MITRE/threat family | ONE `alerts_v2` window per scan (newest-first `$skip` paging), per-type evidence matchers in Python (hash-first for files, subdomain rule for domains, bare-name guard for accounts) |
| `username_to_reset_evidence` | `Username` (UPN or `fqdn\user`; bare `DOMAIN\user` reported unresolvable) | the SAME username node: Entra facts as properties — force-change flag, last admin/SSPR password reset + initiator, session revocations, `reset_method`, MFA inventory incl. phone country codes; explicit validated negatives | three Entra Graph calls per account (user by UPN, `signInActivity` by object Guid — UPN key 400s, `directoryAudits` target-guid filtered); facts as node PROPERTIES only, never colors/judgement |
| `username_to_mfa_methods` | `Username` (UPN or `fqdn\user`) | one `MfaMethod` node per registered method + `HAS_MFA`, **color-coded by registration age** (red ≤7 d, orange ≤14 d, green older, grey = no date reported), each carrying its own `registered_at`/`age_days`/`last_used_at`; plus the aggregate MFA inventory and registration/unregistration lifecycle events with initiator IPs on the account node | methods endpoint + lifecycle pre-filtered `directoryAudits` per account; inventory parsing shared with `username_to_reset_evidence` (`custom/entra/mfa_facts.py`) so overlapping props never drift; `red_days`/`orange_days` are launch params; `sms_cleartext`/`email_cleartext` PII opt-in toggles (default **off** = masked/#hash only) write full numbers/addresses onto the method nodes **and render them in the node label** |
| `username_to_domain` | `Username` (UPN only — `jsmith@sub.contoso.com`) | one `Domain` node + `HAS_DOMAIN` (full right-hand side kept, subdomains not reduced; `domain_to_root_domain` does that) | purely local string split at the LAST `@` — no external calls; bare usernames (`jsmith`, `CORP\jsmith`) and invalid domain parts (`jsmith@localhost`) get an explicit graph message, never a fake node |

### Params & traps

All XDR enrichers except the two CVE ones (`DeviceTvmSoftwareVulnerabilities` is a
state table — no time-window param) take `days` (default 30 — Defender hunting
retention cap; the `*_to_xdr_case` family allows up to 90) plus a per-enricher
`max_*` cap so chatty service accounts can't flood the graph; select options (`logon_types`,
`min_severity`) and all defaults are in each module's param schema. **Every module
docstring is the deep dive** — live-probed API quirks, aggregation caveats and
honesty rules (a failed query is FAILED, never a fake "zero hits"; zero hits are
validated negatives over the window) are documented there, not here.

Query economy: every XDR hunting enricher batches the selected nodes into
COMBINED KQL queries (`in~` + `summarize by <target key>` + `partition by`
per-target cap) through the shared helper `custom/xdr/batch.py` — N selected
nodes cost ceil(N / chunk size) hunting queries, not N (the Defender hunting
quota, not scan logic, is the wall-clock constraint). A failed chunk query
retries only that chunk per node, so the FAILED-vs-validated-negative gate
survives batching. Live-probed shape constraints (window functions 400, the
64-key `partition by` cap, single-column partition sort) are in the
`batch.py` module docstring.

Traps that bite graph users (details in the cited docstrings):

- **CVE ids merge uppercase** — create CVE nodes with the canonical uppercase id, a
  hand-typed `cve-2021-34527` gets a duplicate node with the edges (`custom/cve/`).
- **Process File nodes merge lowercase** — keep `notepad.exe`, not `Notepad.exe`
  (`custom/username/to_processes.py`).
- **Device nodes merge on lowercase FQDN**, queries also match short hostnames
  (`srv01` ↔ `srv01.corp.example`); **UA strings are node identity verbatim** — no
  case folding, it would merge distinct clients (`custom/useragent/`).
- **Alert node labels are `"title (alert_id)"`** — Neo4j identity is the nodeLabel
  and Defender titles repeat across a tenant, so the id must be in the label
  (`custom/xdr/case_types.py`).
- **MFA method node labels are `"type · detail (entra method id)"`** — same
  sketch-wide-identity trap: two accounts each having an authenticator called
  "iPhone" would otherwise collapse into ONE node, and a re-registered method
  would overwrite the old registration's facts. Method ids are stable per
  registration; a method removed in Entra leaves its node in the graph (the
  lifecycle properties tell that story). Method `nodeProperties` are
  MERGE-additive: an attribute Entra stops returning keeps its last observed
  value — only the color is recomputed every run
  (`custom/entra/mfa_method_type.py`). That additivity is a trap for the
  `sms_cleartext`/`email_cleartext` PII toggles: once cleartext was written,
  later obfuscated runs do NOT erase it — the toggle controls writing, never
  deleting (removal is a manual property edit). And since cleartext renders
  IN THE LABEL (owner decision 15.12), the label-as-MERGE-key makes on/off
  runs produce PARALLEL masked+cleartext nodes for the same method — pick
  one convention per sketch, the other variant stays until deleted manually.
- `cve`, `application`, `useragent`, `alert`, `case` are **code-defined entity types**
  shadowing old UI/DB custom types: deploy the image with the code registration
  **before** archiving the DB rows, picker/context-menu patches bridge the window —
  full rollout playbook in `custom/cve/cve_type.py` (the other type modules cite it).
  `mfamethod` is code-defined too, but never had a DB row: there the rule is
  **deploy the image before running `username_to_mfa_methods`**, or the first
  method node makes that sketch unrenderable ("Unknown type: mfamethod").
  `country` is the same no-DB-row case: **deploy the image before running
  `ip_to_geo` with its default-on country-node toggle** (or the first `country`
  node breaks the sketch render); `Country` merges on the `"Name (CODE)"` label
  (e.g. `Switzerland (CH)`, name + approximate centroid from a table generated
  from the Google DSPL canonical countries CSV — see `custom/ip/country_type.py`)
  — hand-typed picker nodes store the raw value as label and would duplicate,
  so create country nodes via the enricher.

## Vault keys

Per Flowsint user who starts a scan — create in **Vault** with exactly these names.
They are deliberately not launch-form params (the UI would force a manual vault
selection on every run); the enricher resolves them by name from the starting user's
vault. A missing key fails the scan as FAILED **before any HTTP call**, never as a
fake negative. Short-lived secret on a dedicated app registration.

| Family | Vault keys | App permissions (admin consent) |
|---|---|---|
| XDR hunting + `*_to_xdr_case` | `XDR_TENANT_ID`, `XDR_CLIENT_ID`, `XDR_CLIENT_SECRET` | Graph `ThreatHunting.Read.All` + `SecurityAlert.Read.All` (the legacy `AdvancedHunting.Read.All` belongs to the Defender API `api.security.microsoft.com`, not Graph) |
| Entra pair (`username_to_reset_evidence`, `username_to_mfa_methods`) | `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, `ENTRA_CLIENT_SECRET` | `User.Read.All`, `UserAuthenticationMethod.Read.All`, `AuditLog.Read.All` (also powers `directoryAudits` + `signInActivity`, which additionally needs Entra P1/P2) |

If the Flowsint instance is not on corporate infrastructure, clear the data-residency
implications (tenant creds + login data) with your security team first.

## Layout

```
custom/                    # COPY'd into flowsint_enrichers/custom/ inside the image
├── xdr/                   # MsXdrClient (token + hunting + alerts paging), batch.py (shared
│                          # combined-chunk hunting-query helper), vault convention,
│                          # case_types.py (Alert/Case types), case_base.py (shared *_to_xdr_case base)
├── entra/                 # MsEntraClient (Graph GET + paging + encode_path), vault convention,
│                          # mfa_facts.py (shared MFA inventory builder), mfa_method_type.py
│                          # (MfaMethod entity type + age colors), normalize.py (UPN input)
├── cve/                   # Cve type class (code-defined entity type) + cve_to_devices
├── device/                # inverse enrichers: device_to_users, device_to_cve
├── application/ useragent/# Application / UserAgent type classes (code-defined, shadow old DB types)
├── domain/ file/ ip/ website/ username/   # enrichers per input type — see the table above
│                                          # (ip/ also holds country_type.py: Country entity type)
├── patches/               # import-time monkeypatches of upstream behavior (see module docstrings)
tests/                     # pytest; conftest puts the repo root on flowsint_enrichers.__path__
Dockerfile                 # FROM upstream:1.2.14 + COPY custom/  (editable install → no pip needed)
```

## Adding an enricher

1. `custom/<input_type>/to_<output>.py` — class extends `Enricher`, decorated with
   `@flowsint_enricher`, `name()` returns `<input>_to_<output>`: auto-discovered, no
   registration step.
2. Read the upstream `flowsint-types` model before using it; primary fields are
   mandatory and missing ones break the whole sketch render.
3. Add a test (mock client + graph service), bump `-custom.N`, rebuild.

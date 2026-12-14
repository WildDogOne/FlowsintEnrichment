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

Added (inverse directions, live-probed against the tenant before shipping):

- **`device_to_users`** — inverse of `username_to_devices`: one aggregated
  `DeviceLogonEvents` query per device (summarize by AccountName, top N) →
  `Username` nodes + the SAME `Username -[LOGGED_ON_TO]-> Device` edge
  direction, so both directions converge on one graph shape. Reuses existing
  Username nodes by bare-name matching (`user@corp.example` absorbs XDR
  AccountName `user` — nodeLabel is the MERGE key), merges case variants,
  short-hostname fallback (`srv01` → `srv01.corp.example`). Params mirror the
  forward enricher (`days`, `max_users`, `logon_types`).
- **`device_to_cve`** — inverse of `cve_to_devices`: one aggregated TVM query
  per device, summarize per CveId + leftouter KB join, `sort by cvss desc`
  so the `take` cap keeps the most dangerous findings. Produces the same
  `CVE -[AFFECTS]-> Device` edges, stamps KB metadata on the CVE nodes and
  back-fills `os`/`os_version` on the device node (evidence-gated like the
  forward enricher). Params: `max_cves`, `min_severity` select.
- **CVE node color coding** (both CVE enrichers): CVE nodes are MERGED with a
  severity-based `nodeColor` — Critical `#b02525` (the old CVE custom type's
  red), High orange, Medium amber, Low green, Informational grey. The
  upstream `create_node_from_flowsint_type` hardcodes `nodeColor=None`, so
  colored writes go through `GraphService.create_node(GraphNode)`
  (`nodeColor` is a top-level flattened node property, `SET n += props`).
  A re-MERGE without severity in the current run preserves the node's
  existing color (read back from the sketch graph) instead of letting the
  plain path's `nodeColor=null` erase it.
  Together with the CVSS-desc ordering this puts the most critical CVEs
  first and visually on top — relevant because UI exports are capped.
- Review-sweep fixes: `username_to_devices.required_params()` → False (all
  params have defaults; the True was a leftover from before the vault keys
  left the launch form); `device_to_cve._to_cve` omits absent KB columns
  instead of writing explicit nulls (would have cleared metadata a prior
  `cve_to_devices` run stamped on the same CVE node); `_merge_accounts`
  timestamp merge guarded against empty stamps; conftest now mocks the
  Logger for the new modules (keeps the real Postgres batch worker out of
  tests).
- Live probes confirmed: multi-column `sort by` accepted, short-hostname
  `startswith strcat(target, ".")` fallback matches, severity filter variant,
  negative controls (word-form `eq`, bare `sort`) 400 as expected.
- 104 tests total (42 new across the two inverse enrichers + color coding).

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

Added (query template live-probed against the tenant before shipping):

- **`ip_to_devices`** enricher (backlog name `ip_to_xdr_contacts`) — one
  aggregated `DeviceNetworkEvents` query per IP: `RemoteIP == target` covers
  both directions an endpoint sees (device → IOC beacons AND IOC → device
  connection attempts), summarize per DeviceName with contact count,
  first/last seen, `make_set` of remote ports, protocols and — instead of a
  direction column, which **this tenant's schema does not have** (referencing
  `Direction`/`NetworkDirection` 400s the query) — the initiating process
  account. Output: `Device` nodes (evidence as extra props:
  `xdr_contact_count`/`xdr_remote_ports`/`xdr_protocols`/
  `xdr_initiating_accounts`) + `Device -[CONTACTED]-> Ip` edges (device is
  the actor, per our edge vocabulary). The Ip node is re-MERGEd untouched —
  this table carries no geo evidence. Params: `days` (30 cap), `max_devices`
  (200). Zero hits = validated negative over the window, reported as such.
  Live probe: exact template 200 with expected field types (incl. IPv6
  literal comparison), negative control (word-form `eq`) 400.
- Review-sweep fixes folded in: query targets are **canonicalized via
  `ipaddress`** (the `Ip` validator preserves textual IPv6 forms like
  `2001:0DB8::1`; KQL `==` on the string column is case-sensitive and the
  tenant stores lowercase canonical IPs — an un-canonicalized target would
  match nothing and be misreported as a validated negative); `_to_device`
  omits absent fields instead of passing explicit `None`s (the serializer
  SETs every set field — would have nulled `first_seen`/`last_seen` that
  `username_to_devices` stamps on the same Device node); ports rendered in
  numeric order.
- 122 tests total (18 new for `ip_to_devices`).

Added (query template live-probed against the tenant before shipping):

- **`ip_to_geo`** enricher (backlog name `ip_to_geo_internal`) — pure
  back-fill on `Ip` nodes from `CloudAppEvents` (our own M365 telemetry):
  `country`/`city`/`isp` are upstream model fields, no new nodes or edges,
  no third-party geo → settles the geo/OPSEC decision. Evidence-gated
  stamping: a field is written only when telemetry shows exactly ONE
  distinct value (a country mix = roaming, reported in the graph message
  instead of flattened) and only if the node's field is still empty (user
  data wins); FAILED/zero-hit never stamp, zero-hit says "not seen in M365
  telemetry", not a global negative. Tenant schema gotcha probed: the
  client-IP column is `IPAddress` — there is NO `ClientIP` column.
- 139 tests total (17 new for `ip_to_geo`; incl. review-sweep fixes:
  error path keeps the throttle (failed queries still consume hunting
  quota), and the graph message now distinguishes telemetry-confirms /
  telemetry-contradicts (node values kept, said out loud) / traffic-without-
  geo-columns instead of blanket "telemetry confirms it").

Added (query templates live-probed against the tenant before shipping):

- **`file_to_devices`** enricher (backlog name `filehash_to_xdr_hits`) —
  input `File` node, matched by the best hash it carries (SHA256 > SHA1 >
  MD5) via `=~` (case-insensitive: users paste hashes in any casing),
  filename fallback (`FileName =~`) only when the node has no hash — the
  match mode is stated in every graph message so a name-mode hit is never
  mistaken for a hash-exact one. One aggregated `DeviceFileEvents` query →
  `Device` nodes (evidence props `xdr_file_hits`/`_names`/`_paths`/
  `_actions`/`_accounts`) + `File -[OBSERVED_ON]-> Device` edges; the File
  node's OTHER hash fields are back-filled from the matched rows when
  unambiguous and missing (never overwritten). Zero hits = validated
  negative. Probes: exact template 200 with an UPPERCASE hash literal
  (proves `=~`), filename mode 200, `eq` control 400; hash columns are
  `SHA256`/`SHA1`/`MD5`. A unit test caught the summarize aliases being
  lowercase (`sha1`) while the columns are uppercase — mock tests earning
  their keep.
- 160 tests total (21 new for `file_to_devices`; incl. review-sweep fixes:
  hash back-fill gated to **hash mode only** — in filename-fallback mode
  `make_set(col, 1)` truncation can make a same-name-different-file hash
  look unambiguous and would stamp the wrong hash on the node; input
  dedup by filename (primary == nodeLabel: same-name File nodes are one
  graph node, the second copy must not overwrite the first's rows/mode)).

Added (query template live-probed against the tenant before shipping):

- **`username_to_processes`** enricher — one aggregated `DeviceProcessEvents`
  query per account (same bare-name/DOMAIN\\user matching as
  `username_to_devices`), grouped by `extend fname = tolower(FileName)`
  (computed `by` needs the extend; empty FileName filtered). No `Process`
  type upstream → processes are `File` nodes + `Username -[EXECUTED]-> File`
  edges; exec count/devices/accounts ride as evidence props (no Device
  fan-out — it drowns the graph). Hash back-fill ambiguity-gated via
  `make_set(SHA…, 2)` (same name, different versions is normal on a fleet —
  probe confirmed the multi-hash case occurs in real data). Tenant schema
  probed: executing account is `AccountName` (NOT
  `InitiatingProcessAccountName` — that's the parent's); exact template 200
  with real rows, `eq` control 400.
- 172 tests total (12 new for `username_to_processes`; incl. review-sweep
  fixes: lowercase File-node identity documented (CVE trap again — hand-typed
  `Notepad.exe` won't merge with enriched `notepad.exe`); `xdr_exec_accounts`
  renamed `xdr_account_variants` (it lists variants of the QUERIED account,
  not every account that ran the file — shared File nodes are last-writer-
  wins per scan); device evidence says "25+" when the make_set cap
  saturates; `File.path` only for a single folder, folder list rides as
  `xdr_exec_folders`; unextractable usernames get their own message, not a
  misleading "query FAILED").

Added (both query templates live-probed against the tenant before shipping):

- **`username_to_signins`** enricher — the Token-Replay graph in one click.
  Two aggregated queries per account (throttled): `IdentityLogonEvents`
  grouped by (IPAddress, Application, failed-flag from
  `isnotempty(FailureReason)` — this schema has NO `ResultType`/`UserAgent`
  columns) and `CloudAppEvents` grouped by User-Agent (accounts via
  `AccountId` — no AccountName there; bare input matches `user@domain` via
  `startswith strcat(target, "@")`, never `user2@`). Identity-wave edges:
  `ROAMED_FROM` → Ip (neutral — the enricher never writes `ATTACKED`,
  attribution is a human call), `SIGNED_IN_VIA`/`TRIED_LOGON` → Application,
  `USES_UA` → UserAgent. Empty IPAddress rows skipped (no bogus nodes).
  Params: `days`, `max_signin_rows` (100), `max_user_agents` (50).
- **`Application` and `UserAgent` as code-defined entity types**
  (`custom/application/`, `custom/useragent/`) — same playbook as `Cve`:
  shadow the UI custom types `Application` (4cb42009) / `UserAgent`
  (c698b20b) for type resolution; **rollout order: deploy the image with
  the code registration BEFORE archiving the two DB rows**; the picker
  patch lists both once before AND after the migration (duplicate guard).
  Code-defined is what unlocks inverse enrichers later (`useragent_to_users`
  — accounts sharing a User-Agent). UA strings are node identity VERBATIM
  apart from trim (no case fold — would merge distinct clients).
- 190 tests total (18 new for `username_to_signins` + the two types, incl.
  picker before/after-migration coverage for `useragent`/`application`;
  review-sweep fixes folded in: guarded `Ip()` — a junk telemetry IPAddress
  would otherwise raise inside scan() and silently empty the WHOLE batch;
  `isp` no longer written by this enricher at all (geo is ip_to_geo's
  existing-values-win job); input dedup by username value; throttle only
  between an account's two queries).

Added (`*_to_xdr_case` family, alerts_v2 endpoint live-probed before shipping):

- **`ip_to_xdr_case`, `file_to_xdr_case`, `domain_to_xdr_case`,
  `website_to_xdr_case`, `username_to_xdr_case`** — one shared base
  (`custom/xdr/case_base.py`): ONE `alerts_v2` window per scan (not per
  node), then per-type evidence matchers in Python. Edges:
  `<IoC> -[DETECTED_IN]-> Alert -[PART_OF_CASE]-> Case`. Matchers mirror
  the repo's proven rules: files hash-first (SHA256>SHA1>MD5, filename
  fallback only when the node is hashless), domains exact-or-subdomain
  (lookalike suffixes rejected), IPs canonicalized via `ipaddress`,
  accounts exact-or-bare with a >=3-char bare guard (`it`, `a` must be
  given qualified), URLs normalized (scheme-sensitive on purpose — the
  host question is the domain enricher's job). Evidence kinds matched:
  ipEvidence, analyzedMessageEvidence (senderIp/urls/sender domains),
  deviceEvidence (lastExternalIpAddress/dnsDomain/loggedOnUsers),
  fileEvidence + processEvidence (fileDetails/imageFile), urlEvidence,
  userEvidence, mailboxEvidence, cloudLogonSessionEvidence.
- **`alerts_window` on `MsXdrClient`** — live probes caught the endpoint's
  traps: v1.0 filter property is `createdDateTime` (NOT `eventDateTime`,
  beta schema → 400), `$select` incl. evidence 400s, and the big one:
  **`@odata.nextLink` is never returned and results are silently
  truncated** (a $top=500 request returned exactly 500 alerts, no link),
  in createdDateTime ASCENDING order — a naive capped fetch would keep
  only the OLDEST alerts of the window and claim false negatives. The
  client pages via `$skip` with `$orderby=createdDateTime desc` (both
  verified: disjoint slices, correct order), so a capped window always
  holds the most recent alerts; saturated windows are flagged and never
  reported as validated negatives.
- **`Alert` and `Case` as code-defined entity types**
  (`custom/xdr/case_types.py`) — same shadowing/picker playbook as
  `Cve`/`Application`/`UserAgent`; Alert node labels are
  `"title (alert_id)"` — Neo4j identity IS the nodeLabel and Defender
  titles repeat heavily, so a title-only label would merge distinct
  alerts and cross-link their incidents; Case nodes by incident id;
  both severity color-coded reusing the CVE palette (Case rolls up the
  highest severity of its matched alerts). Picker coverage tested
  before AND after migration.
- 222 tests total (32 new: family matchers, window-once-per-batch,
  saturation/negative/FAILED/unmatchable-input message honesty, color
  roll-up, client paging + exhausted signal; review-sweep fixes folded
  in: Alert nodeLabel carries the alert id — Neo4j identity IS the
  nodeLabel, and title-only labels would have merged same-title alerts
  and cross-linked their incidents (false-positive generator);
  `alerts_window` returns an explicit `exhausted` flag so an exactly-
  full window is no longer misflagged as truncated; dead `_invalid`
  branch replaced by a live unmatchable-input guard; RFC display-form
  e-mails matched by the domain matcher).

Changed (CVE node enrichment, TVM KB columns live-probed before shipping):

- **CVE nodes now carry the full TVM KB metadata, not just CVSS/severity.**
  New `Cve` type fields: `title` (KB has no title column — derived from the
  first sentence of `VulnerabilityDescription`, `Summary:` prefix stripped,
  capped at 140 chars), `description` (truncated to 800 chars in KQL via
  `substring`), `epss_score` (EPSS exploit-prediction probability — a
  different axis than CVSS: a 3.7 Low with high EPSS beats a 9.8 nobody
  exploits), `cvss_vector`, `published_date`. Both `cve_to_devices` and
  `device_to_cve` extend their existing leftouter KB join — no extra
  round-trips. Live probe gotchas: `desc` is a reserved KQL word (alias must
  be `vulndesc`); a missed KB join yields Nones that are OMITTED, never
  written, so a KB gap in one direction never clobbers metadata the other
  direction stamped. 225 tests total (3 new).

Changed (entity-property audit — every code-defined type checked against
the data its enrichers already fetch, payload fields live-probed):

- **Alert nodes now carry `description` (500-char cap), `mitre_techniques`
  (ATT&CK ids Defender maps per alert — often empty, omitted then) and
  `threat_family`** — all three already in the `alerts_v2` payload the
  enricher fetches anyway, zero extra API calls. Live probe confirmed the
  shapes (`mitreTechniques` = list of id strings, `threatFamilyName`
  string-or-null, descriptions ≤500 chars observed).
- **`username_to_signins` persists its fetched-but-discarded roll-ups**:
  sign-in `locations`/`isps` on `Application` nodes, `isps` on `UserAgent`
  nodes (previously only printed to the graph chat). Live probe: identity
  rows can carry `['']` empties in these sets — filtered out; omitted
  entirely when empty (never None-stamped).
- `Cve` (extended in the previous entry), `Case` (alerts_v2 carries no
  incident title — stays id-only until an incidents-API enricher) audited
  and already complete. 226 tests total (1 new).

Changed (the MFA enricher's output shape — owner correction 13.12, endpoint
shapes re-probed app-only against the tenant before shipping):

- **`username_to_mfa_methods` now puts the methods ON the graph, not only their
  aggregate counts.** The first version stamped flat `mfa_*` properties on the
  account node and stopped there; the point of the enricher is to see WHICH
  methods an account has and WHEN each was added. It now writes one `MfaMethod`
  node per non-password method plus a `Username -[HAS_MFA]-> MfaMethod` edge,
  each node carrying `registered_at`, `age_days` (at scan time), `last_used_at`
  and the non-PII method attributes (display name, device tag, phone type +
  masked number + country code, passkey/attestation/model, key strength). The
  aggregate properties stay unchanged — they are shared with
  `username_to_reset_evidence` through `custom/entra/mfa_facts.py`.
- **Age-based node colors (same palette as the CVE/Alert severities, now on an
  Entra-sourced node type).** Red = registered within `red_days` (default 7),
  orange = within `orange_days` (default 14), green = older, both launch params;
  `red_days` is clamped to `orange_days` so a bad form entry can't make
  everything red. The cuts are EXACT: bucketing runs on the real elapsed time,
  so a 7.9-day-old method is not red even though its stored `age_days` property
  reads 7 (that property is display-only, floored). Re-running re-ages a node
  (last month's red is this month's green). Colors live on the METHOD nodes only
  — the account node keeps facts as plain properties, as before.
- **Grey is a first-class bucket**: live re-probe (13.12) confirmed
  `createdDateTime` exists only for password, microsoftAuthenticator, fido2 and
  windowsHelloForBusiness — phone, email and softwareOath report NO date. Those
  nodes are grey with `registered_at = "not reported by Graph"`, so an unknown
  age reads as "no statement", never as "old".
- **`MfaMethod` is a code-defined entity type** (`custom/entra/mfa_method_type.py`,
  nodeType `mfamethod`), listed in the picker by the existing patch. Its label is
  `"type · detail (entra method id)"` because nodeLabel identity is SKETCH-wide:
  a label of just `microsoftAuthenticator · iPhone` would merge two accounts'
  identically-named devices into one node (same trap that forced
  `"title (alert_id)"` for Alerts). Entra method ids are stable per registration.
  **Rollout: deploy this image BEFORE running the enricher** — a `mfamethod`
  node written by an old API/worker process would 500 the whole sketch.
- Privacy rule extended to the new path: phone numbers, e-mail addresses, the
  softwareOath `secretKey` and password fields never reach a node label or
  property; `mask_phone_number()` in `custom/entra/mfa_facts.py` is now the
  single implementation of the masked view for both writers, and the round trip
  through the real `GraphSerializer` is a test (an un-deserializable node type
  breaks the entire sketch).
- Honesty around a partial inventory: the methods collection is paged to 100
  entries, and a cut response is now flagged where the numbers live —
  `mfa_inventory_truncated` on the account node plus the log line — instead of
  an exact-looking `mfa_method_count`. Duplicate input accounts are written once
  (the method fan-out and its log lines were being duplicated per duplicate).
  Documented caveat: method `nodeProperties` are MERGE-additive, so an attribute
  Entra stops returning for the same method id keeps its last observed value.
- **Icon casing bug found while giving `MfaMethod` its `ScanFace` icon:** the
  UI resolves `nodeIcon` against **lucide-react export names** (`nodeIcon in
  LucideIcons` in hooks/use-icon.tsx, `lucideIcons[name]` in the graph image
  cache), so the kebab-case slugs used until now (`shield-check` on method
  nodes, `bug`/`globe`/... in the picker patch) were never lucide keys and
  silently degraded to the FileQuestion/fallback-circle icon. All node-icon
  strings are now PascalCase lucide exports (`MFA_NODE_ICON = "ScanFace"`,
  `Bug`, `Globe`, `Box`, `Siren`, `Folder`); the enricher's own `icon()` stays
  a Flowsint TYPE key (`credential` -> Key glyph) because enricher icons go
  through the UI's TYPE_TO_ICON map instead. A test pins the contract.
- **All custom enricher sidebar icons fixed the same way.** The registry
  metadata carries no `type` field for Python enrichers, so `icon()` ALWAYS
  resolves through `TYPE_TO_ICON` — every kebab/lucide value we shipped
  (`shield`, `processor`, `log-in`, `shield-key`, `bug`, `globe`, `map-pin`,
  `file`) showed the FileQuestion fallback. Each `icon()` is now a real TYPE
  key matching the enricher's primary output: `device` (all four `to_devices`),
  `username` (`device_to_users`), `file` (`username_to_processes`), `session`
  (`username_to_signins`), `credential` (`username_to_reset_evidence`),
  `location` (`ip_to_geo`), `malware` (`device_to_cve` — no cve key, Bug
  glyph), `breach` (all five `to_xdr_case` — no Case key, ShieldAlert glyph).
  A registry-wide test asserts every custom enricher's icon is a
  `TYPE_TO_ICON` key (key set copied from the pinned upstream store).
 - **Placed (picker) nodes of code-defined types now get their icon stamped
   server-side** (`custom/patches/node_icons.py`). Root cause of the default
   icon on freshly placed nodes: the add-node dialog stores `nodeIcon: null`
   for EVERY node — the picker's icon is preview-only — and the renderer's
   fallback `TYPE_TO_ICON[nodeType]` only knows upstream's hardcoded type list,
   so `mfamethod`/`cve`/`alert`/`case`/... rendered the FileQuestion default
   (the per-type icon setting can't help: it lists the same hardcoded types).
   The patch fills a null `nodeIcon` in `SketchService.add_node` from the SAME
   `CODE_DEFINED_TYPES` table the picker advertises, so picker preview and
   placed node agree; built-ins and explicitly-set icons are untouched, and
   enricher writes never pass through this path. Covers every UI placement
   path (add dialog, paste, quick-add — all go through `add_node`). Known
   caveat: the app's optimistic `replaceNode` only copies id + nodeProperties
   from the API response, so a freshly placed node keeps the default icon
   until the graph reloads (page refresh / sketch switch) — persistence is
   fixed, the same-session live view needs an upstream frontend change.
   311 tests total (39 new).
 - **Phone AND email methods carry a `#hash` correlation tag** (owner
   decision 14.12, reported symptom: every CH mobile rendered as the
   identical `phone · mobile +41 7********` and email methods had NO detail
   at all — shared numbers/addresses across accounts were invisible). New
   `phone_hash`/`email_hash` helpers (`custom/entra/mfa_facts.py`): first
   8 hex of SHA-256 over the canonical E.164 number / normalized (trimmed,
   lowercased) address; unparseable numbers fall back to digit-only text,
   empty stays empty. Stored as `phone_hash`/`email_hash` properties AND
   appended to the node label (`phone · mobile +41 7******** #a1b2c3d4
   (<guid>)`, `email · #a1b2c3d4 (<guid>)`) — the tag is deterministic per
   value, so re-runs MERGE cleanly, while the Entra method id keeps
   registrations distinct nodes. ACCEPTED CAVEAT: unsalted hashes of phone
   numbers/addresses are brute-forceable (CH mobile space ~10^9, seconds to
   reverse) — pseudonymised, not encrypted, PII; a keyed HMAC variant was
   considered and deliberately not used. MIGRATION: labels are the MERGE
   identity, so existing mfamethod nodes keep their old tagless labels —
   delete them and re-run the enricher instead of re-running alone, or old
   and new nodes coexist as duplicates. 317 tests total (6 new).

Added (purely local — no external API, so no live probe required):

- **`username_to_domain`** enricher — UPN-style `Username` nodes
  (`jsmith@contoso.com`, `jsmith@sub.contoso.com`) get their e-mail domain:
  one `Domain` node + `Username -[HAS_DOMAIN]-> Domain` edge, same shape as
  upstream `email_to_domain`, so the domain-side enrichers (dns/whois/asn/…)
  are one click from an account node. The FULL right-hand side is kept
  (subdomains are not reduced — that is `domain_to_root_domain`'s job);
  split at the LAST `@`. Bare usernames (`jsmith`, `CORP\jsmith`) and
  invalid domain parts (`jsmith@localhost`) get an explicit graph message,
  never a fake node or a failed scan. 328 tests total (11 new).

## Planned

- inverse identity enrichers now unlocked by the code-defined types
  (`useragent_to_users`, `application_to_users`)

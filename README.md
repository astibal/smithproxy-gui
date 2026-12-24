# Smithproxy GUI

Modern administration and monitoring interface for Smithproxy.

The browser communicates exclusively with the same-origin GUI backend. The
backend may bootstrap from the Smithproxy-core-owned `gui.cfg` resource exposed
read-only from the active CFtar, while all configuration writes and runtime data
continue to flow through Smithproxy's versioned API.

[Czech version](README_CZ.md)

## Approved principles

- responsive, accessible, and themeable UI;
- compatibility with the Saslik appearance contract v1;
- primary navigation on the left, a contextual top bar, and a bottom status bar;
- editors open from the right and cover 75–80% of the workspace;
- nested edits form an overlapping chain of editor cards;
- all related changes belong to one shared draft;
- server-side validation, impact preview, and atomic commits;
- full Smithproxy configuration coverage, including persistent and effective
  values and augments;
- first-class monitoring, security, and extensive automated testing.

## Documentation

The detailed design documents are currently maintained as internal Czech
documentation:

- [Architecture](docs/ARCHITECTURE.md)
- [UX and information architecture](docs/UX.md)
- [Configuration, drafts, and augments](docs/CONFIG_AND_AUGMENTS.md)
- [Machine-readable configuration coverage](docs/CONFIG_COVERAGE.json)
- [API contract](docs/API_CONTRACT.md)
- [Machine-readable implemented API surface](docs/API_SURFACE.json)
- [Security](docs/SECURITY.md)
- [Testing strategy](docs/TESTING.md)
- [Change and review process](docs/CHANGE_PROCESS.md)

## Optional reporting history

Install SQLite development headers (SQLite 3.31+, e.g. `libsqlite3-dev`) before
configuring CMake. Check `backend-sbom.cdx.json` for `sqlite` in the resulting
build. Without this dependency the GUI builds with live monitoring only.
A SQLite-enabled binary needs the matching runtime library.

The GUI retains one aggregate per five-minute slot for up to 24 hours and the
last 256 operational transitions. Select **Last 24 hours** once two archived
observations are available. Rates use consecutive samples from the same run.
The cache stores timestamps, counters, run and event IDs and fixed event codes.
It does not store individual connections, credentials, audit records or free text.

The default location is `/var/lib/smithproxy-gui` for root or
`.smithproxy-gui` in the service user's home. Use `--history-dir /absolute/path`
on persistent local storage, or `--history-dir off`. The process creates the
final directory (0700) and database (0600). Use a separate private directory
per lab or installation, especially if several instances share the same URL
and paths. The cache filename depends on the Core URL, CA path, GUI config
path, base path and port. Changing these starts a separate history.

The reporting worker checks for new events every two seconds and flushes on
normal shutdown. A crash can lose recent changes. Database errors do not gate
requests. The worker retries transient failures after 30 seconds. A missing
cache is created automatically and a corrupt cache is discarded and rebuilt.
The live view and login stay available under the usual authentication rules.

## Development

Every push and pull request runs the frontend unit suite and the complete
Chromium, Firefox, and WebKit end-to-end matrix, a production TypeScript build,
automated WCAG A/AA checks across primary, nested, and mobile views, a production
dependency audit, and the C++ unit/integration suite under AddressSanitizer and
UndefinedBehaviorSanitizer. Compiler warnings fail the backend quality gate.

Node.js 22.12 or newer and pnpm 11.25 are required.

```sh
pnpm install --frozen-lockfile
pnpm dev
pnpm build
pnpm test:unit
pnpm test:coverage
pnpm test:e2e
```

The local end-to-end command defaults to Chromium for a fast development loop.
After installing all Playwright browsers, run the same matrix as CI with:

```sh
PLAYWRIGHT_ALL_BROWSERS=1 pnpm test:e2e
```

The backend requires C++23, CMake, pkg-config, libcurl, libmicrohttpd,
libconfig++ 1.7, and nlohmann-json 3.11 or newer. Initialize the repository and build the production
frontend and backend with:

```sh
git submodule update --init
pnpm build
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target smithproxy-gui
ctest --test-dir build --output-on-failure
./build/smithproxy-gui --help
```

A relocatable production bundle can be staged with standard CMake install
semantics. The installed executable resolves its fingerprinted frontend next to
the installation automatically; `--assets` remains an explicit override.
JavaScript, CSS, and split chunks use content-fingerprinted filenames. The GUI
core serves those files with an immutable one-year cache while every SPA entry
point is served with `Cache-Control: no-store`, so a deployment immediately
selects the new asset names without a forced browser refresh.

```sh
cmake --install build --prefix ./package
./package/bin/smithproxy-gui --base-path /ws001/smithproxy-gui/
```

For a native deployment, Smithproxy core exposes the active `gui.cfg` resource
read-only and starts the backend with `--gui-config-file`. The persistent resource holds
stable service settings and paths to protected runtime credentials; it never
contains a live API key or gateway secret. Smithproxy core remains the sole
CFtar writer, including when the GUI submits a typed `gui.cfg` change through
the authenticated CFG/archive API.

The runtime credential files are boot-scoped. A launcher may generate a fresh
GUI API key for every coordinated Smithproxy/GUI start, give each process its
own owner-only copy, and invalidate the preceding key by restarting Smithproxy.
The GUI reads its copy once during bootstrap and retains the resulting upstream
session only in memory.

Launchers may supply the deployment-specific Core address and CA without
copying the runtime credential into their environment:

```text
SMITHPROXY_API_URL=https://127.0.0.1:55555
SMITHPROXY_CA_CERT=/path/to/ca-cert.pem
SMITHPROXY_CLI_SOCKET=/run/smithproxy-cli.sock
SMITHPROXY_GUI_RUNTIME_KEY_FILE=/run/smithproxy/gui-api.key
SMITHPROXY_GUI_PREVIOUS_RUNTIME_KEY_FILE=/run/smithproxy/gui-api.previous.key
SMITHPROXY_GUI_GATEWAY_SECRET_FILE=/run/smithproxy/gui-gateway.key
SMITHPROXY_GUI_GATEWAY_PREVIOUS_SECRET_FILE=/run/smithproxy/gui-gateway.previous.key
```

The URL and CA variables must be provided together. The backend then follows
Core's current and previous credentials in `/run/smithproxy/gui-api.key` and
`/run/smithproxy/gui-api.previous.key`. `SMITHPROXY_API_KEY` remains a consumed,
in-memory compatibility input for legacy launchers, but native deployments must
use the rotating files. The API key is never accepted through command-line
arguments, exposed to the browser, persisted by the GUI, or written to logs. For a
deployment behind the Saslik gateway, use a base path such as
`--base-path /ws001/smithproxy-gui/`.

`SMITHPROXY_CLI_SOCKET` is optional. When configured, the GUI exposes a bounded,
same-origin WebSocket bridge to the existing libcli2 broker. It does not start
an operating-system shell or interpret CLI commands in the GUI core.

Runtime configuration reads are fail-closed. They are enabled only when
`SMITHPROXY_GUI_GATEWAY_SECRET` is configured and the trusted reverse proxy
overwrites `X-Smithproxy-GUI-Gateway` with that secret on authenticated
requests. The secret must never be exposed to browser code or forwarded from a
client-supplied header. Missing or invalid handoff authentication returns HTTP
401 and keeps `config_read` disabled in the capability response.

Non-loopback listeners require the same gateway secret at process startup.
When gateway mode is active, status snapshots, metrics, session aggregates,
neighborhood summaries, events, alerts, and drafts all reject requests that did
not pass the trusted proxy handoff. Only the bounded health and capability
surfaces remain available for orchestration and authentication discovery.
During rotation, the optional previous secret is accepted alongside the current
secret. It is rejected when the current secret is absent or identical and should
be removed after the ingress has switched to the new value.

The browser establishes no management poll or event stream until capability
discovery has completed. It requests only the monitoring surfaces advertised for
the current gateway session. Losing a capability disconnects its stream, stops
the corresponding requests, and clears previously retained aggregates from the
browser state. Responses already in flight are fenced by the capability epoch
that authorized them and cannot restore data after access is withdrawn. The
browser also aborts their underlying fetches instead of waiting for timeouts.
Losing configuration access removes the live snapshot, shared draft state, and
open editors from the browser; losing only the draft capability preserves the
read-only live snapshot while clearing draft and editor state.

The browser never fabricates or caches a configuration snapshot. If authenticated
configuration read access is unavailable, configuration sections fail closed and
show an explicit unavailable state without exposing editors or emulating writes.

Capability bootstrap accepts only API contract `v1`, a canonical base path that
exactly matches the application mount, and a coherent feature dependency graph.
Contradictory transaction, draft, or event flags fail closed before any protected
request is issued. The System view distinguishes a valid restricted contract
from bootstrap failure and shows the last check, last valid contract, enabled
surface count, and refresh cadence without exposing capability payloads.

All browser JSON clients enforce streaming byte limits even when a response omits
`Content-Length`: 4 MiB for configuration and 8 MiB for draft and system data.
The reader cancels a chunked body immediately after the boundary is crossed.
Browser-visible system diagnostics are additionally limited to short,
control-character-free text.

The five-second control-plane probe measures only the reachability of
`/api/status/ping`; that endpoint may be public and therefore does not prove
that the bootstrap API key was accepted. Protected configuration and collector
surfaces report their authorization state independently.

Without gateway mode, every management API request must carry a canonical
loopback `Host` authority. This keeps local standalone monitoring inaccessible
through DNS rebinding while leaving the bounded orchestration health probe
host-agnostic.

The C++ backend can now retrieve a bounded, validated runtime configuration
snapshot through the authenticated Smithproxy API. When Smithproxy exposes its
canonical revision endpoint, the core brackets the multi-section read and binds
an empty workspace draft only to an unchanged lowercase SHA-256 revision.
Frontend activation remains
capability-gated until the trusted gateway handoff is configured. Configuration
writes remain fail-closed until Smithproxy advertises the exact reviewed atomic
transaction contract. The server-side draft boundary accepts only pinned typed
schema paths and rejects an entire batch when any path, type, enum, range, or
collection is invalid. The draft review includes a value-free server preflight
with affected sections and write-only counts. It exposes an explicit Smithproxy
validation action only after the reviewed transaction capability and canonical draft
revision are available. Atomic commit additionally requires a matching bound
validation and explicit operator confirmation.
Editor saves include only fields changed since that editor opened. When a
pending value is restored to its persistent origin, the GUI core atomically
removes that path while applying any sibling updates under the same optimistic
draft-version check.
System and Captures summary cards use the same pending values as their editors,
show a pending badge, and state explicitly that Smithproxy runtime remains
unchanged until a validated atomic commit.
The GUI also keeps Smithproxy's real running-versus-saved state visible. An
unsaved running configuration is a primary status even on narrow screens, and
the System view compares the bounded running and saved revision identifiers.
Persistence remains explicit. When the authenticated Smithproxy API advertises
the reviewed save capability, the System view offers a two-click action bound
to the exact displayed running revision. It persists only running state, never
uncommitted workspace draft changes, and shares the single-writer gate with
atomic commits. Without that capability the action remains disabled.
The atomic configuration-state endpoint is sampled every five seconds, while
legacy multi-request snapshots retain their conservative 30-second cadence.
If another browser or CLI changes the canonical revision during an active
workspace draft, the GUI preserves the operator's work, visibly reports the
drift, invalidates prior validation, and blocks validation and commit until the
old draft is discarded and the current configuration is loaded.
The Policy inventory supports selecting the current filtered live rows and
staging their enabled state, traffic action, or routing and inspection profile
references in one optimistic workspace-draft mutation. NAT mode can be changed
in the same workflow, while canonical features can be added or removed without
discarding unrelated or legacy entries. Profile assignment can target a
compatible live profile or a profile created in the same draft, and `None`
clears the selected reference. Returning policies to their persistent state
removes the corresponding overrides instead of retaining no-op changes.
Each bulk operation independently excludes fields owned by active augment layers
while leaving the policy available for its other editable fields.
Selected live policies can also be marked for deletion in one confirmed atomic
structural batch. The GUI rejects the batch when a selected policy has pending
field or structural edits, anchors another pending policy position, or the
selection exceeds the server transaction limit.
The same selection can be moved to the first or last policy positions in one
atomic structural batch while preserving its internal order. Existing moves,
deletions, and pending operations anchored to the selection block reordering;
an already satisfied edge placement does not create a no-op draft.
An existing policy can be duplicated into a prefilled structural-create drawer.
The copy uses persistent values plus pending workspace changes, deliberately does
not bake temporary augment overlays into the new object, and does not mutate the
draft until the operator explicitly saves it. It is placed immediately after its
source in the effective draft order and receives a bounded unique name. Legacy
action, NAT, and feature values remain visible and must be consciously migrated
to the reviewed create schema before the copy can be saved.
Policies, objects, system settings, profiles, certificate authorities,
and protocol signatures have typed draft editors. Current operational paths and
matcher expressions are visible to administrators; replacement paths, credentials,
filters, and pending replacement matcher expressions use redacted draft controls. Pending structural
policy, object, profile, trust-asset, content-rule, and signature-flow creates
appear in their primary contextual lists and reopen the same draft create drawer.
The filtered Objects inventory can mark every visible unused address, port,
protocol, routing, and typed profile object for deletion in one confirmed
atomic batch. Used objects, redacted authentication identity references,
pending references, field edits, and existing structural operations remain
excluded by the same dependency guards as individual deletion.
Live address, port, and protocol objects can be duplicated into explicit
prefilled create drawers. Copies use persistent values plus pending draft edits,
never temporary augment overlays, and do not mutate the draft until saved.
Protocol copies require a new unique protocol number before saving.
All typed routing and profile objects support the same explicit copy workflow.
SNI filters, session filters, authentication identities, current path values,
and nested content rules are intentionally excluded and called out in the
prefilled create drawer before any draft mutation occurs.
Certificate authorities and protocol signatures can also be copied safely.
Current authority paths and signature matcher expressions remain visible, while
their replacements stay redacted; copies omit those values, prefill the first
flow step metadata, and call out additional omitted steps.
Policy and routing reference fields preview the value being typed. Known objects
open directly in the next nested editor. Objects and profiles created earlier in
the same workspace draft are marked as pending and reopen their structural create
drawer from the reference chain. Pending renames resolve by their current
draft-visible name while retaining the live entity's stable ID. Literals and
unresolved names remain marked for review without blocking Smithproxy-specific
expressions.
At the control-plane boundary, top-level creates in unordered reusable collections
are emitted before indexed field updates. Existing entities can therefore bind to
those pending objects without producing a use-before-create transaction, while
ordered and nested creates retain their index-safe position after field updates.
The global configuration search covers policies, reusable objects, profiles,
content rules, certificate authorities, protocol signatures, system settings,
and capture settings. Results use pending draft values and open the matching
nested editor directly. Pending structural creates are searchable by their safe
names, types, and non-sensitive metadata and reopen their create drawer.
Write-only values and redaction sentinels never enter the search index.
Augment provenance preserves both scalar and homogeneous string or integer list
values, so reference collections are not flattened when upstream support arrives.

The GUI core now discovers the proposed authenticated Smithproxy transaction
capability and strictly validates its versions, operation set, bounded limits,
collection identities, and schema hashes. Unreviewed schemas are visible as a
fixed `review-required` diagnostic state but cannot enable configuration writes.
The internal transaction envelope and response parser are also implemented:
they bind typed changes to a canonical revision and OS-generated idempotency
UUID while discarding free-form upstream response text. No browser draft values
or upstream credential cross the same-origin commit boundary: the endpoint
accepts only the expected draft version. The internal commit transport requires
a caller-owned stable idempotency UUID. A move-only commit coordinator retains
that key across an uncertain retry, rejects local mutations while an attempt is
in flight, and releases its gate through RAII. Draft finalization atomically
verifies the draft version, clears changes, and advances the canonical base
revision only after a bound success response. A local monotonic observation
barrier prevents a configuration fetch started before that success from later restoring the stale
base revision. It also requests an immediate monitored configuration refresh.
The backend integration suite exercises that complete path against a test-only
reviewed schema: validation, an interrupted first commit, an idempotent retry,
atomic draft finalization, and refresh-job convergence. Production builds still
contain no reviewed upstream schema until the corresponding Smithproxy contract
has completed the external review process.
Draft preflight reports fixed blocker categories instead of collapsing missing
advertisement, schema review, compatibility, revision, and transport readiness
into one generic error.
The CSRF-protected validation endpoint is present as well and sends no draft
values from the browser. The review UI binds a successful result to the exact
draft version, base revision, and operation count and invalidates it on the next
draft change. Validation remains fail-closed until the reviewed capability and
canonical revision are available.
The versioned workspace draft also models schema-validated create, delete, and
move operations and exposes them through the same authenticated, CSRF-protected
browser boundary. Structural writes remain disabled for the current legacy
snapshot reader because its display IDs are index-derived; activation requires
an exact reviewed collection schema and opaque stable entity IDs bound to the
draft revision. The review surface already counts, displays, removes, validates,
and commits scalar and structural operations as one transaction.
Every scalar row presents its persistent value next to the pending value, using
the augment origin's persistent base when available instead of the temporary
effective overlay. Operational paths and endpoints are visible in the live
administrator snapshot; replacement values remain redacted in draft responses.
Structural creates, deletes, and moves use the same before/after presentation,
so the operator can review existence and ordering changes before validation.
When the core advertises `structural_drafts`, the Objects and Policy views enable
typed right-side creation drawers for address, port, protocol, policy, routing,
TLS, detection, DNS ALG, content, SSH, and script entries.
They reject duplicate identities and invalid ranges locally, store ordered create
operations under optimistic draft concurrency, and reopen pending items from draft
review. A policy can be placed first, last, or immediately before an existing stable
or earlier pending policy and can open referenced objects in another nested drawer.
Existing policies can also be reordered first, last, or before another stable policy. Reordering updates
one optimistic move operation, while restoring the original position removes that
operation. The primary Policy list presents pending creates and moves in their effective
draft order while retaining live config indexes for field edits. Existing policies and
unreferenced reusable objects can be placed into the
same draft as confirmed delete operations; active references and conflicting pending
field edits block the delete locally before the authoritative Smithproxy validation.
Nested content rules and signature flow steps likewise present pending creates and moves
in their effective draft order inside the parent editor. Stable rows explicitly distinguish
pending moves and deletes in policy, object, trust-asset, and nested lists. A new ordered item can target an
earlier pending create through its transaction-scoped client identifier; later operations
are excluded to prevent use-before-create drafts. Existing ordered items can move relative
to an earlier pending create under the same rule. The effective list projection replays
structural operations in request order, matching the atomic upstream transaction contract.
References introduced by pending policy or routing edits and structural creates are
included in that blocker, so an internally contradictory draft is not offered as a
valid local workflow. Draft review applies the same dependency ordering to pending
create operations: dependent policy or routing operations must be removed before
the object or profile they reference. Ordered create and move operations must likewise
be removed before their pending position anchor; the browser and GUI core enforce the
same fail-closed dependency. A pending object/profile rename is similarly
protected until every cascaded draft reference to its new name has been removed.
Stable routing, TLS, detection, content, SSH, DNS, and script
profiles use the same confirmed deletion path and cannot be deleted while referenced.
New routing, TLS, detection, DNS ALG, content, SSH, and script profiles
submit complete typed payloads, reject duplicate names and invalid bounded values
locally, and reopen from draft review under stable optimistic identifiers. Sensitive
session filters are not returned, while host-key and script paths are visible in the
live administrator snapshot. Replacement values are cleared after acceptance and
redacted from every draft response. Updating such a pending create requires explicit
write-only re-entry. Obsolete authentication profiles and their profile-level identity
mappings are parsed defensively for legacy snapshots but are not displayed, created,
referenced, or edited. Identity matching will return only with a reviewed policy-level
model. The trusted core keeps legacy reverse-reference metadata private so hidden old
references cannot make cleanup unsafe.
Content profiles expose nested creation, confirmed deletion, and first/before/last
ordering for stable content rules. New write-only match and replacement expressions
are cleared from the editor after the GUI core accepts them and must be re-entered
before a pending create operation can be updated.
Certificate authorities support structural creation and confirmed deletion. Current CA
paths are visible to administrators; replacements are cleared after acceptance,
redacted from draft review, and must
be re-entered before a pending authority can be updated.
STARTTLS and detection signatures support atomic structural creation: the parent
metadata and required first flow step are validated and retained with one draft
version increment, and removing either pending row removes the complete linked
group. Existing signatures support confirmed deletion, while their flow steps
provide nested create, confirmed delete, and ordered move workflows. Current matcher
expressions are visible in the administrator view; replacement values are redacted by
the GUI core, cleared from the editor after acceptance, and never shown in draft review.
Current legacy deployments keep the controls disabled because their snapshot IDs
are not stable.

Control-plane health and listener monitoring use the production C++ backend. A
bounded five-minute runtime history visualizes active sessions and aggregate
throughput. The authenticated session browser receives a bounded set of active and
recently closed endpoint, transport, policy, classification, rate, and byte metadata
needed by an administrator; it does not retain payloads or credentials. TLS monitoring exposes cache size, capacity, and freshness only;
certificate subjects and domain names remain behind the GUI core boundary. The
Network neighborhood view shows bounded hostnames, tags, labels, observation
history, activity windows, and traffic totals. The Network view also consumes
the bounded interface API when Smithproxy advertises it. It shows names, indexes,
roles, link flags, assigned addresses, aggregate counts, and synchronization
diagnostics. Raw netlink datagrams, namespaces, and routing tables remain server-side.
Every aggregate surface combines collector state with interval-aware freshness;
delayed values are marked stale
and rendered as last-known data instead of appearing live. Monitoring and
operational timelines also reject excessive future clock skew and contradictory
sample ordering. A unified collector matrix shows reported state, freshness,
expected cadence, and last-success age for runtime, session, TLS, and network
collectors. Structured active alerts are
derived inside the GUI core from reachability, rolling availability, collector
freshness, TLS cache capacity, and the latest terminal configuration-refresh
result. They use a bounded fixed vocabulary and never forward arbitrary upstream
log text. The
dashboard groups consecutive non-ready control-plane probes into a bounded
incident timeline with observed states and recovery boundaries. It is derived
only from the validated five-minute probe window. The monitoring feed uses a
same-origin, authenticated SSE endpoint backed by a
bounded unified event ring. Its monotonic revisions merge control-plane state
changes with redacted terminal job results, support `Last-Event-ID` replay, and
issue an explicit snapshot reset when a client falls behind. Every event carries
a reviewed category and code whose severity and fixed message are validated as
one tuple in the browser; the Logs view can filter control-plane and backend-job
events without parsing text. Configuration-refresh jobs follow the same rule:
the browser accepts only the current fixed lifecycle tuples and rejects unknown
phases, arbitrary result text, contradictory progress, and future-dated list
entries. The periodic snapshot remains a recovery path for older deployments
and interrupted streams. The Monitoring view exposes the SSE connection time, last validated payload,
interruption time, reconnect count, and REST recovery posture. Invalid payloads
close the stream and require an explicit retry; arbitrary event text is never
rendered or included in diagnostics.
The root web component supports integration into Saslik Tools:

```html
<smithproxy-gui
  mode="embedded"
  base-path="/tools/smithproxy"
  api-base="/tools/smithproxy/api/v1">
</smithproxy-gui>
```

Both deployment attributes must be canonical same-origin paths. The API path
must remain below the application mount; encoded separators, encoded traversal,
queries, fragments, and unsafe path characters are rejected before any API
client is created.

Configuration coverage and the remaining monitoring surfaces are delivered as
independently tested vertical slices.

The proposed atomic Smithproxy write contract is documented in
[`docs/SMITHPROXY_WRITE_API_PROPOSAL.md`](docs/SMITHPROXY_WRITE_API_PROPOSAL.md).
The GUI intentionally does not emulate a transaction by issuing multiple legacy
configuration writes.

The System view can download a local, versioned diagnostics report containing
only allowlisted states, timestamps, capability flags, aggregate counters, and
the bounded capability-bootstrap posture.
It never includes configuration values, revisions, paths, event text, audit
targets, listener names, protocol names, credentials, or tokens.

The administrator-facing interface monitoring and inventory contract is documented in
[`docs/SMITHPROXY_INTERFACE_API_PROPOSAL.md`](docs/SMITHPROXY_INTERFACE_API_PROPOSAL.md).
The optional slide-out console connects through a bounded same-origin WebSocket
bridge to the existing Smithproxy libcli2 broker. The GUI does not parse,
automate, or emulate that privileged CLI and never exposes an operating-system shell.

When served behind Saslik, the page loads the canonical `/saslik-theme.css` and
`/saslik-theme.js` assets with the `smithproxy-gui` application scope. Standalone
deployments retain the built-in Petroleum fallback when those shared assets are
not available.

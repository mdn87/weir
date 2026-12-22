# WEIR

**Web Evidence, Interaction & Retrieval**

WEIR is the web capability plane for the Lugos ecosystem (current package release `0.9.1` in `pyproject.toml`, shipping 7 CLI entrypoints and Linux `systemd` units under `config/lugos-host/`). It provides one typed boundary for public web acquisition, authenticated browser observation, browser interaction, evidence capture, engine routing, and escalation to visual fallbacks.

In Mission Control, open **Lugos → Web reports**. Choose **Dias project work**
to see what you can start on the WEIR board and which chips need a prerequisite.
Choose **Marketplace comparison** to compare eBay listings by item, budget,
location and condition. **Saved reports** reopens your original answers and
sources. **Compare with** shows what changed on a later run. Choose **Tasks in review**
to read the Review column of your signed-in Mission Control workspace and retain its source.
[Operator release](docs/operator-release.md)

For marketplace comparisons, use the same query, delivered-price limit, currency,
country, condition and page limit. Both searches must retrieve all pages and
the same number of pages. Listing totals can change. If either search stops
early, a listing may have moved to an unseen page. Narrow the search or raise
the page limit and run both searches again.
If eBay returns malformed listings, the report keeps the usable rows and warns
how many it skipped. A missing shipping price still produces an unknown total.
Incomplete reports and older reports without coverage details can be reopened
but cannot establish which matches entered or left. Run a fresh baseline first.

In the private Mission Control rehearsal, **Lugos → Private task rehearsal** lets
you review a title, approve it with a passkey, reopen the verified result, and
request an undo. The rehearsal uses a disposable task. Live website changes are
disabled. [Run and use the private task rehearsal](docs/private-saved-task.md)

WEIR is not a browser, search engine, autonomous agent, or second orchestrator. It is the subsystem that lets Lugos ask for web capabilities without coupling callers to a specific implementation such as `oc`, `agent-browser`, Playwright, Chromium/CDP, or a service-specific API.

## Thesis

Web work in Lugos should be routed by required capability and authority, not by whichever browser tool happens to be installed.

```text
User / CLI / HUD / ORCA seat
             |
             v
    task-router + run profile
             |
             v
          Autowork
             |
             v
           WEIR
   request + engine routing
   sessions + observations
   captures + evidence
      |       |       |
      v       v       v
 connector  reader   browser
 / API      engines  engines
      \       |       /
       \      |      /
        typed result
             |
      action proposal
             |
             v
     Fade / approval boundary
             |
             v
 Validation -> Sulis -> AITU -> HUD
```

The critical separation is between **observation** and **authority**. WEIR may discover, read, observe, and propose. Consequential side effects should cross the Lugos execution and approval boundary rather than being silently performed by an arbitrary browser engine.

## Two web planes

### Public acquisition

For public, credential-free work:

- search and discovery
- documentation and articles
- forums and repositories
- public APIs, feeds, Markdown, and `llms.txt`
- source capture and provenance
- comparison and research

This lane should be cheap, aggressively cacheable, easy to parallelize, and safe to run without browser profiles.

### Authenticated operations

For stateful web applications:

- existing login sessions
- account dashboards
- authenticated downloads
- form preparation
- staged uploads
- settings and administrative workflows
- other actions that can produce external side effects

This lane requires isolated profiles, controller leases, explicit risk labels, approval policy, post-action verification, and stronger artifact retention rules.

The two lanes share typed contracts. They do not share authority.

## Preferred capability ladder

WEIR should select the highest-level reliable interface that satisfies the task:

```text
1. Connected service / direct API
2. Public Markdown, feed, JSON, or compact HTTP reader
3. JavaScript-rendered DOM / accessibility observation
4. Reversible browser interaction
5. Consequential browser action through approval authority
6. Visual interpretation fallback
7. Human takeover
```

A failed compact reader is a routing event, not permission to improvise.

## Engine candidates

First-party connectors handle supported services. The eBay Browse connector owns marketplace searches and regional item reads, including selected variations and unselected groups.

The optional `web` extra supplies `http` for API, feed and text responses and `http-html` for static articles and commerce fields. Both clients identify Weir, pin the connection to a validated public address and stop on denials. The caller can inspect availability with `weir engines`.

Install the wheel with its `web` and `test` extras on an intended host. From the matching source checkout run `python scripts/qualify_http.py --output <receipt.json>`. Set `WEIR_HTTP_QUALIFICATION` to that host's receipt for the process that should use the reader. A changed CA, native library or policy requires repeating the owned checks. The acceptance run used isolated environments.

Web search uses `weir search --source web --work-context <context.json> "query"` with a configured `WEIR_STATE_DIR`, the separate source grant and a qualified loopback service. Public JavaScript observation and external browser readers are disabled. The release evidence identifies the missing qualifications. [Web acquisition decisions](docs/multifunctional-web-plane-plan.md)

## Core contracts

WEIR defines stable objects independent of engine syntax:

- `WebRequest`
- `WebCapture`
- `BrowserSession`
- `ControllerLease`
- `Observation`
- `SemanticLocator`
- `ActionProposal`
- `ExecutionReceipt`
- `ExecutionPermit`
- `EvidenceReference`
- `AcquisitionEnvelope`
- `SiteProfile`
- `WorkContext`
- `MarketplaceListing`
- `MarketplaceSearchResult`

Engine-local references such as `oc`'s `[17]` or browser snapshot `@e4` are ephemeral. Durable recipes and evidence must use semantic locators, capture hashes, preconditions, postconditions, and verifier rules.
Element postconditions carry their locator and re-resolve it on the newer observation;
generic click and input/change primitives remain `risk=unknown` until their effects are
attested by a narrower action contract.

## Repository map

```text
contracts/              JSON Schemas for the public WEIR data model
docs/                   architecture, authority, evaluation, security, and slice notes
profiles/               example site-profile definitions
src/weir/                acquisition broker, policies, persistence, telemetry, and adapters
tests/                   contract and adapter tests
HARNESS_CONTRACT.md      boundary with the rest of Lugos
```

`docs/marketplace-slice.md` defines the first consumer-driven vertical slice
(marketplace acquisition for the Lode deal evaluator); `concept.md` carries the
broader three-tier framing behind it.

## Current state

**P1 public acquisition is operational; P2 authenticated observation now has a
durable session kernel.**

The reusable `AcquisitionBroker` now owns route selection, site-profile policy,
domain checks, bounded fallback, capture creation, immutable evidence persistence,
public-cache eligibility, and metadata-only trace spans. Its public `read`, `search`,
and `enrich` methods require an `AcquisitionEnvelope` and return a newly persisted
context-bound `EvidenceReference` with the reusable capture. The standalone CLI keeps
a private legacy seam until the authenticated WEIR service replaces in-process sibling
calls. The eBay marketplace slice is a live consumer through Lode, including structured
search, pagination, listing hashes, and first-party item and variation reads.

The browser kernel adds explicit work-context identity, a host-global reservation for
each trusted credential binding (plus the worker-local profile constraint),
SQLite-backed session revisions, durable command reservation,
expiring fenced controller leases, same-owner recovery, fenced manual takeover/return,
semantic observations, immutable evidence, and an append-only metadata event journal.
Unacknowledged OPEN dispatches and unconfirmed worker cleanup quarantine the profile
instead of freeing it for reuse. Structured observations and requested screenshots are
captured as one document-generation-checked worker result, not as two independently
timed reads. A direct Playwright worker passed an authenticated local smoke test in a fresh,
nonpersistent, sandboxed, direct-network, DNS-pinned browser process with bounded and
redacted resource telemetry. The evaluated `agent-browser` 0.45.0 reader and observer are unavailable because the owned Linux evaluation observed additional requests after denial and surviving helpers.

The broker can now host either adapter behind `ProcessBrowserWorker`, which establishes
an OS process tree before constructing the worker, kills that tree when a command
deadline expires, its parent disappears, or its wrapper is abandoned, exchanges only a
strict size-bounded JSON operation/result union, and emits hash-bound death evidence.
Production source admission now requires this exact transport plus current memory,
process-count, restricted-identity, per-caller credential-protection, lifecycle, and
OS egress evidence. Windows applies memory and process limits in the Job Object before
worker construction; Linux requires an injected verifier for prepared cgroup v2 and
network-namespace controls and fails closed without it. Host accounts, ACLs, firewall
rules, and supervisors are not provisioned by the library. Death evidence never grants
reuse: only cleanup from the
exact live reservation holder or an authenticated, exact operator retirement can
release a quarantined credential. Existing schema-v1 stores require the separately
approved offline procedure in `docs/browser-store-v2.md`; no migration runs at startup.

WEIR now has a disabled-by-default Batch 7 action boundary for Fade-issued permits.
The source implementation verifies the immutable proposal and exact request digest,
atomically pauses the session under a rotated controller fence, reacquires durable
pre-state, re-resolves the semantic target, and rechecks proposal/permit expiry plus the
exact credential-holding worker instance at the durable dispatch marker. It then sends
one bounded private effect command and verifies durable post-state before publishing a
receipt. A dispatch with no terminal receipt becomes
`outcome_unknown` and quarantines the session; it is never replayed automatically.
Only an explicitly injected synthetic-fixture worker can use this path, and its policy
allows public `fill`, `select`, `check`, and `uncheck` effects on one HTTP loopback IP
origin. The first approved local canary now passes through real Playwright plus the
Fade and WEIR HTTP boundaries, including response-loss reconciliation, conflicting
replay rejection, and restart replay with exactly one DOM effect. Its runner and
redacted evidence are in `scripts/run_fade_weir_action_canary.py` and
`docs/acceptance/batch9-local-acceptance-20260828.md`. The Linux service rehearsal
also verified exact marker readback, an empty field in a fresh browser, network
isolation and shutdown. The production action allowlist remains empty.
[Linux rehearsal and evidence](docs/acceptance/linux-first-action-20261122.md) ·
[Cross-system identity and controller model](docs/focus-and-interaction.md)
The implementation-ready cross-repository sequence and Fable review decisions are in
`docs/sibling-integration-plan.md`; the focused post-freeze delivery plan for the
remaining sibling work is in `docs/remaining-integration-plan.md`. The accepted Batch
0 schemas, retention rules, negative cases, and Python/TypeScript parity process are in
`docs/contract-freeze.md` and `contracts/fixtures/batch-0-v1.json`.
The implemented Batch 1A caller, cache, persistence, and telemetry invariants are in
`docs/context-bound-acquisition.md`.
The 7P evidence contract, fail-closed gates, and host rollout boundary are in
`docs/production-admission.md`. Schema-v2 process lifetime binding (introduced in 0.4.0,
retained through current `0.9.1`), live Windows inspection, and an explicit deny-only installer
are described in [`docs/windows-deployment.md`](docs/windows-deployment.md). Its no-capability
AppContainer worker cannot read caller credentials or modify the supervisor. Current `0.9.1`
ships seven CLI entrypoints (`weir`, `weir-operator-rpc`, `weir-saved-task-rpc`,
`weir-dias-snapshot`, `weir-canary`, `weir-field-host`, `weir-field-browser-driver`) and
Linux `systemd` unit templates under `config/lugos-host/`.
Independent review accepted a policy for one unsaved field on an operator-owned page.
The Linux action adapter completed one signed fill on a disposable HTTPS page through
Fade and the normal WEIR service. A live canary still needs a commissioned grant,
an owner-enrolled page and a separate passkey approval for its proposal.
[Linux adapter acceptance](docs/acceptance/linux-enrolled-fill-20261122.md)

Mission Control now supports separate passkey reviews for enrollment and the
temporary fill on the private Linux fixture. WEIR and Fade ship installable host
commands. Live website use stays disabled. [Owner review and setup](docs/linux-field-owner-review.md)

The frozen Batch 8 signed-capsule, queue, acknowledgement, revocation, and redacted
audit contracts are in `docs/remote-decision-contract.md` and
`contracts/fixtures/remote-relay-v1.json`. Source flags remain disabled by default;
the separately reviewed first production server deployment is active on the exact
`4070pc`-to-`lugos-host` binding, while workstation pulls still require explicit
arming.
The Batch 8 transport is implemented across Mission Control and Fade. The reviewed
first target uses a passkey decision at `knot.newman.foo`, a least-privilege relay on
`lugos-host`, and outbound TLS 1.3/mTLS pull from `4070pc`.
`scripts/run_remote_relay_canary.py` keeps the first positive activation to one
reversible public-data fill on an ephemeral loopback page; action parameters never
leave the workstation. The live activation, one-effect canary, terminal
acknowledgement, redacted event readback, and capsule-body purge are recorded in
`docs/acceptance/batch8-remote-relay-20260829.md`.
RF7 selects Autowork's post-assignment, pre-provider evidence-acquisition phase as the
first trusted `DispatchContext` provider; its authoritative fields, rejected
alternatives, and activation tests are in `docs/dispatch-context-provider.md`.
The disabled-by-default Batch 2 authenticated acquisition/proposal/retirement service
slices and their remaining Batch 2 work are described in `docs/service-boundary.md`.
The schema-v2 trust model and offline backup/migration/readback procedure are in
`docs/browser-store-v2.md`.

## Development

Requires Python 3.11+.

```bash
python -m pip install -e ".[test]"
weir engines
weir browser-engines
weir read https://example.com --engine auto
weir search "Keychron C2 Pro" --source ebay --pages 2
weir search "Keychron C2 Pro" --constraints '{"switch":"red","max_total_cost":40}'
```

For the optional direct browser worker:

```bash
python -m pip install -e ".[test,browser]"
python -m playwright install chromium
WEIR_PLAYWRIGHT_SMOKE=1 python -m pytest -q tests/test_playwright_observer.py
```

Built wheels include the versioned JSON contracts and default YAML site profiles under
`weir/data`. The CLI loads those packaged profiles by default; `WEIR_PROFILE_DIR`
explicitly replaces them for a deployment, and a missing configured directory fails
closed rather than silently falling back.

The reader commands expect the selected external engine to already be installed. They return a WEIR-normalized JSON envelope rather than exposing the rest of Lugos to engine-specific output.

Search constraints are preserved in the evidence bundle for the domain consumer. The
eBay adapter does not silently reinterpret `max_total_cost` as item price, because Lode
owns shipping-inclusive cost, unknown-value handling, and scoring.

### Optional state and traces

The default CLI remains stateless. Set these paths to enable the corresponding local
boundaries:

```bash
export WEIR_STATE_DIR=.weir
export WEIR_PROFILE_DIR=profiles
export WEIR_TRACE_FILE=.weir/aitu-spans.jsonl
```

`WEIR_STATE_DIR` stores immutable capture manifests, context-bound evidence references,
content-addressed JSON and binary evidence, and a short-lived file cache. Only
unauthenticated `public` read/search requests qualify for that shared cache;
authenticated, personal, internal, and restricted evidence bypasses it. In the
context-bound broker, a cache hit reuses the original immutable capture but persists a
new evidence reference for the requesting work context. The CLI remains on the
temporary unbound path and should not be used as a sibling integration boundary.

`WEIR_TRACE_FILE` receives metadata-only `web.*` JSONL spans. The sink rejects unknown
attribute names and unbounded values; queries, URLs, page bodies, errors, credentials,
and raw artifacts are not trace attributes. Normalized reader content is
limited to 5 MiB; oversized prose captures carry an explicit bounded preview, while an
oversized structured-search set fails instead of violating its result-set contract.

## Name

**WEIR** = **Web Evidence, Interaction & Retrieval**.

A weir controls and directs flow without pretending to be the water itself. That is the intended architectural role here: external web state flows through a governed, observable boundary before it becomes agent context or action authority.

# BWS-backed credentialed commands

Create ignored `config/glas.ebay.local.json` and `config/glas.relay.local.json`
reference manifests for the commands you use. Map the eBay client ID and secret
to `WEIR_EBAY_CLIENT_ID` and `WEIR_EBAY_CLIENT_SECRET`; map the event ingest
token to `LUGOS_EVENT_INGEST_TOKEN`. Then run:

```text
python scripts/with_glas.py ebay -- search QUERY --source ebay
python scripts/with_glas.py relay -- <canary args>
```
The Windows admission-service installer uses a third, ignored
`config/glas.windows-install.local.json` manifest for its two protected caller
tokens. See [Windows deployment](docs/windows-deployment.md) before running
`-Mode Apply`; it preserves existing values and refuses an unbacked token.
Set `GLAS_PYTHON` to an installation with GLAS and Bitwarden support,
`GLAS_ROOT` when using a source checkout, and `GLAS_HOME` to the intended
native-store inventory. The public Lode hosted-runner integration still needs
its own migration before its caller can stop supplying eBay credentials.

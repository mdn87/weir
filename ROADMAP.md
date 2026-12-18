# WEIR Roadmap

## Current release

Matt selected two jobs for release. From a normal Lugos seat, he can request a
report on a signed-in dashboard or compare marketplace listings against his
criteria. Each job must return a result with evidence he can reopen later. The
marketplace workflow can ship while the dashboard team qualifies private access.
Saved website changes follow under their own policy and approval.
[Operator workflows, owners and release tests](docs/operator-release.md)

## P0 - Contracts and benchmark harness

- [x] Define subsystem boundary and name.
- [x] Seed core data contracts.
- [x] Seed read-only `oc` and `agent-browser read` adapters.
- [x] Validate schemas against fixtures.
- [x] Build repeatable benchmark runner.
- [x] Add task corpus for public acquisition.
- [x] Record engine versions and normalized metrics (oc exposes no version; tracked via package manifest).
- [x] Produce first route comparison report (`benchmarks/reports/first-route-comparison.md` — directional, not a promotion decision).

Gate: WEIR can run the same read task through multiple engines and compare normalized evidence without callers depending on engine syntax.

## P0.5 - Marketplace vertical slice (eBay -> Lode)

First real consumer-driven slice. Proves the connector rung and enrichment ladder
against live work instead of a synthetic corpus. Full design: `docs/marketplace-slice.md`.

- [x] Decide `search` mode vs. overloaded `discover` for structured search (new `search` mode; requires query + source).
- [x] Define the result-set / normalized-listing capture shape (`contracts/marketplace-listing.schema.json`; set rides in WebCapture content).
- [x] Implement the `ebay` connector engine (`weir search` → Browse API item_summary; `weir read --engine ebay` → item by legacy id; live-verified against production with the Lode keyset).
- [x] Implement enrichment fallback (`weir enrich`: oc → agent-browser-read page rung; browser observe waits for P2).
- [x] Return immutable, hashed, provenance-bearing listing captures (per-listing state hash excludes observed_at).
- [x] Prove Lode can consume WEIR captures in place of its own eBay collector (Lode `WeirCollector`, vein `collector = "weir"`; live-verified: 50 production listings end-to-end with WEIR provenance in listing attributes).

Gate: Lode obtains normalized eBay listings (with enrichment fallback) through WEIR by
intent, and the same evidence bundle is comparable across providers.

## P1 - Public acquisition broker

- [x] Add route classifier (seed: connector vs compact_reader, deterministic reasons; `weir route`).
- [x] Add connector/API adapter interface (generic `http` engine; eBay slice to build on it).
- [x] Add a reusable acquisition broker so CLI and library callers share routing, policy, fallback, and capture behavior.
- [x] Add capture hashing and artifact persistence boundary (optional immutable manifests + content-addressed artifacts).
- [x] Add deterministic reader fallback reasons (auto-read fallback chain; policy blocks abort, never fall through).
- [x] Add domain policy (initial + returned targets for every engine; per-hop enforcement in the HTTP connector).
- [x] Bound normalized output (5 MiB reader limit; structured results fail rather than break their contract).
- [x] Add cache policy by data class (shared cache only for unauthenticated public evidence).
- [x] Add site profiles only where benchmark evidence supports them (GitHub public + live eBay slice).
- [x] Add metadata-only AITU-compatible spans (`web.route`, fetch/search, fallback, cache, persistence).

Gate met (2026-08-27): public research callers can use `AcquisitionBroker` or the CLI
to acquire sources with provenance, bounded output, deterministic fallback, optional
immutable persistence, and no authenticated browser dependency.

## P2 - Browser session broker

- [x] Define the versioned browser command protocol and digest-bound command envelope.
  The result-envelope schema is a remote-transport target; current in-process workers
  still return typed Python values directly.
- [x] Add a contained `agent-browser` session adapter (ephemeral observation only;
  persistent profile/state/CDP modes are rejected because they conflict with its domain allowlist).
- [x] Add a direct Playwright comparison adapter (fresh nonpersistent contexts,
  opaque read-only profile-state provider, JavaScript disabled, GET/HEAD-only
  transport, pinned DNS, observation only).
- [x] Add profile isolation, the worker-local defense-in-depth constraint, and
  schema-v2 host-global reservations keyed by trusted `credential_binding_id`.
- [x] Add expiring controller leases with monotonic fencing generations.
- [x] Add same-owner recovery, durable per-session command reservation, worker-context
  quarantine, and fenced manual takeover/return semantics.
- [x] Add separate persisted worker-death evidence and an authenticated, audited
  retirement path bound to the exact epoch, worker, instance, credential, and
  disposition. Direct store edits remain unsupported.
- [x] Add a drop-in, killable `BrowserWorker` process transport with propagated
  wall-clock deadlines, Windows Job Object/POSIX process-group termination, verified
  tree death, parent-death and wrapper-abandonment containment, a strict bounded JSON
  operation/result union, and hash-bound death attestations.
- [x] Add fail-closed production admission that requires the exact process transport,
  OS memory/process evidence, a restricted identity, per-caller protected credential
  sources, lifecycle supervision, and enforced egress evidence. Windows Job Objects
  apply memory/process limits directly; Linux requires a prepared cgroup verifier and
  cannot downclass a process group into resource evidence.
- [x] Provision and attest the Windows deployment's service identity, credential ACLs,
  supervisor, and firewall/AppContainer policy. Version 0.4.0 passed independent
  host, tamper and restart acceptance on `4070pc` on 2026-10-26; see
  `docs/acceptance/batch7p-windows-controls-20261026.json`.
- [x] Qualify the Linux service browser for the signed-in review report. Verify process
  and network isolation, a real browser field read, and cleanup on disconnect and stop.
  [Host measurements](docs/acceptance/linux-review-browser-20261122.json)
- [x] Add structured observations and deterministic semantic locators.
- [x] Add immutable browser-observation and screenshot evidence capture.
- [x] Add the reversible local synthetic DOM-interaction surface behind a Fade-issued
  permit, exact durable reservation, private bounded worker command, post-state
  verification, and explicit local-canary admission.

Gate status: observation and the reversible synthetic interaction slice passed against
a local authenticated Playwright fixture with session isolation and durable evidence.
General-purpose and production DOM interaction remain closed. Windows deployment
controls passed live acceptance, and the first action policy passed design review.
The Linux adapter passed host qualification, and the Windows service read the
offline field. The first owner-approved live fill still needs proof.

### First approved website action

The [live field handoff](docs/live-field-handoff.md) lists the next steps and
the evidence each one needs. The [Dias board](.dias/chips.json) tracks their
dependencies. The [Taskmaster chip list](config/taskmaster/live-field-chips.toml)
uses the same IDs on the `weir/workspace` handoff trail.
The earlier 100% assessment covered the first effect policy review alone.

| Order | Batch | Completion criteria |
| --- | --- | --- |
| 1 | Review production effect policy | Complete. Independent review accepted the rules for one unsaved field, including authority, credential custody, verification and rollback. [Policy](docs/production-effect-policy.md) · [Review record](docs/acceptance/first-production-effect-policy-20261121.md) |
| 2 | Qualify Linux for the first action | Complete for the offline rehearsal. Fade and WEIR dispatched one fill, recovered its receipt after restart, and verified exact readback, discard, receiver isolation and shutdown on the host. [Linux rehearsal](docs/acceptance/linux-first-action-20261122.md) |
| 3 | Implement the production effect adapter | Complete on Linux for the first unsaved field. Fade and WEIR recovered one receipt across response loss and service restart. The host retained both browser exits. [Adapter qualification](docs/acceptance/linux-enrolled-fill-20261122.md) |
| 4 | Run one approved production canary | Obtain explicit approval for the target and reversible action. Record one observed effect, single-use permission, restart replay denial and rollback evidence before expanding the rollout. |

Mission Control provides marketplace comparisons, Dias reports and private history.
The qualified Linux reader reports the Review column of the signed-in workspace
and preserves its original source. [Installed report test](docs/acceptance/linux-task-review-20261122.md)

Matt selected Linux for the first approved fill. The [Windows service test](docs/acceptance/windows-browser-service-20261218.json)
passed on a fixed offline page. All six isolated processes exited and the trial
restored version 0.4.0. Live website actions remain disabled.

The first proposed saved change is a title correction on an operator-owned
Mission Control task. A private deployment test confirmed that a title edit and
its reversal each leave an activity record. Moving a task into Review can also
start an automatic review. [Saved-change policy and destination evidence](docs/saved-task-change-policy.md)

The private title workflow now runs from the signed-in Mission Control screen.
WEIR independently verifies the saved result and reopens it from the original
job after restart. A live job still needs its own account, destination and
approval. [Private workflow and release test](docs/private-saved-task.md)

The Linux reader and isolated browser now recognize the first public test field.
Its published bytes passed the private fill and discard test. The Linux service has
its own caller credential. The live fill still needs a production passkey issuer,
verified grant recovery and the two owner decisions. [Public field test](docs/acceptance/public-field-20261122.md)

## P3 - Action authority integration

Cross-repository sequence and accepted ownership decisions:
`docs/sibling-integration-plan.md`. The remaining delivery sequence and approval gates
are in `docs/remaining-integration-plan.md`.

- [x] Confirm Fade authorization/coordinator ownership and WEIR browser effect-driver
  ownership; Fable accepted D5 on 2026-08-27. Do not collapse both roles into one
  ambiguous "executor."
- [x] Compile observations into hash-bound `ActionProposal` objects.
- [x] Add a non-downclassifiable risk taxonomy.
- [x] Add a default-deny approval authority interface.
- [x] Connect the separate authenticated Fade authority to the disabled WEIR action
  route without making Fade the effect engine.
- [x] Reacquire state immediately before execution.
- [x] Add deterministic semantic post-action verification and `ExecutionReceipt` contracts.
- [x] Add durable one-use permit reservations plus atomic `outcome_unknown` receipt,
  session, controller, credential, and operator-clear quarantine records.
- [x] Produce verified receipts from the approved real Playwright synthetic executor.
- [x] Add response-loss reconciliation, restart replay, durable `outcome_unknown`, and
  operator-cleared quarantine recovery patterns.
- [x] Freeze the parameter-free Ed25519 remote-decision capsule, queue, acknowledgement,
  revocation, redacted-audit, and cross-language fixture contracts without adding a
  remote listener.
- [x] Complete the separate signed outbound pull relay review and accept operational
  identity, mTLS, key custody and retention decisions. The named rollout passed on
  2026-08-29 (`docs/acceptance/batch8-remote-relay-20260829.md`); source defaults stay
  disabled and workstation pulls require explicit process-local arming.

Gate: a staged external action cannot execute without policy evaluation and, when required, explicit approval; success is proven by post-state evidence.

## P4 - Lugos integration

- [x] Define explicit, hashed `WorkContext` identity for objective/run/assignment/correlation provenance.
- [x] `lugos-mcp` acquisition/evidence adapter and guarded source wiring (Batch 3);
  feature flags remain explicit. See `lugos-mcp`'s `weir_adapter.py` and wiring tests.
- [ ] task-router integration.
- [ ] run-profile policy.
- [x] Autowork campaign evidence acquisition and trusted dispatch context (Batch 4,
  `autowork/src/autowork/campaign/web_evidence.py`).
- [ ] Sulis provenance/summary records.
- [ ] AETA source-capture handoff.
- [x] Add a metadata-only browser session/event journal suitable for AITU/HUD projection.
- [ ] Register that journal with the AITU/HUD integration surfaces.
- [ ] HUD session/evidence/approval views.
  The narrower metadata-only action projection and event reader already shipped in
  Batch 5; the named HUD/Mission Control rollout passed on 2026-08-29. Full session
  and evidence views remain outside that proof.
- [ ] COGIN/APU behavior-registry feedback.

Gate: multiple Lugos seats can request web capabilities without direct engine knowledge, and route decisions are observable.

## P5 - Visual fallback

- [x] Screenshot evidence adapter with content-addressed binary retention.
- [x] Targeted crop evidence adapter for retained observation screenshots.
- [x] Local interpretation of labelled dashboard counts and states through Aire, which owns the original Argus role.
- [x] Visual verifier checks OCR agreement, source registration and exact crop pixels on replay.
- [x] Ambiguous or unreadable results carry a null value and a source for review.
- [x] Manual takeover path with atomic pause/fence rotation/return.

Gate: structured-browser failures can escalate to visual interpretation without bypassing action policy.

## Deferred

- automatic site-profile generation
- large-scale web crawling
- generalized credential brokerage
- arbitrary autonomous purchasing
- online self-training from browser activity
- WEIR-owned model routing

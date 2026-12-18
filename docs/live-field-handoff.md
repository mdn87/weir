# WEIR handoff · Live field approvals

**December 17, 2026 · Start with chip 106.** Prove that recovering a session cannot restore permission to fill the field a second time. Use disposable test data. The owner can choose a signer in parallel.

The goal is one temporary edit to a textbox on an operator-owned page. Mission Control shows the exact change and verifies the owner's passkey. A protected signer signs the resulting decision. Fade checks it and issues a permit. WEIR independently verifies both before acting. The passkey stays with the owner.

## What has been verified

- The Linux browser [read the public test field](acceptance/public-field-20261122.md). A [private rehearsal](linux-field-owner-review.md) exercised both passkey decisions, the fill and discard. There is no verified live fill.
- On December 17 the Linux service was installed and inactive. The session ledger, work context, service settings and separate grant mount were present. The deployment file, grant file and current decision were absent. This inspection checked metadata only.
- Mission Control and Fade accept rehearsal decisions. WEIR [rejects using the rehearsal path for production](../src/weir/linux_field/review.py). A live signer still needs to be selected.
- The Windows CLI uses its dedicated HTTP environment. [PR #27](https://github.com/mdn87/weir/pull/27) verified [offline Chromium isolation and shutdown](acceptance/windows-browser-service-20261218.json) and restored the service to 0.4.0, stopped with manual startup. The first live field stays on Linux.

## Work list

The numbers match the [Dias board](../.dias/chips.json). The [Taskmaster chip list](../config/taskmaster/live-field-chips.toml) maps the same IDs to `weir/workspace`. Taskmaster records the session handoff there. The mapping file contains no watcher settings or run assignments.

| Chip | Work | Evidence needed to close it |
| --- | --- | --- |
| 106 | Test grant recovery | Spend a disposable grant, restore the older session ledger and restart. A retry cannot cause a second fill. Record which backups exclude the grant and what happens after an interrupted dispatch. |
| 107 | Choose the live signer | Record the owner's choice of an existing protected signer or a dedicated field signer. Identify who verifies the owner, device and scope. Keep keys out of the record. |
| 108 | Connect Mission Control, Fade and WEIR after 106 and 107 | Verify each decision independently. Reject rehearsal signatures, wrong fields, expired approvals and replays. Compare the isolated adapter with the qualified setup before commissioning. |
| 109 | Enroll the exact field after 108 | Refresh the public observation and show the page and field to the owner. The first passkey decision enrolls that version only. Confirm no fill occurred. |
| 110 | Test one temporary fill after 109 | Show the empty `WEIR canary` field changing to `WEIR-CANARY`. Obtain a second passkey decision. Verify the value independently, close the browser and confirm a fresh browser sees an empty field. Reopen the receipt after restart without executing again. |
| 112 | Review a saved change in parallel | The owner chooses a real job, site, account and exact change. Review delivery, readback and reversal. A private task title was only a rehearsal. |
| 120 | Deliver the chosen saved change after 110 and 112 | Obtain separate approval for the enrolled job, commit once, verify the saved result independently and reopen the receipt. Undo needs its own decision. |

## Where to resume

Read the [Linux commissioning contract](linux-first-action-policy.md) and [recovery tests](../tests/test_enrolled_driver.py). The grant record sits outside the session ledger on the same physical disk. Restoring both together could undo the record of a spent grant. Verify the recovery boundary before issuing a live grant.

Recheck readiness with `weir-canary readiness` on the Linux host. An `unavailable` result means the caller could not inspect the input. Presence alone does not establish authorization.

Stop if the owner declines, a decision expires or the observed field changes. A changed certificate can also invalidate the review. The temporary test never submits a form. A saved edit follows the [separate saved-change policy](saved-task-change-policy.md). This handoff authorizes no credentials, deployment or website action.

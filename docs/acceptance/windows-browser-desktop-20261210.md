# Windows worker desktop and browser sandbox on 4070pc

The [final Session 0 trial](#session-0-result-with-the-shorter-path) passed on 4070pc on December 17, 2026 local time. Chromium read the fixed offline field. All six processes ran inside the expected Windows controls and exited when the service stopped.

On December 10, desktop reproductions explained two Windows browser failures. The service worker could not initialize `USER32.dll` because its AppContainer SID had no access to the service's window station and desktop. Separately, Chromium stops during startup when its own sandbox is enabled inside an AppContainer. The candidate gives the browser proof worker a private desktop and runs Chromium without its internal sandbox, inside the existing WEIR AppContainer and Job. The first completed December 17 service trial reached the driver but failed at browser launch.

## Loader failure

A service runs on a noninteractive window station named `Service-0x0-<logon ID>$`. Windows denied this non-administrator a station with a chosen name, but creating one without a name produced a station of that form, with default security, for its own logon session. The trials attached a desktop process to such a station and started the static USER32 control and `whoami.exe` in an AppContainer on desktops with controlled access lists.

| Grant to the worker's AppContainer SID | Result |
| --- | --- |
| None | Exit `0xc0000142`, the same status the Session 0 service recorded for Node and the control |
| Station `READ_CONTROL` and `WINSTA_ACCESSGLOBALATOMS`; desktop `DESKTOP_READOBJECTS` and `DESKTOP_WRITEOBJECTS` | Both programs reached their entry points |
| Any one of those four rights removed | Exit `0xc0000142` |
| The same program without an AppContainer | Reached its entry point |

The first measurement reported `READ_CONTROL` alone as sufficient on the station. A leftover entry from an earlier trial had granted the global-atom right; with a fresh AppContainer SID both rights are needed. The implementation sets an exact entry, which replaces any earlier one.

## Browser sandbox

The desktop trials used the Nov 22 final package: Playwright 1.65.2, Chromium 159.0.8154.6 and the patched Node v22.23.5. The worker ran under the 512 MiB, eight-process Job.

| Configuration | Result |
| --- | --- |
| Job only, Chromium sandbox on, original package location | Field read |
| WEIR AppContainer, Chromium sandbox on | Chromium exited `0x80000003` before writing any log line |
| WEIR AppContainer, Chromium sandbox on, GPU and network sandboxes and the alternate desktop disabled | Same exit |
| WEIR AppContainer, Chromium sandbox off, interactive desktop | Field read with browser, renderer, GPU and network processes |
| WEIR AppContainer, Chromium sandbox off, private desktop without `DESKTOP_CREATEWINDOW` | Chromium stopped: it could not create a message-only window (access denied) |
| WEIR AppContainer, Chromium sandbox off, private desktop with `DESKTOP_CREATEWINDOW` | Field read |

## Rehearsal of the service probe

The production `ChromiumFieldProbe` ran in the service configuration from a supervisor attached to a service-style station. The worker received the measured grants on a new `WeirWorker-<random>` desktop. Before the shutdown checks, a separate process read each browser and renderer token: the WEIR AppContainer SID, low integrity (`S-1-16-4096`) and no capabilities. In two controls the field matched. The worker, browser and renderer exited within five seconds after a normal worker shutdown, and again after the supervisor was killed.

## Isolation change for review

- The AppContainer SID gains `READ_CONTROL` and `WINSTA_ACCESSGLOBALATOMS` on the service's own window station. The second right lets the worker read and add entries in that station's global atom table. It grants no clipboard, enumeration, desktop creation or screen access.
- Each browser-proof worker gets a desktop that SYSTEM, the service account and that AppContainer SID alone can open. The container may read and write objects and create windows on it. It cannot hook, record, play back, enumerate or switch desktops. The supervisor's own desktop gains no entry. The default admission worker receives no desktop or station rights.
- Chromium runs with `--no-sandbox`. The browser, renderer, GPU and network processes inherit the WEIR AppContainer token, Job limits and account firewall block. They run without Chromium's per-process restricted tokens, so the renderer is not isolated from the browser process. The status record reports `chromium_internal_sandbox: false`.

## Independent review

A fresh-context reviewer read the first commit and found nothing that blocks one Session 0 trial of the fixed offline page. Every failure in the new code stops the worker before it starts. The cross-family review route failed its own precondition before the task was released and did not run.

| Finding | Disposition |
| --- | --- |
| Every AppContainer worker, including the default admission worker and the interactive smoke run, received the new rights | Fixed: only the browser-proof service path requests the private desktop |
| The SID check accepted the package groups `S-1-15-2-1` and `S-1-15-2-2` | Fixed: only a derived seven-part AppContainer SID is accepted |
| A station with a NULL DACL would end up with one entry and lock out other processes | Fixed: such a station is refused |
| The global-atom right lets a compromised worker fill or read the station's atom table, shared with the supervisor | Accepted for the fixed page. Before untrusted pages use this path, add Job UI limits, starting with a private atom table |
| A compromised renderer has the full rights of the worker, Node and the browser and can forge the worker's self-reported fields | Accepted for the fixed page. The supervisor never unpickles worker replies, and the trial reads tokens and Job membership itself. A Windows kernel or win32k flaw would cross all three outer controls, so untrusted pages on this path need their own review |
| A descendant can name another desktop whose access list admits it | Recorded. In Session 0 the service's default desktop is not expected to grant this container the rights USER32 needs; the trial does not test it |
| The eight-process Job holds the worker, Node and four Chromium processes | Recorded. One more Chromium utility process would reach the limit |

The production browser observers still request Chromium's sandbox and would stop inside this AppContainer. Moving them to this design needs its own review and an admission rule.

## December 17 service trial and path controls

The authorized run on 4070pc lasted from 02:07:40 to 02:15:35 UTC on December 18. The installer verified the 3,922 files in manifest `6a3c1ea5be65af3842f59ff1e3738cd36fccca81149e04832a6b24a3d105ab10`. All four deliberate host failures denied admission with zero worker operations. Supervisor loss and restart checks passed.

In Session 0, Playwright connected and its child standard I/O test passed. The field probe stopped at `launch_chromium` with a generic Playwright `Error`. Four network controls passed and no packet arrived. The service recorded no field or browser process evidence. The wrapper restored 0.4.0, manual startup and the stopped state. The original configuration, manifest, file permissions and outbound firewall block were checked after restoration.

| Local record | SHA-256 |
| --- | --- |
| `trial.json` | `73472aec99b5c5299aaed6b0aaf71303ed999a354a02801d33c25c6705b07825` |
| `host-acceptance.json` | `d4ea6ca70bc0ee8d90c34a00a6acfd62dcde0a41cecf9f34dee5bbcb0158b1d7` |

The service installer adds a 64-character digest and a 32-character GUID to each release path. The packaged Node binary launched the same native control at 229 and 259 UTF-16 code units and returned `ENOENT` at 260, 286 and 326. With the release directory depth reproduced on the desktop, Playwright failed to spawn the 286-unit shell. Moving the same browser files to `runtime/browsers` shortened the path to 235 units and the fixed field matched. This explains a reproducible failure at the installed depth. The original service record lacks a specific error code.

The rebuilt package (manifest `cc0470c707276fa7c29712a93b68c51552603f748e0ae730db99fcbe884ab5ea`, 3,756 files) passed the offline desktop read with Chromium 159.0.8154.6 and its own sandbox enabled. The build checks the projected installed length. The service diagnostic now returns a fixed failure category without driver messages or paths.

On this logon Windows reopened a station with an existing All Application Packages grant of `0x20327`. The live test checked the exact individual entries and confirmed that even a zero-right entry let USER32 start on that station. Removing either desktop object right still produced `0xc0000142`. The tests leave the shared group grant alone. On stations without that grant the negative station cases still require the loader failure.

## Session 0 result with the shorter path

The [recorded service test](windows-browser-service-20261218.json) ran from 02:46:31 to 02:53:49 UTC on December 18. The 3,756 files matched manifest `cc0470c7…` from commit `7f31489`. The host passed independent checks before and after the four induced denials. Each denial recorded zero worker operations. When the supervisor was terminated, the worker and its child exited. Windows started a new supervisor and worker.

Chromium 159.0.8154.6 matched the fixed field in Session 0 with JavaScript disabled. The four network controls passed, no packets arrived, and the action endpoint stayed disabled. Independent inspection covered the Python worker, Node and four Chromium processes, including the browser and renderer. All six ran from the packaged release under the service identity, in the expected AppContainer at low integrity with no capabilities. Their Windows Job limited the group to 512 MiB and eight processes, with termination on close and no breakaway.

All six process handles signalled exit on service stop. The elevated check found no remaining release processes and verified the previous service identity, executable, configuration, manifest, credential permissions and outbound firewall block. The service returned to 0.4.0 with manual startup and stopped state. Both December 17 trials used a deliberate supervisor crash. Restoration does not reset the Service Control Manager's 24-hour recovery counter.

This result covers the fixed offline page. Chromium's internal sandbox was off inside the outer Windows controls. Untrusted content and production observers still require separate review. Linux keeps Chromium's own sandbox.

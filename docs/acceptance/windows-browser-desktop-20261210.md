# Windows worker desktop and browser sandbox on 4070pc

On December 10, desktop reproductions explained both remaining Windows browser failures. The service worker could not initialize `USER32.dll` because its AppContainer SID had no access to the service's window station and desktop. Separately, Chromium stops during startup when its own sandbox is enabled inside an AppContainer. The candidate gives each worker a private desktop and runs Chromium without its internal sandbox, inside the existing WEIR AppContainer and Job. The Session 0 trial has not run yet.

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
- Each worker gets a desktop that SYSTEM, the service account and that AppContainer SID alone can open. The container may read and write objects and create windows on it. It cannot hook, record, play back, enumerate or switch desktops. The supervisor's own desktop gains no entry.
- Chromium runs with `--no-sandbox`. The browser, renderer, GPU and network processes inherit the WEIR AppContainer token, Job limits and account firewall block. They run without Chromium's per-process restricted tokens, so the renderer is not isolated from the browser process. The status record reports `chromium_internal_sandbox: false`.

## Remaining

The Session 0 service trial still needs an elevated operator run: the field read, independent readback of the live browser and renderer, and their exit on service stop. Linux keeps Chromium's own sandbox, which its witness requires.

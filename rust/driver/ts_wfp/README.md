# ts_wfp — ThoughtSlayer WFP callout driver

The kernel half of the "kernel communication integration" (WFP_KERNEL_PLAN.md).
Enforces inline outbound-connect verdicts and talks to the user-mode app over an
IOCTL device (`\\.\ThoughtSlayer`).

## Status
- **Contract** (`ts_wfp.h`) — DONE and layout-verified: `probe/ioctl_sizeof.c`
  compiles clean under `cl /W4`, matching `rust/src/core/ioctl.rs`.
- **Driver** (`ts_wfp.c`) — **UNCOMPILED SCAFFOLD** (Phase B first cut:
  blocklist-only inline enforcement, no connection-holding). Every WFP/WDM call
  is marked `VERIFY:` and must be checked on the WDK VM before trusting it.
- **User-mode side** — DONE (`core/kernel_link.rs`, `core/driver_service.rs`,
  `app.rs` wiring). The app already loads a signed `ts_wfp.sys` placed next to
  the exe and speaks this contract.

## This directory
| File | Purpose |
|---|---|
| `ts_wfp.h` | Shared IOCTL + `TS_*` struct contract (source of truth = ioctl.rs). |
| `ts_wfp.c` | The driver (scaffold). |
| `ts_wfp.inf` | Install/catalog metadata (needed only for attestation signing / `pnputil`). |
| `probe/ioctl_sizeof.c` | Layout probe — `cl /W4` it to confirm the C layout matches Rust. |
| `build_and_sign.ps1` | Dev build + test-sign + optional load (run on the VM). |

## Phase B build (on the WDK VM — NOT the air-gapped box)
1. Install **Visual Studio + WDK** (version-matched to the SDK, currently 10.0.26100).
2. Create `ts_wfp.vcxproj` from the VS **"Empty WDM Driver"** template; add `ts_wfp.c`.
   (Kept out of source control until generated — it's WDK-version-specific boilerplate.)
3. Work through every `VERIFY:` marker in `ts_wfp.c` against the km headers
   (`fwpsk.h`, `fwpmk.h`) and the Microsoft **WFPSampler** sample (esp. its
   `ClassifyFunctions` / `AddFilter`), in a **VM/snapshot** — a WFP bug can BSOD.
4. Generate fresh GUIDs (guidgen) for the sublayer + callouts; replace the placeholders.
5. `.\build_and_sign.ps1 -Install` (elevated). Needs test-signing ON + Secure Boot OFF.
6. Copy the signed `ts_wfp.sys` next to `thoughtslayer.exe` → the app auto-loads it
   (Observe/stealth mode by default) and starts logging kernel connect telemetry.

## Safety (must hold before enabling Enforce)
- Fail-**open** on every error path; Observe/Bypass never block.
- Blocklist-only first cut = no connection is ever *held* → no hang risk.
- Unload removes all filters (traffic flows freely again).
- Test on a VM first; never dev a kernel driver on your only machine.

## Roadmap past this cut
- **Phase C:** the pend/hold-and-prompt path (`FwpsPendClassify0` +
  `IOCTL_TS_GET_EVENT`/`SET_VERDICT` inverted call + fail-open watchdog) and the
  interactive UI modal. This is where connections can be held — highest risk.
- **Phase D:** ClientHello capture → JA3/JA4, matching `IocStore.ja3_hit()`.

# WFP Kernel Callout Driver — Design & Implementation Spec

**Status:** authored 2026-08-22 · **Phase A IMPLEMENTED & VERIFIED 2026-08-22**
(user-mode kernel-comms layer built, wired, 120 lib tests green, release-clean, C contract
probe compiled clean with `cl /W4`). Phases B–D need the WDK — see §9.
**Feature:** the "kernel communication integration" — a kernel-mode **WFP callout driver**
(`ts_wfp.sys`) that inspects/pends outbound connections in the kernel and talks to the
user-mode ThoughtSlayer app over an IOCTL channel for allow/block verdicts. Delivers *true
inline hold-before-connect* enforcement (ROADMAP #10's honest caveat, `ROADMAP.md:529`) and,
in a later phase, **ClientHello capture for JA3/JA4** (ROADMAP #6) — unifying both remaining
driver-dependent features onto one signed driver.

> This is the heaviest item ever proposed for the project. It **deliberately breaks the
> "single self-contained exe, admin-only, fully offline" identity**: a signed `.sys` must be
> distributed and installed as a kernel service, and (for production) signed online via
> Microsoft. Everything below is gated behind explicit opt-in and a Cargo feature; with the
> driver absent the app runs today's code path unmodified.

---

## 0. Prerequisite reality (verified 2026-08-22)

| Component | State on this machine | Needed for |
|---|---|---|
| Windows SDK 10.0.19041 + 10.0.26100 (`cl.exe`, `signtool`, `makecert`) | ✅ present | user-mode side, dev test-signing |
| Visual Studio (x64+x86) | ✅ present | driver MSBuild host |
| **WDK** — `km\fwpsk.h` `km\fwpmk.h` `wdf\*`, libs `fwpkclnt.lib` `ndis.lib` `wdfdriverentry.lib`, `build\WindowsDriver.common.targets`, `inf2cat`/`stampinf` | ❌ **absent** | compiling `ts_wfp.sys` at all |
| Test-signing (`bcdedit -set testsigning on`) | off (default) | loading an unsigned/self-signed driver |
| Secure Boot | unknown (needs elevation to query) | must be OFF, or the test cert UEFI-enrolled, for test-signing to take effect |

**Consequence:** the `.sys` can be *authored* here but not *compiled or signed* here until the
WDK is installed (a ~GB, SDK-version-pinned download — a real decision for an air-gapped box).
The phasing in §9 is built around this: **the entire user-mode kernel-communication layer is
buildable and testable now, offline, with no WDK**, against a user-mode mock of the driver.

---

## 1. Goals / non-goals

**Goals**
- G1. Inline **permit / block** verdict on every outbound TCP connect, decided in the kernel
  *before* the SYN leaves — replacing today's reactive detect-then-block (RST after the fact,
  `firewall.rs`).
- G2. A **hold-and-prompt** path: pend a connect, ask the user (or the policy engine), then
  release allow/block — the interactive firewall UX `ROADMAP.md:52` lists as a future item.
- G3. A robust **kernel↔user-mode channel** (the "communication integration") reusing the
  app's existing policy / IOC / classification brains — the kernel stays a thin enforcement
  arm, all intelligence lives in user-mode Rust.
- G4. (Phase D) capture the TLS **ClientHello** to compute **JA3/JA4** and match
  `IocStore.ja3_hit()` (`core/ioc.rs:127`) — the last open ROADMAP item, folded onto the
  same driver.

**Non-goals**
- No full packet firewall / IDS in kernel — enforcement decisions are made in user-mode; the
  kernel enforces a *synced* verdict cache + pends the unknowns.
- No production Microsoft attestation signing in this phase (online-only; documented, deferred).
- Not linked into the Rust binary — the driver is a **separate artifact** built by the WDK
  toolchain; `cargo` is untouched.

---

## 2. Architecture

```
        ┌──────────────────── user mode (thoughtslayer.exe, admin) ──────────────────┐
        │                                                                             │
        │  app.rs update()  ──►  process_kernel()  (mirrors process_etw, app.rs:4743) │
        │       │                    │                                                │
        │       │         ┌──────────┴─────────────┐                                  │
        │  core/driver_service.rs             core/kernel_link.rs                      │
        │  (SCM: install/start/stop           (CreateFileW \\.\ThoughtSlayer;         │
        │   the kernel service)                overlapped DeviceIoControl worker)      │
        │                                          │        ▲          │              │
        │        verdict / blocklist ──────────────┘        │   TS_CONNECT_EVENT      │
        │        (IOCTL_TS_SET_VERDICT,                      │   (IOCTL_TS_GET_EVENT,  │
        │         IOCTL_TS_SET_BLOCKLIST)                    │    inverted call)       │
        └───────────────────────────────────────────────────┼──────────┼─────────────┘
                                    device \Device\ThoughtSlayer (IRP_MJ_DEVICE_CONTROL)
        ┌───────────────────────────────────────────────────┼──────────┼─────────────┐
        │                 kernel mode (ts_wfp.sys, WDM)      │          │             │
        │                                                    ▼          │             │
        │  classifyFn @ FWPM_LAYER_ALE_AUTH_CONNECT_V4/_V6                             │
        │     1. known-bad in synced blocklist?  → FWP_ACTION_BLOCK  (fast, no round-trip)
        │     2. known-good / monitor-mode?      → FWP_ACTION_PERMIT                    │
        │     3. "ask" case  → FwpsPendClassify → queue TS_CONNECT_EVENT → complete a  │
        │                       parked IOCTL_TS_GET_EVENT IRP; on verdict IRP,         │
        │                       FwpsCompleteClassify(PERMIT|BLOCK) + release handle    │
        │     •  fail-open watchdog: no verdict within N ms → auto-PERMIT + log        │
        └─────────────────────────────────────────────────────────────────────────────┘
```

**Why this shape:** it mirrors the proven `EtwMonitor` pattern already in the tree
(`core/etw.rs`: dedicated worker thread, blocking syscall pump → `mpsc`, `is_available()`
graceful-degrade, process-global handle). The kernel is intentionally dumb; every real
decision reuses `ProcessPolicyEngine::check()` (`core/process_policy.rs:102`), the IOC store,
and the classifier — no security logic is duplicated into C.

---

## 3. Kernel driver — `ts_wfp.sys`

**Model:** **WDM** (`DriverEntry` + `IRP_MJ_*` dispatch + WFP callouts). Chosen over KMDF to
avoid the KMDF co-installer/runtime dependency, keeping the driver as self-contained as the
rest of the project. (KMDF is a viable alternative that trades that dependency for a much
simpler inverted-call queue via `WDFQUEUE`; noted, not chosen.)

### 3.1 WFP registration (DriverEntry / device-add)
- `FwpmEngineOpen0` → `FwpmTransactionBegin0`.
- Add a **sublayer** (`FwpmSubLayerAdd0`, our GUID, weight below Windows Firewall so we see
  connects it would allow).
- Register callouts with `FwpsCalloutRegister2` (classifyFn + notifyFn), then
  `FwpmCalloutAdd0` + `FwpmFilterAdd0` at:
  - `FWPM_LAYER_ALE_AUTH_CONNECT_V4`
  - `FWPM_LAYER_ALE_AUTH_CONNECT_V6`
- `FwpmTransactionCommit0`.
- Create the control device `\Device\ThoughtSlayer` + symlink `\??\ThoughtSlayer`
  (`IoCreateDevice` + `IoCreateSymbolicLink`), `IRP_MJ_DEVICE_CONTROL`/`CREATE`/`CLOSE`
  dispatch. Secure the device DACL to Administrators + SYSTEM only.

### 3.2 classifyFn (the decision point)
Inputs available: remote/local IP+port (`inFixedValues`), protocol, and **PID** via
`FWPS_METADATA_FIELD_PROCESS_ID` in `inMetaValues`.

Decision order (cheapest first, so the common case never round-trips):
1. **Synced blocklist hit** (remote IP in the kernel's copy, pushed via
   `IOCTL_TS_SET_BLOCKLIST`) → `classifyOut->actionType = FWP_ACTION_BLOCK`, done. No
   user-mode hop → no hang risk on the hot path.
2. **Mode == Monitor** or destination is in the synced allow set → `FWP_ACTION_PERMIT`.
   (Monitor mode never pends — it only *observes*; identical safety posture to today.)
3. **Mode == Enforce/Ask and destination unknown** → the pend path (§3.3).

### 3.3 Pend → ask → complete  ⚠ highest-risk area
The asynchronous-verdict handshake (the part that genuinely needs kernel expertise and
**must be verified against `fwpsk.h` + the Microsoft WFPSampler `ProxySample`/`InspectSample`,
not written from memory** — same discipline used for the ETW structs, see `SESSION_HANDOFF.md`):
- `FwpsAcquireClassifyHandle0` → `FwpsPendClassify0(handle, ...)`; return from classifyFn with
  the classify pended (application connect is held).
- Build a `TS_CONNECT_EVENT {req_id, pid, family, local[16], lport, remote[16], rport, proto}`,
  assign a monotonic `req_id`, enqueue it, and **complete one parked `IOCTL_TS_GET_EVENT` IRP**
  with it (inverted call — see §4). Store `{req_id → classify handle + context}` in a
  cancel-safe lookup.
- On `IOCTL_TS_SET_VERDICT {req_id, action}`: find the handle, set
  `classifyOut->actionType = action`, `FwpsCompleteClassify0` + `FwpsReleaseClassifyHandle0`.
- **Fail-open watchdog** (non-negotiable safety): a per-request kernel timer. If no verdict
  arrives within `N` ms (default e.g. 4000), auto-**PERMIT** and log `events_timed_out++`.
  Rationale: a hung or crashed user-mode app must **never** brick the machine's networking.
- **Driver unload / device close**: permit *all* outstanding pended classifies, remove all
  filters (`FwpmFilterDeleteById0`), unregister callouts. Closing the app = traffic flows
  freely again.

### 3.4 Safety invariants (design-level, enforced in the driver)
- **Default posture is fail-OPEN.** Every error path (alloc failure, lost user-mode, timeout,
  unload) permits. A security tool that fails closed is a self-inflicted outage.
- **Dry-run mode** (`IOCTL_TS_SET_MODE` flag): compute the verdict, log "WOULD BLOCK", but
  always emit PERMIT. This is the **default on first load**, mirroring the SOAR playbook engine's
  dry-run-first stance (`core/playbook.rs`).
- **Never pend loopback / LAN** — those are classified Friend upstream; the filter conditions
  restrict to non-local remote addresses so we don't hold local IPC.
- **Bounded queues**: the pending-event and pending-verdict tables are capped; overflow →
  fail-open + drop, never unbounded kernel allocation.

---

## 4. The IOCTL contract (kernel ↔ user-mode)

`METHOD_BUFFERED`, device type `FILE_DEVICE_UNKNOWN`, access `FILE_WRITE_ACCESS`. All structs
`#[repr(C)]` on the Rust side / `#pragma pack` matched in C, **fixed-width fields only**, and
**every `sizeof` cross-checked with a compiled C probe** before first use (per house rule).

| IOCTL | Dir | Payload | Semantics |
|---|---|---|---|
| `IOCTL_TS_GET_EVENT` | app←drv | out: `TS_CONNECT_EVENT` | **Inverted call.** App keeps several of these parked (overlapped); driver completes one when a connect needs a verdict. |
| `IOCTL_TS_SET_VERDICT` | app→drv | in: `TS_VERDICT` | Release a pended connect: allow or block. |
| `IOCTL_TS_SET_BLOCKLIST` | app→drv | in: `TS_IP[]` | Replace the kernel's synced known-bad set (fast inline block, no round-trip). |
| `IOCTL_TS_SET_ALLOWLIST` | app→drv | in: `TS_IP[]` | Synced known-good set (fast inline permit). |
| `IOCTL_TS_SET_MODE` | app→drv | in: `TS_MODE {mode:u32, dry_run:u32, timeout_ms:u32}` | monitor / enforce / bypass; dry-run toggle; watchdog timeout. |
| `IOCTL_TS_GET_STATS` | app←drv | out: `TS_STATS` | classified / blocked / pended / timed_out / dropped counters for the UI. |

```
TS_CONNECT_EVENT { req_id:u64, pid:u32, family:u8 (4|6), _pad:u8, lport:u16, rport:u16,
                   proto:u8, _pad2:u8, local:[u8;16], remote:[u8;16] }   // v4 in first 4 bytes
TS_VERDICT       { req_id:u64, action:u32 (0=permit,1=block), flags:u32 (bit0=remember) }
TS_IP            { family:u8, _pad:[u8;3], addr:[u8;16] }
```
`req_id` monotonic u64 (survives wraparound in practice); ports host-order on the wire here
(the driver already has them native from `inFixedValues`); IPv4 occupies the first 4 bytes of
the 16-byte `addr`/`remote` with `family=4`.

---

## 5. User-mode Rust integration

### 5.1 New modules
- **`core/kernel_link.rs`** — `struct KernelLink`, an intentional twin of `EtwMonitor`
  (`core/etw.rs:554`):
  - `new()` → `CreateFileW(\\.\ThoughtSlayer, FILE_FLAG_OVERLAPPED)`. Device-open failure
    (driver not loaded) ⇒ `available=false`, every method a no-op — **the app runs exactly
    like today**. Same graceful-degrade contract as `etw.is_available()` (`app.rs:966`).
  - Worker thread(s) running overlapped `DeviceIoControl(IOCTL_TS_GET_EVENT)` in a loop,
    parsing `TS_CONNECT_EVENT` → `(ConnectionKey, pid, req_id)` → `mpsc::Sender`.
    `ConnectionKey` is exactly `models.rs:29` `{protocol, local_addr, local_port,
    remote_addr, remote_port}`.
  - `drain() -> Vec<KernelEvent>` (mirrors `etw.drain()`), `submit_verdict(req_id, allow, remember)`,
    `set_blocklist(&[IpAddr])`, `set_allowlist(&[IpAddr])`, `set_mode(mode, dry_run, timeout)`,
    `stats()`.
  - Raw FFI only (`kernel32` `CreateFileW`/`DeviceIoControl`/`GetOverlappedResult`), zero new
    crates — house style, same as every other `core/*` FFI module.
- **`core/driver_service.rs`** — SCM lifecycle via raw `advapi32` FFI:
  `OpenSCManagerW` → `CreateServiceW(SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, <path to
  ts_wfp.sys next to the exe>)` → `StartServiceW`; `ControlService(STOP)` + `DeleteService`
  on teardown. Preflight: `.sys` exists, is signed (or test-signing on), admin token present
  (the app already requires admin, `project-thoughtslayer-rust` memory). Every failure returns
  a clear string for the alert panel; never panics.

### 5.2 `app.rs` wiring (mirrors the ETW seam exactly)
- **Fields** (near `app.rs:386`, beside `etw`): `kernel: KernelLink`,
  `kernel_pending: HashMap<u64, PendingConnect>`, `kernel_prompt: Option<KernelPrompt>`.
- **Construction** (after the ETW block, `app.rs:964`): `let kernel = KernelLink::new();`
  push the same style of availability banner ("KERNEL enforcement active — inline connect
  control" / "…unavailable — poll+RST fallback"), `AlertTag::Info`/`Warn`.
- **`process_kernel()`** (new method, placed by `process_etw` at `app.rs:2079`), called in
  `update()` right after `self.process_etw()` at both `app.rs:4743` and `app.rs:4753`:
  1. `for ev in self.kernel.drain()`:
  2. resolve/enrich to the connection (reuse existing classification + `dns_cache` + geo),
  3. verdict = `ProcessPolicyEngine::check(proc, ip, port)` (`process_policy.rs:102`) → if
     `action=="block"` OR IOC/intel/Foe ⇒ **block**; else if unknown & Ask-mode ⇒ raise
     `kernel_prompt` (UI modal); else **allow**,
  4. `self.kernel.submit_verdict(req_id, allow, remember)`,
  5. `self.record_signal(SecuritySignal::new(now, pid, proc, Some(ip), SignalKind::KernelBlock,
     sev, detail))` so the correlation + playbook engines see it (`record_signal` feeds the bus
     without double-alerting; `emit_signal` alerts too — pick per §5.4).
- **Blocklist sync**: whenever the classifier flags a new Foe / a firewall block is added,
  push the updated IP set with `self.kernel.set_blocklist(...)` so the *next* connect to that
  peer is killed inline in-kernel with no round-trip.
- **Teardown**: on `on_exit` / tray-quit, `driver_service::stop()` (or leave loaded per a
  setting) — must run on the existing clean-quit path so we never leave filters installed after
  the UI is gone.

### 5.3 New signal kind
Add `SignalKind::KernelBlock` to `core/signal.rs:22` (+ `tag()` "KERNEL", + `attack_technique()`
→ `T1071`/`T1562.004` — inline block of a C2 attempt). It slots into the existing
correlation/incident UI and playbook matching for free.

### 5.4 UI
- A **hold-and-prompt modal** (egui `Window`, always-on-top): shows proc name/PID, remote
  IP+geo+classification, and Allow-once / Allow-always / Block, with a **countdown ring** tied
  to the kernel watchdog (`timeout_ms`) so the user sees the connection will auto-allow if they
  don't answer — matching the kernel's fail-open. "Allow-always" writes an allowlist entry to
  `data/process_policies.json` via the existing policy persistence.
- A **KERNEL status chip** in the toolbar (active / dry-run / unavailable), same treatment as
  the existing SOAR/DECOY toggles, gating enforce vs dry-run vs bypass through `set_mode`.

---

## 6. Signing & loading runbook

### 6.1 Development (offline-friendly, this machine)
```powershell
# 1. one-time self-signed code-signing cert
$c = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=ThoughtSlayer Test" `
     -CertStoreLocation Cert:\LocalMachine\My -KeyUsage DigitalSignature -KeySpec Signature
# 2. trust it (root + trusted publisher)
Export-Certificate -Cert $c -FilePath ts_test.cer
Import-Certificate -FilePath ts_test.cer -CertStoreLocation Cert:\LocalMachine\Root
Import-Certificate -FilePath ts_test.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
# 3. sign the driver (after WDK build)
signtool sign /v /fd sha256 /a /s My /n "ThoughtSlayer Test" ts_wfp.sys
# 4. enable test-signing (REBOOT required; Secure Boot must be OFF or cert UEFI-enrolled)
bcdedit /set testsigning on
# 5. install + start as a kernel service (or let driver_service.rs do it)
sc create ThoughtSlayerWfp type= kernel binPath= <full path>\ts_wfp.sys start= demand
sc start ThoughtSlayerWfp
```
**Secure Boot caveat:** with Secure Boot ON, `testsigning` is ignored — the driver won't load.
Either disable Secure Boot on the dev box or enroll the test cert in the UEFI db. Verify with
`Confirm-SecureBootUEFI` (elevated).

### 6.2 Production (out of scope this phase — documented for completeness)
EV code-signing cert → Microsoft **Partner Center** hardware dashboard → **attestation signing**
(no WHQL needed for a non-PnP software driver) → returns a signed `.cat`/`.sys` that loads on
Secure-Boot machines without test-signing. **Online-only; breaks the air-gap; requires an
organizational EV cert.** This is the true cost of shipping the driver to real users.

---

## 7. Build layout
```
rust/
  driver/
    ts_wfp/
      ts_wfp.c            # DriverEntry, WFP callouts, IRP dispatch, pend/complete
      ts_wfp.h            # shared IOCTL codes + TS_* struct layouts (source of truth)
      ts_wfp.inf          # install metadata (service = kernel, demand start)
      ts_wfp.vcxproj      # WDK MSBuild: ConfigurationType=Driver, DriverType=WDM, target x64
      build_and_sign.ps1  # msbuild + signtool wrapper (§6.1)
      probe/ioctl_sizeof.c# C probe: static_assert every TS_* sizeof/offsetof (house rule)
  src/core/
    kernel_link.rs        # ⇦ mirrors etw.rs
    driver_service.rs     # ⇦ SCM FFI
    ioctl.rs              # shared TS_* struct + code constants (Rust side of ts_wfp.h)
```
The `.sys` is a standalone artifact placed next to `thoughtslayer.exe`; `cargo` build is
unchanged. A build-time `static_assert`/unit test asserts the Rust `TS_*` `size_of` equals the
C probe's numbers, so the two ends of the contract can never silently drift (the exact failure
mode that made ETW hard).

---

## 8. Failure modes & risk register

| Risk | Severity | Mitigation |
|---|---|---|
| Driver bug → **BSOD** | Critical | Minimal kernel surface; all logic in user-mode; verify pend/complete against WFPSampler; test in a VM/snapshot first, never dev on the only machine. |
| Blocking bug → **bricked networking** | Critical | **Fail-open everywhere**; watchdog auto-permit; dry-run default; bypass mode; unload removes all filters. |
| User-mode crash while connects pended | High | Kernel watchdog permits after timeout; device-close handler permits all outstanding. |
| Test-signing + Secure Boot friction | High (dev) | §6.1 runbook; document Secure-Boot-off requirement; detect and message clearly. |
| No WDK / SDK-version pin drift | High (build) | §0; author now, compile later; pin the WDK to the installed SDK (10.0.26100). |
| Distribution now needs a driver install | High (product) | Feature-gated `--features kdriver`, disabled default; single-exe remains the default build. |
| Prod signing = online + EV cert | Medium | Documented; deferred; dev test-signing unblocks all development. |
| TLS 1.3 Encrypted ClientHello (Phase D) | Medium | JA3 degrades; prefer JA4; note the limitation, don't silently miss. |
| Kernel component = ongoing maintenance | Medium | Keep the driver tiny and stable; all iteration happens in user-mode Rust. |

---

## 9. Phased delivery

**Phase A — user-mode kernel-comms layer + mock (NO WDK; fully doable now, offline). ✅ DONE 2026-08-22.**
Delivered:
- `core/ioctl.rs` — the full wire contract (`TS_CONNECT_EVENT`/`TsVerdict`/`TsIp`/`TsMode`/
  `TsStats` + IOCTL codes + `KernelMode`), pure byte-codec, **9 unit tests** pinning every
  sizeof/offset/round-trip.
- `core/kernel_link.rs` — `KernelLink` (twin of `EtwMonitor`): `Transport` abstraction, the real
  `#[cfg(windows)]` `DeviceIoControl` shell (blocking inverted-call pump + `CancelIoEx` shutdown,
  `isize` handle to avoid the `CloseHandle` extern clash), the pure `decide_verdict` policy
  (known-bad-only, mode-aware), and a **`MockTransport`**-driven test suite (**6 tests**) that
  exercises the pump/decode/verdict/command paths with no driver, no admin, no WDK.
- `core/signal.rs` — `SignalKind::KernelBlock` (T1071, tag "KERNEL").
- `app.rs` — `kernel: KernelLink` + `kernel_mode: KernelMode` fields; construction after the ETW
  block with an availability banner + `set_mode(Observe, 4000)`; `process_kernel()` beside
  `process_etw`, called at both update() sites; enriches each event from the poller's record,
  runs `decide_verdict`, submits the verdict, records/emits a `KernelBlock` signal.
- `driver/ts_wfp/ts_wfp.h` — the C mirror of the contract; `driver/ts_wfp/probe/ioctl_sizeof.c`
  static-asserts every layout number and **compiles clean under `cl /W4`** (verified 2026-08-22).

- `core/driver_service.rs` — SCM lifecycle (raw `advapi32` FFI): `ensure_loaded()` creates +
  starts the kernel service from a `ts_wfp.sys` **beside the exe** (that file's presence IS the
  opt-in; absent ⇒ silent no-op, air-gap default preserved), `unload()` stops + deletes. Pure
  helpers (path resolution, Win32-error interpretation incl. the signature-rejection case)
  **4 tests**. Wired into `app.rs`: opt-in load before `KernelLink::new()`, and unload in
  `perform_quit` **only if this session loaded it** (`kernel_loaded_by_us`) so a persistent /
  other-owner driver is left alone (§10.5).
- `core/ioctl.rs` + `core/driver_service.rs` — **config-file posture control**:
  `KernelMode::from_config_name`/`config_name` + `parse_kernel_config`/`load_kernel_config` read
  `data/kernel_mode.json` (writes a commented Observe-default template on first run; a typo can
  never arm Enforce — it falls back to stealth; watchdog clamped 500–60000 ms). Wired into
  `app.rs` (replaces the hardcoded mode; banner shows the active mode).
- `driver/ts_wfp/` — the kernel-side artifacts (authored, not compilable here without the WDK):
  `ts_wfp.c` (WDM WFP callout **scaffold**, Phase-B scope = blocklist-only inline enforce, no
  pend; every WFP call marked `VERIFY:`), `ts_wfp.inf`, `build_and_sign.ps1` (dev test-sign
  runbook), `README.md`, and **`VERIFY_CHECKLIST.md`** — an ordered, mechanical VM checklist
  mapping each marker to the exact header symbol + WFPSampler reference (and catching a real
  IRQL/locking bug: the scaffold's `FAST_MUTEX` must become a spinlock — classify runs at
  DISPATCH_LEVEL). Contract header `ts_wfp.h` + probe compile clean under `cl /W4`.

Result: whole app side implemented and merged; `KernelLink::new()` returns an **unavailable**
link at runtime (no driver loaded) so the app behaves exactly as before. **127 lib tests pass**
(was 105; +22), `cargo check --all-targets` warning-clean, `cargo build --release` clean.
**Only Phase-A remainder deferred:** the interactive hold-and-prompt UI modal (Phase C concern;
auto-verdict is v1). The in-app mode toggle is deferred too — config file covers control until a
driver exists to exercise a live toggle.

**Phase B — the driver, inline blocklist only (needs WDK).** Implement `ts_wfp.sys` through
step §3.2 *only* (synced blocklist/allowlist, no pend). Compile, test-sign, load. Wire
`set_blocklist`. Verify: a Foe IP is dropped in-kernel before the SYN. Safe — no connection is
ever held. Delivers G1.

**Phase C — pend / hold-and-prompt (needs WDK).** Add §3.3 + the watchdog + the UI modal.
Delivers G2. Highest-risk phase — VM-tested first.

**Phase D — ClientHello capture → JA3/JA4 (needs WDK).** Add a stream/transport-layer callout
to grab the first outbound TLS record, extract the ClientHello fields, compute JA3 (MD5 —
extend `utils/hash.rs`'s BCrypt usage with the MD5 alg) and JA4, match `IocStore.ja3_hit()`
(`core/ioc.rs:127`). Delivers G4 and closes the ROADMAP.

---

## 10. Decisions (RESOLVED 2026-08-22 — user delegated "choices of the highest intelligence")
1. **Dev environment:** build/sign the `.sys` on a **separate WDK VM and copy the signed driver
   back** — the primary box stays air-gapped and never gets the WDK or network. (User: "air-gapped
   for sure if we can.") Phase A needed neither.
2. **WDM** (not KMDF) — no co-installer/runtime dependency; keeps the driver self-contained.
3. **Auto-verdict** from classification/policy/IOC is v1 (works headless, implemented in
   `decide_verdict`); the interactive prompt is a later opt-in (Phase C).
4. **Default posture = Observe / stealth**, elevated from a mere safety default per the user's
   insight that *capturing a signal can expose you*: Observe records the verdict it WOULD apply but
   never blocks on the wire, so the monitor stays invisible. Enforce is a conscious opt-in that
   trades stealth for protection. `decide_verdict` also blocks **known-bad only** — never unknowns
   — because blocking an unknown is itself an exposing act.
5. **On exit: stop + unload** — no lingering kernel filters, no boot-persistence surprise.

---

## 11. House-style checklist (carried from ETW work)
- Raw FFI, **zero new crates**, `#[cfg(windows)]`-gated, `#[cfg(not(windows))]` stubs.
- Every FFI struct `sizeof`/`offsetof` **verified with a compiled C probe**, asserted in a unit
  test — never hand arithmetic (`core/etw.rs` tests are the template).
- Pend/complete + WFP layer semantics **verified against `fwpsk.h` + Microsoft WFPSampler**,
  not recalled from memory.
- `is_available()` graceful-degrade so the driver is always optional.
- Enforcement is **dry-run-first, fail-open, kill-switchable, audit-logged** — same contract as
  `core/playbook.rs` / `core/process_policy.rs`.

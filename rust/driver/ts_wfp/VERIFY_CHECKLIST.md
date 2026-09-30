# ts_wfp.c — Phase B VERIFY checklist (WDK VM)

Work these **in order** on the WDK VM, each in a **VM snapshot** (a WFP/IRQL bug BSODs).
Every item maps a `VERIFY:` marker (or known gap) in `ts_wfp.c` to the exact header symbol
to confirm and the Microsoft **WFPSampler** reference to copy the pattern from.

WFPSampler lives in the `Windows-driver-samples` repo under
`network/trans/WFPSampler/` (mirror it to the VM). The classify/filter helpers are in
`WFPSampler/sys/` (`ClassifyFunctions_*.c`, `HelperFunctions_FwpmXxx.c`).

---

## 0. Build setup
- [ ] Install VS + WDK matched to the SDK (**10.0.26100**). Confirm `km\fwpsk.h`, `km\fwpmk.h`,
      `fwpkclnt.lib`, `ndis.lib` exist (the check that failed on the air-gapped box).
- [ ] Create `ts_wfp.vcxproj` from the VS **"Empty WDM Driver"** template; add `ts_wfp.c`.
      Set target x64, `Driver` config. **Decide WDM vs KMDF** → we chose **WDM**, so drop the
      `#include <wdf.h>` line unless the project actually links KMDF.
- [ ] Link libs: `fwpkclnt.lib`, `ndis.lib`, `uuid.lib`.
- [ ] Compile `probe/ioctl_sizeof.c` once more with the WDK's `cl` to reconfirm the contract
      layout (already clean under the SDK's `cl /W4`).

## 1. ⚠ CORRECTNESS BUG — list locking at IRQL (fix before ANY load)
The scaffold guards `blockV4`/`allowV4` with a **`FAST_MUTEX`** (`ExAcquireFastMutex` in
`TsIsBlockedV4`). **A classify callout can run at `DISPATCH_LEVEL`, where a fast mutex is
illegal** (it requires ≤ `APC_LEVEL`) → bugcheck.
- [ ] Replace the `FAST_MUTEX` with a **`KSPIN_LOCK`** (`KeAcquireInStackQueuedSpinLock` /
      `KeAcquireSpinLock`) or an **`EX_SPIN_LOCK`** (`ExAcquireSpinLockShared` for the read path
      in classify, exclusive for the IOCTL update path — reads dominate, so a shared/exclusive
      spinlock is ideal).
- [ ] Keep the list small and the critical section O(n) tiny; or swap to a read-mostly pointer
      the IOCTL replaces atomically so classify never locks. (WFPSampler shows spinlock usage in
      its notify/flow-context paths.)

## 2. Classify callout signature + registration
- [ ] Confirm `FwpsCalloutRegister3` is available on the target OS and its classify typedef is
      **`FWPS_CALLOUT_CLASSIFY_FN3`**; match `TsClassifyV4`'s params exactly (order/const/types).
      If pinning to older Windows, use `FwpsCalloutRegister1`/`2` + the matching `_FN1/_FN2`.
      → WFPSampler `sys/ClassifyFunctions_*.c` + `RegisterCalloutForLayer`.
- [ ] Confirm `FWPS_CALLOUT3` field names (`calloutKey`, `classifyFn`, `notifyFn`, `flowDeleteFn`).

## 3. Fixed-value field indices + byte order
- [ ] Confirm the enum name `FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS` and that the value
      is a **`UINT32` in host order** for v4 (WFP convention). For v6 it's a 16-byte `FWP_BYTE_ARRAY16`.
      → WFPSampler `ClassifyFunctions_ALE.c`.
- [ ] **Byte-order consistency (real bug risk):** `IOCTL_TS_SET_BLOCKLIST` stores `TS_IP.addr`
      bytes as they arrive (network order from user mode), but classify reads a host-order `UINT32`.
      Convert on ONE side — e.g. `RtlUlongByteSwap` the IOCTL-stored value — so the compare matches.
      Add a probe log the first few connects to confirm the remote address prints correctly.
- [ ] PID (Phase C): `FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_ID)`
      then `inMetaValues->processId`.

## 4. The block "veto" idiom
- [ ] Confirm that setting `classifyOut->actionType = FWP_ACTION_BLOCK`, clearing
      `FWPS_RIGHT_ACTION_WRITE`, and OR-ing `FWPS_CLASSIFY_OUT_FLAG_ABSORB` is the correct way to
      make the block final for your **sublayer weight**. → WFPSampler `PerformBasicAction`.
- [ ] Confirm the `FWPS_RIGHT_ACTION_WRITE` gate at the top of classify (don't write when the
      platform says you can't).

## 5. WFP object graph (sublayer / callout / filter)
- [ ] Fill `TsRegisterCallouts`: wrap in `FwpmTransactionBegin0` … `FwpmTransactionCommit0`.
      Add: `FwpmSubLayerAdd0` (fresh `TS_SUBLAYER_GUID`, chosen weight), `FwpmCalloutAdd0`
      (mgmt object), `FwpmFilterAdd0` at **`FWPM_LAYER_ALE_AUTH_CONNECT_V4`** and **`_V6`**.
      → WFPSampler `HelperFunctions_FwpmXxx.c` + `AddFilter`.
- [ ] Generate **fresh GUIDs** (guidgen/`uuidgen`) for the sublayer + both callouts; replace the
      obvious placeholders in `ts_wfp.c` (`11111111-…`, `AAAAAAAA-…`). Two drivers must never share.
- [ ] Confirm `FWPM_SESSION_FLAG_DYNAMIC` auto-removes the mgmt objects on engine-handle close
      (simplifies unload), and still explicitly `FwpsCalloutUnregisterById0` the kernel callouts.

## 6. Add the V6 path
- [ ] The scaffold implements only V4 lists + classify. Add `TsClassifyV6`, `blockV6[][16]`/
      `allowV6[][16]`, the V6 layer filter, and the `TS_IP.family == TS_AF_INET6` branch in the
      IOCTL. Same patterns as V4.

## 7. Device security
- [ ] Replace `IoCreateDevice` with **`WdmlibIoCreateDeviceSecure`** (or `IoCreateDeviceSecure`)
      using SDDL `SDDL_DEVOBJ_SYS_ALL_ADM_ALL` so only SYSTEM+Administrators can open
      `\\.\ThoughtSlayer` (the user-mode side already runs elevated). Keep `FILE_DEVICE_SECURE_OPEN`.

## 8. Load + smoke test (Observe first — never Enforce on first load)
- [ ] `build_and_sign.ps1` (elevated). Test-signing ON, Secure Boot OFF (or cert UEFI-enrolled).
- [ ] `sc start ThoughtSlayerWfp`; confirm `\\.\ThoughtSlayer` opens (app's `KernelLink` banner
      flips to "active").
- [ ] Push a blocklist via the app; confirm `IOCTL_TS_GET_STATS` `classified` climbs while
      **`blocked` stays 0 in Observe** (stealth — nothing dropped).
- [ ] Only then flip `data/kernel_mode.json` to `enforce` and verify a known-bad IP is dropped
      inline (its connect fails) and `blocked` increments. Watch for ANY hang → that's a
      fail-open violation; there should be none since Phase B never pends.
- [ ] `sc stop` (or quit the app) → confirm all filters gone and traffic flows freely.

## 9. Only after Phase B is rock-solid
Phase C (pend/hold-and-prompt) and Phase D (JA3 ClientHello). Do NOT start the pend path until
the blocklist-only driver has run for a while with zero instability — pend is the only way a
connection can hang, and it's where the subtle WFP lifetime bugs live.

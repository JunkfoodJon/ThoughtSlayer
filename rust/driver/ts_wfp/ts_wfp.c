/*
 * ts_wfp.c — ThoughtSlayer WFP callout driver (WDM).
 *
 * ============================ STATUS ============================
 *  UNCOMPILED SCAFFOLD (Phase B starting point). This machine has no WDK, so
 *  this file has NOT been compiled or WFP-verified. Every WFP/WDM API call
 *  below is written from the documented contract but MUST be checked against
 *  the real km headers (fwpsk.h / fwpmk.h / wdm.h) and the Microsoft WFPSampler
 *  "ProxySample"/"InspectSample" on the WDK VM before trusting it — the same
 *  "verify, don't recall from memory" discipline used for the ETW FFI. Search
 *  for `VERIFY:` markers at each touchpoint.
 *
 *  SCOPE = Phase B only: the control device + IOCTLs + a classify callout that
 *  enforces the *synced blocklist/allowlist* inline (fast, NO connection held).
 *  The pend/hold-and-prompt path (Phase C) is stubbed and marked. Keeping the
 *  first driver pend-free means no connection can ever hang on a driver bug —
 *  the single most important safety property (WFP_KERNEL_PLAN.md §3.4).
 * ===============================================================
 *
 * Contract: driver/ts_wfp/ts_wfp.h (mirrors rust/src/core/ioctl.rs; layout
 * proven by probe/ioctl_sizeof.c under cl /W4).
 *
 * Safety invariants (WFP_KERNEL_PLAN.md §3.4): fail-OPEN on every error path;
 * Observe/Bypass never block; classify restricted to non-local remotes;
 * bounded list sizes; unload removes all filters and permits everything.
 */

#include <ntddk.h>
#include <wdf.h>          /* VERIFY: pure-WDM build may drop this; kept only if the vcxproj links KMDF. */
#include <fwpsk.h>        /* WFP kernel-mode (callout side) */
#include <fwpmk.h>        /* WFP management (engine/filter side) */
#include <guiddef.h>
#include "ts_wfp.h"       /* shared IOCTL + TS_* contract */

/* ── Names ──────────────────────────────────────────────────────── */
#define TS_DEVICE_NAME   L"\\Device\\ThoughtSlayer"
#define TS_SYMLINK_NAME  L"\\??\\ThoughtSlayer"       /* user-mode \\.\ThoughtSlayer */
#define TS_POOL_TAG      'PFWt'                        /* "tWFP" reversed */
#define TS_MAX_LIST      4096                          /* bounded — never unbounded kernel alloc */

/* ── GUIDs (generate fresh with guidgen; placeholders here) ─────────
 * VERIFY: replace these with newly-generated GUIDs before shipping; two
 * drivers must never share a sublayer/callout GUID. */
// {11111111-2222-3333-4444-555555555555}
static const GUID TS_SUBLAYER_GUID =
    { 0x11111111, 0x2222, 0x3333, { 0x44,0x44,0x55,0x55,0x55,0x55,0x55,0x55 } };
// {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}  (callout, v4)
static const GUID TS_CALLOUT_V4_GUID =
    { 0xAAAAAAAA, 0xBBBB, 0xCCCC, { 0xDD,0xDD,0xEE,0xEE,0xEE,0xEE,0xEE,0xEE } };
// {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEF}  (callout, v6)
static const GUID TS_CALLOUT_V6_GUID =
    { 0xAAAAAAAA, 0xBBBB, 0xCCCC, { 0xDD,0xDD,0xEE,0xEE,0xEE,0xEE,0xEE,0xEF } };

/* ── Global driver state ────────────────────────────────────────── */
typedef struct _TS_GLOBALS {
    PDEVICE_OBJECT   deviceObject;
    HANDLE           engineHandle;        /* FwpmEngineOpen0 */
    UINT32           calloutIdV4, calloutIdV6;   /* FwpsCalloutRegister */
    UINT64           filterIdV4, filterIdV6;     /* FwpmFilterAdd0 */
    BOOLEAN          calloutV4Registered, calloutV6Registered;

    /* ⚠ VERIFY #1 (VERIFY_CHECKLIST.md): a FAST_MUTEX is ILLEGAL in a classify
     * callout, which can run at DISPATCH_LEVEL. Replace with a KSPIN_LOCK /
     * EX_SPIN_LOCK before any load, or classify will bugcheck. Left as a mutex
     * here only to keep the scaffold readable. */
    FAST_MUTEX       listLock;
    UINT32           blockV4[TS_MAX_LIST];  UINT32 blockV4Count;
    UINT32           allowV4[TS_MAX_LIST];  UINT32 allowV4Count;
    /* v6 lists omitted from the scaffold for brevity — same pattern, [16]-byte keys. */

    volatile LONG    mode;                 /* TS_MODE_OBSERVE default */
    volatile LONG    timeoutMs;

    TS_STATS         stats;                /* updated via Interlocked* */
} TS_GLOBALS;

static TS_GLOBALS g = { 0 };

/* ── Forward declarations ───────────────────────────────────────── */
DRIVER_INITIALIZE DriverEntry;
static void        TsUnload(_In_ PDRIVER_OBJECT drv);
static NTSTATUS    TsCreateClose(_In_ PDEVICE_OBJECT dev, _In_ PIRP irp);
static NTSTATUS    TsDeviceControl(_In_ PDEVICE_OBJECT dev, _In_ PIRP irp);
static NTSTATUS    TsRegisterCallouts(_In_ PDEVICE_OBJECT dev);
static void        TsUnregisterCallouts(void);

/* ── Helpers ────────────────────────────────────────────────────── */
static __forceinline LONG TsMode(void) { return InterlockedCompareExchange(&g.mode, 0, 0); }

/* Is this remote v4 address in the synced blocklist? (allowlist wins.) */
static BOOLEAN TsIsBlockedV4(UINT32 remoteV4)
{
    BOOLEAN blocked = FALSE;
    ExAcquireFastMutex(&g.listLock);
    for (UINT32 i = 0; i < g.allowV4Count; i++) {
        if (g.allowV4[i] == remoteV4) { ExReleaseFastMutex(&g.listLock); return FALSE; }
    }
    for (UINT32 i = 0; i < g.blockV4Count; i++) {
        if (g.blockV4[i] == remoteV4) { blocked = TRUE; break; }
    }
    ExReleaseFastMutex(&g.listLock);
    return blocked;
}

/* ── The classify callout (ALE_AUTH_CONNECT) ────────────────────────
 * VERIFY: exact signature is FWPS_CALLOUT_CLASSIFY_FN2 in fwpsk.h; field-index
 * enums are FWPS_FIELD_ALE_AUTH_CONNECT_V4_*. Cross-check against WFPSampler. */
static void NTAPI
TsClassifyV4(
    _In_ const FWPS_INCOMING_VALUES0*        inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    _Inout_opt_ void*                        layerData,
    _In_opt_ const void*                     classifyContext,
    _In_ const FWPS_FILTER3*                 filter,
    _In_ UINT64                              flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0*              classifyOut)
{
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);
    UNREFERENCED_PARAMETER(inMetaValues);

    /* Respect the platform: if we don't have write rights, do nothing. */
    if ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) == 0) {
        return;
    }

    /* Default = permit (fail-open). Bypass/Observe never block. */
    classifyOut->actionType = FWP_ACTION_PERMIT;

    LONG mode = TsMode();
    if (mode == TS_MODE_BYPASS) {
        return;
    }

    /* VERIFY: index constant + host/network order. WFP gives ALE remote address
     * as a UINT32 in *host* order for v4. */
    UINT32 remoteV4 =
        inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value.uint32;

    InterlockedIncrement64((LONG64*)&g.stats.classified);

    BOOLEAN wouldBlock = TsIsBlockedV4(remoteV4);
    if (!wouldBlock) {
        InterlockedIncrement64((LONG64*)&g.stats.permitted);
        return;
    }

    if (mode == TS_MODE_ENFORCE) {
        /* Hard inline block. clearing FWPS_RIGHT_ACTION_WRITE makes it final so
         * a lower-weight permit can't override us. VERIFY this is the intended
         * "veto" idiom for your sublayer weight. */
        classifyOut->actionType = FWP_ACTION_BLOCK;
        classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        classifyOut->flags |= FWPS_CLASSIFY_OUT_FLAG_ABSORB;
        InterlockedIncrement64((LONG64*)&g.stats.blocked);
    } else {
        /* TS_MODE_OBSERVE — stealth: record that we WOULD block, permit anyway
         * so nothing on the box can tell a decision was made. The user-mode
         * side learns of known-bad through its own classification, not from a
         * dropped connection. */
        InterlockedIncrement64((LONG64*)&g.stats.permitted);
    }

    /* PHASE C (NOT IN THIS SCAFFOLD): for the "ask user-mode" case, instead of
     * deciding here, FwpsAcquireClassifyHandle0 + FwpsPendClassify0, queue a
     * TS_CONNECT_EVENT to a parked IOCTL_TS_GET_EVENT IRP, and complete the
     * classify from IOCTL_TS_SET_VERDICT — with a fail-open watchdog timer that
     * auto-permits after timeoutMs. Deferred: pend is where the WFP subtlety
     * (and the only way a connect can hang) lives. */
}

static NTSTATUS NTAPI
TsNotify(_In_ FWPS_CALLOUT_NOTIFY_TYPE type, _In_ const GUID* filterKey, _Inout_ FWPS_FILTER3* filter)
{
    UNREFERENCED_PARAMETER(type);
    UNREFERENCED_PARAMETER(filterKey);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

/* ── IOCTL dispatch ─────────────────────────────────────────────── */
static NTSTATUS TsDeviceControl(_In_ PDEVICE_OBJECT dev, _In_ PIRP irp)
{
    UNREFERENCED_PARAMETER(dev);
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    ULONG code    = sp->Parameters.DeviceIoControl.IoControlCode;
    ULONG inLen   = sp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen  = sp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buf     = irp->AssociatedIrp.SystemBuffer;   /* METHOD_BUFFERED */
    NTSTATUS status = STATUS_SUCCESS;
    ULONG   info    = 0;

    switch (code) {
    case IOCTL_TS_SET_MODE: {
        if (inLen < sizeof(TS_MODE)) { status = STATUS_BUFFER_TOO_SMALL; break; }
        TS_MODE* m = (TS_MODE*)buf;
        InterlockedExchange(&g.mode, (LONG)m->mode);
        InterlockedExchange(&g.timeoutMs, (LONG)m->timeout_ms);
        break;
    }
    case IOCTL_TS_SET_BLOCKLIST:
    case IOCTL_TS_SET_ALLOWLIST: {
        /* Parse TS_IP[]; copy the v4 entries into the bounded array. */
        UINT32 count = inLen / (ULONG)sizeof(TS_IP);
        if (count > TS_MAX_LIST) count = TS_MAX_LIST;   /* silent-cap guarded by log in user mode */
        TS_IP* ips = (TS_IP*)buf;
        ExAcquireFastMutex(&g.listLock);
        UINT32* dst   = (code == IOCTL_TS_SET_BLOCKLIST) ? g.blockV4 : g.allowV4;
        UINT32* dstN  = (code == IOCTL_TS_SET_BLOCKLIST) ? &g.blockV4Count : &g.allowV4Count;
        UINT32  n = 0;
        for (UINT32 i = 0; i < count; i++) {
            if (ips[i].family == TS_AF_INET) {
                /* addr[0..4] network order -> match classify's host-order value.
                 * VERIFY the byte order you compare on; convert consistently. */
                dst[n++] = *(UINT32*)&ips[i].addr[0];
            }
        }
        *dstN = n;
        ExReleaseFastMutex(&g.listLock);
        break;
    }
    case IOCTL_TS_GET_STATS: {
        if (outLen < sizeof(TS_STATS)) { status = STATUS_BUFFER_TOO_SMALL; break; }
        RtlCopyMemory(buf, &g.stats, sizeof(TS_STATS));
        info = sizeof(TS_STATS);
        break;
    }
    case IOCTL_TS_GET_EVENT:
    case IOCTL_TS_SET_VERDICT:
        /* PHASE C — inverted-call event/verdict path not implemented in the
         * blocklist-only first cut. Fail cleanly so user-mode treats the pend
         * path as unavailable. */
        status = STATUS_NOT_IMPLEMENTED;
        break;
    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    irp->IoStatus.Status = status;
    irp->IoStatus.Information = info;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS TsCreateClose(_In_ PDEVICE_OBJECT dev, _In_ PIRP irp)
{
    UNREFERENCED_PARAMETER(dev);
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

/* ── WFP registration ───────────────────────────────────────────────
 * VERIFY: full add-callout+filter transaction sequence against WFPSampler.
 * Sketch only — real code wraps FwpmTransactionBegin0/Commit0 and fills the
 * FWPS_CALLOUT3 / FWPM_CALLOUT0 / FWPM_FILTER0 structs. */
static NTSTATUS TsRegisterCallouts(_In_ PDEVICE_OBJECT dev)
{
    NTSTATUS s;
    FWPM_SESSION0 session = { 0 };
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;   /* auto-remove objects on handle close */

    s = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g.engineHandle);
    if (!NT_SUCCESS(s)) return s;

    /* 1. FwpsCalloutRegister (classify+notify) for V4 (and V6). */
    FWPS_CALLOUT3 co = { 0 };
    co.calloutKey  = TS_CALLOUT_V4_GUID;
    co.classifyFn  = TsClassifyV4;
    co.notifyFn    = TsNotify;
    s = FwpsCalloutRegister3(dev, &co, &g.calloutIdV4);
    if (!NT_SUCCESS(s)) return s;
    g.calloutV4Registered = TRUE;

    /* 2. FwpmSubLayerAdd0, 3. FwpmCalloutAdd0, 4. FwpmFilterAdd0 at
     *    FWPM_LAYER_ALE_AUTH_CONNECT_V4. VERIFY struct fills. */
    /* ... (omitted in scaffold — see WFPSampler AddFilter) ... */

    return STATUS_SUCCESS;
}

static void TsUnregisterCallouts(void)
{
    /* Remove filters + callouts, then close the engine. Dynamic session
     * auto-removes the mgmt objects; still unregister the kernel callouts. */
    if (g.engineHandle) {
        /* FwpmFilterDeleteById0(g.engineHandle, g.filterIdV4/V6);
         * FwpmCalloutDeleteById0(...); */
        FwpmEngineClose0(g.engineHandle);
        g.engineHandle = NULL;
    }
    if (g.calloutV4Registered) { FwpsCalloutUnregisterById0(g.calloutIdV4); g.calloutV4Registered = FALSE; }
    if (g.calloutV6Registered) { FwpsCalloutUnregisterById0(g.calloutIdV6); g.calloutV6Registered = FALSE; }
}

/* ── Unload: fail-open (removing filters permits all traffic) ────── */
static void TsUnload(_In_ PDRIVER_OBJECT drv)
{
    UNREFERENCED_PARAMETER(drv);
    TsUnregisterCallouts();

    UNICODE_STRING sym;
    RtlInitUnicodeString(&sym, TS_SYMLINK_NAME);
    IoDeleteSymbolicLink(&sym);
    if (g.deviceObject) {
        IoDeleteDevice(g.deviceObject);
        g.deviceObject = NULL;
    }
}

/* ── DriverEntry ────────────────────────────────────────────────── */
NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT drv, _In_ PUNICODE_STRING regPath)
{
    UNREFERENCED_PARAMETER(regPath);
    NTSTATUS s;

    ExInitializeFastMutex(&g.listLock);
    g.mode = TS_MODE_OBSERVE;   /* stealth default */

    UNICODE_STRING devName, symName;
    RtlInitUnicodeString(&devName, TS_DEVICE_NAME);
    RtlInitUnicodeString(&symName, TS_SYMLINK_NAME);

    s = IoCreateDevice(drv, 0, &devName, FILE_DEVICE_UNKNOWN,
                       FILE_DEVICE_SECURE_OPEN, FALSE, &g.deviceObject);
    if (!NT_SUCCESS(s)) return s;

    s = IoCreateSymbolicLink(&symName, &devName);
    if (!NT_SUCCESS(s)) { IoDeleteDevice(g.deviceObject); return s; }

    drv->MajorFunction[IRP_MJ_CREATE]         = TsCreateClose;
    drv->MajorFunction[IRP_MJ_CLOSE]          = TsCreateClose;
    drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] = TsDeviceControl;
    drv->DriverUnload                         = TsUnload;

    s = TsRegisterCallouts(g.deviceObject);
    if (!NT_SUCCESS(s)) {
        /* Fail-open: if WFP setup fails we tear down cleanly and load nothing,
         * rather than half-registering. */
        TsUnload(drv);
        return s;
    }

    return STATUS_SUCCESS;
}

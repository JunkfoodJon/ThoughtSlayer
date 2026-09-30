/*
 * ts_wfp.h — kernel <-> user-mode IOCTL contract for the ThoughtSlayer WFP
 * callout driver.
 *
 * THIS FILE IS THE C MIRROR OF `rust/src/core/ioctl.rs`. The two MUST stay
 * byte-for-byte identical: every struct here uses natural (default) alignment
 * and the field order/offsets pinned in ioctl.rs, and `probe/ioctl_sizeof.c`
 * static-asserts every sizeof/offsetof so the two ends can never silently
 * drift (the exact failure class that made the ETW FFI hard — see
 * AGENT_CONTEXT.md (ETW) / WFP_KERNEL_PLAN.md §4, §11).
 *
 * No WDK headers are required to *read* or *layout-verify* this file — it
 * depends only on <stdint.h>. winioctl.h (CTL_CODE etc.) is only needed when
 * the driver itself is compiled; the IOCTL codes are spelled out numerically
 * below so the probe is self-contained.
 */
#ifndef TS_WFP_H
#define TS_WFP_H

#include <stdint.h>

/* ── Device / IOCTL codes ────────────────────────────────────────────
 * CTL_CODE(DeviceType, Function, Method, Access) =
 *   (DeviceType << 16) | (Access << 14) | (Function << 2) | Method
 * DeviceType = FILE_DEVICE_UNKNOWN (0x22), Method = METHOD_BUFFERED (0),
 * Access = FILE_WRITE_ACCESS (2). Matches ioctl.rs::ctl_code exactly.
 */
#define TS_CTL(fn) (((0x22u) << 16) | ((2u) << 14) | (((uint32_t)(fn)) << 2) | 0u)

#define IOCTL_TS_GET_EVENT     TS_CTL(0x800) /* drv -> app: one TS_CONNECT_EVENT (inverted call) */
#define IOCTL_TS_SET_VERDICT   TS_CTL(0x801) /* app -> drv: TS_VERDICT */
#define IOCTL_TS_SET_BLOCKLIST TS_CTL(0x802) /* app -> drv: TS_IP[] (known-bad) */
#define IOCTL_TS_SET_ALLOWLIST TS_CTL(0x803) /* app -> drv: TS_IP[] (known-good) */
#define IOCTL_TS_SET_MODE      TS_CTL(0x804) /* app -> drv: TS_MODE */
#define IOCTL_TS_GET_STATS     TS_CTL(0x805) /* drv -> app: TS_STATS */

/* ── Verdict / mode wire values ──────────────────────────────────── */
#define TS_ACTION_PERMIT        0u
#define TS_ACTION_BLOCK         1u
#define TS_VERDICT_FLAG_REMEMBER 0x1u

/* Operating posture. Observe is the default: log the verdict the driver WOULD
 * apply but always permit on the wire — stealthy, because blocking a connect
 * is observable to whatever opened it. Enforce applies verdicts; Bypass is a
 * loaded-but-inert kill switch. */
#define TS_MODE_OBSERVE 0u
#define TS_MODE_ENFORCE 1u
#define TS_MODE_BYPASS  2u

/* Address family tags used in TS_CONNECT_EVENT.family / TS_IP.family. */
#define TS_AF_INET  4u
#define TS_AF_INET6 6u

/* ── Structs (natural alignment; offsets pinned in ioctl.rs) ──────── */

/* sizeof 56 (u64 first => 8-byte struct alignment => 4 bytes tail pad). */
typedef struct _TS_CONNECT_EVENT {
    uint64_t req_id;      /* @0  */
    uint32_t pid;         /* @8  */
    uint16_t lport;       /* @12 host order */
    uint16_t rport;       /* @14 host order */
    uint8_t  family;      /* @16 TS_AF_INET | TS_AF_INET6 */
    uint8_t  proto;       /* @17 6=TCP 17=UDP */
    uint16_t flags;       /* @18 reserved */
    uint8_t  local[16];   /* @20 v4 in first 4 bytes, network order */
    uint8_t  remote[16];  /* @36 */
} TS_CONNECT_EVENT;

/* sizeof 16. */
typedef struct _TS_VERDICT {
    uint64_t req_id;      /* @0  */
    uint32_t action;      /* @8  TS_ACTION_* */
    uint32_t flags;       /* @12 TS_VERDICT_FLAG_* */
} TS_VERDICT;

/* sizeof 20. */
typedef struct _TS_IP {
    uint8_t  family;      /* @0  TS_AF_INET | TS_AF_INET6 */
    uint8_t  _pad[3];     /* @1  */
    uint8_t  addr[16];    /* @4  v4 in first 4 bytes */
} TS_IP;

/* sizeof 8. */
typedef struct _TS_MODE {
    uint32_t mode;        /* @0 TS_MODE_* */
    uint32_t timeout_ms;  /* @4 fail-open watchdog */
} TS_MODE;

/* sizeof 48. */
typedef struct _TS_STATS {
    uint64_t classified;  /* @0  */
    uint64_t blocked;     /* @8  */
    uint64_t permitted;   /* @16 */
    uint64_t pended;      /* @24 */
    uint64_t timed_out;   /* @32 */
    uint64_t dropped;     /* @40 */
} TS_STATS;

#endif /* TS_WFP_H */

/*
 * ioctl_sizeof.c — layout probe for the ts_wfp IOCTL contract.
 *
 * Compiles with any C compiler (no WDK, no SDK winioctl.h — depends only on
 * <stddef.h> and ../ts_wfp.h). Every assertion below pins a sizeof/offsetof to
 * the SAME number asserted on the Rust side in `core::ioctl` tests, so the two
 * ends of the DeviceIoControl contract cannot drift. If this file fails to
 * compile, the C struct layout no longer matches ioctl.rs — fix before shipping
 * the driver.
 *
 * Verify with the SDK's cl.exe (no kernel toolchain needed):
 *     cl /nologo /W4 /c ioctl_sizeof.c
 * A clean compile == the layout is correct.
 *
 * Uses the classic negative-array trick instead of _Static_assert so it builds
 * on the oldest C compilers too.
 */
#include <stddef.h>
#include "../ts_wfp.h"

#define TS_ASSERT(name, cond) typedef char ts_static_assert_##name[(cond) ? 1 : -1]

/* ── sizes (mirror ioctl.rs SIZE / MIN_LEN constants) ─────────────── */
TS_ASSERT(connect_event_size, sizeof(TS_CONNECT_EVENT) == 56);
TS_ASSERT(verdict_size,       sizeof(TS_VERDICT)       == 16);
TS_ASSERT(ip_size,            sizeof(TS_IP)            == 20);
TS_ASSERT(mode_size,          sizeof(TS_MODE)          == 8);
TS_ASSERT(stats_size,         sizeof(TS_STATS)         == 48);

/* ── TS_CONNECT_EVENT field offsets ───────────────────────────────── */
TS_ASSERT(ev_req_id,  offsetof(TS_CONNECT_EVENT, req_id) == 0);
TS_ASSERT(ev_pid,     offsetof(TS_CONNECT_EVENT, pid)    == 8);
TS_ASSERT(ev_lport,   offsetof(TS_CONNECT_EVENT, lport)  == 12);
TS_ASSERT(ev_rport,   offsetof(TS_CONNECT_EVENT, rport)  == 14);
TS_ASSERT(ev_family,  offsetof(TS_CONNECT_EVENT, family) == 16);
TS_ASSERT(ev_proto,   offsetof(TS_CONNECT_EVENT, proto)  == 17);
TS_ASSERT(ev_flags,   offsetof(TS_CONNECT_EVENT, flags)  == 18);
TS_ASSERT(ev_local,   offsetof(TS_CONNECT_EVENT, local)  == 20);
TS_ASSERT(ev_remote,  offsetof(TS_CONNECT_EVENT, remote) == 36);

/* ── TS_VERDICT / TS_IP / TS_STATS offsets ────────────────────────── */
TS_ASSERT(v_action,   offsetof(TS_VERDICT, action) == 8);
TS_ASSERT(v_flags,    offsetof(TS_VERDICT, flags)  == 12);
TS_ASSERT(ip_addr,    offsetof(TS_IP, addr)        == 4);
TS_ASSERT(st_dropped, offsetof(TS_STATS, dropped)  == 40);

/* ── IOCTL codes (mirror ioctl.rs ctl_code) ───────────────────────── */
TS_ASSERT(ioctl_get_event, IOCTL_TS_GET_EVENT == (0x00220000u | (2u << 14) | (0x800u << 2)));
TS_ASSERT(ioctl_get_stats, IOCTL_TS_GET_STATS == (0x00220000u | (2u << 14) | (0x805u << 2)));

int main(void) { return 0; }

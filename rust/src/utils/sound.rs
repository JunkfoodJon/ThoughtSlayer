//! Sound alerts — CRT-era klaxon for hostile connection events.
//!
//! Uses the Windows `Beep` kernel32 API directly (no crate required).
//! Non-blocking: the beep runs in a background thread so the UI never stalls.

/// Play a rising three-tone alert — call on new FOE connection.
pub fn play_foe_alert() {
    #[cfg(windows)]
    std::thread::spawn(|| {
        #[link(name = "kernel32")]
        extern "system" {
            fn Beep(dw_freq: u32, dw_duration: u32) -> i32;
        }
        unsafe {
            Beep(520, 80);
            Beep(780, 80);
            Beep(1040, 140);
        }
    });
}

/// Short single blip — reserved for UNKNOWN connections in a future
/// high-vigilance mode. Kept as a ready-to-wire helper.
#[allow(dead_code)]
pub fn play_blip() {
    #[cfg(windows)]
    std::thread::spawn(|| {
        #[link(name = "kernel32")]
        extern "system" {
            fn Beep(dw_freq: u32, dw_duration: u32) -> i32;
        }
        unsafe {
            Beep(440, 60);
        }
    });
}

/// Rapid descending burst — call on honeypot detection.
pub fn play_honeypot_alarm() {
    #[cfg(windows)]
    std::thread::spawn(|| {
        #[link(name = "kernel32")]
        extern "system" {
            fn Beep(dw_freq: u32, dw_duration: u32) -> i32;
        }
        unsafe {
            Beep(350, 100);
            Beep(280, 100);
            Beep(210, 100);
        }
    });
}

/// Soft ascending two-tone chime — call when an IP is marked Friend.
pub fn play_friend_chime() {
    #[cfg(windows)]
    std::thread::spawn(|| {
        #[link(name = "kernel32")]
        extern "system" {
            fn Beep(dw_freq: u32, dw_duration: u32) -> i32;
        }
        unsafe {
            Beep(660, 60);
            Beep(880, 60);
        }
    });
}

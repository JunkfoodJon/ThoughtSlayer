//! One running copy of ThoughtSlayer per Windows session.
//!
//! Two copies fight: the second stops the first's event-tracing sessions
//! (they share fixed names), and both write the same data files. So the
//! binary claims a named mutex at start. A second launch finds it taken,
//! asks the running copy to come forward (a named event the app polls) and
//! exits — which also makes "start it again" the way to bring a copy that is
//! hidden in the tray back on screen.
//!
//! Only `main.rs` claims; the preview harness never does, so previews and
//! the real app can run side by side as before. "Restart as Administrator"
//! starts the new copy with `--restart`, and that copy waits for the old one
//! to finish quitting instead of giving way to it.
//!
//! Scope: the session (`Local\`). A copy in another user's session is not
//! seen. Raw kernel32, no new dependency.

use std::sync::atomic::{AtomicIsize, Ordering};

const MUTEX_NAME: &str = "Local\\ThoughtSlayer.Running";
const EVENT_NAME: &str = "Local\\ThoughtSlayer.ComeForward";

/// The claimed mutex (held for the life of the process) and the event the
/// app polls. 0 = not claimed (the preview harness, or a failed create).
static MUTEX: AtomicIsize = AtomicIsize::new(0);
static EVENT: AtomicIsize = AtomicIsize::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// This is the only copy (or it couldn't be told: starting is never
    /// refused on a doubt).
    First,
    /// Another copy holds the claim.
    AlreadyRunning,
}

/// Claim the single-instance mutex. `wait_secs` > 0 keeps trying that long
/// before giving way (a copy started by "Restart as Administrator" waits for
/// the old one to quit).
pub fn claim(wait_secs: f64) -> Start {
    let t0 = std::time::Instant::now();
    loop {
        match sys::try_claim(MUTEX_NAME) {
            sys::Claim::Got(h) => {
                MUTEX.store(h, Ordering::SeqCst);
                EVENT.store(sys::make_event(EVENT_NAME), Ordering::SeqCst);
                return Start::First;
            }
            sys::Claim::Unknown => return Start::First,
            sys::Claim::Taken => {
                if t0.elapsed().as_secs_f64() >= wait_secs { return Start::AlreadyRunning; }
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
        }
    }
}

/// Ask the copy that holds the claim to show its window. False when it
/// couldn't be reached (it then stays as it is).
pub fn ask_running_copy_to_show() -> bool {
    sys::signal(EVENT_NAME)
}

/// The app's side: did another launch ask this copy to come forward since
/// the last call? Cheap (one non-blocking wait); false when nothing was claimed.
pub fn show_requested() -> bool {
    let h = EVENT.load(Ordering::SeqCst);
    h != 0 && sys::signaled(h)
}

#[cfg(windows)]
mod sys {
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_ALREADY_EXISTS: u32 = 183;
    const EVENT_MODIFY_STATE: u32 = 0x0002;
    const WAIT_OBJECT_0: u32 = 0;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateMutexW(attrs: *const core::ffi::c_void, initial_owner: i32, name: *const u16) -> isize;
        // Declared as in core::netpath (one signature per symbol in the crate).
        fn CreateEventW(attrs: *const u8, manual_reset: i32, initial_state: i32, name: *const u16) -> isize;
        fn OpenEventW(access: u32, inherit: i32, name: *const u16) -> isize;
        fn SetEvent(handle: isize) -> i32;
        fn WaitForSingleObject(handle: isize, millis: u32) -> u32;
        fn CloseHandle(handle: isize) -> i32;
        fn GetLastError() -> u32;
    }

    fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }

    pub enum Claim {
        /// The mutex is ours; the handle is kept open.
        Got(isize),
        /// Another process has it (it exists, or exists and won't let us in).
        Taken,
        /// The mutex couldn't be made for another reason.
        Unknown,
    }

    pub fn try_claim(name: &str) -> Claim {
        let name = wide(name);
        // SAFETY: a null security descriptor and a NUL-terminated name.
        let (h, err) = unsafe {
            let h = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
            (h, GetLastError())
        };
        match (h, err) {
            (0, ERROR_ACCESS_DENIED) => Claim::Taken,
            (0, _) => Claim::Unknown,
            (h, ERROR_ALREADY_EXISTS) => {
                // A handle to the other copy's mutex: not ours to keep.
                unsafe { CloseHandle(h); }
                Claim::Taken
            }
            (h, _) => Claim::Got(h),
        }
    }

    /// An auto-reset event, unsignalled. 0 on failure.
    pub fn make_event(name: &str) -> isize {
        let name = wide(name);
        unsafe { CreateEventW(std::ptr::null(), 0, 0, name.as_ptr()) }
    }

    pub fn signal(name: &str) -> bool {
        let name = wide(name);
        unsafe {
            let h = OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr());
            if h == 0 { return false; }
            let ok = SetEvent(h) != 0;
            CloseHandle(h);
            ok
        }
    }

    /// Consume the signal if it is set (auto-reset), without waiting.
    pub fn signaled(handle: isize) -> bool {
        unsafe { WaitForSingleObject(handle, 0) == WAIT_OBJECT_0 }
    }

    #[cfg(test)]
    pub fn release(handle: isize) {
        if handle != 0 { unsafe { CloseHandle(handle); } }
    }
}

#[cfg(not(windows))]
mod sys {
    pub enum Claim { Got(isize), Taken, Unknown }
    pub fn try_claim(_name: &str) -> Claim { Claim::Unknown }
    pub fn make_event(_name: &str) -> isize { 0 }
    pub fn signal(_name: &str) -> bool { false }
    pub fn signaled(_handle: isize) -> bool { false }
    #[cfg(test)]
    pub fn release(_handle: isize) {}
}

#[cfg(all(test, windows))]
mod tests {
    use super::sys::{self, Claim};

    #[test]
    fn a_second_claim_finds_the_first_and_can_call_it_forward() {
        // Names of its own, so a running ThoughtSlayer doesn't affect the test.
        let mutex = format!("Local\\ThoughtSlayer.Test.Running.{}", std::process::id());
        let event = format!("Local\\ThoughtSlayer.Test.ComeForward.{}", std::process::id());
        let Claim::Got(first) = sys::try_claim(&mutex) else { panic!("the first claim must succeed") };
        assert!(matches!(sys::try_claim(&mutex), Claim::Taken), "the second finds it taken");
        // The first copy's event: unsignalled until a second launch asks.
        let ev = sys::make_event(&event);
        assert!(ev != 0);
        assert!(!sys::signaled(ev));
        assert!(sys::signal(&event));
        assert!(sys::signaled(ev), "the request arrives");
        assert!(!sys::signaled(ev), "and is consumed: one show per request");
        // Nobody listening under another name: the ask reports it.
        assert!(!sys::signal("Local\\ThoughtSlayer.Test.NoSuchEvent"));
        // The first copy gone: the claim is free again.
        sys::release(first);
        let Claim::Got(again) = sys::try_claim(&mutex) else { panic!("free after the first exits") };
        sys::release(again);
        sys::release(ev);
    }
}

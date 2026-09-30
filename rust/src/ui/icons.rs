//! Program icons for the MONITOR (INTELLIGENCE_BATCH2 G5).
//!
//! A program's own icon is the fastest way to recognise it in a long list —
//! faster than reading "msedgewebview2.exe". Each executable's icon is read
//! once (`SHDefExtractIconW` at the exact pixel size the screen needs, then
//! `GetIconInfo` + `GetDIBits` into RGBA) on a background thread, uploaded as
//! a texture on the UI thread and cached by path. Nothing is read while the
//! set of programs doesn't change; the cache is bounded.
//!
//! Executables without an icon (svchost.exe has none) simply get none — the
//! slot stays empty rather than showing a stock "application" picture.

use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{self, Receiver, Sender};

use eframe::egui;

/// Bound on cached icons (a machine talks through a few dozen programs).
const MAX_ICONS: usize = 384;
/// Bound on queued requests.
const MAX_PENDING: usize = 256;

/// RGBA pixels of one icon, `size`×`size`, straight (unpremultiplied) alpha.
pub struct IconImage {
    pub size: usize,
    pub rgba: Vec<u8>,
}

type Job = (String, u32);
type Done = (String, u32, Option<IconImage>);

pub struct ProgramIcons {
    tx:       Option<Sender<Job>>,
    rx:       Option<Receiver<Done>>,
    /// (lower-case path, pixel size) → texture, or None = the file has no icon.
    cache:    HashMap<(String, u32), Option<egui::TextureHandle>>,
    pending:  HashSet<(String, u32)>,
    /// Insertion order for eviction.
    order:    Vec<(String, u32)>,
    started:  bool,
}

impl Default for ProgramIcons {
    fn default() -> Self { Self::new() }
}

impl ProgramIcons {
    pub fn new() -> Self {
        Self { tx: None, rx: None, cache: HashMap::new(), pending: HashSet::new(), order: Vec::new(), started: false }
    }

    /// The worker starts on first use (it needs the egui context to ask for a
    /// repaint when an icon is ready).
    fn start(&mut self, ctx: &egui::Context) {
        self.started = true;
        let (job_tx, job_rx) = mpsc::channel::<Job>();
        let (done_tx, done_rx) = mpsc::channel::<Done>();
        let ctx = ctx.clone();
        let ok = std::thread::Builder::new()
            .name("program-icons".into())
            .spawn(move || {
                while let Ok((path, size)) = job_rx.recv() {
                    let img = extract(&path, size);
                    if done_tx.send((path, size, img)).is_err() { break; }
                    ctx.request_repaint();
                }
            })
            .is_ok();
        if ok {
            self.tx = Some(job_tx);
            self.rx = Some(done_rx);
        }
    }

    /// Upload finished icons (call once per frame before painting).
    pub fn drain(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.rx else { return };
        let mut done: Vec<Done> = Vec::new();
        while let Ok(d) = rx.try_recv() { done.push(d); }
        for (path, size, img) in done {
            let key = (path, size);
            self.pending.remove(&key);
            let tex = img.map(|im| {
                let ci = egui::ColorImage::from_rgba_unmultiplied([im.size, im.size], &im.rgba);
                ctx.load_texture(format!("icon:{}:{}", key.0, size), ci, egui::TextureOptions::LINEAR)
            });
            self.insert(key, tex);
        }
    }

    fn insert(&mut self, key: (String, u32), tex: Option<egui::TextureHandle>) {
        if self.cache.len() >= MAX_ICONS && !self.cache.contains_key(&key) {
            // Oldest first; dropping the handle frees the texture.
            let n = self.order.len().min(MAX_ICONS / 4).max(1);
            for k in self.order.drain(..n) { self.cache.remove(&k); }
        }
        if self.cache.insert(key.clone(), tex).is_none() { self.order.push(key); }
    }

    /// The icon for `path` at `px` physical pixels, if it is ready; asks the
    /// worker for it the first time. `None` while loading or when the file
    /// has no icon.
    pub fn get(&mut self, ctx: &egui::Context, path: &str, px: u32) -> Option<egui::TextureId> {
        if path.is_empty() || !path.contains('\\') { return None; }
        let key = (path.to_lowercase(), px.clamp(16, 64));
        if let Some(t) = self.cache.get(&key) { return t.as_ref().map(|t| t.id()); }
        if self.pending.contains(&key) || self.pending.len() >= MAX_PENDING { return None; }
        if !self.started { self.start(ctx); }
        match &self.tx {
            Some(tx) if tx.send(key.clone()).is_ok() => { self.pending.insert(key); }
            // No worker: remember "no icon" rather than asking every frame.
            _ => self.insert(key, None),
        }
        None
    }
}

/// Paint `tex` as a `side`-point square, vertically centred in `cell`, at `x`.
pub fn paint(p: &egui::Painter, tex: egui::TextureId, x: f32, cell: egui::Rect, side: f32) {
    let r = egui::Rect::from_min_size(egui::pos2(x, cell.center().y - side / 2.0), egui::vec2(side, side));
    p.image(tex, r, egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)), egui::Color32::WHITE);
}

// ── Extraction (worker thread) ─────────────────────────────────────

#[cfg(windows)]
pub fn extract(path: &str, size: u32) -> Option<IconImage> {
    ffi::extract(path, size)
}

#[cfg(not(windows))]
pub fn extract(_path: &str, _size: u32) -> Option<IconImage> { None }

#[cfg(windows)]
mod ffi {
    use super::IconImage;

    type Handle = isize;

    /// `ICONINFO` — 32 bytes on x64 (SDK probe: hbmMask @16, hbmColor @24).
    #[repr(C)]
    pub(super) struct IconInfo {
        pub f_icon:    i32,
        pub x_hotspot: u32,
        pub y_hotspot: u32,
        pub hbm_mask:  Handle,
        pub hbm_color: Handle,
    }

    /// `BITMAP` — 32 bytes on x64 (bmBitsPixel @18, bmBits @24).
    #[repr(C)]
    pub(super) struct Bitmap {
        pub bm_type:        i32,
        pub width:          i32,
        pub height:         i32,
        pub width_bytes:    i32,
        pub planes:         u16,
        pub bits_pixel:     u16,
        pub bits:           *mut u8,
    }

    /// `BITMAPINFOHEADER` (40 bytes) + one `RGBQUAD` = `BITMAPINFO` (44).
    #[repr(C)]
    pub(super) struct BitmapInfo {
        pub size:           u32,
        pub width:          i32,
        pub height:         i32,
        pub planes:         u16,
        pub bit_count:      u16,
        pub compression:    u32,
        pub size_image:     u32,
        pub x_ppm:          i32,
        pub y_ppm:          i32,
        pub clr_used:       u32,
        pub clr_important:  u32,
        pub colors:         [u32; 1],
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHDefExtractIconW(file: *const u16, index: i32, flags: u32, large: *mut Handle,
                             small: *mut Handle, size: u32) -> i32;
    }
    #[link(name = "user32")]
    extern "system" {
        fn GetIconInfo(icon: Handle, info: *mut IconInfo) -> i32;
        fn DestroyIcon(icon: Handle) -> i32;
        fn GetDC(hwnd: Handle) -> Handle;
        fn ReleaseDC(hwnd: Handle, dc: Handle) -> i32;
    }
    #[link(name = "gdi32")]
    extern "system" {
        fn GetObjectW(h: Handle, size: i32, out: *mut std::ffi::c_void) -> i32;
        fn GetDIBits(dc: Handle, bmp: Handle, start: u32, lines: u32, bits: *mut u8,
                     info: *mut BitmapInfo, usage: u32) -> i32;
        fn DeleteObject(h: Handle) -> i32;
    }

    /// Read `bmp` as top-down 32-bit BGRA, `w`×`h`.
    unsafe fn dib(dc: Handle, bmp: Handle, w: i32, h: i32) -> Option<Vec<u8>> {
        let mut bi = BitmapInfo {
            size: 40, width: w, height: -h, planes: 1, bit_count: 32, compression: 0,
            size_image: 0, x_ppm: 0, y_ppm: 0, clr_used: 0, clr_important: 0, colors: [0],
        };
        let mut px = vec![0u8; (w * h * 4) as usize];
        let lines = GetDIBits(dc, bmp, 0, h as u32, px.as_mut_ptr(), &mut bi, 0 /* DIB_RGB_COLORS */);
        (lines == h).then_some(px)
    }

    pub(super) fn extract(path: &str, size: u32) -> Option<IconImage> {
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let mut icon: Handle = 0;
            // S_OK = an icon; S_FALSE = the file has none; else failure.
            if SHDefExtractIconW(wide.as_ptr(), 0, 0, &mut icon, std::ptr::null_mut(), size) != 0 || icon == 0 {
                return None;
            }
            let mut ii = IconInfo { f_icon: 0, x_hotspot: 0, y_hotspot: 0, hbm_mask: 0, hbm_color: 0 };
            let got = GetIconInfo(icon, &mut ii);
            DestroyIcon(icon);
            if got == 0 { return None; }
            let out = (|| {
                if ii.hbm_color == 0 { return None; } // monochrome icon — not worth it
                let mut bm: Bitmap = std::mem::zeroed();
                if GetObjectW(ii.hbm_color, std::mem::size_of::<Bitmap>() as i32,
                              &mut bm as *mut Bitmap as *mut std::ffi::c_void) == 0 { return None; }
                let (w, h) = (bm.width, bm.height);
                if w <= 0 || w != h || w > 256 { return None; }
                let dc = GetDC(0);
                let color = dib(dc, ii.hbm_color, w, h);
                let mask = dib(dc, ii.hbm_mask, w, h);
                ReleaseDC(0, dc);
                let mut px = color?;
                // BGRA → RGBA. Icons without an alpha channel carry their
                // transparency in the AND mask (white = transparent).
                let has_alpha = px.chunks_exact(4).any(|c| c[3] != 0);
                for (i, c) in px.chunks_exact_mut(4).enumerate() {
                    c.swap(0, 2);
                    if !has_alpha {
                        let transparent = mask.as_ref().map_or(false, |m| m[i * 4] != 0);
                        c[3] = if transparent { 0 } else { 255 };
                    }
                }
                Some(IconImage { size: w as usize, rgba: px })
            })();
            if ii.hbm_color != 0 { DeleteObject(ii.hbm_color); }
            if ii.hbm_mask != 0 { DeleteObject(ii.hbm_mask); }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_layouts_match_sdk() {
        #[cfg(windows)]
        {
            assert_eq!(std::mem::size_of::<ffi::IconInfo>(), 32);
            assert_eq!(std::mem::size_of::<ffi::Bitmap>(), 32);
            assert_eq!(std::mem::size_of::<ffi::BitmapInfo>(), 44);
        }
    }

    #[test]
    fn reads_a_real_icon_and_refuses_what_has_none() {
        #[cfg(windows)]
        {
            let img = extract(r"C:\Windows\explorer.exe", 24).expect("explorer has an icon");
            assert_eq!(img.size, 24);
            assert_eq!(img.rgba.len(), 24 * 24 * 4);
            assert!(img.rgba.chunks_exact(4).any(|c| c[3] > 0), "some pixels are visible");
            assert!(img.rgba.chunks_exact(4).any(|c| c[3] == 0), "corners are transparent");
            // svchost.exe ships without an icon; a missing file has none either.
            assert!(extract(r"C:\Windows\System32\svchost.exe", 24).is_none());
            assert!(extract(r"C:\nope\missing.exe", 24).is_none());
        }
    }

    #[test]
    fn cache_is_bounded_and_ignores_non_paths() {
        let ctx = egui::Context::default();
        let mut icons = ProgramIcons::new();
        assert!(icons.get(&ctx, "", 16).is_none());
        assert!(icons.get(&ctx, "ntoskrnl.exe", 16).is_none(), "a bare name is not a file to read");
        assert!(!icons.started, "nothing requested for non-paths");
        for k in 0..(MAX_ICONS + 50) { icons.insert((format!("c:\\x\\{}.exe", k), 16), None); }
        assert!(icons.cache.len() <= MAX_ICONS);
    }
}

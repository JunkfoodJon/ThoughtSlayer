// Administrator (UAC) elevation is required at runtime for Windows Firewall rule
// writes (netsh), TCP connection kill (`SetTcpEntry`), and full process
// path/signature resolution of system-owned PIDs. The bin embeds a
// `requireAdministrator` execution level (see main()) so Windows presents the UAC
// prompt at launch and refuses to run unelevated — matching the original Python
// build's `uac_admin=True`.

fn main() {
    // Declare custom cfg names so Cargo doesn't emit "unexpected_cfg" warnings
    println!("cargo::rustc-check-cfg=cfg(embed_city_db)");
    println!("cargo::rustc-check-cfg=cfg(embed_asn_db)");

    #[cfg(windows)]
    {
        // Icon via winres (a linked resource — applies to every target, harmless).
        let ico_path = "assets/thoughtslayer.ico";
        if std::path::Path::new(ico_path).exists() {
            let mut res = winres::WindowsResource::new();
            res.set_icon(ico_path);
            // File → Properties → Details (the version fields come from Cargo.toml).
            res.set("ProductName", "ThoughtSlayer");
            res.set("FileDescription", "ThoughtSlayer network sentinel");
            res.set("CompanyName", "JunkfoodJon");
            res.set("LegalCopyright", "Copyright (c) 2026 JunkfoodJon. MIT License.");
            res.compile().expect("Failed to compile Windows resources");
        } else {
            println!("cargo:warning=No icon file at {ico_path} — exe will use default Windows icon");
        }

        // Require Administrator (UAC) — applied to BIN targets only via
        // `rustc-link-arg-bins`, so the library test harness (`cargo test`) still
        // launches unelevated. `/MANIFESTUAC:level=...` sets the execution level
        // authoritatively (no mt.exe merge conflict with the CRT's default
        // asInvoker manifest). See the ADMIN_MANIFEST doc comment for the rationale.
        println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bins=/MANIFESTUAC:level='requireAdministrator'");
    }

    // ── GeoLite2 embedding ─────────────────────────────────────────
    // Drop GeoLite2-City.mmdb and GeoLite2-ASN.mmdb into rust/data/
    // and they will be embedded into the binary automatically.
    let city_db = std::path::Path::new("data/GeoLite2-City.mmdb");
    let asn_db  = std::path::Path::new("data/GeoLite2-ASN.mmdb");

    if city_db.exists() {
        println!("cargo:rustc-cfg=embed_city_db");
        println!("cargo:rerun-if-changed=data/GeoLite2-City.mmdb");
        println!("cargo:warning=Embedding GeoLite2-City.mmdb into binary");
    }
    if asn_db.exists() {
        println!("cargo:rustc-cfg=embed_asn_db");
        println!("cargo:rerun-if-changed=data/GeoLite2-ASN.mmdb");
        println!("cargo:warning=Embedding GeoLite2-ASN.mmdb into binary");
    }

    println!("cargo:rerun-if-changed=build.rs");
}

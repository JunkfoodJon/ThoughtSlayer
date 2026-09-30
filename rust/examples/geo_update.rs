//! Update the GeoIP databases from the command line — the same code as ACTIONS
//! → TOOLS → UPDATE THE GEOIP DATABASE (`core::geo_update::run`): DB-IP's free
//! City + ASN Lite (CC BY 4.0) are downloaded, unpacked, checked (right kind,
//! a correct test lookup) and only then put in place. The built-in database is
//! never touched; the app uses whichever is newest on its next start.
//!
//!   cargo run --release --example geo_update -- <data dir>
//!
//! (The data dir is the one the app reads: `data\` next to the exe or up to six
//! folders above it.)

fn main() {
    let dir = std::env::args().nth(1).map(std::path::PathBuf::from).unwrap_or_else(|| "data".into());
    println!("Updating GeoIP in {} \u{2026}", dir.display());
    match thoughtslayer::core::geo_update::run(&dir, chrono::Utc::now()) {
        Ok(u) => {
            for i in [&u.city, &u.asn] {
                println!("  {} {} \u{2014} {} ({})", i.name(), i.date(),
                    i.path.as_ref().map_or("?".to_string(), |p| p.display().to_string()),
                    i.attribution().unwrap_or(""));
            }
            // What the app will now use (newest wins) and a sample lookup.
            let mut g = thoughtslayer::core::geo::GeoLocator::new(&dir);
            if let Some(i) = g.city_info() { println!("In use now: {} {}", i.name(), i.date()); }
            let s = g.lookup("193.0.14.129");
            println!("Check: 193.0.14.129 \u{2192} {} {} ({:.2}, {:.2}) {}", s.country_code, s.city, s.latitude, s.longitude, s.asn);
        }
        Err(e) => {
            eprintln!("GeoIP update failed \u{2014} nothing changed: {e}");
            std::process::exit(1);
        }
    }
}

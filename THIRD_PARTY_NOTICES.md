# Third-party notices

ThoughtSlayer's own code and art are covered by [LICENSE](LICENSE). This page lists
everything else it contains or can download, and whose it is.

## Included in this repository

### Natural Earth: map outlines

`data/ne_cache/*.geojson` and the basemap `rust/assets/world_map.png` (rendered from
Natural Earth vector data) come from **Natural Earth**, which is in the **public
domain**. Made with Natural Earth. Free vector and raster map data @ naturalearthdata.com.

### Fonts bundled by egui

The interface uses the default fonts that ship inside the `epaint` crate. They are
embedded in the program:

| Font | License | Text |
|---|---|---|
| Hack | MIT, with the Bitstream Vera license | [licenses/egui-fonts/Hack-Regular.txt](licenses/egui-fonts/Hack-Regular.txt) |
| Ubuntu Light | Ubuntu Font Licence 1.0 | [licenses/egui-fonts/UFL.txt](licenses/egui-fonts/UFL.txt) |
| Noto Emoji | SIL Open Font License 1.1 | [licenses/egui-fonts/OFL.txt](licenses/egui-fonts/OFL.txt) |
| emoji-icon-font | MIT | [licenses/egui-fonts/emoji-icon-font-mit-license.txt](licenses/egui-fonts/emoji-icon-font-mit-license.txt) |

### Interface fonts

ThoughtSlayer's own interface fonts are embedded in the program too:

| Font | License | Text |
|---|---|---|
| JetBrains Mono (Regular, Medium) | SIL Open Font License 1.1 | [rust/assets/OFL-JetBrainsMono.txt](rust/assets/OFL-JetBrainsMono.txt) |
| VT323 | SIL Open Font License 1.1 | [rust/assets/OFL-VT323.txt](rust/assets/OFL-VT323.txt) |

The installer and portable zip carry these texts in `licenses\fonts\`.

Anyone redistributing a built `thoughtslayer.exe` should include these license texts.

### Rust crates

The program is built from about 200 open-source crates, listed with exact versions in
`rust/Cargo.lock`. They are all under permissive licenses: MIT, Apache-2.0,
BSD-2/3-Clause, ISC, Zlib, Unicode-3.0, BSL-1.0, 0BSD, Unlicense or CC0. None is under
the GPL, LGPL, AGPL or MPL. The direct dependencies are:

- `eframe` / `egui` (MIT OR Apache-2.0)
- `serde` and `serde_json` (MIT OR Apache-2.0)
- `maxminddb` (ISC)
- `ipnet`, `log`, `env_logger`, `rand` and `chrono` (MIT OR Apache-2.0)
- `image` (MIT OR Apache-2.0)
- `tray-icon` (MIT OR Apache-2.0)
- `winres` (MIT), used only at build time

For the full license text of every crate, run a tool such as `cargo about` or
`cargo license` in `rust/`.

## Not included: downloaded on request

These are **not** in the repository or the program. The app downloads them only when
you ask (see [PRIVACY.md](PRIVACY.md)). Each stays under its publisher's terms, so
check those terms before you redistribute the files.

### GeoIP: DB-IP Lite

The GeoIP update fetches the free **DB-IP IP to City Lite** and **IP to ASN Lite**
databases from db-ip.com, which license them under
[Creative Commons Attribution 4.0](https://creativecommons.org/licenses/by/4.0/).
The map legend shows the required credit while they are in use:
*IP geolocation by DB-IP.com*.

### GeoIP: MaxMind GeoLite2 (optional, your own copy)

If you put your own GeoLite2 `.mmdb` files in `data\`, or in `rust\data\` so they are
embedded when you build, you are using them under MaxMind's GeoLite2 End User License
Agreement, which requires a free MaxMind account. The map legend then shows the notice:
*includes GeoLite2 data created by MaxMind, maxmind.com*. GeoLite2 files must not be
committed to this repository (`.gitignore` excludes `*.mmdb`).

### Threat lists

**UPDATE LISTS** downloads these public lists:

| File | Publisher | Source |
|---|---|---|
| `firehol_level1.netset`, `firehol_level2.netset`, `tor_exits.txt`, `emerging_threats.netset` | FireHOL blocklist-ipsets (each set credits its own upstream maintainer) | github.com/firehol/blocklist-ipsets |
| `abuse_feodo.txt` | abuse.ch Feodo Tracker | feodotracker.abuse.ch |
| `abuse_sslbl.txt` | abuse.ch SSL Blacklist | sslbl.abuse.ch |
| `ipsum.txt` | IPsum (stamparm) | github.com/stamparm/ipsum |
| `spamhaus_drop.txt`, `spamhaus_edrop.txt`, `spamhaus_asndrop.json` | The Spamhaus Project, DROP lists | spamhaus.org |

## Names

Windows, Microsoft, OneDrive and other product names mentioned in the program and its
documentation are trademarks of their owners. They are used only to describe what the
program detects or works with. ThoughtSlayer is not affiliated with or endorsed by any
of them.

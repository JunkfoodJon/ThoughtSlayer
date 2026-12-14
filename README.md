# ThoughtSlayer

**A network watchman for Windows that never phones home.**

ThoughtSlayer watches every connection your computer makes and tells you, in plain
language, what each one is and whether to worry. When something is wrong you can act on
it with one right-click, and nearly every action can be undone. Everything happens on your
own machine: no account, no cloud, no telemetry.

> Status: early public release (0.x). It works and is used daily by its author, but
> expect rough edges. See [Known limitations](#known-limitations).

---

## What it does

- **Watches every connection, live.** Each one shows its program, publisher, remote
  address, country, network owner and byte rate, grouped by program.
- **Gives every address a verdict.** FRIEND, FOE or UNKNOWN, checked against offline
  threat lists and your own lists. The reason is shown with it: which list, which
  signal, and how sure it is.
- **Shows it on a map and a graph.** A world map with live arcs, a 24-hour trail and a
  per-program focus. The graph shows which program talks to whom.
- **Detects suspicious behaviour, offline.** This includes:
  - beaconing and bursts, and a program suddenly contacting many countries;
  - DNS tunnelling, and random-looking domain names (DGA);
  - direct-to-IP traffic;
  - a known program's file being replaced by one from a different publisher, or an
    unsigned one;
  - decoy files and decoy hostnames that only something snooping would touch;
  - clipboard wallet-address swaps, and microphone or camera use;
  - a web page putting a "paste this into Run" command on your clipboard (the ClickFix
    trick);
  - block filters that silence security software or ThoughtSlayer itself;
  - scripts and tools looking up public blockchain nodes, a way malware hides where it
    gets its orders;
  - new programs set to start with Windows;
  - USB drives, remote-control tools, and data being staged before an upload.

  Related signals are grouped into one incident, so you get one clear alert instead of
  fifty.
- **Shows your open doors.** EXPOSURE lists every port your PC has open, how far it
  reaches (this PC, your network, the internet), and who has used it. You can close
  risky ones (file sharing, Remote Desktop and similar) with a firewall rule, or turn the
  feature off. Both can be undone.
- **Lets you act.** Right-click to end a connection, block an address, freeze a program
  (pause it and cut its network), or build a per-app allow-list (POLICY). The ACTIONS page lists
  what needs you and keeps a history with undo. Blocks are Windows Filtering Platform
  filters, so Windows Defender Firewall's window doesn't show them; ALERTS → FIREWALL lists
  them all. Blocks ThoughtSlayer makes on its own end when it closes.
- **Starts with Windows, if you want.** Off by default; switch it on in ACTIONS → TOOLS. It
  is offered only for an install under Program Files.
- **Explains itself.** The GUIDE page (F1) explains every term, signal and screen in
  plain words.

## Privacy promise

ThoughtSlayer sends **nothing** about you or your computer anywhere. There is no
telemetry, no analytics, no crash reporting and no update check. GeoIP, threat-list
matching, file-hash checks and every detection run locally.

What it does on the network, in full:

| What | When | Where to |
|---|---|---|
| Hostname lookups (reverse DNS) | On by default, once per public address your PC is already talking to. Turn it off in ACTIONS → TOOLS | Your normal DNS server, the same one every program on the PC uses |
| Threat-list update | Only when you press **UPDATE LISTS**, or if you turn on the weekly refresh in `data/auto_update.json` (off by default) | The public list publishers named in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) |
| GeoIP database | Only when you start it in ACTIONS → TOOLS (about 65 MB) | download.db-ip.com |

The downloads are plain file downloads, and nothing is uploaded. Signature checks run
from the local cache only; they never fetch revocation lists. Details:
[PRIVACY.md](PRIVACY.md).

## Download

Get the latest version from the [Releases page](https://github.com/JunkfoodJon/ThoughtSlayer/releases):

- **`ThoughtSlayer-<version>-setup.exe`**: the installer (recommended). It installs to
  Program Files, adds a Start Menu shortcut, and adds an uninstaller in Settings → Apps.
- **`ThoughtSlayer-<version>-portable.zip`**: no install; unzip and run `thoughtslayer.exe`.
  Put the folder somewhere only Administrators can change, not Downloads or the Desktop.
  ThoughtSlayer runs as Administrator, and a program that can be swapped by anything else on
  the PC shouldn't be.
- **`SHA256SUMS.txt`**: checksums to verify a download (see [SECURITY.md](SECURITY.md)).

Or build it yourself from source (below).

**Uninstalling:** use Settings → Apps. The uninstaller asks whether to remove ThoughtSlayer's
blocks (its filters and firewall rules) and your ThoughtSlayer data; the answer to both is no
unless you say yes. It always removes the Start with Windows task. If you
turned a Windows feature off in EXPOSURE, or armed DECEPTION, undo those in ThoughtSlayer first:
the uninstaller doesn't change them.

## Requirements

- Windows 11, 64-bit. Windows 10 should work but hasn't been tested.
- **Administrator rights.** The program asks for them at start (UAC). They are needed to
  block, end connections, and see which program owns each connection.
- A graphics driver with OpenGL support. Almost every PC has one; some bare virtual
  machines don't.

## Build from source

1. Install [Rust](https://rustup.rs) (stable, with the MSVC toolchain) and the
   *Visual Studio Build Tools* with the "Desktop development with C++" workload.
2. Build:

   ```bash
   cd rust
   cargo build --release
   ```

3. Run `rust\target\release\thoughtslayer.exe` and accept the UAC prompt. `cargo run`
   won't work, because the program requires Administrator.

Run the tests with `cargo test` in `rust\`. The tests don't need Administrator.

To build the installer and portable zip yourself, install [NSIS 3](https://nsis.sourceforge.io)
and run:

```powershell
powershell -ExecutionPolicy Bypass -File rust\installer\package.ps1
```

It writes `setup.exe`, the zip and `SHA256SUMS.txt` to `rust\installer\out\`.

### Where it keeps its files

The app uses the first `data\` folder it finds next to the exe or above it. In a source
checkout that is the repository's `data\` folder, unless you copy `data\` next to the
exe. Settings, baselines, history, exports and downloaded lists all live there. The one
exception is the optional decoy files (off by default), which go in `Documents\IT`. See
[PRIVACY.md](PRIVACY.md) for the full list.

## First run

1. **Get the threat lists.** Press **UPDATE LISTS** in the top bar. Until you do, no
   list-based verdicts are available, so most addresses show as UNKNOWN.
2. **Get a GeoIP database** (for countries and the map). Go to ACTIONS → TOOLS and press
   **UPDATE THE GEOIP DATABASE**. That downloads the free DB-IP Lite databases. You can
   instead put any MaxMind-format `.mmdb` City/ASN files in `data\`; the newest one wins.
3. **Set your home location** (optional). This is the point the map draws arcs from.
   The app first guesses it from your time zone and writes the guess to
   `data\home_location.json`. Edit the file for an exact position.

## Known limitations

- **Not code-signed yet.** Windows SmartScreen will warn about an unknown publisher.
  Build from source if you'd rather not trust a downloaded exe.
- **Antivirus may flag it.** The program asks for Administrator, runs `netsh`, `sc` and
  `reg`, ends connections, and reads kernel network events. A few scanners treat that
  combination as suspicious. The source is here so you can check exactly what it does.
- **The kernel driver is experimental and not built by default.** `rust/driver/` holds
  a Windows Filtering Platform driver for inline blocking. It needs the WDK and a
  test-signing setup, and the app works fully without it.
- Windows only.

## Project layout

```
data/                default settings + map outlines (Natural Earth)
rust/src/core/       detection, classification, firewall, GeoIP, ETW (raw Win32 FFI)
rust/src/ui/         the CRT-style interface (egui, drawn by hand)
rust/examples/       preview harness (runs without Administrator) and a GeoIP updater
rust/tools/preview/  scripts to screenshot views and measure idle cost
rust/installer/      NSIS installer script + package.ps1 (release builds)
rust/driver/         experimental WFP kernel driver (optional)
```

`rust/AGENT_CONTEXT.md` is the architecture map. `PHILOSOPHY.md` explains why things
are built the way they are.

## Security issues

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

See [LICENSE](LICENSE). Third-party data and components are credited in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

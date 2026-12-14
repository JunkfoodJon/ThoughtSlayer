# Privacy

ThoughtSlayer is a monitoring tool, so it sees a lot of your computer. This page lists
everything it reads, what it stores, what it changes, and everything that goes over the
network.

**Short version:** it sends nothing about you anywhere. There is no telemetry, no
analytics, no crash reports, no update check and no account. Everything it learns stays
in its own `data\` folder on your PC.

## What goes over the network

| What | When | Who sees it |
|---|---|---|
| **Reverse-DNS lookups.** The app asks for the hostname of each public address your PC is already connected to, so it can show a name instead of a bare number. | On by default, about once per address per session. Names Windows already looked up are reused and not asked again. **Turn it off in ACTIONS → TOOLS → HOSTNAME LOOKUPS**; it stops at once and stays off. | Your normal DNS server, the one every program on the PC uses. As with any reverse lookup, the query may be forwarded to the name server of whoever owns that address, and an attacker who controls it may see that someone looked. |
| **Threat-list update.** A plain download of public block lists. | Only when you press **UPDATE LISTS**, or if you switch on the weekly refresh (`"enabled": true` in `data\auto_update.json`; off by default). | The list publishers (see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)). They see a download request from your IP address, like any web download. |
| **GeoIP database.** A plain download of the free DB-IP Lite files (about 65 MB). | Only when you press **UPDATE THE GEOIP DATABASE** in ACTIONS → TOOLS. | download.db-ip.com |

Nothing else. The following never touch the network:
- country and network-owner lookups (a local database);
- threat-list matching and file-hash checks;
- signature checks, which use Windows' local cache only and never fetch revocation lists;
- every detection.

With hostname lookups off, TOOLS shows a count of lookups sent since you turned them off, so
you can see it stays at zero. Names that programs looked up themselves still show, because
they're read from Windows on this PC. The choice is saved in `data\reverse_dns.json`. If that
file is damaged, lookups stay off until you choose again.

## What it reads on your PC

ThoughtSlayer reads these to do its job. None of it leaves the PC.

- **Connections.** Windows' connection tables, plus kernel network and DNS events (ETW):
  who connects where, how much data moves, and which names were looked up.
- **Programs.** Each connected program's path, its publisher and signature, and a hash
  of the file.
- **Your local network.** The neighbour (ARP) table: the devices your PC has seen on the
  LAN. It does not scan the network.
- **Programs set to start with Windows:** Run keys, services, scheduled tasks and
  similar places.
- **Microphone and camera use.** The app reads the record Windows keeps of which
  programs used them. It never opens the devices itself.
- **The clipboard,** only to catch "clipper" malware that swaps a copied wallet address.
  Only short text (up to 128 characters) that looks like a wallet address is examined.
  Clipboard text isn't saved, and an alert shows only the first and last few characters
  of the address. Text that a web browser put on the clipboard (up to 8,192 characters)
  is also checked for the shape of a "paste this into Run" command. It is judged in
  memory and dropped there; an alert says what the command would do, never the text.
- **The system's block filters,** to notice one that silences security software or
  ThoughtSlayer itself.
- **Access to browser password and cookie files.** Kernel file events tell the app when
  a program opens them. It sees the file names and never the contents. This needs
  Administrator.

## What it stores

Everything it stores is in its `data\` folder (next to the exe, or the repository's
`data\` in a source checkout), as plain JSON/CSV/HTML files:

- **Connection history:** `thoughtslayer_state.json`, capped at the newest 10,000 entries.
- **Settings and your lists:** `friends.json`, `filters.json`, `process_policies.json`,
  `tuning.json`, `kernel_mode.json`, `home_location.json` and `window_state.json`.
- **What it has learned:** baselines and ledgers for behaviour, ports, open-port use,
  program signers and identities, and LAN devices.
- **History of your actions,** with undo: `action_history.json`.
- **Anything you export:** connection CSVs, case files (`cases\`) and the Field Guide
  HTML.
- **Downloaded threat lists and GeoIP databases.**

To erase everything, close the app and delete the `data\` folder, except the default
settings files if you want to keep them.

The one thing stored outside `data\` is the **optional decoy files**, which are off by
default. When you switch them on they go in `Documents\IT`, and the app skips them if
your Documents folder syncs to OneDrive, so decoys are never uploaded. Turning them off
removes only the files the app created.

## What it changes on your PC

It changes nothing on its own. Each of these happens only after you ask for it, is
named in the confirmation, is logged in ACTIONS → history, and can be undone there:

- **Blocks and freezes** are Windows Filtering Platform filters. Windows Defender
  Firewall's window doesn't show them, so ALERTS → FIREWALL lists every one. Blocks the
  app makes on its own (tripwires, armed playbooks) end when it closes.
- **Closed ports** are Windows Firewall rules. Every rule's name starts with
  `ThoughtSlayer`, so you can always find it in Windows' own firewall settings.
- **Start with Windows** (off by default): a scheduled task named `ThoughtSlayer` that
  starts the app when you sign in. Switching it off, or uninstalling, deletes the task.
- **Freezing a program.** The program is paused (suspended, so no work is lost) and cut
  off from the network until you thaw it or the timer runs out.
- **Ending a connection** you picked.
- **Turning a Windows feature off** (for example file sharing or Remote Desktop) from
  EXPOSURE. The app saves the exact previous settings (start type, running state,
  switch) and puts them back on undo. It won't turn off Remote Desktop while you are
  connected through it, because that would cut you off.
- **Decoy ports and files** (off by default).
- **Automated responses** (playbooks). These start in dry-run: they only say what they
  would have done until you arm them.

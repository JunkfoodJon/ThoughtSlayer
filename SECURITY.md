# Security policy

ThoughtSlayer runs as Administrator and parses data from the network, from downloaded
lists and from other programs. A bug here can matter more than in an ordinary app, so
reports are welcome and taken seriously.

## Reporting a vulnerability

Please **don't open a public issue** for a security problem. Use GitHub's private
reporting: on this repository's **Security** tab, choose **Report a vulnerability**.
Only the maintainer can see the report.

Please include:
- what an attacker can do, and what they need first (local user? on the same network?
  able to serve a crafted list or GeoIP file?);
- steps or a proof of concept;
- the version or commit you tested.

You'll get an acknowledgement as soon as the maintainer can manage. This is a free,
one-person project, so there is no bug bounty. Once a fix ships, reporters are credited
unless they'd rather not be.

## In scope

- Anything that lets untrusted input run code, crash the app, or change the PC.
  Untrusted input includes network traffic, DNS names, downloaded threat lists, GeoIP
  files, file names and paths, registry values, and other programs' window titles.
- Command or argument injection into `netsh`, `sc`, `reg` or PowerShell calls.
- A way to make the app block, kick or turn off something the user didn't choose.
- Undo that doesn't restore what it says it restores.
- Any path by which the app sends data off the machine beyond what
  [PRIVACY.md](PRIVACY.md) lists.
- DLL search-order or file-replacement problems in how the app loads code or data.

## Out of scope

- An attacker who already has Administrator on the machine. At that point they can do
  anything ThoughtSlayer can.
- Detections that miss something. Please still open a normal issue: missed detections
  and false alarms are bugs, just not security bugs.
- The experimental kernel driver in `rust/driver/` when you have built and test-signed
  it yourself. Reports are still welcome.

## Verifying a download

Every release lists SHA-256 checksums in `SHA256SUMS.txt`. Check a download in PowerShell:

```powershell
Get-FileHash .\ThoughtSlayer-0.2.0-setup.exe -Algorithm SHA256
```

The result must match the line for that file. The releases are not code-signed yet, so
Windows SmartScreen will say the publisher is unknown. If you'd rather not trust a prebuilt
file, build it yourself; see the README.

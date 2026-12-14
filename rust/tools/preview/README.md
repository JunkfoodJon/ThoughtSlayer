# Preview harness tools

Dev-only scripts for looking at the UI and measuring its cost without UAC. The
real `thoughtslayer.exe` requires Administrator; `examples/visual_preview.rs`
links the same app without that manifest, runs its own ETW session
(`ThoughtSlayerETW-Preview`) and opens at `TS_PREVIEW_X/Y/W/H`.

The scripts open the window at `TS_PREVIEW_X` / `TS_PREVIEW_Y` (default 40, 40);
set them first to put it elsewhere, e.g. on a second monitor. Never run two
previews at once (they share the preview ETW session).

| Script | What it does |
|---|---|
| `setup.ps1` | Builds the harness and copies it + a **copy** of `target\release\data` into `run\` (so previews never write the live data). `-NoBuild` to only copy. |
| `capture.ps1 -View <spec> -Out x.png [-WaitSec 22] [-W -H]` | Opens a view, waits, saves a window screenshot next to the script, closes it. If it says "no main window", wait a few seconds and retry (timing). |
| `crop.ps1 -In x.png -Out y.png -X -Y -W -H [-Scale]` | Crops / enlarges part of a capture. |
| `perf.ps1 -Views v1,v2 [-Frames] [-Warm 15] [-Window 20]` | Idle CPU (% of one core) and memory per view. `-Frames` sets `TS_PERF=1`: frames/s, update time, egui repaint causes (`file:line`), `[perf] slow:` sections ≥ 8 ms and the live heap, in `perf_<n>.err`. Compare runs only with the same timing. Your mouse over the window counts as input (frames go up). |
| `soak.ps1 [-Hours 3] [-View dashboard] [-Every 60]` | Long unattended run: CPU, memory, handles and threads sampled over time (does memory level off?), and the `soak` hook writes every alert to `run\data\soak_alerts.tsv` and the run's totals to `run\data\soak_totals.txt`. `soak.txt` gets the summary: the share of outside connections judged ROUTINE, programs NEW TODAY, and the detection alerts by kind (the false-alarm count). Closing the window ends the run. |
| `threads.ps1` | Thread start modules of a running preview. |
| `glyphs.py U+hex …` | Which egui fonts contain a glyph (e.g. `glyphs.py 2715` → missing: "✕" renders as a box; use "×"). |

View specs (`TS_PREVIEW_VIEW`, parts joined by `:`), handled in
`ThoughtSlayerApp::preview_select`: `dashboard`, `monitor[:<tab>]` (`alerts`,
`log`, `map`, `graph`, `exposure`, …), `map`, `guide[:<entry>]`, `actions[:tools|:check|:freeze]`,
plus hooks: `expand`, `unfold`, `menu`, `case`, `confirm`, `clipper`,
`paste` (a sample paste-trap banner), `capture`, `probation`, `remote`, `remote-started`, `doors`, `trails`,
`focus=<program>`, `pick`, `row=<n>` (with `map:menu`: the menu opens with row n picked, so the SELECTED card follows it), `bare`, `fit`, `zoom=<n>`, `door`, `closed`,
`learned`, `off`, `tall`, `storm`, `inspect` / `inspect-gone`, `inspect=<program>` / `case=<program>` (MONITOR: the inspector or a case file for that program), `insp-scroll=<px>` (the inspector body scrolled down that far, for what sits below the fold), `palette=<query>` (the command palette open with that text, e.g. `palette=bl claude`), `away` (nobody at the keyboard for the first 25 s, then input returns: the AWAY line), `replay=<minutes ago>` (10 s in, MONITOR replays that far back; earlier preview runs leave no log behind, so use a small value such as `0.05`) (presses the Action
Center's Inspect after 6 s on a live conversation / on an address nothing talks to now), `soak` (every
alert appended to `soak_alerts.tsv`, totals in `soak_totals.txt`, in the preview's data copy), `rdns-off` (presses TURN LOOKUPS OFF after 12 s,
writing only the preview's own data copy). Hooks only show sample data or open UI;
none changes the PC (no firewall, service, registry, clipboard or camera use).

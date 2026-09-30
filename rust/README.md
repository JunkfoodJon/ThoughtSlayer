# rust/

The ThoughtSlayer program. Build, run and privacy notes are in the
[top-level README](../README.md).

```bash
cargo build --release   # target/release/thoughtslayer.exe (asks for Administrator when run)
cargo test              # unit tests, no Administrator needed
```

- `src/core/`: detection, classification, firewall, GeoIP and ETW, written against the
  Win32 API directly (raw FFI, no wrapper crates).
- `src/ui/`: the interface, drawn by hand with egui.
- `examples/visual_preview.rs`: the same app without the Administrator manifest, with
  sample data hooks, for looking at the UI (`tools/preview/`).
- `examples/geo_update.rs`: fetches the DB-IP Lite GeoIP databases from the command line.
- `driver/`: the experimental WFP kernel driver (optional; needs the WDK).
- `AGENT_CONTEXT.md`: the architecture map. Read it before changing anything large.

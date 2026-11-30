# Patched copy of eframe 0.37.0

Source: the crates.io release, `src/`, `data/`, `Cargo.toml` and `README.md`. Licence: MIT OR Apache-2.0.

Change: one block in `src/native/glow_integration.rs`. On Linux a hidden window is never presented, because with the
patched `vendor/winit` it is unmapped and a new frame would map it again. Re-apply it when updating eframe.

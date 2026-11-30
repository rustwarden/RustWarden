# Patched copy of winit 0.30.13

Source: the crates.io release, `src/`, `build.rs`, `Cargo.toml` (example, test and dev-dependency sections removed),
`README.md` and `LICENSE` (Apache-2.0).

Hiding also destroys the toplevel (kept, it shows in docks as an unnamed window); showing creates a new one.

Change: upstream ignores `Window::set_visible` on Wayland, so RustWarden couldn't hide to the tray. Hiding now unmaps
the surface and reports `Occluded(true)`; showing re-sends the toplevel state, waits for the configure, then reports
`Occluded(false)`. The edits are in `src/platform_impl/linux/wayland/` (`window/state.rs`, `window/mod.rs`,
`event_loop/mod.rs`). Re-apply them when updating winit.

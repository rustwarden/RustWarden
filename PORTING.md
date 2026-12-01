# Linux port: handoff and status

Branch: `ccr-ec87129f-hadxx4` (side branch; **never touch `main`** until the user says the port works).
This file is the full context for whoever continues the work (another Claude session, on the user's Ubuntu 26.04 VM or here).
Read `AGENTS.md` too; it was updated for this port.

## Current status (2026-12-01, release 2.0.0 from `main`) — read this first

**v2.0.0 is published** (both signatures verified; the release run installs the `.deb` and checks the service under AppArmor,
`packaging/linux/smoke.py`). The user approved releasing with **Linux marked beta** and tests the released package next.
The VM's development install was set aside (`~/rustwarden-old-test-data`). Both platforms have
**Settings > Other > Backup > Uninstall RustWarden** (`src/uninstall.rs`; untried live on both).

**2.0.1 hotfix** (first beta report): database downloads ran PowerShell on Linux. They now use `curl` (`live/geo.rs`); the same
audit fixed the Team Cymru TXT lookup, P2P guard and VPN program names (`live/apps.rs::named_in`) and the helpers' firewall
exception paths (`live/lease.rs`). **Compare program names through `named_in`, not against `.exe` names.**

**2.0.2:** Linux now checks for updates like Windows (2.0.0 and 2.0.1 never did, whatever their notes said) and restarts
itself after an update or a hand upgrade (`sys/linux/base.rs::upgraded`; checked live with a demo copy). Restart failed after
an upgrade because `current_exe()` ends in " (deleted)": use `sys::program_path()` on Linux. The in-app install through
`pkexec` is still untried: it needs a release newer than the installed one.

**2.0.5:** "Block an app by clicking it" works on Linux through the GNOME extension (`PickWindow` on
`org.rustwarden.Popups`; `sys/linux/picker.rs`); the extension is version 2, and GNOME loads it only at the next
sign-in. Tested in a headless GNOME Shell with a virtual pointer. The 2.0.3 and 2.0.4 releases and tags were withdrawn
too, their notes combined into 2.0.5's.

**2.0.4:** a failed speed test shows the program's own error (it writes errors to stderr); the daemon reuses its
administrator check for 30 s and its AppArmor profile allows the `userdb` sockets that check asks. The in-app update
(2.0.2 to 2.0.3) was confirmed working by the user.

**The 2.0.1 and 2.0.2 releases and tags were withdrawn** at the user's request; 2.0.3 carries their changes. Mentions of
them here and in `changes.md` are history.

**2.0.3:** the speed test died at its first message: `sys/helper.rs` dropped the stderr pipe of programs with a time limit,
and on Linux writing to it then raises SIGPIPE. **Keep a helper's pipes open until it has finished.**

The user asked the Ubuntu VM session to finish the whole port, **feature parity first** ("as much as we can"), then packaging.
Other sessions: check with the user before working on this list, and pull before pushing. Where later sections disagree with this one,
this one is right. 559 tests pass; `cargo clippy` and `cargo check --target x86_64-pc-windows-gnu` pass.

### Done (checked live on the VM unless marked)
- Build needs Rust 1.97+ (rustup stable). Patched `vendor/winit` and `vendor/eframe` give hide to tray on Wayland (the toplevel is
  destroyed while hidden, so no dock entry); each has a `RUSTWARDEN.md`.
- Daemon: TCP/UDP accounting from conntrack; every new connection passes an NFQUEUE hook (fail-open) that names its program and sends
  the path to the window; host names and DNS log (NFLOG); firewall rules, default block, blocked events, packet-level rules for
  program-less blocks, closing sockets of newly blocked programs; ending connections; per-program limits both ways (nftables policing).
  Kill switch and P2P guard reach it but are **untried with a real VPN**. DSCP marking untried.
- Window: opaque; per-program traffic without elevation; no admin prompts; tray menu with theme, firewall mode and Prompt duration;
  restart; single instance; dock icon; Windows-only settings hidden.
- Popups: real windows placed bottom right by the GNOME extension in `assets/linux/gnome-extension` (they start 1x1 and grow once
  placed; the menu closes when it loses focus). Without the extension: in-window cards plus notifications (untried since).
- Network watch alerts: the daemon copies incoming connection attempts and DHCP replies (NFLOG group 4245) and reads the TLS
  fingerprints, publishes them as `watch` events, and the window judges them (`live/sniff.rs` `follow_daemon`). TLS mismatch and port
  scan alerts checked live; both DHCP offers reached the window (its virtual-adapter note not seen by eye).
- Block by domain, forced DNS (`sys/linux/netrules.rs`: packet queue 4246 and a NAT chain) and QUIC fallback: daemon side checked
  live (`~/rustwarden-dev-tools/netrules_test.py`), the Settings rows not by eye. Nothing is saved in the daemon: a crashed window
  leaves them until its next start or a daemon restart. The firewall's queue chains sit at priority -110, before address translation.
- Router discovery for plugins (UPnP, shared file) and alerts to the journal (`journalctl -t RustWarden`): unit tests only.
- thinkbroadband sign-in browser (shared `sys/webview.rs`, WebKitGTK): the hidden fetch helper runs live and passes the site's
  browser check; **signing in with an account is untried**. WebKit's own sandbox is off, as wry leaves it.
- Plugin helper programs: Linux names, the executable bit, and the Linux cloudflared download (checksum from GitHub's release
  metadata; the download itself untried). The Speedtest plugin downloads Ookla's Linux archive the same way (checksums computed 2026-11-30;
  a run is untried). Plugins learn the platform from `RW_HOST_LINUX`, set by `build.rs`.
- Packaging: `sh packaging/linux/build-deb.sh` writes `dist/rustwarden_<version>_amd64.deb` (service unit, AppArmor profiles,
  desktop entry, icon, extension, maintainer scripts). The install switches the extension on and offers to log out
  (`sys/linux/setup.rs`, `--finish-setup`). Updates: the window downloads `RustWarden.deb`, and `pkexec rustwarden
  --install-update` checks the signature again in a root-only folder before `apt-get` installs it.
  `release.yml` and `release-dev.yml` build Windows and Linux and publish only if both pass. **Untried: installing on a
  system, AppArmor enforcing, an update, the workflows.**
- Windows wording replaced; "import another firewall app's rules" hidden.
- Tests or probes only: change alerts, theme and accent, ping, start at login, file dialogs, program names and icons (probed),
  wallpaper export.

### Left to do
1. *Fixed:* a stopped window (log out, `systemctl stop`) now ends Prompt and Block All. A crashed one still leaves blocking on until
   its next start, as on Windows.
2. Remaining parity: a simulated bad connection (Windows: delay and loss in the driver);
   hide any control that still can't work. No services view is needed: Windows splits shared `svchost.exe` processes by service,
   and every Linux service is its own program.
3. Smaller gaps: refused connections time out rather than fail at once; limits drop rather than delay; Connections lists TCP only;
   popups show in the dock while open; no Linux update notice; the first run after the change monitors arrived raises one alert per
   startup entry; snap programs recorded before stable paths appear twice (development databases only).
4. Packaging is written (above) and the docs drafted (`changes.md`, FEATURES.md, README, the install page,
   `.github/notes/v2.0.0.md`). Left: the live install test (`~/rustwarden-dev-tools/install_test.sh`, needs sudo; `--back`
   returns to the dev daemon), Live Connections UDP rows, versioning. **Nothing goes to `main` or is released before the
   user approves a summary**; 2.0.0 is reserved for that build, so confirm the number then. The VPN features are still untried
   with a real VPN.

### The VM's development setup
- Daemon: system service `rustwarden-dev` (installed by `~/rustwarden-dev-daemon.sh`; runs `target/debug/rustwarden --daemon`).
  Restart or start it without a password: `date > target/rustwarden-dev-restart` (needed after a reboot). Stop: `sudo systemctl stop
  rustwarden-dev`. If networking stalls, that restores it.
- Window: `systemd-run --user --unit=rw-app --collect --working-directory=$PWD $PWD/target/debug/rustwarden`. Launched from the
  Claude app directly it inherits Claude's AppArmor label, so tests wouldn't be representative.
- `~/rustwarden-dev-tools/`: `ship.sh "subject" "body" paths...` (tests, lint, Windows check, build, commit, push), live checks
  `daemon_test.py`, `limit_test.py`, `default_block_test.py`, `screenshot.py out.png` (desktop portal), `tray.sh rw-app <menu id>`.
- The user approved live testing on this VM, and likes to confirm popups and windows by eye. Commits are authored
  `Claude <noreply@anthropic.com>`; `gh` is signed in. Keep updates short: the user watches usage.

## What the user wants

- Port RustWarden (Windows network monitor + firewall front-end, Rust, egui) to Linux with **feature parity where possible**.
- **Primary target: Ubuntu 26.04**, Wayland only, AppArmor enforcing. General deb/rpm compatibility is secondary.
- Ships as **one `.deb`** that installs with `apt install ./file.deb`, containing **both** the root daemon and the window.
- **VPN support**: detect a running VPN (the user tests with PIA; it was cheap) so traffic is **not double-counted**, and every VPN feature must work: kill switch, DNS leak check, P2P guard.
- Windows and Linux **build and release together**: one workflow, if either build or test fails, no release for either.
- **Parity rule**: a feature made for one platform must work on the other or be hidden there. Never show a control that says "not supported".
- Work only on the side branch. Commit and push freely there. The user lifted the usual "don't commit unless asked" rule for this branch.
- Give **short, regular updates** while working. The user watches token use closely. Don't dump big outputs, don't loop.
- The user will test on an **Ubuntu 26.04 VM** (not available from the cloud sandbox).

## Working agreements (from the user and AGENTS.md)

- Run `cargo fmt`, `cargo clippy` and `cargo test` before committing. Add unit tests for new logic.
- Check **both** targets compile before every commit: `cargo check` (Linux) and `cargo check --target x86_64-pc-windows-gnu`
  (needs `rustup target add x86_64-pc-windows-gnu` and `apt install gcc-mingw-w64-x86-64`).
- Versioning/changes.md/FEATURES.md/docs rules in AGENTS.md apply to real features. Not done yet for the port; do them when features become user-visible
  (the user relaxed the usual rules for the side branch, ask if unsure).
- Every new feature also needs Demo mode (`MockBackend` in `src/demo.rs`) as well as Live mode.
- Local-first: no outbound network calls unless the user enabled the feature.
- Anything creating firewall rules or QoS policies must be tagged as RustWarden's and removable in bulk (on Linux: one nftables table, delete it).
- Secrets: DPAPI on Windows, per-user key file on Linux (done).

## Architecture

**Seam.** `windows` is a Windows-only dependency. Every module in `src/sys/` has a Windows file and a Linux file with the same public API
in `src/sys/linux/` (declared in `src/sys/mod.rs` with `#[cfg(windows)]` / `#[cfg(not(windows))] #[path = "linux/x.rs"]`). Base helpers moved to
`src/sys/win_base.rs` (Windows) and `src/sys/linux/base.rs`. Everything above `sys/` stays platform-neutral. Don't use the `windows` crate outside the Windows files.
Platform bits elsewhere are `cfg`-gated in place (main, theme, clock, settings, scanner, asn, tray, toast, popup, update, driver, rescue, verify_log).
`helper.rs` is shared (two lines gated).

**Privilege split.** The window runs as the user and keeps all logic (`LiveBackend`). The root daemon (`rustwarden --daemon`, `src/daemon.rs`)
implements the privileged OS calls. The Linux `sys` modules that need root become thin clients of the daemon, so the daemon mirrors the same API boundary Windows has.

**Daemon protocol** (`src/daemon.rs`): unix socket `/run/rustwarden/rustwarden.sock` (mode 0666, authorisation in code), one JSON object per line.
Request `{"id":1,"method":"ping","params":{}}`, reply `{"id":1,"ok":true,"result":{..},"error":null}`. `{"method":"subscribe"}` turns the connection into a stream
of `{"event":"net","data":<NetEvent>}`. Every caller is checked with `SO_PEERCRED`: root or a member of `sudo`/`admin`/`rustwarden`.
`PROTOCOL = 1`. Methods so far: `ping`, `subscribe`. The window follows the daemon's stream and falls back to its own unprivileged `sock_diag` view when no daemon answers
(`src/sys/linux/etw.rs`). Add firewall, limits and blocked-connection events as further methods/events.

## Status of each Linux module (`src/sys/linux/`)

Real: `base` (is_elevated via geteuid, xdg-open, locale region), `netinfo` (adapters via getifaddrs + /sys/class/net, VPN tunnel detection, routes, per-link DNS via
`resolvectl`, ARP neighbours, host routes), `ifstats` (/proc/net/dev), `conns` (/proc/net/tcp[6] + inode→pid), `pdh` (CPU/mem/disk/per-program from /proc),
`dpapi` (ChaCha20-Poly1305, 0600 key file in config dir, refuses an open key), `apps` (pid paths, real SHA-256), `curl`, `proc` (spawn), `notify` (notify-send),
`etw` (sock_diag TCP byte accounting; daemon stream; local fallback), `autostart`/`firewall`/`qos`/... see below.

Stubs (return empty/Err, **must become real or be hidden in the UI**): `firewall` (all rule functions Err), `qos`, `wfp` (blocked-connection events), `audit`, `windivert`
(Driver mode), `autostart` (service install, single instance, startup entry), `upnp`, `webview` (thinkbroadband sign-in), `services`, `session`, `watch`
(root certs, startup entries), `modal`, `picker`, `wallpaper`, `accent`, `accounts`, `defender`, `eventlog`, `filedialog`, `icmp`.
Windows-only features (Defender exclusion, Windows service list, svchost split, Windows extras, WinDivert Driver mode UI) must be **hidden** on Linux per the parity rule.

VPN tunnel detection (`netinfo::is_tunnel_kind`): link type 65534 (tun/WireGuard/Tailscale), PPP, DEVTYPE wireguard/ppp, VPN-ish names (tun, wg*, pia, tailscale, nordlynx,
proton, mullvad, ppp, zt...). Docker/veth/virbr/vnet/br-/lxc/podman/cni are *virtual NICs*, not VPNs. The existing logic above `sys/` (guard.rs kill switch, alerts DNS leak,
p2p.rs, traffic.rs `is_vpn_outer`) is built on `Adapter.tunnel` and should work once the firewall is real.

## State when this was written

- Linux: `cargo check` clean (dead-code warnings only), ~510 tests, all passing. Windows target: `cargo check` clean.
- Demo mode runs on Linux (X11 under Xvfb, software GL): 15 screenshots rendered via the built-in `RUSTWARDEN_SHOTS=<dir>` mode.
- Live mode runs: real traffic graph. The status banner shows "Prompt can't see blocked connections: Blocked-connection events aren't available on Linux yet"
  because `wfp` is a stub. That banner must not ship (parity rule): implement or hide.
- Tray: native menu on its own GTK thread (`src/tray.rs`, Linux half). Not seen on a real desktop yet.
- Daemon skeleton: ping + subscribe tested end to end as root in the sandbox.
- Release workflows (`.github/workflows/release*.yml`, `screenshots.yml`) are still Windows-only.

Commits on the branch (newest last): platform seam; secrets+hash+tests; adapters/VPN; TCP table+pdh; tray; sock_diag accounting; fmt; daemon skeleton.

## Findings worth knowing

1. **sock_diag polling misses short connections** (500 ms poll; a burst of short HTTP requests produced one 39-byte event). Fine for long flows, not for web bursts or UDP.
2. **Conntrack is the better source.** With `sysctl net.netfilter.nf_conntrack_acct=1` and any nftables table that references `ct`, `/proc/net/nf_conntrack`
   lists every flow (TCP **and UDP/QUIC**) with `packets=`/`bytes=` both directions, and finished TCP flows linger ~120 s (TIME_WAIT) so a 1 s poll catches short ones.
   Line format: `ipv4 2 tcp 6 431999 ESTABLISHED src=.. dst=.. sport=.. dport=.. packets=N bytes=N src=.. dst=.. sport=.. dport=.. packets=N bytes=N [ASSURED] ...`.
   Daemon must set the sysctl (remember the old value, restore on exit) and keep a ct-referencing table loaded so tracking is on.
3. **Per-program attribution needs the process at connection start.** Plan: NFQUEUE on `ct state new` (see below) resolves tuple→inode (sock_diag by 4-tuple)→pid (/proc/*/fd), and
   remember tuple→pid for accounting. Without it, fall back to the periodic sock_diag/udp socket map.
4. WireGuard outer UDP traffic has no userspace socket (pid 0). Don't count it as app traffic: drop pid-0 flows whose remote is a VPN endpoint (host routes via a non-tunnel adapter).
   Userspace VPN clients (OpenVPN) are handled by the existing `is_vpn_outer` logic.
5. Runtime libs the `.deb` must depend on: `libgtk-3-0t64`, `libayatana-appindicator3-1`, `libwebkit2gtk-4.1-0`, `libxkbcommon0`, `libxkbcommon-x11-0`, `libxdo3`, `libnotify-bin`,
   `iproute2`, `nftables`, `libnetfilter-queue1` (if NFQUEUE via the C lib). The app panics at startup without `libxkbcommon-x11` on X11.
6. On Wayland the toast/ask/alert/info popups (`ui/toast.rs window_builder`, `ui/popup.rs`) are separate borderless windows positioned absolutely. Wayland ignores position and always-on-top,
   so they appear as ordinary toplevel windows. Works but stacks badly. Better: in-window overlay while the window is visible, native notification (`notify-send` / D-Bus with actions) when hidden.
   The Prompt-mode ask window must stay usable. `toast::clicked_outside` returns false on Linux and `monitor_at` is a stub.
7. The tray library needs a GTK loop; solved with a dedicated thread. Left click events don't exist for AppIndicator, so the Linux tray is a native menu (Show/hide, Alerts, Settings, Snooze, Restart, Exit).
   Firewall mode shortcuts from the Windows tray menu are not in it yet (parity gap, low priority).
8. `nft` syntax: a closing `}` needs a newline or `;` before it. The sandbox kernel (Firecracker 6.18) has nf_tables, conntrack and netfilter netlink, so real `nft` rules can be tested here as root.
9. The sandbox panics log path: elevated runs write `/var/lib/rustwarden/panic.log` (root) else `$TMP/rustwarden-panic.log`.
10. `tests`: one alerts test (`new_installs_default_to_no_desktop_popups_old_configs_keep_theirs`) failed once and then passed; possibly order-dependent on shared state. Watch it.
11. The first-party WASM plugins are not built unless `rustup target add wasm32-wasip1` (the build prints a warning). CI must add the target; check the Plugins tab works on Linux.
12. Some Windows tests were made platform-aware (`only_our_helpers_are_recognised` is `#[cfg(windows)]`).

## Next steps (in order), with designs

The designs below are the original plan. What is done and what is left is in **Current status** at the top of this file.
Finding 2 is wrong for Ubuntu 26.04 (no `CONFIG_NF_CONNTRACK_PROCFS`), so step 1 dumps conntrack over netlink.

1. **Conntrack accounting in the daemon** (replaces sock_diag byte counts in the daemon path; keep sock_diag as the unprivileged fallback).
   Poll `/proc/net/nf_conntrack` every ~1 s, per-flow delta keyed by (proto, original tuple). Local end = an address of this machine (netinfo adapters);
   locally originated: up = original-direction bytes, down = reply bytes; inbound: reversed; skip flows with neither end local (Docker/NAT forwarding).
   Emit `NetEvent::Data` (two per flow: up and down; `bytes: u32`, `udp` flag, `src`/`dst` such that `flow_of()` in `live/traffic.rs` classifies correctly).
   pid: tuple→pid map from sock_diag (TCP) and `/proc/net/udp[6]` + inode owners (UDP, match on local port), later from NFQUEUE. Add unit tests on synthetic conntrack lines.
2. **nftables firewall in the daemon** (`sys/linux/firewall.rs` becomes an RPC client). One table `inet rustwarden` (delete it = remove everything, matches the "removable in bulk" rule).
   Design: chain `output` (and `input`) with `ct state new queue num N bypass` (fail-open if the daemon dies) plus fast-path `ct mark` accept/drop for decided flows.
   The daemon's verdict engine decides per new connection from the rule store (program path, direction, ports, addresses, interfaces, enabled), the firewall mode (Prompt / Manual blocking / Block all / disabled),
   and sets a ct mark. Process identity from sock_diag by 4-tuple → inode → pid → `/proc/pid/exe`. Prompt mode holds the packet and asks the window over the socket (event `ask`), with a timeout
   falling back to the default. Raw netlink NFQUEUE or the `nfq` crate; prefer raw netlink to limit C deps. Blocked-connection events (replacing `wfp` and the stub banner) come from the verdict engine.
3. **VPN kill switch and P2P guard** on top of (2): rules `oifname != tunnel` drop except loopback, local ranges, VPN endpoints (host routes), plus fwmark for `wg-quick`. Names must start with `RustWarden guard vpn kill`
   (see `live/guard.rs` `KILL_PREFIX`). DNS leak alert works from `Adapter.dns` (already real).
4. **Bandwidth limits** (`sys/linux/qos.rs`): `tc` HTB + cgroup/classid or nft mark, IFB for downloads (Linux can do downloads, unlike Windows Normal mode).
5. **Autostart / single instance / service** (`sys/linux/autostart.rs`): systemd unit for the daemon, XDG autostart for the window, single-instance lock in `$XDG_RUNTIME_DIR`. Hide Windows-service UI on Linux.
6. **Hide unsupported UI on Linux** (Windows extras, Driver mode, Defender, Windows services, wallpaper, etc.). Gate with `cfg!(windows)` or a capability flag, never show "not supported".
7. **Packaging**: `cargo-deb` (or a script) producing `rustwarden_<ver>_amd64.deb`: `/usr/bin/rustwarden`, `/lib/systemd/system/rustwarden-daemon.service` (hardened: `ProtectSystem`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_SYS_PTRACE`/`CAP_DAC_READ_SEARCH` for /proc of other users),
   `/etc/apparmor.d/` profiles for the daemon and the window, polkit not needed (peercred), `.desktop` file, icon, postinst creating group `rustwarden`, prerm removing the nft table and restoring sysctls. Must install with `apt install ./file.deb`.
8. **AppArmor** (Ubuntu 26.04 enforcing): profile for the daemon (netlink, /proc, /sys, nft, socket in /run/rustwarden) and for the window; WebKitGTK sandbox needs unprivileged user namespaces, which Ubuntu restricts via AppArmor (`kernel.apparmor_restrict_unprivileged_userns`),
   so test the thinkbroadband sign-in and hide it if it can't work. Treat `DENIED` lines in `journalctl -k | grep apparmor` as bugs.
9. **Release workflow**: one matrix job (`windows-latest` + `ubuntu-24.04` or 26.04 container), build + test both, produce `RustWarden.exe` and the `.deb`, sign the checksums with the existing ECDSA key flow, publish only if **both** succeed.
   Update `release.yml`, `release-dev.yml` and `screenshots.yml` (xvfb + mesa for Linux shots). Self-update on Linux: don't replace `/usr/bin`; notify instead (the .exe updater must stay Windows-only).
10. **Wayland UX**: replace popup windows (see finding 6), a real file chooser (`rfd` with XDG portal) instead of the `None` stubs, and `thinkbroadband` via WebKitGTK if it survives AppArmor.
11. Docs per AGENTS.md: FEATURES.md Linux section, `docs/` page + `mkdocs.yml` nav, screenshots workflow for Linux, changes.md entries (`[<git user>] ...`).

## Checklist for the Ubuntu 26.04 VM

- Build deps: `sudo apt install build-essential pkg-config libgtk-3-dev libayatana-appindicator3-dev libwebkit2gtk-4.1-dev libxdo-dev libxkbcommon-x11-0 libssl-dev libnetfilter-queue-dev libnftnl-dev libmnl-dev nftables iproute2 libnotify-bin`, Rust stable (+ `rustup target add wasm32-wasip1`).
- `cargo test` passes (≈510 tests). Any failure on 26.04 is a finding.
- `sudo ./target/debug/rustwarden --daemon` (stop with Ctrl-C; it removes nothing yet), then in a Wayland session `./target/debug/rustwarden` with `mode = "live"` in `~/.config/rustwarden/config.toml`.
- Check: window opens natively on Wayland (not XWayland), tray icon/menu appear (Ubuntu ships the AppIndicator extension), real adapters show, **PIA connected → tunnel detected, traffic not doubled**,
  connections table lists real processes, Settings saves a token (secrets), no `DENIED` in `journalctl -k | grep -i apparmor` / `sudo dmesg | grep -i apparmor`.
- Report: what fails under AppArmor, which popups misbehave on GNOME/Wayland, tray behaviour, `systemctl`/journal output, anything the sandbox couldn't show.
- `aa-status`, `loginctl show-session`, `echo $XDG_SESSION_TYPE` for the record.

## VM results: Ubuntu 26.04.1, 2026-11-30 (code at `35d0616`)

GNOME Shell 50.1, Wayland, VMware, AppArmor enabled, `kernel.apparmor_restrict_unprivileged_userns=1`.

**Build and tests**
- Ubuntu's default rustc 1.93.1 can't build: `wasmtime` 50.0.1 needs 1.97. Rustup stable 1.100.1 works (apt also offers `rustc-1.97`, not tried).
  Installing Ubuntu's `rustup` package removes `rustc`/`cargo`. The `.deb` build must pin a new enough toolchain.
- `cargo test`: 506 passed, 0 failed, 2 ignored. The alerts test from finding 10 did not fail in this run. 17 non-empty WASM plugins built.
- `cargo fmt --check` and `cargo clippy --all-targets` exit 0. Build warnings include unused dependencies `wry` and `tao` on Linux.

**Bugs**
1. **The window never uses the daemon.** `src/live/traffic.rs:524` starts `EtwSession` only when `shared.elevated`. The window runs as the user,
   so neither the daemon stream nor the local `sock_diag` fallback starts. Observed: daemon listening, app running, zero connections to its socket.
   Likely fix: always start it on non-Windows.
2. (Seen by the user) The "not running as administrator" warning shows, and "Restart as administrator" says it isn't supported on Linux
   (`sys/linux/base.rs`). Breaks the parity rule. The same `elevated` flag gates firewall modes; audit the other `elevated` / `is_elevated()` uses.
3. (Seen by the user) **The X button and tray Show/hide do nothing.** winit 0.30.13 on Wayland ignores `set_visible`, un-minimising and
   `focus_window`. The close handler in `src/app.rs` cancels the close and then only calls `show_window(false)`. Minimise alone can't fix it,
   because the tray couldn't restore the window; hiding to the tray needs another design (closing the window while the process stays, for example).
4. (Seen by the user) **No icon in the dock.** Likely cause: no app id is set on the viewport and the repo has no `.desktop` file or installed
   icon, which is what GNOME on Wayland uses.
5. (Seen by the user) **The window is see-through; it should be opaque on Linux.** `main.rs` sets `with_transparent(true)`, `app.rs`
   `clear_color` returns zero alpha and the theme's acrylic setting lowers surface alpha, but there is no Windows backdrop behind it.
   Make it opaque on Linux and hide the acrylic/Mica settings there.

**Fixed on the VM** (the list above describes `35d0616`)
- 1, 2: Linux starts the traffic feed without elevation (`sys::CAN_ELEVATE`) and no longer shows the admin warning, link or menu entry.
  With the daemon running, the window holds one connection to it. **Still open:** firewall, guard, DNS, capture and bandwidth screens and notes
  can still mention administrator rights; hide them (next step 6). Nothing tells the user when the feed is the local fallback.
- 3: real hide to tray, using patched copies in `vendor/winit` (unmaps the window, reports it occluded) and `vendor/eframe` (never presents
  a hidden window). Each has a `RUSTWARDEN.md`; re-apply on upgrades. Three tray hide/show rounds passed on a Wayland protocol trace.
- 4: app id `rustwarden` and `assets/linux/rustwarden.desktop`. The `.deb` must install it and `assets/icon.png` as
  `hicolor/256x256/apps/rustwarden.png` (done by hand under `~/.local/share` on the VM).
- 5: windows are opaque on Linux and the acrylic, Mica and popup opacity settings are hidden.
- Restart (found afterwards): the new copy was killed with the old one under a systemd unit. Linux now `exec`s after the window closes.
- Seen but not fixed: "Follow the Windows theme" and "Use Windows accent colour" still show on Linux.

**Daemon** (`sudo`, run by hand): listens, `ping` and unknown-method replies are right, `subscribe` attributed a 5,000,000 byte loopback transfer
to the correct pid. It reported 5,000,001 sent (probably the SYN counted in `bytes_acked`). Not tested: refusal of a non-admin, start under systemd.

**AppArmor:** no profiles exist in the repo, so there is nothing to enforce yet. The app ran `unconfined` and the kernel log showed no `DENIED` for it.
The userns restriction was not exercised (`webview` is a stub).
Test trap: processes started from the Claude desktop app inherit its `claude-desktop (unconfined)` label, which grants `userns`.
Launch with `systemd-run --user` for a representative run (the app was; the daemon was not).

**Wayland and tray**
- The app starts and holds Wayland connections. With `DISPLAY` set it also holds one Xwayland connection (source not identified);
  with `DISPLAY` unset it keeps running with no X11 socket.
- The tray item registers with GNOME's StatusNotifier watcher. libayatana-appindicator logs a deprecation warning.
- `secret.key` is created with mode 0600.

**Seen by the user on screen:** the tray icon appears; traffic looks right so far.

**Not checked:** popups, the other tray menu entries, adapters and connections table, saving a token in Settings, VPN/PIA (not installed).

## Useful commands

- Screenshots without a display: `RUSTWARDEN_SHOTS=<dir> xvfb-run -a ./target/debug/rustwarden` (HOME set to a temp dir; `LIBGL_ALWAYS_SOFTWARE=1`).
- Compare both targets: `cargo check && cargo check --target x86_64-pc-windows-gnu`.
- Daemon probe: `python3` unix socket client to `/run/rustwarden/rustwarden.sock` (`{"id":1,"method":"ping"}`).

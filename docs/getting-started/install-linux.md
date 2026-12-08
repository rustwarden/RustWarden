# RustWarden on Linux

!!! warning "Beta"
    Linux support is **in beta**. Expect rough edges, and please [report them](https://github.com/rustwarden/RustWarden/issues). The VPN features in particular have had little real-world testing on Linux.

RustWarden runs on **Ubuntu 26.04** with GNOME on Wayland. Other Debian-based systems may work but are not what it is tested on.

## Installing

Download `RustWarden.deb` from the [latest release on GitHub](https://github.com/rustwarden/RustWarden/releases/latest) and install it from the folder you saved it to:

```bash
sudo apt install ./RustWarden.deb
```

The package adds:

- **The RustWarden service**, which starts by itself. It does the work that needs administrator rights: counting traffic, the firewall and bandwidth limits. The window runs as you and never asks for a password to do it.
- **The window**, in your application list as RustWarden.
- **A GNOME extension** that places RustWarden's alerts and connection prompts in the bottom right corner and lets you [block an app by clicking it](../firewall/index.md#block-an-app-by-clicking-it). The package switches it on and offers to log you out, because GNOME only loads a new extension when you sign in. Until then, popups appear inside the window and as desktop notifications.
- **AppArmor profiles** for the service and the window.

Only administrators (the `sudo` group) and members of the `rustwarden` group may use the service. A change to who that is applies within 30 seconds. To let another account use it:

```bash
sudo adduser USERNAME rustwarden
```

## Removing it

In RustWarden, open **Settings > Other > Backup > Uninstall RustWarden**. It asks for your password and removes the package, and can delete your settings and history too.

Or from a terminal:

```bash
sudo apt remove rustwarden
```

Removing the package stops the service, which lifts its blocking and removes its firewall rules and bandwidth limits. `sudo apt purge rustwarden` also deletes the saved rules.

If a rule locks you out and the window won't open, stopping the service lifts everything at once:

```bash
sudo systemctl stop rustwarden
```

## Updating

RustWarden checks for a new version when it starts and every few hours, and **RustWarden menu > Check for updates** checks straight away. When you accept an update, it downloads the package, checks its signature, asks for your password to install it and then restarts itself. See [Updates](../maintenance.md#updates).

You can also install a newer `.deb` yourself with the command under [Installing](#installing). A running RustWarden restarts itself once that has finished.

!!! note "Upgrading from 2.0.0"
    That version doesn't check for updates on Linux. Install the newer package with the command above, then **Exit** RustWarden from its tray icon and open it again. Later updates happen from inside RustWarden.

## What is different from Windows

### Not available on Linux

These are hidden on Linux rather than shown and failing.

| Windows feature | On Linux |
|---|---|
| Driver mode and its driver | Not needed. Download limits, host names, block by domain, forced DNS, QUIC fallback, packet capture, UDP flows in Live Connections and the network watch alerts work without it. |
| Simulating a bad connection (added delay and packet loss) | Not available. |
| Line speed settings for limit priorities | Not available. A priority only marks packets for routers that honour it. |
| Block Windows components | Windows only. |
| Importing another firewall app's rules | Windows only. |
| The Windows service and "Restart as administrator" | Replaced by the RustWarden service the package installs. |
| One row per service inside shared system processes | Not needed: each Linux service is its own program. |
| Translucent window, Mica and wallpaper tint | The window is opaque. |

### Works differently

- A refused connection waits until it times out instead of failing straight away.
- Bandwidth limits drop packets that go over the rate, so the program slows down to it.
- Live Connections lists UDP flows (QUIC, calls, games) without any driver: the service reads them from connection tracking, with their bytes. **End** on one drops its packets for 60 seconds, as on Windows.
- Popups also appear in the dock while they are open.
- The tray icon opens its menu on any click.
- Blocking by domain and forced DNS last while RustWarden is running.
- The journal takes the place of the Windows event log: `journalctl -t RustWarden`.

## Building from source

You need a recent Rust toolchain (1.97 or later) with the `wasm32-wasip1` target, and these packages:

```bash
sudo apt install pkg-config dpkg-dev libgtk-3-dev libwebkit2gtk-4.1-dev libayatana-appindicator3-dev libxkbcommon-dev libxkbcommon-x11-dev libxdo-dev
```

Then build the package, which is written to `dist/`:

```bash
sh packaging/linux/build-deb.sh
```

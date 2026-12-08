# Updates, backup and upkeep

## Updates

RustWarden checks for a new version when it starts and every few hours. If the check fails, it quietly does nothing. **RustWarden menu > Check for updates** checks straight away.

- Releases are read from the [GitHub releases](https://github.com/rustwarden/RustWarden/releases) of this project.
- Each download is checked against its **signed SHA-256 checksum** before it's installed.
- RustWarden restarts by itself once the update is installed.
- On **Linux**, the new `.deb` package is downloaded and checked, then you're asked for an administrator's password to install it. If you upgrade the package yourself (for example with `apt`) while RustWarden is running, it restarts itself a few seconds after the upgrade has finished. A window hidden in the tray stays hidden.

**Settings > Other > Updates > Update channel**:

| Channel | What you get |
|---|---|
| **Release** | Tested releases (recommended) |
| **Dev** | Alpha builds with the newest features. They may break. |

Switching from Dev back to Release installs the latest release at the next check. On the Dev channel, a **Run wizard** button re-runs the [first-run wizard](getting-started/install.md#the-first-run-wizard).

If the Windows service is installed and you run a **newer** `RustWarden.exe` than the service's copy, RustWarden offers to update the service first.

## Backup and restore

**Settings > Other > Backup > Back up rules and settings**

**Export…** saves to one JSON file:

- the programs you've blocked,
- your destination rules,
- all your settings.

The tamper-protection password is left out. Tokens and webhook addresses stay **encrypted for your Windows user**, so they only come back on the same Windows account.

**Import…** reads a file from Export:

- It shows a **summary first**, then applies only what's **different** from now, just like clicking the chips on the Firewall tab. It **never removes** anything.
- Settings are applied key by key. Settings the file doesn't have keep their current value, and ones this version can't read are skipped, so files from older or newer versions import without failing.
- Demo/Live mode and window position aren't changed.

Rules are named after the app, so export and import is how you keep them across a reinstall or after renaming the exe. It works in Demo mode too.

## Diagnostics bundle

**Settings > Other > Backup > Diagnostics > Save…** writes one `.zip` to attach to a bug report. You choose where it goes, and nothing is sent anywhere. It holds:

| File | What |
|---|---|
| `about.txt` | RustWarden's version, the system (Windows version, or the Linux distribution, kernel and session type), Live or Demo, and whether it runs elevated |
| `firewall.txt` | The firewall state RustWarden sees: whether it can read it, whether the system firewall is on, Block All / Prompt, and RustWarden's own rules |
| `windows-firewall.txt` *(Windows)* | `netsh advfirewall show allprofiles` |
| `service.txt` | The RustWarden service's status (`sc query` on Windows; `systemctl status` and the last 400 journal lines on Linux) |
| `nftables.txt` *(Linux)* | RustWarden's nftables table (`nft list table inet rustwarden`), read by the service |
| `apparmor.txt` *(Linux)* | AppArmor refusals of RustWarden's profiles since this boot, from the kernel log |
| `logs/` | The last 256 KB of each of RustWarden's own logs (see [Where are the logs?](troubleshooting.md#where-are-the-logs)) |

Your settings, password, tokens and webhook addresses are not included. Logs and rules do name programs, addresses and host names, so look through the zip before sharing it. On Linux the journal is readable by administrators (the `adm` and `systemd-journal` groups); for other users those files say they couldn't be read. In Demo mode the firewall and service files are samples and no system commands run.

## Clean up

RustWarden has no installer, so anything it downloads stays on disk. **Settings > Other > Backup > Clean up > Remove…** deletes:

- `speedtest-cli`,
- the GeoIP and ASN databases,
- the malicious IP and domain lists,
- any saved web sign-in sessions,

and switches off the features that used them (the Speedtest plugin and its schedule, the city map and database updates, Malicious IP protection). You can turn them back on in Settings and download again.

History, alerts, firewall rules and settings are kept. This can't be undone.

## Tamper protection

**Settings > General > Security > Tamper protection** (off by default).

Set a **password**, and **Settings**, **Exit** and **Restart** ask for it. It's meant for shared or family PCs.

- The password is stored **hashed** and sealed with DPAPI.
- Stopping the service from `services.msc` or `sc stop` also asks for it.
- An administrator can still end the process, but the service restarts itself a second later.
- **Remove** clears the password.

It deters casual changes. It isn't a defence against an administrator who's determined to remove it.

## The Windows service

**Settings > Other > Advanced > Windows service** installs or removes the service, which lets RustWarden open as administrator **without a UAC prompt**. Installing or removing it asks for administrator approval once, then restarts RustWarden. **Restart service** in the RustWarden and tray menus restarts the app.

## Window

**Settings > Other > General > Window > Reset window** puts the window back at its default size in the middle of the screen, in case it ever opens somewhere you can't see it.

## History and storage

**Settings > General > History**:

| Setting | Default | Notes |
|---|---|---|
| Traffic history | 30 days | How long Live mode keeps per-app traffic |
| Hardware history | 24 hours | CPU, memory, disk and GPU history (up to 30 days) |
| DNS log | on | Needs administrator rights |
| DNS log history | 7 days | |
| Clear traffic history… | | Deletes stored traffic; alerts, apps and devices are kept |

## Snapshots

**RustWarden menu > Save snapshot** saves a PNG of the current view, which is handy for bug reports.

## Uninstalling RustWarden

**Settings > Other > Backup > Uninstall RustWarden…** removes it, after listing what will go. Tick **Also delete my settings and history** to remove your data as well.

- **Windows:** removes RustWarden's firewall rules and limits, its driver, service and startup entry, then closes and names the exe to delete (RustWarden is a single file). It needs administrator rights.
- **Linux:** asks for your password and removes the package, which stops the service and lifts its blocking. From a terminal, `sudo apt remove rustwarden` does the same (`purge` also deletes the saved rules).

Rules made by Windows, other programs or by hand are never touched.

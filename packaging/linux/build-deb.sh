#!/bin/sh
# Builds dist/rustwarden_<version>_<arch>.deb from a release build.
#   sh packaging/linux/build-deb.sh            builds the release binary first
#   sh packaging/linux/build-deb.sh --no-build uses target/release as it is
set -eu
cd "$(dirname "$0")/../.."
[ "${1:-}" = --no-build ] || cargo build --release --locked

binary=${CARGO_TARGET_DIR:-target}/release/rustwarden
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
arch=$(dpkg --print-architecture)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/root
uuid=rustwarden-popups@rustwarden.github.io
here=packaging/linux

install -Dm755 "$binary" "$root/usr/bin/rustwarden"
strip "$root/usr/bin/rustwarden"
install -Dm644 $here/rustwarden.service "$root/usr/lib/systemd/system/rustwarden.service"
install -Dm644 $here/apparmor "$root/etc/apparmor.d/rustwarden"
install -Dm644 assets/linux/rustwarden.desktop "$root/usr/share/applications/rustwarden.desktop"
install -Dm644 assets/icon.png "$root/usr/share/icons/hicolor/256x256/apps/rustwarden.png"
for file in assets/linux/gnome-extension/$uuid/*; do
    install -Dm644 "$file" "$root/usr/share/gnome-shell/extensions/$uuid/$(basename "$file")"
done
install -Dm644 LICENCE.md "$root/usr/share/doc/rustwarden/copyright"

# The libraries the program is linked against, with the versions it needs.
mkdir -p "$work/shlibs/debian"
printf 'Source: rustwarden\n\nPackage: rustwarden\nArchitecture: any\n' >"$work/shlibs/debian/control"
linked=$(cd "$work/shlibs" && dpkg-shlibdeps -O "$root/usr/bin/rustwarden" 2>/dev/null | sed -n 's/^shlibs:Depends=//p')
[ -n "$linked" ] || { echo "dpkg-shlibdeps found no libraries (is dpkg-dev installed?)" >&2; exit 1; }
# Loaded while running, or run as programs.
loaded="libayatana-appindicator3-1, libxkbcommon0, libxkbcommon-x11-0, nftables, iproute2, curl, tar, zenity, libnotify-bin, pipewire-bin, pkexec, systemd"

mkdir -p "$root/DEBIAN"
cat >"$root/DEBIAN/control" <<CONTROL
Package: rustwarden
Version: $version
Section: net
Priority: optional
Architecture: $arch
Depends: $linked, $loaded
Recommends: gnome-shell
Installed-Size: $(du -sk "$root/usr" | cut -f1)
Maintainer: RustWarden <noreply@rustwarden.github.io>
Homepage: https://github.com/rustwarden/RustWarden
Description: Network monitor and firewall
 See every connection each program makes, block what you don't trust and cap bandwidth.
 A system service does the privileged work; the window runs as you.
CONTROL
echo /etc/apparmor.d/rustwarden >"$root/DEBIAN/conffiles"
for script in postinst prerm postrm; do
    install -m755 $here/$script "$root/DEBIAN/$script"
done

mkdir -p dist
package=dist/rustwarden_${version}_$arch.deb
chmod 755 "$root"
dpkg-deb --root-owner-group --build "$root" "$package" >/dev/null
echo "$package"

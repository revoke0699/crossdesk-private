#!/bin/sh
# Builds installable .ipk packages without the OpenWrt SDK: the agent is a
# static Go binary, and the LuCI app is architecture independent.
#
#   scripts/build-ipk.sh <openwrt-arch> <goarch> [GOARM=7|GOMIPS=softfloat ...]
#   scripts/build-ipk.sh aarch64_generic arm64
#   scripts/build-ipk.sh x86_64 amd64
#   scripts/build-ipk.sh mipsel_24kc mipsle GOMIPS=softfloat
#   scripts/build-ipk.sh arm_cortex-a7_neon-vfpv4 arm GOARM=7
set -eu

[ $# -ge 2 ] || { sed -n '2,10p' "$0"; exit 2; }
arch=$1
goarch=$2
shift 2
for setting in "$@"; do export "$setting"; done

root=$(cd "$(dirname "$0")/.." && pwd)
version=$(sed -n 's/^PKG_VERSION:=//p' "$root/openwrt/crossdesk-wol/Makefile")
release=$(sed -n 's/^PKG_RELEASE:=//p' "$root/openwrt/crossdesk-wol/Makefile")
out=${OUT:-$root/dist}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"

# pack <name> <architecture> <depends> <description> <data directory>
pack() {
	control=$work/control-$1
	mkdir -p "$control"
	cat > "$control/control" <<EOT
Package: $1
Version: $version-$release
Depends: $3
Source: https://github.com/kunkundi/crossdesk
SourceName: $1
License: GPL-3.0-only
Section: net
Architecture: $2
Installed-Size: $(du -sb "$5" | cut -f1)
Description: $4
EOT
	if [ "$1" = crossdesk-wol ]; then
		printf '%s\n' /etc/config/crossdesk-wol > "$control/conffiles"
		cat > "$control/postinst" <<'EOT'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
[ -x /etc/uci-defaults/90-crossdesk-wol ] && /etc/uci-defaults/90-crossdesk-wol && rm -f /etc/uci-defaults/90-crossdesk-wol
/etc/init.d/crossdesk-wol enable
/etc/init.d/crossdesk-wol restart
exit 0
EOT
		cat > "$control/prerm" <<'EOT'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/crossdesk-wol stop
/etc/init.d/crossdesk-wol disable
exit 0
EOT
	else
		cat > "$control/postinst" <<'EOT'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache
/etc/init.d/rpcd reload 2>/dev/null
exit 0
EOT
	fi
	chmod 0755 "$control"/p* 2>/dev/null || true
	package=$work/package-$1
	mkdir -p "$package"
	echo 2.0 > "$package/debian-binary"
	tar_flags="--numeric-owner --owner=0 --group=0 --sort=name"
	tar $tar_flags -czf "$package/control.tar.gz" -C "$control" .
	tar $tar_flags -czf "$package/data.tar.gz" -C "$5" .
	tar $tar_flags -czf "$out/${1}_${version}-${release}_$2.ipk" -C "$package" \
		./debian-binary ./data.tar.gz ./control.tar.gz
	echo "$out/${1}_${version}-${release}_$2.ipk"
}

files=$root/openwrt/crossdesk-wol/files
data=$work/agent
mkdir -p "$data/usr/bin" "$data/etc/config" "$data/etc/init.d" "$data/etc/uci-defaults"
(cd "$root/agent" && CGO_ENABLED=0 GOOS=linux GOARCH=$goarch \
	go build -trimpath -ldflags "-s -w -X main.version=$version" -o "$data/usr/bin/crossdesk-wol" .)
install -m 0600 "$files/crossdesk-wol.config" "$data/etc/config/crossdesk-wol"
install -m 0755 "$files/crossdesk-wol.init" "$data/etc/init.d/crossdesk-wol"
install -m 0755 "$files/crossdesk-wol.defaults" "$data/etc/uci-defaults/90-crossdesk-wol"
pack crossdesk-wol "$arch" "libc, ca-bundle" "CrossDesk Wake-on-LAN agent" "$data"

luci=$root/openwrt/luci-app-crossdesk-wol
data=$work/luci
mkdir -p "$data/www"
cp -R "$luci/htdocs/." "$data/www/"
cp -R "$luci/root/." "$data/"
pack luci-app-crossdesk-wol all "libc, crossdesk-wol, luci-base" \
	"LuCI support for the CrossDesk Wake-on-LAN agent" "$data"

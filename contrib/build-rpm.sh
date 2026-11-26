#!/bin/bash
#
# Build the plugin RPM. Run inside an EL9 container (AlmaLinux, Rocky, RHEL
# UBI with EPEL), as the CI does; contrib/build-el9-epel.sh runs it locally.
#
# Configures and compiles a strongSwan source package as its spec does, then
# builds the plugin against that tree and packages it.
#
# Usage:
#     contrib/build-rpm.sh [strongswan version-release]   # e.g. 6.0.6-1.el9
#     STRONGSWAN_SRPM=/path/to/strongswan-6.1.0-0.1.el9.src.rpm contrib/build-rpm.sh
#     -> out/*.rpm, out/BUILT_AGAINST
#
# Without STRONGSWAN_SRPM, builds against EPEL's strongswan package: the given
# version, or EPEL's current one.
#
set -euo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${1:-}"
NAME=strongswan-psk-radius
PLUGIN_VERSION=$(sed -n 's/^Version:[[:space:]]*//p' "$SRC/packaging/$NAME.spec")

dnf -y -q install epel-release dnf-plugins-core rpm-build gcc make
dnf config-manager --set-enabled crb

[ -z "${STRONGSWAN_SRPM:-}" ] || STRONGSWAN_SRPM=$(realpath "$STRONGSWAN_SRPM")
WORK=$(mktemp -d)
cd "$WORK"
if [ -n "${STRONGSWAN_SRPM:-}" ]; then
	cp "$STRONGSWAN_SRPM" .
else
	dnf -y -q download --source --enablerepo=epel-source "strongswan${VERSION:+-$VERSION}"
fi
SRPM=$(ls strongswan-*.src.rpm)
dnf -y -q builddep "./$SRPM"
rpm -i "./$SRPM"

# %build only: the configured and compiled tree provides config.h and the libraries.
SPECS=$(rpm --eval '%{_specdir}')
rpmbuild -bc --nocheck "$SPECS/strongswan.spec" > "$WORK/rpmbuild-strongswan.log" 2>&1 ||
	{ tail -50 "$WORK/rpmbuild-strongswan.log"; exit 1; }
TREE=$(dirname "$(find "$(rpm --eval '%{_builddir}')" -maxdepth 3 -name config.h -path '*strongswan*' | head -1)")

EVR=$(rpm -qp --qf '%{VERSION}-%{RELEASE}' "./$SRPM" 2>/dev/null)
VER=$(rpm -qp --qf '%{VERSION}' "./$SRPM" 2>/dev/null)

tar -czf "$(rpm --eval '%{_sourcedir}')/$NAME-$PLUGIN_VERSION.tar.gz" \
	--transform "s,^,$NAME-$PLUGIN_VERSION/," -C "$SRC" \
	Makefile LICENSE README.md src packaging examples
rpmbuild -bb "$SRC/packaging/$NAME.spec" \
	--define "strongswan_src $TREE" \
	--define "strongswan_evr $EVR" \
	--define "strongswan_ver $VER"

mkdir -p "$SRC/out"
find "$(rpm --eval '%{_rpmdir}')" -name "$NAME-*.rpm" -exec cp {} "$SRC/out/" \;
echo "strongswan-$EVR" > "$SRC/out/BUILT_AGAINST"
ls -la "$SRC/out"

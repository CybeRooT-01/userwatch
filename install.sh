#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Lancez : sudo ./install.sh" >&2; exit 1; }
SRC="$(cd "$(dirname "$0")" && pwd)"

if [[ -r /etc/os-release ]]; then
    . /etc/os-release
    echo "Système détecté : ${PRETTY_NAME:-${ID:-inconnu}}"
fi

if command -v apt-get >/dev/null 2>&1; then
    echo "Gestionnaire détecté : apt-get"
    export DEBIAN_FRONTEND=noninteractive
    export NEEDRESTART_MODE=l 
    apt-get update -qq
    apt-get install -y --no-install-recommends --no-upgrade auditd python3 python3-venv
elif command -v dnf >/dev/null 2>&1; then
    echo "Gestionnaire détecté : dnf"
    dnf install -y audit python3
elif command -v yum >/dev/null 2>&1; then
    echo "Gestionnaire détecté : yum"
    yum install -y audit python3
elif command -v pacman >/dev/null 2>&1; then
    echo "Gestionnaire détecté : pacman"
    pacman -S --noconfirm --needed audit python
elif command -v zypper >/dev/null 2>&1; then
    echo "Gestionnaire détecté : zypper"
    zypper --non-interactive install --no-recommends audit python3
elif command -v apk >/dev/null 2>&1; then
    echo "Gestionnaire détecté : apk"
    apk add --no-cache audit python3 py3-pip
else
    echo "Gestionnaire de paquets non pris en charge." >&2
    echo "Installez manuellement auditd/audit, python3 et venv, puis relancez." >&2
    exit 1
fi

python3 -m venv /opt/userwatch/venv
/opt/userwatch/venv/bin/pip install -q -r "$SRC/requirements.txt"
SITE="$(/opt/userwatch/venv/bin/python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')"
rm -rf "$SITE/userwatch"
cp -r "$SRC/userwatch" "$SITE/userwatch"
printf '#!/bin/sh\nexec /opt/userwatch/venv/bin/python -I -m userwatch "$@"\n' > /usr/local/bin/userwatch
chmod 755 /usr/local/bin/userwatch

if command -v systemctl >/dev/null 2>&1; then
    systemctl enable --now auditd 2>/dev/null || echo "Vérifiez auditd : systemctl status auditd"
elif command -v rc-update >/dev/null 2>&1 && command -v rc-service >/dev/null 2>&1; then
    rc-update add auditd default 2>/dev/null || true
    rc-service auditd start 2>/dev/null || echo "Vérifiez auditd : rc-service auditd status"
else
    echo "Vérifiez manuellement que le service auditd est actif."
fi

echo "Installé. Ensuite : sudo userwatch add <compte> && sudo userwatch dash"

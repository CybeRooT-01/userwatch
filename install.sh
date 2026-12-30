#!/usr/bin/env bash
# Installation de UserWatch (Ubuntu/Debian). Ne redémarre aucun service applicatif.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Lancez : sudo ./install.sh" >&2; exit 1; }
SRC="$(cd "$(dirname "$0")" && pwd)"
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=l   # needrestart : lister seulement, ne rien redémarrer en production
apt-get update -qq
apt-get install -y --no-install-recommends --no-upgrade auditd python3 python3-venv
python3 -m venv /opt/userwatch/venv
/opt/userwatch/venv/bin/pip install -q -r "$SRC/requirements.txt"
SITE="$(/opt/userwatch/venv/bin/python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')"
rm -rf "$SITE/userwatch"
cp -r "$SRC/userwatch" "$SITE/userwatch"
printf '#!/bin/sh\nexec /opt/userwatch/venv/bin/python -I -m userwatch "$@"\n' > /usr/local/bin/userwatch
chmod 755 /usr/local/bin/userwatch
systemctl enable --now auditd 2>/dev/null || echo "Vérifiez auditd : systemctl status auditd"
echo "Installé. Ensuite : sudo userwatch add <compte> && sudo userwatch dash"

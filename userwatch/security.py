"""Assainissement, masquage des secrets et niveaux de gravité."""
from __future__ import annotations

import os
import re
import unicodedata

NORMAL, SENSITIVE, CRITICAL = 0, 1, 2

SECRET_FLAGS = {"--password", "--passwd", "--token", "--secret", "--api-key", "--client-secret"}
P_PROGRAMS = {"mysql", "mariadb", "mysqldump", "mysqladmin", "sshpass"}
INLINE = [
    (re.compile(r"(?i)([\w.\-]*(?:password|passwd|pwd|secret|token|api[_\-]?key|access[_\-]?key)[\w.\-]*[=:]\s*)(?![/*])([^\s&;'\"]+)"), r"\1****"),
    (re.compile(r"(?i)(authorization:\s*(?:bearer|basic|token)?\s*)[^\s'\"]+"), r"\1****"),
    (re.compile(r"(\w+://[^/\s:@]+:)[^@\s]+@"), r"\1****@"),
    (re.compile(r"(?i)(\b(?:mysql|mariadb|mysqldump)\b[^;|&]*?\s-p)(?![\s*])\S+"), r"\1****"),
]

CRITICAL_CMD = re.compile(
    r"(^|[;&|]\s*)(sudo\s+)?(\S*/)?("
    r"rm\s+(\S+\s+)*-\w*[rRf]|(docker|docker-compose)\b.*\s(rm|rmi|down|prune|stop|kill)\b|"
    r"systemctl\s+(\S+\s+)*(stop|disable|mask|restart|kill)\b|service\s+\S+\s+(stop|restart)|"
    r"(reboot|shutdown|poweroff|halt|mkfs\S*|fdisk|wipefs|shred|truncate|userdel|visudo|auditctl|"
    r"augenrules|iptables|nft|ufw|kill|pkill|killall)\b|dd\b.*\sof=|chmod\b.*\b777\b)"
)
SENSITIVE_CMD = re.compile(
    r"^(sudo|su|docker|docker-compose|apt|apt-get|dpkg|pip3?|npm|systemctl|chmod|chown|mv|cp|rm|sed|"
    r"tee|vim?|nano|crontab|usermod|useradd|passwd|scp|rsync|curl|wget|git)\b"
)
CRITICAL_PATH = re.compile(
    r"^/etc/(sudoers|passwd|shadow|group|ssh|audit|pam\.d|systemd|cron|docker)|"
    r"(docker-compose|compose)[^/]*\.ya?ml$|traefik|acme\.json|(^|/)\.env(\.|$)"
)


def clean(text: str) -> str:
    """Neutralise les séquences d'échappement qu'un utilisateur glisserait dans un argument."""
    return "".join(
        c if not unicodedata.category(c).startswith("C") else f"\\x{ord(c):02x}" for c in text
    )


def mask(argv: list) -> list:
    out, hide_next, program = [], False, ""
    for arg in argv:
        base = os.path.basename(arg)
        if hide_next:
            out.append("****")
            hide_next = False
            continue
        if base in P_PROGRAMS or base in ("docker", "curl"):
            program = base
        if arg in SECRET_FLAGS or (program in ("sshpass", "docker") and arg == "-p" and (program == "sshpass" or "login" in argv)) \
                or (program == "curl" and arg in ("-u", "--user")):
            hide_next = True
        elif program in P_PROGRAMS and arg.startswith("-p") and len(arg) > 2:
            arg = "-p****"
        for pattern, repl in INLINE:
            arg = pattern.sub(repl, arg)
        out.append(arg)
    return out


def command_severity(line: str) -> int:
    head, _, rest = line.partition(" ")
    normalized = f"{os.path.basename(head)} {rest}".strip()
    if CRITICAL_CMD.search(normalized):
        return CRITICAL
    return SENSITIVE if SENSITIVE_CMD.search(normalized) else NORMAL


def path_severity(path: str, operation: str) -> int:
    return CRITICAL if operation == "suppression" or CRITICAL_PATH.search(path) else SENSITIVE

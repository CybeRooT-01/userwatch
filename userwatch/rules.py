"""Règles auditd : ajout et retrait ciblés, sans jamais vider les règles des autres."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess

RULES_DIR = "/etc/audit/rules.d"


def rules_file(uid: int) -> str:
    return f"{RULES_DIR}/70-userwatch-{uid}.rules"


def build_rules(uid: int, paths: list, exit_codes: bool = True, machine: str | None = None) -> list:
    machine = machine or platform.machine()
    arches = ["b64", "b32"] if machine == "x86_64" else ["b64"]
    rules = []
    for arch in arches:
        head = f"-a always,exit -F arch={arch}"
        rules.append(f"{head} -S execve,execveat -F auid={uid} -F key=uw_{uid}_exec")
        rules.append(f"{head} -S execve,execveat -F uid={uid} -F auid=4294967295 -F key=uw_{uid}_exec")
        if exit_codes:
            rules.append(f"{head} -S exit_group -F auid={uid} -F key=uw_{uid}_exit")
        for path in paths:
            kind = "dir" if os.path.isdir(path) else "path"
            rules.append(f"{head} -F {kind}={path} -F perm=wa -F auid={uid} -F key=uw_{uid}_file")
    return rules


def _auditctl(args: list) -> subprocess.CompletedProcess:
    return subprocess.run(["auditctl", *args], capture_output=True, text=True, timeout=10)


def usable_paths(paths: list) -> tuple:
    good, skipped = [], []
    for path in dict.fromkeys(os.path.abspath(p) for p in paths):
        ok = os.path.exists(path) and path != "/" and not any(c.isspace() for c in path)
        (good if ok else skipped).append(path)
    return good, skipped


def remove(uid: int) -> int:
    """Retire uniquement les règles listées dans notre fichier."""
    target = rules_file(uid)
    if not os.path.exists(target):
        return 0
    removed, failed = 0, []
    with open(target) as handle:
        for line in handle:
            if not line.startswith("-a "):
                continue
            done = _auditctl(["-d", *line.split()[1:]])
            if done.returncode == 0:
                removed += 1
            else:
                failed.append(done.stderr.strip())
    if _auditctl(["-s"]).stdout.find("enabled 2") >= 0:
        raise SystemExit("Règles verrouillées (-e 2) : retrait possible seulement après redémarrage. "
                         f"Supprimez {target} puis redémarrez.")
    os.unlink(target)
    if shutil.which("augenrules"):
        # Sans --load : régénère audit.rules sans recharger (donc sans effacer) les règles actives
        subprocess.run(["augenrules"], capture_output=True, timeout=30)
    return removed


def apply(uid: int, paths: list, exit_codes: bool = True) -> list:
    status = _auditctl(["-s"])
    if status.returncode:
        raise SystemExit(f"auditctl inaccessible : {status.stderr.strip()}")
    if "enabled 2" in status.stdout:
        raise SystemExit("Les règles auditd sont verrouillées (-e 2). Redémarrage nécessaire.")
    remove(uid)
    rules = build_rules(uid, paths, exit_codes)
    os.makedirs(RULES_DIR, exist_ok=True)
    # Écrit avant le chargement : un échec partiel reste réversible avec « remove »
    with open(rules_file(uid), "w") as handle:
        handle.write("# Géré par UserWatch\n" + "\n".join(rules) + "\n")
    os.chmod(rules_file(uid), 0o640)
    errors = []
    for rule in rules:
        done = _auditctl(rule.split())
        if done.returncode and "exists" not in done.stderr:
            errors.append(f"{rule} : {done.stderr.strip()}")
    return errors


def never_task() -> bool:
    loaded = _auditctl(["-l"]).stdout
    return "never,task" in loaded or "task,never" in loaded

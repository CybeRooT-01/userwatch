"""Transforme les événements auditd en activités attribuées à un utilisateur."""
from __future__ import annotations

import os
import shlex
from collections import deque
from dataclasses import dataclass, field

from .parser import Event, decode
from .security import CRITICAL, NORMAL, SENSITIVE, clean, command_severity, mask, path_severity

UNSET = 4294967295
ARCH_X86_64, ARCH_AARCH64, ARCH_I386 = "c000003e", "c00000b7", "40000003"
SYSCALLS = {
    ARCH_X86_64: {2: "open", 59: "execve", 76: "truncate", 77: "ftruncate", 82: "rename", 83: "mkdir",
                  84: "rmdir", 85: "creat", 86: "link", 87: "unlink", 88: "symlink", 90: "chmod",
                  91: "fchmod", 92: "chown", 93: "fchown", 94: "lchown", 188: "setxattr",
                  231: "exit_group", 257: "openat", 258: "mkdirat", 260: "fchownat", 263: "unlinkat",
                  264: "renameat", 265: "linkat", 266: "symlinkat", 268: "fchmodat", 316: "renameat2",
                  322: "execveat", 437: "openat2"},
    ARCH_AARCH64: {5: "setxattr", 34: "mkdirat", 35: "unlinkat", 36: "symlinkat", 37: "linkat",
                   38: "renameat", 45: "truncate", 46: "ftruncate", 52: "fchmod", 53: "fchmodat",
                   54: "fchownat", 55: "fchown", 56: "openat", 94: "exit_group", 221: "execve",
                   276: "renameat2", 281: "execveat", 437: "openat2"},
    ARCH_I386: {5: "open", 10: "unlink", 11: "execve", 15: "chmod", 38: "rename", 252: "exit_group",
                295: "openat", 301: "unlinkat", 302: "renameat", 353: "renameat2", 358: "execveat"},
}


@dataclass
class Activity:
    kind: str            # cmd | file | sudo | ssh | alert | exit
    ts: float
    serial: int
    text: str            # commande, chemin ou description
    severity: int = NORMAL
    auid: int = UNSET
    uid: int = UNSET
    euid: int = UNSET
    pid: int = 0
    ppid: int = 0
    tty: str = ""
    ses: str = ""
    result: str = ""
    operation: str = ""
    process: str = ""
    cwd: str = ""
    addr: str = ""
    attribution: str = "auid"
    argv: list = field(default_factory=list)
    raw: list = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.kind}:{self.ts}:{self.serial}:{self.text}"


def number(fields: dict, name: str, default: int = UNSET) -> int:
    try:
        return int(fields.get(name, ""))
    except ValueError:
        return default


class Interpreter:
    def __init__(self, uid: int, username: str, paths=(), mask_secrets: bool = True):
        self.uid, self.username, self.mask_secrets = uid, username, mask_secrets
        self.paths = [os.path.normpath(p) for p in paths]

    def attribution(self, auid: int, uid: int) -> str:
        if auid == self.uid:
            return "auid"
        if uid != self.uid:
            return ""
        return "uid (sans session)" if auid == UNSET else f"uid (session de l'auid {auid})"

    def interpret(self, event: Event) -> list:
        syscall = event.first("SYSCALL")
        if event.first("CONFIG_CHANGE") is not None:
            return self._config(event)  # jamais compté comme commande ou fichier
        if syscall is None:
            return self._user_record(event)
        auid, uid = number(syscall, "auid"), number(syscall, "uid")
        attribution = self.attribution(auid, uid)
        if not attribution:
            return []
        name = syscall.get("SYSCALL") or SYSCALLS.get(syscall.get("arch"), {}).get(
            number(syscall, "syscall", -1), "")
        cwd = decode((event.first("CWD") or {}).get("cwd"))
        base = dict(ts=event.ts, serial=event.serial, auid=auid, uid=uid,
                    euid=number(syscall, "euid"), pid=number(syscall, "pid", 0),
                    ppid=number(syscall, "ppid", 0), tty=syscall.get("tty", "").strip("()").replace("none", ""),
                    ses=syscall.get("ses", ""), attribution=attribution, cwd=clean(cwd),
                    process=clean(decode(syscall.get("exe"))), raw=event.raw)
        if name == "exit_group":
            try:
                status = int(syscall.get("a0", ""), 16) & 0xFF
            except ValueError:
                return []
            return [Activity(kind="exit", text="", result=str(status), **base)]
        if event.first("EXECVE") is not None or name in ("execve", "execveat"):
            return [self._command(event, syscall, base)]
        return self._files(event, syscall, name, cwd, base)

    def _argv(self, event: Event):
        parts: dict = {}
        for record in event.all("EXECVE"):
            parts.update(record)
        if "argc" not in parts:
            title = decode((event.first("PROCTITLE") or {}).get("proctitle"))
            return ([title] if title else [decode(event.first("SYSCALL").get("exe"))]), False
        argv, complete = [], True
        for i in range(min(number(parts, "argc", 0), 4096)):
            if f"a{i}" in parts:
                argv.append(decode(parts[f"a{i}"]))
                continue
            # argument long découpé : a1[0]=..., a1[1]=... On concatène avant de décoder.
            chunks, j = [], 0
            while f"a{i}[{j}]" in parts:
                chunks.append(parts[f"a{i}[{j}]"])
                j += 1
            if not chunks:
                argv.append("<manquant>")
                complete = False
            elif chunks[0].startswith('"'):
                argv.append("".join(c.strip('"') for c in chunks))
            else:
                argv.append(decode("".join(chunks)))
        return argv, complete

    def _command(self, event, syscall, base) -> Activity:
        argv, complete = self._argv(event)
        if self.mask_secrets:
            argv = mask(argv)
        argv = [clean(a) for a in argv]
        text = shlex.join(argv)
        if syscall.get("success") == "no":
            result = f"échec exec ({syscall.get('exit', '?')})"
        else:
            result = ""  # le code retour arrive avec exit_group
        severity = command_severity(" ".join(argv))
        activity = Activity(kind="cmd", text=text, argv=argv, severity=severity, result=result,
                            operation="" if complete else "incomplet", **base)
        if self.mask_secrets:
            activity.raw = []  # les lignes brutes contiendraient les secrets
        return activity

    def _files(self, event, syscall, name, cwd, base) -> list:
        if name in ("open", "openat"):
            try:
                flags = int(syscall.get("a1" if name == "open" else "a2", ""), 16)
            except ValueError:
                return []
            if not flags & 0x243:  # lecture seule
                return []
        records = event.all("PATH")
        parent = next((decode(r.get("name")) for r in records if r.get("nametype") == "PARENT"), "")
        found = []
        for record in records:
            nametype, path = record.get("nametype"), decode(record.get("name"))
            if nametype == "PARENT" or not path:
                continue
            if parent and "/" not in path:
                path = os.path.join(parent, path)
            path = os.path.normpath(os.path.join(cwd or "/", path))
            found.append((nametype, path))
        ours = "uw_" in decode(syscall.get("key"))
        watched = any(p == w or p.startswith(w + "/") for _, p in found for w in self.paths)
        if not found or not (watched or (ours and not self.paths)):
            return []
        if any(os.path.basename(p) == "4913" or p.endswith((".swp", ".swx", "~")) for _, p in found) \
                and not name.startswith("rename"):
            return []
        kinds = [n for n, _ in found]
        if name.startswith("rename"):
            operation = "renommage"
            text = f"{found[0][1]} → {found[-1][1]}"
            target = found[-1][1]
        else:
            target = found[-1][1]
            text = target
            if "DELETE" in kinds:
                operation = "suppression"
            elif "CREATE" in kinds:
                operation = "création"
            elif "chmod" in name or "xattr" in name:
                operation = "permissions/attributs"
            elif "chown" in name:
                operation = "propriétaire"
            else:
                operation = "écriture"
        result = "ok" if syscall.get("success") != "no" else f"refusé ({syscall.get('exit', '?')})"
        severity = max(path_severity(p, operation) for _, p in found)
        return [Activity(kind="file", text=clean(text), operation=operation, result=result,
                         severity=severity, **base)]

    def _user_record(self, event) -> list:
        out = []
        for record in event.records:
            f, rtype = record.fields, record.type
            auid, uid = number(f, "auid"), number(f, "uid")
            exe = decode(f.get("exe"))
            base = dict(ts=event.ts, serial=event.serial, auid=auid, uid=uid, euid=uid,
                        pid=number(f, "pid", 0), ses=f.get("ses", ""), raw=event.raw,
                        tty=clean(f.get("terminal", "").strip('"')), process=clean(exe))
            ok = f.get("res", "").strip("'") in ("success", "1", "yes")
            result = "ok" if ok else "échec"
            if rtype == "USER_CMD" and (attribution := self.attribution(auid, uid)):
                command = decode(f.get("cmd"))
                if self.mask_secrets:
                    command = " ".join(mask(command.split(" ")))
                    base["raw"] = []
                command = clean(command)
                out.append(Activity(kind="sudo", text=command, result=result, attribution=attribution,
                                    cwd=clean(decode(f.get("cwd"))),
                                    severity=max(SENSITIVE, command_severity(command)), **base))
            elif rtype == "USER_AUTH" and exe.endswith("/sudo") and not ok and self.attribution(auid, uid):
                out.append(Activity(kind="sudo", text="authentification sudo refusée", result=result,
                                    severity=CRITICAL, **base))
            elif "sshd" in exe and (decode(f.get("acct")) == self.username or auid == self.uid
                                    or number(f, "id") == self.uid):
                action = {"USER_START": "connexion", "USER_END": "déconnexion"}.get(rtype)
                if rtype in ("USER_AUTH", "USER_LOGIN") and not ok:
                    action = "échec de connexion"
                if action:
                    addr = f.get("addr", "").strip('"')
                    out.append(Activity(kind="ssh", text=action, result=result,
                                        addr=clean("" if addr == "?" else addr),
                                        severity=CRITICAL if "échec" in action else NORMAL, **base))
        return out

    def _config(self, event) -> list:
        change = event.first("CONFIG_CHANGE")
        source = event.first("SYSCALL") or change
        if number(source, "auid") != self.uid:
            return []
        return [Activity(kind="alert", ts=event.ts, serial=event.serial, auid=self.uid,
                         text="L'utilisateur a modifié la configuration d'audit", severity=CRITICAL,
                         ses=change.get("ses", ""), raw=event.raw)]


class Store:
    """Historique borné en mémoire ; l'historique long reste dans les fichiers auditd."""

    def __init__(self, limit: int = 10000):
        self.items = {k: deque(maxlen=limit) for k in ("cmd", "file", "sudo", "ssh", "alert")}
        self.counts = dict.fromkeys(self.items, 0)
        self.running: dict = {}    # pid -> dernière commande, pour le code retour
        self.sessions: dict = {}   # ses -> IP
        self.ssh_seen: deque = deque(maxlen=2000)
        self.version = 0

    def add(self, activity: Activity) -> None:
        if activity.kind == "exit":
            command = self.running.pop(activity.pid, None)
            if command and command.ses == activity.ses and not command.result:
                command.result = activity.result
                self.version += 1
            return
        if activity.kind == "ssh":
            failed = "échec" in activity.text
            dedupe = (activity.text, activity.pid if failed else activity.ses, activity.addr)
            if dedupe in self.ssh_seen:
                return
            self.ssh_seen.append(dedupe)
            if activity.text == "connexion":
                self.sessions[activity.ses] = activity.addr
        if activity.kind == "cmd":
            self.running[activity.pid] = activity
            if len(self.running) > 5000:
                self.running.pop(next(iter(self.running)))
        self.items[activity.kind].append(activity)
        self.counts[activity.kind] += 1
        self.version += 1

    def recent(self, kind: str | None = None) -> list:
        source = self.items[kind] if kind else [a for q in self.items.values() for a in q]
        return sorted(source, key=lambda a: (a.ts, a.serial), reverse=True)

    @property
    def total(self) -> int:
        return sum(self.counts.values())

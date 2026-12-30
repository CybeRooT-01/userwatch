"""Sources de données : audit.log, processus, Docker, état d'auditd. Lecture seule."""
from __future__ import annotations

import json
import logging
import os
import subprocess
import time

import psutil

log = logging.getLogger("userwatch")


class Tailer:
    """Suit audit.log sans le relire, en survivant à la rotation."""

    def __init__(self, path: str, history_bytes: int, chunk: int = 2 * 1024 * 1024):
        self.path, self.history, self.chunk = path, history_bytes, chunk
        self.fh = None
        self.partial = b""
        self.backlog: list = []
        self.more = False

    def _open(self, offset: int = 0):
        if self.fh:
            self.fh.close()
        self.fh = open(self.path, "rb")
        if offset > 0:
            self.fh.seek(offset - 1)
            self.fh.readline()  # se réaligner sur un début de ligne

    def _start(self):
        size = os.path.getsize(self.path)
        remaining = self.history - size
        index = 1
        while remaining > 0 and os.path.exists(f"{self.path}.{index}"):
            name = f"{self.path}.{index}"
            length = os.path.getsize(name)
            self.backlog.insert(0, (name, max(0, length - remaining)))
            remaining -= length
            index += 1
        self._open(max(0, size - self.history))

    def close(self):
        if self.fh:
            self.fh.close()
            self.fh = None

    def poll(self) -> list:
        """Retourne les nouvelles lignes complètes (volume borné par appel)."""
        if self.fh is None:
            self._start()
        if self.backlog:  # fichiers archivés, du plus ancien au plus récent
            name, offset = self.backlog.pop(0)
            with open(name, "rb") as old:
                old.seek(offset)
                data = old.read()
            self.more = True
            return data.decode("utf-8", "replace").splitlines()
        data = self.fh.read(self.chunk)
        self.more = len(data) == self.chunk
        lines = (self.partial + data).split(b"\n")
        self.partial = lines.pop()
        if not self.more:
            try:
                stat = os.stat(self.path)
            except FileNotFoundError:
                stat = None  # rotation en cours
            if stat:
                current = os.fstat(self.fh.fileno())
                if stat.st_ino != current.st_ino:
                    if current.st_size <= self.fh.tell():  # ancien fichier entièrement lu
                        self.partial = b""
                        self._open()
                    self.more = True
                elif stat.st_size < self.fh.tell():  # tronqué
                    self.partial = b""
                    self._open()
        return [line.decode("utf-8", "replace") for line in lines]


def processes(uid: int) -> list:
    """Processus dont le loginuid (donc même après sudo) ou l'UID réel est celui surveillé."""
    out = []
    attrs = ["pid", "ppid", "uids", "username", "create_time", "cmdline", "name", "memory_info"]
    for proc in psutil.process_iter(attrs):
        try:
            try:
                with open(f"/proc/{proc.pid}/loginuid") as handle:
                    loginuid = int(handle.read())
            except (OSError, ValueError):
                loginuid = -1
            info = proc.info
            real = info["uids"].real if info["uids"] else -1
            if loginuid != uid and real != uid:
                continue
            out.append(dict(
                pid=proc.pid, ppid=info["ppid"], user=info["username"] or "?",
                cpu=proc.cpu_percent(None),
                rss=(info["memory_info"].rss if info["memory_info"] else 0) / 1048576,
                age=max(0, time.time() - (info["create_time"] or time.time())),
                argv=info["cmdline"] or [f"[{info['name']}]"],
                attribution="loginuid" if loginuid == uid else "uid"))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return sorted(out, key=lambda p: (-p["cpu"], -p["rss"]))


def run(argv: list, timeout: int = 5) -> str:
    """Commandes fixes de diagnostic uniquement, sans shell. Jamais une commande observée."""
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.warning("%s indisponible : %s", argv[0], exc)
        return ""
    if done.returncode:
        log.warning("%s a retourné %s : %s", argv[0], done.returncode, done.stderr.strip()[:200])
        return ""
    return done.stdout


def audit_status(uid: int) -> dict:
    status = dict(line.split(None, 1) for line in run(["auditctl", "-s"]).splitlines() if " " in line)
    rules = run(["auditctl", "-l"])
    status["rules"] = sum(f"uw_{uid}_" in line for line in rules.splitlines())
    return status


DOCKER_ACTIONS = ("create", "start", "stop", "die", "kill", "destroy", "restart", "delete",
                  "untag", "prune", "update", "rename", "pause")


class DockerEvents:
    def __init__(self, lookback: int = 3600):
        self.since = int(time.time()) - lookback
        self.seen: dict = {}

    def poll(self) -> list:
        now = int(time.time())
        argv = ["docker", "events", "--since", str(self.since), "--until", str(now),
                "--format", "{{json .}}"]
        for action in DOCKER_ACTIONS:
            argv += ["--filter", f"event={action}"]
        out = []
        for line in run(argv).splitlines():
            try:
                event = json.loads(line)
                key = (event.get("timeNano"), event["Actor"]["ID"], event["Action"])
                if key in self.seen:
                    continue
                self.seen[key] = None
                attributes = event["Actor"].get("Attributes", {})
                out.append(dict(ts=event["timeNano"] / 1e9, type=event["Type"], action=event["Action"],
                                name=attributes.get("name") or event["Actor"]["ID"][:19]))
            except (ValueError, KeyError, TypeError):
                log.warning("événement docker illisible")
        while len(self.seen) > 4000:
            del self.seen[next(iter(self.seen))]
        self.since = now - 1
        return out


VERBS = {
    "create": {"run", "create", "up"}, "start": {"run", "start", "up", "restart"},
    "stop": {"stop", "down", "restart", "up"}, "die": {"stop", "kill", "down", "restart", "up", "rm"},
    "kill": {"kill", "stop", "down", "restart", "rm", "up"}, "destroy": {"rm", "down", "prune", "up", "run"},
    "delete": {"rmi", "rm", "prune", "down"}, "untag": {"rmi", "rm", "prune"},
    "restart": {"restart"},
}


def correlate(event: dict, commands: list, window: int = 60) -> str:
    """Heuristique temporelle : Docker ne transmet pas l'identité du client."""
    for command in commands:
        argv = command.argv
        if not argv or os.path.basename(argv[0]) not in ("docker", "docker-compose"):
            continue
        if -1 <= event["ts"] - command.ts <= window and VERBS.get(event["action"], set()) & set(argv):
            return f"probable (PID {command.pid})"
    return "non attribué"

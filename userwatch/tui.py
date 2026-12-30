"""Interface Textual. La lecture se fait dans un thread, l'affichage dans la boucle principale."""
from __future__ import annotations

import logging
import shlex
import time

from rich.text import Text
from textual import work
from textual.app import App
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import DataTable, Input, Static

from .banner import get_banner
from .model import UNSET, Interpreter, Store
from .parser import Assembler
from .security import CRITICAL, NORMAL, SENSITIVE, clean, command_severity, mask
from .sources import DockerEvents, Tailer, audit_status, correlate, processes

log = logging.getLogger("userwatch")
VIEWS = ["Dashboard", "Commandes", "Fichiers", "Sudo", "SSH", "Processus", "Docker"]
KINDS = {0: None, 1: "cmd", 2: "file", 3: "sudo", 4: "ssh"}
FILTERS = ["tout", "sensible et critique", "critique", "terminal interactif", "euid 0 (root)", "échecs"]
STYLES = {NORMAL: "", SENSITIVE: "yellow", CRITICAL: "bold red"}


def clock(ts: float) -> str:
    return time.strftime("%d/%m %H:%M:%S", time.localtime(ts))


def ident(value: int) -> str:
    return "-" if value == UNSET else str(value)


# (titre, largeur, largeur minimale du terminal, fonction). La dernière colonne s'étire.
COLUMNS = {
    0: [("Heure", 14, 0, lambda a: clock(a.ts)), ("Type", 5, 0, lambda a: a.kind),
        ("Activité", 0, 0, lambda a: f"{a.operation} {a.text}".strip())],
    1: [("Heure", 14, 0, lambda a: clock(a.ts)), ("auid", 5, 100, lambda a: ident(a.auid)),
        ("euid", 5, 0, lambda a: ident(a.euid)), ("PID", 7, 90, lambda a: str(a.pid)),
        ("PPID", 7, 120, lambda a: str(a.ppid)), ("TTY/ses", 10, 110, lambda a: f"{a.tty or '-'}/{a.ses}"),
        ("RC", 6, 80, lambda a: a.result or "?"), ("Commande et arguments", 0, 0, lambda a: a.text)],
    2: [("Heure", 14, 0, lambda a: clock(a.ts)), ("Opération", 12, 0, lambda a: a.operation),
        ("auid", 5, 110, lambda a: ident(a.auid)), ("Processus", 18, 100, lambda a: a.process),
        ("État", 8, 90, lambda a: a.result), ("Fichier", 0, 0, lambda a: a.text)],
    3: [("Heure", 14, 0, lambda a: clock(a.ts)), ("Origine", 7, 0, lambda a: ident(a.auid)),
        ("Statut", 6, 0, lambda a: a.result), ("Terminal", 10, 100, lambda a: a.tty),
        ("Commande sudo", 0, 0, lambda a: a.text)],
    4: [("Heure", 14, 0, lambda a: clock(a.ts)), ("Session", 7, 0, lambda a: a.ses),
        ("Adresse IP", 39, 0, lambda a: a.addr or "-"), ("Événement", 0, 0, lambda a: a.text)],
    5: [("PID", 7, 0, lambda p: str(p["pid"])), ("PPID", 7, 90, lambda p: str(p["ppid"])),
        ("Utilisateur", 10, 80, lambda p: p["user"]), ("CPU%", 6, 0, lambda p: f"{p['cpu']:.1f}"),
        ("RAM Mo", 7, 0, lambda p: f"{p['rss']:.0f}"),
        ("Durée", 9, 90, lambda p: f"{int(p['age'] // 3600)}h{int(p['age'] % 3600 // 60):02d}"),
        ("Ligne de commande", 0, 0, lambda p: p["line"])],
    6: [("Heure", 14, 0, lambda d: clock(d["ts"])), ("Type", 9, 80, lambda d: d["type"]),
        ("Action", 8, 0, lambda d: d["action"]), ("Ressource", 24, 0, lambda d: d["name"]),
        ("Attribution (heuristique)", 0, 0, lambda d: d["who"])],
}


class BannerScreen(ModalScreen):
    CSS = """
    BannerScreen { align: center middle; background: $surface 90%; }
    #banner { width: auto; height: auto; padding: 1 3; }
    """

    def __init__(self, banner: str, duration: float = 1.5):
        super().__init__()
        self.banner = banner
        self.duration = duration
        self._closed = False

    def compose(self):
        text = Text(self.banner, style="bold cyan", no_wrap=True)
        text.append("\n\nAppuyez sur une touche pour continuer…", style="dim")
        yield Static(text, id="banner")

    def on_mount(self):
        self.set_timer(self.duration, self.close)

    def close(self):
        if not self._closed:
            self._closed = True
            self.dismiss()

    def on_key(self, event):
        event.stop()
        self.close()

    def on_click(self):
        self.close()


class Detail(ModalScreen):
    BINDINGS = [("escape", "dismiss", "Fermer"), ("q", "dismiss", "Fermer"), ("enter", "dismiss", "Fermer")]
    CSS = "Detail { align: center middle; } #box { width: 90%; height: 80%; border: round $accent; background: $surface; padding: 1 2; }"

    def __init__(self, text: str):
        super().__init__()
        self.text = text

    def compose(self):
        with VerticalScroll(id="box"):
            yield Static(Text(self.text))


class UserWatch(App):
    CSS = """
    #tabs, #status { height: 1; background: $panel; }
    #summary { height: auto; padding: 0 1; }
    #search { display: none; }
    #search.open { display: block; }
    DataTable { height: 1fr; }
    """
    BINDINGS = [Binding(str(i + 1), f"view({i})", n) for i, n in enumerate(VIEWS)] + [
        Binding("slash", "search", "Rechercher"), Binding("f", "filter", "Filtre"),
        Binding("r", "refresh", "Rafraîchir"), Binding("n", "page(1)", "Page suivante"),
        Binding("p", "page(-1)", "Page précédente"), Binding("escape", "clear", "Effacer"),
        Binding("q", "quit", "Quitter")]

    def __init__(self, config: dict, username: str, uid: int, live: bool = True):
        super().__init__()
        self.config, self.username, self.uid, self.live = config, username, uid, live
        self.store = Store(config["max_events"])
        self.tailer = Tailer(config["audit_log"], config["history_mb"] * 1048576)
        self.assembler = Assembler()
        self.interpreter = Interpreter(uid, username, config["paths"], config["mask_secrets"])
        self.docker = DockerEvents() if live and config["docker_events"] else None
        self.view = self.filter = self.page = 0
        self.query_text = self.error = ""
        self.procs, self.containers, self.status = [], [], {}
        self.rows: dict = {}
        self.signature = None
        self.busy = False
        self.slow_at = 0.0

    def compose(self):
        yield Static(id="tabs")
        yield Static(id="summary")
        yield Input(placeholder="Rechercher (Entrée pour valider, Échap pour effacer)", id="search")
        yield DataTable(cursor_type="row", zebra_stripes=True)
        yield Static(id="status")

    def on_mount(self):
        self.query_one(DataTable).focus()
        self.set_interval(max(0.5, float(self.config["refresh_seconds"])), self.tick)
        self.tick()
        banner = get_banner()
        if banner:
            self.push_screen(BannerScreen(banner), lambda _: self.render_view())
        else:
            self.render_view()

    def tick(self, force: bool = False):
        if not self.busy:
            self.busy = True
            self.collect(force)

    @work(thread=True)
    def collect(self, force: bool):
        activities, procs, containers, status, error = [], None, None, None, ""
        try:
            events = []
            for line in self.tailer.poll():
                events += self.assembler.feed(line)
            events += self.assembler.flush()
            for event in events:
                try:
                    activities += self.interpreter.interpret(event)
                except Exception:  # un événement abîmé ne doit pas arrêter la surveillance
                    log.exception("événement %s ignoré", event.serial)
            if self.live:
                procs = processes(self.uid)
                for p in procs:
                    argv = mask(p["argv"]) if self.config["mask_secrets"] else p["argv"]
                    p["line"] = clean(shlex.join(argv))
                if force or time.monotonic() - self.slow_at > 10:
                    self.slow_at = time.monotonic()
                    status = audit_status(self.uid)
                    containers = self.docker.poll() if self.docker else None
        except Exception as exc:
            log.exception("échec de collecte")
            error = f"Erreur de collecte : {exc}"
        self.call_from_thread(self.apply, activities, procs, containers, status, error)

    def apply(self, activities, procs, containers, status, error):
        for activity in activities:
            self.store.add(activity)
        if procs is not None:
            self.procs = procs
        if containers:
            self.containers = (self.containers + containers)[-2000:]
        if status is not None:
            self.status = status
        self.error, self.busy = error, False
        self.render_view()
        if self.tailer.more:
            self.call_later(self.tick)

    def data(self) -> list:
        if self.view == 5:
            rows = [(str(p["pid"]), p, command_severity(p["line"])) for p in self.procs]
        elif self.view == 6:
            commands = self.store.recent("cmd")[:500]
            rows = []
            for i, d in enumerate(sorted(self.containers, key=lambda d: -d["ts"])):
                d = {**d, "who": correlate(d, commands)}
                bad = d["action"] in ("die", "kill", "destroy", "delete", "stop", "untag")
                rows.append((f"d{d['ts']}:{d['name']}:{d['action']}", d, CRITICAL if bad else NORMAL))
        else:
            rows = [(a.key, a, a.severity) for a in self.store.recent(KINDS[self.view])]
        columns, needle, mode = COLUMNS[self.view], self.query_text.lower(), FILTERS[self.filter]
        out = []
        for key, item, severity in rows:
            get = (lambda n: item.get(n)) if isinstance(item, dict) else (lambda n: getattr(item, n))
            if mode == "sensible et critique" and severity < SENSITIVE:
                continue
            if mode == "critique" and severity < CRITICAL:
                continue
            if self.view < 5:
                if mode == "terminal interactif" and not item.tty:
                    continue
                if mode == "euid 0 (root)" and item.euid != 0:
                    continue
                if mode == "échecs" and (item.result in ("", "ok", "0")):
                    continue
            if needle and needle not in " ".join(str(c[3](item)) for c in columns).lower():
                continue
            out.append((key, item, severity))
        return out

    def render_view(self, *_):
        if not self.is_mounted or len(self.screen_stack) > 1:
            return
        width = self.size.width
        tabs = Text()
        for i, name in enumerate(VIEWS):
            tabs.append(f" {i + 1}:{name if width >= 90 or i == self.view else name[:4]} ",
                        "reverse bold" if i == self.view else "dim")
        self.query_one("#tabs", Static).update(tabs)
        self.render_summary()
        rows = self.data()
        size = self.config["page_size"]
        pages = max(1, (len(rows) + size - 1) // size)
        self.page = max(0, min(self.page, pages - 1))
        shown = rows[self.page * size : (self.page + 1) * size]
        columns = [c for c in COLUMNS[self.view] if width >= c[2]]
        flex = max(20, width - sum(c[1] for c in columns) - 2 * len(columns) - 2)
        widths = [c[1] or flex for c in columns]
        cells = [(key, [str(c[3](item)) for c in columns], severity) for key, item, severity in shown]
        self.rows = {key: item for key, item, _ in shown}
        signature = (self.view, tuple(widths), repr(cells))
        if signature != self.signature:  # pas de redessin si rien n'a changé
            table = self.query_one(DataTable)
            old_key = None
            if table.row_count and table.cursor_row > 0:
                old_key = table.coordinate_to_cell_key((table.cursor_row, 0)).row_key.value
            with self.batch_update():
                table.clear(columns=True)
                for column, w in zip(columns, widths):
                    table.add_column(column[0], width=w)
                seen = set()
                for key, values, severity in cells:
                    if key in seen:
                        continue
                    seen.add(key)
                    table.add_row(*[Text(v, STYLES[severity], no_wrap=True, overflow="ellipsis")
                                    for v in values], key=key)
                if old_key in seen:
                    table.move_cursor(row=table.get_row_index(old_key))
            self.signature = signature
        bar = Text(f" {len(rows)} lignes · page {self.page + 1}/{pages} · filtre : {FILTERS[self.filter]}"
                   f" · recherche : {self.query_text or '-'} · / f r n p Entrée q", overflow="ellipsis", no_wrap=True)
        if self.error:
            bar = Text(" " + self.error, "bold white on red")
        self.query_one("#status", Static).update(bar)

    def render_summary(self):
        s, counts = self.status, self.store.counts
        text = Text()
        text.append(f"UserWatch · {self.username} (uid {self.uid})", "bold cyan")
        if not self.live:
            text.append(" · HORS LIGNE (fichier)", "yellow")
        elif s:
            healthy = s.get("enabled") in ("1", "2") and s.get("pid", "0") != "0"
            text.append(" · auditd ")
            text.append("actif" if healthy else "INACTIF", "green" if healthy else "bold red")
            if not s.get("rules"):
                text.append(" · AUCUNE RÈGLE UserWatch chargée", "bold red")
            if s.get("lost", "0") != "0":
                text.append(f" · {s['lost']} événements PERDUS", "bold red")
        if self.view == 0:
            text.append(f"\nÉvénements {self.store.total}  Commandes {counts['cmd']}  Sudo {counts['sudo']}  "
                        f"Fichiers {counts['file']}  SSH {counts['ssh']}  Processus actifs {len(self.procs)}")
            text.append(f"\nAlertes d'intégrité {counts['alert']}  Lignes malformées {self.assembler.malformed}"
                        f"  Rafraîchissement {self.config['refresh_seconds']} s\nDernières activités :", "dim")
        self.query_one("#summary", Static).update(text)

    def action_view(self, index: int):
        self.view, self.page = index, 0
        self.render_view()

    def action_filter(self):
        self.filter, self.page = (self.filter + 1) % len(FILTERS), 0
        self.render_view()

    def action_page(self, step: int):
        self.page += step
        self.render_view()

    def action_refresh(self):
        self.tick(force=True)

    def action_search(self):
        box = self.query_one(Input)
        box.add_class("open")
        box.focus()

    def action_clear(self):
        self.query_text = ""
        self.query_one(Input).value = ""
        self.close_search()

    def close_search(self):
        self.query_one(Input).remove_class("open")
        self.query_one(DataTable).focus()
        self.page = 0
        self.render_view()

    def on_input_submitted(self, event: Input.Submitted):
        self.query_text = event.value.strip()
        self.close_search()

    def on_resize(self):
        self.call_after_refresh(self.render_view)

    def on_data_table_row_selected(self, event: DataTable.RowSelected):
        item = self.rows.get(event.row_key.value)
        if item is None:
            return
        if isinstance(item, dict):
            text = "\n".join(f"{k} : {clean(str(v))}" for k, v in item.items() if k != "argv")
        else:
            fields = {"Heure": clock(item.ts), "Événement": item.serial, "Activité": item.text,
                      "Opération": item.operation, "Résultat / code retour": item.result or "inconnu",
                      "auid (origine)": ident(item.auid), "uid": ident(item.uid), "euid": ident(item.euid),
                      "PID / PPID": f"{item.pid} / {item.ppid}", "Terminal": item.tty, "Session": item.ses,
                      "IP SSH": item.addr or self.store.sessions.get(item.ses, ""),
                      "Répertoire": item.cwd, "Processus": item.process, "Attribution": item.attribution}
            text = "\n".join(f"{k} : {v}" for k, v in fields.items() if v != "")
            if item.argv:
                text += "\n\nArguments :\n" + "\n".join(f"  [{i}] {a}" for i, a in enumerate(item.argv))
            if item.raw:
                text += "\n\nEnregistrements bruts :\n" + "\n".join(clean(r) for r in item.raw)
        self.push_screen(Detail(text), lambda _: self.render_view())
"""Ligne de commande : add, dash, remove, uninstall, doctor."""
from __future__ import annotations

import argparse
import grp
import os
import pwd
import shutil
import sys

from . import banner, config as cfg
from . import rules, sources


def require_root():
    if os.geteuid() != 0:
        sys.exit("Droits root requis : relancez avec sudo.")


def account(name: str) -> pwd.struct_passwd:
    try:
        return pwd.getpwnam(name)
    except KeyError:
        sys.exit(f"Compte inconnu : {name}")


def compose_files() -> list:
    out = sources.run(["docker", "ps", "-a", "--format",
                       '{{.Label "com.docker.compose.project.config_files"}}'])
    return sorted({p for line in out.splitlines() for p in line.split(",") if p})


def add(args, config):
    require_root()
    user = account(args.user)
    if user.pw_uid == 0:
        sys.exit("Surveillez un compte individuel, pas root.")
    wanted = config["paths"] + args.path + args.env_file + (compose_files() if args.discover else [])
    paths, skipped = rules.usable_paths(wanted)
    errors = rules.apply(user.pw_uid, paths, config["capture_exit_codes"])
    config["paths"] = paths
    config["users"] = sorted(set(config["users"]) | {args.user})
    cfg.save(config)
    print(f"{args.user} (uid {user.pw_uid}) surveillé. Chemins : {', '.join(paths)}")
    for path in skipped:
        print(f"  ignoré (absent, « / » ou contient un espace) : {path}")
    for error in errors:
        print(f"  RÈGLE REFUSÉE : {error}")
    if rules.never_task():
        print("ALERTE : une règle « never,task » désactive l'audit des appels système.")
    groups = {g.gr_name for g in grp.getgrall() if args.user in g.gr_mem}
    if groups & {"docker", "sudo", "lxd"}:
        print(f"ATTENTION : membre de {', '.join(sorted(groups & {'docker', 'sudo', 'lxd'}))} "
              "(peut obtenir root et neutraliser la surveillance).")
    print("L'utilisateur doit se reconnecter pour garantir que son auid est positionné.")
    if errors:
        sys.exit(1)


def remove(args, config):
    require_root()
    count = rules.remove(account(args.user).pw_uid)
    config["users"] = [u for u in config["users"] if u != args.user]
    cfg.save(config)
    print(f"{count} règles UserWatch retirées pour {args.user}.")


def uninstall(args, config):
    require_root()
    if os.path.isdir(rules.RULES_DIR):
        for name in os.listdir(rules.RULES_DIR):
            if name.startswith("70-userwatch-") and name.endswith(".rules"):
                print(f"{name} : {rules.remove(int(name[13:-6]))} règles retirées")
    if args.purge:
        for path in ("/etc/userwatch", "/var/log/userwatch", "/opt/userwatch"):
            shutil.rmtree(path, ignore_errors=True)
        if os.path.exists("/usr/local/bin/userwatch"):
            os.unlink("/usr/local/bin/userwatch")
        print("UserWatch supprimé. auditd et ses autres règles sont conservés.")


def dash(args, config):
    name = args.user or (config["users"][0] if config["users"] else None)
    if not name:
        sys.exit("Aucun utilisateur. Lancez : sudo userwatch add <compte>")
    if args.log:
        config["audit_log"] = args.log
    else:
        require_root()
    if not os.access(config["audit_log"], os.R_OK):
        sys.exit(f"Journal illisible : {config['audit_log']} (auditd installé et actif ?)")
    user = account(name)
    from .tui import UserWatch
    UserWatch(config, name, user.pw_uid, live=not args.log).run()


def doctor(args, config):
    require_root()
    print(sources.run(["auditctl", "-s"]) or "auditctl indisponible")
    for name in config["users"]:
        status = sources.audit_status(account(name).pw_uid)
        print(f"{name} : {status['rules']} règles chargées")
    try:
        with open("/proc/self/loginuid") as handle:
            print(f"loginuid de cette session : {handle.read()} (4294967295 = pam_loginuid absent)")
    except OSError:
        print("loginuid indisponible : attribution par auid impossible")


def main():
    parser = argparse.ArgumentParser(prog="userwatch")
    sub = parser.add_subparsers(dest="command")
    p = sub.add_parser("add", help="surveiller un compte")
    p.add_argument("user")
    p.add_argument("--path", action="append", default=[], help="chemin sensible en plus")
    p.add_argument("--env-file", action="append", default=[])
    p.add_argument("--discover", action="store_true", help="ajouter les fichiers Compose existants")
    p = sub.add_parser("dash", help="ouvrir le tableau de bord")
    p.add_argument("user", nargs="?")
    p.add_argument("--log", help="analyser un autre fichier audit.log")
    sub.add_parser("remove", help="retirer les règles d'un compte").add_argument("user")
    sub.add_parser("uninstall", help="retirer toutes les règles UserWatch").add_argument(
        "--purge", action="store_true")
    sub.add_parser("doctor", help="diagnostic")
    banner.print_banner()
    args = parser.parse_args(sys.argv[1:] or ["dash"])
    cfg.setup_logging()
    {"add": add, "dash": dash, "remove": remove, "uninstall": uninstall,
     "doctor": doctor}[args.command](args, cfg.load())


if __name__ == "__main__":
    main()

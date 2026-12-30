"""Configuration persistante et journal de diagnostic."""
from __future__ import annotations

import json
import logging
import os
from logging.handlers import RotatingFileHandler

CONFIG = os.environ.get("UW_CONFIG", "/etc/userwatch/config.json")
DEFAULTS = {
    "users": [], "paths": ["/etc", "/var/www", "/opt"], "audit_log": "/var/log/audit/audit.log",
    "refresh_seconds": 2.0, "history_mb": 16, "max_events": 10000, "page_size": 200,
    "mask_secrets": True, "capture_exit_codes": True, "docker_events": True,
}


def load() -> dict:
    try:
        with open(CONFIG) as handle:
            return {**DEFAULTS, **json.load(handle)}
    except (FileNotFoundError, PermissionError):
        return dict(DEFAULTS)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Configuration illisible ({CONFIG}) : {exc}")


def save(config: dict) -> None:
    os.makedirs(os.path.dirname(CONFIG), mode=0o700, exist_ok=True)
    fd = os.open(CONFIG + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(config, handle, indent=2)
    os.replace(CONFIG + ".tmp", CONFIG)


def setup_logging() -> None:
    try:
        os.makedirs("/var/log/userwatch", mode=0o700, exist_ok=True)
        handler: logging.Handler = RotatingFileHandler(
            "/var/log/userwatch/userwatch.log", maxBytes=1_000_000, backupCount=3)
    except OSError:
        handler = logging.NullHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger = logging.getLogger("userwatch")
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

"""Chargement et affichage de la bannière ASCII depuis banner.txt."""
from __future__ import annotations

from pathlib import Path

BANNER_PATH = Path(__file__).with_name("banner.txt")


def get_banner() -> str:
    try:
        return BANNER_PATH.read_text(encoding="utf-8").strip("\n")
    except OSError:
        return ""


def print_banner() -> None:
    text = get_banner()
    if text:
        print(text)

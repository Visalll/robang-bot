"""Simple counters for Robang: how many files were checked and how many were flagged.

Only numbers are stored, never file names or contents. Group titles are kept so
you can show a business its own numbers. Private chats are stored by ID only.
"""
from __future__ import annotations

import json
import os
from datetime import date

from checker import DANGER, WARN

STATS_FILE = os.environ.get("STATS_FILE", "stats.json")


def _empty() -> dict:
    return {"checked": 0, "warn": 0, "danger": 0}


def _bump(bucket: dict, level: int) -> None:
    bucket["checked"] += 1
    if level == DANGER:
        bucket["danger"] += 1
    elif level == WARN:
        bucket["warn"] += 1


class Stats:
    def __init__(self, path: str = STATS_FILE) -> None:
        self.path = path
        try:
            with open(path, encoding="utf-8") as f:
                self.data = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            self.data = {}
        self.data.setdefault("since", date.today().isoformat())
        self.data.setdefault("total", _empty())
        self.data.setdefault("chats", {})

    def record(self, chat_id: int, chat_type: str, title: str | None, level: int) -> None:
        chat = self.data["chats"].setdefault(
            str(chat_id), {"type": chat_type, "since": date.today().isoformat(), **_empty()}
        )
        if chat_type != "private" and title:
            chat["title"] = title
        _bump(self.data["total"], level)
        _bump(chat, level)
        self.save()

    def chat(self, chat_id: int) -> dict | None:
        return self.data["chats"].get(str(chat_id))

    def groups(self) -> list[dict]:
        """Group/supergroup entries, busiest first."""
        gs = [c for c in self.data["chats"].values() if c.get("type") in ("group", "supergroup")]
        return sorted(gs, key=lambda c: c["checked"], reverse=True)

    def private_count(self) -> int:
        return sum(1 for c in self.data["chats"].values() if c.get("type") == "private")

    def business_count(self) -> int:
        return sum(1 for c in self.data["chats"].values() if c.get("type") == "business")

    def save(self) -> None:
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, ensure_ascii=False, indent=1)
        os.replace(tmp, self.path)  # never leaves a half-written file

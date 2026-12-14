"""Honeypot endpoint (لینوکس/مک): کاشتن فایل‌های تله با کاناری + رصد دسترسی"""

import os
import time
import uuid

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer


def _plant(cfg: dict, publish, dir: str) -> dict[str, str]:
    entries = {
        "Credentials.txt": "admin:Zx8!Kp2Q... (DECOY)",
        "db_backup.sql": "-- decoy dump\nINSERT INTO users (login, hash) VALUES ('root','x');",
        ".env": "DB_PASSWORD=canary-placeholder",
        "ssh_config": "Host prod\n  User deploy\n  IdentityFile ~/.ssh/id_rsa",
    }
    canaries: dict[str, str] = {}
    for name, content in entries.items():
        p = os.path.join(dir, name)
        c = f"CANARY-{uuid.uuid4().hex[:11]}"
        canaries[p] = c
        if not os.path.exists(p):
            with open(p, "w") as f:
                f.write(content + f"\n# canary: {c}\n")
        publish("honeypot.plant", {"canary": c, "path": p})
    return canaries


class _Handler(FileSystemEventHandler):
    def __init__(self, publish, canaries):
        self.publish = publish
        self.canaries = canaries

    def _touch(self, event, action):
        p = event.src_path
        if p not in self.canaries:
            return
        self.publish("honeypot.touch", {
            "canary": self.canaries[p], "path": p,
            "action": action, "proc": None,  # TODO فاز ۱
        })

    def on_modified(self, event):
        self._touch(event, "changed")

    def on_deleted(self, event):
        self._touch(event, "deleted")


def plant_and_watch(cfg: dict, publish) -> None:
    d = os.path.abspath(cfg.get("honeypot_dir", "/opt/itsentry/honeypot"))
    os.makedirs(d, exist_ok=True)
    canaries = _plant(cfg, publish, d)

    observer = Observer()
    observer.schedule(_Handler(publish, canaries), d, recursive=False)
    observer.start()
    print(f"[itsentry/honeypot] planted {len(canaries)} canaries in {d}")
    while observer.is_alive():
        time.sleep(60)

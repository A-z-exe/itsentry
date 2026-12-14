"""FIM با watchdog — هر تغییر فایل در مسیرهای حساس → fim.event"""

import hashlib
import os
import time

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer


class _Handler(FileSystemEventHandler):
    def __init__(self, publish, path, sensitive_prefixes):
        self.publish = publish
        self.path = path
        self.sensitive_prefixes = sensitive_prefixes
        self._last: dict[str, float] = {}

    def _emit(self, event, action):
        p = event.src_path
        if not p.startswith(self.sensitive_prefixes):
            return
        now = time.time()
        last = self._last.get(p, 0)
        self._last[p] = now
        if now - last < 2:      # debounce
            return
        sha, size = None, 0
        try:
            size = os.path.getsize(p)
            with open(p, "rb") as f:
                sha = hashlib.sha256(f.read()).hexdigest()
        except OSError:
            pass
        self.publish("fim.event", {
            "path": p, "action": action,
            "sha256": sha, "size": size, "proc": None,  # TODO فاز ۱: audit/ETW
        })

    def on_created(self, event):
        if not event.is_directory:
            self._emit(event, "created")

    def on_modified(self, event):
        if not event.is_directory:
            self._emit(event, "changed")

    def on_deleted(self, event):
        if not event.is_directory:
            self._emit(event, "deleted")


def watch(cfg: dict, publish) -> None:
    paths = cfg.get("sensitive_paths", [])
    observer = Observer()
    prefixes = tuple(os.path.abspath(p) for p in paths)
    for p in paths:
        if not os.path.isdir(p):
            print(f"[itsentry/fim] path not found, skipping: {p}")
            continue
        observer.schedule(_Handler(publish, p, prefixes), p, recursive=True)
        print(f"[itsentry/fim] watching {p}")
    observer.start()
    while observer.is_alive():
        time.sleep(60)

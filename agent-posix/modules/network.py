"""نمونه‌گیری شبکه به‌ازای پروسه + بررسی policy پنل‌های حساس.

TODO فاز ۱: بایت واقعی با /proc/net + socket inode mapping (لینوکس)
یا nettop/pymac (مک). فعلی: شاخص بر پایه تعداد اتصال.
"""

import socket
import time

import psutil


def _match_host(rem_ip: str, rem_port: int, policy: dict) -> bool | None:
    if rem_ip in ("0.0.0.0", "::", "127.0.0.1"):
        return False
    for p in policy:
        host = p.get("host", "")
        try:
            ip = socket.gethostbyname(host)
        except OSError:
            continue
        if rem_ip == ip or rem_ip == host:
            if p.get("port", 0) in (0, rem_port):
                return p
    return None


def monitor(cfg: dict, publish) -> None:
    interval = int(cfg.get("net_sample_sec", 10))
    policy = cfg.get("panel_policy", [])
    seen = set()
    while True:
        per_pid: dict[int, list[str]] = {}
        procs = {}
        try:
            for p in psutil.process_iter(["pid", "name"]):
                try:
                    conns = p.connections(kind="inet")
                    if not conns:
                        continue
                    procs[p.pid] = p.info["name"]
                    for c in conns:
                        if c.type == socket.SOCK_STREAM and c.status == "ESTABLISHED":
                            rem = f"{c.raddr[0]}:{c.raddr[1]}"
                            per_pid.setdefault(p.pid, []).append(rem)
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    continue
        except Exception:
            pass

        # policy check
        for pid, remotes in per_pid.items():
            for rem in remotes:
                key = (pid, rem)
                if key in seen:
                    continue
                seen.add(key)
                ip = rem.split(":")[0]
                port = int(rem.rsplit(":", 1)[-1]) if ":" in rem else 0
                hit = _match_host(ip, port, policy)
                if hit:
                    publish("policy.violation", {
                        "target": f"{hit.get('host')}:{hit.get('port')}",
                        "pid": pid,
                        "proc": procs.get(pid, "?"),
                    })

        top = sorted(per_pid.items(), key=lambda kv: len(kv[1]), reverse=True)[:5]
        publish("net.sample", {
            "total_conns": sum(len(v) for v in per_pid.values()),
            "top": [
                {"pid": pid, "name": procs.get(pid, "?"),
                 "conns": len(remotes), "remotes": remotes[:3]}
                for pid, remotes in top
            ],
            "note": "فاز ۰: شاخص بر پایه تعداد اتصال — بایت واقعی در فاز ۱",
        })
        time.sleep(interval)

"""itsentry Agent — Linux/macOS (فاز ۰)

اجرا:  sudo python agent.py -c config.json
systemd: /etc/systemd/system/itsentry.service
"""

import argparse
import getpass
import json
import platform
import threading
import time
import uuid

import paho.mqtt.client as mqtt
import psutil

from modules import fim, honeypot, network

CONFIG: dict = {}
_pub_lock = threading.Lock()


def load_config(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


class Agent:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.client = mqtt.Client(client_id=f"itsentry-{cfg['host_id']}")
        self.host_id = cfg["host_id"]

    def publish(self, etype: str, payload: dict) -> None:
        evt = {
            "host_id": self.host_id,
            "user": getpass.getuser(),
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "type": etype,
            "payload": payload,
        }
        with _pub_lock:
            self.client.publish(f"itsentry/{self.host_id}/{etype}", json.dumps(evt))

    def connect(self) -> None:
        self.client.connect(
            self.cfg["mqtt_host"],
            int(self.cfg.get("mqtt_port", 1883)),
            keepalive=30,
        )
        self.client.loop_start()

    def heartbeat_loop(self) -> None:
        while True:
            self.publish("heartbeat", {
                "machine": platform.node(),
                "os": platform.system().lower(),
                "os_ver": platform.version(),
                "uptime_sec": int(time.time() - psutil.boot_time()),
            })
            time.sleep(int(self.cfg.get("heartbeat_sec", 30)))

    def run(self) -> None:
        self.connect()
        threads = [
            threading.Thread(target=self.heartbeat_loop, daemon=True, name="heartbeat"),
            threading.Thread(
                target=network.monitor,
                args=(self.cfg, self.publish), daemon=True, name="net"),
            threading.Thread(
                target=fim.watch,
                args=(self.cfg, self.publish), daemon=True, name="fim"),
            threading.Thread(
                target=honeypot.plant_and_watch,
                args=(self.cfg, self.publish), daemon=True, name="honeypot"),
        ]
        for t in threads:
            t.start()
        print(f"[itsentry] agent running, host_id={self.host_id} "
              f"(ctrl+c to stop) — thread: {[t.name for t in threads]}")
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("-c", "--config", default="config.json")
    args = ap.parse_args()
    Agent(load_config(args.config)).run()


if __name__ == "__main__":
    main()

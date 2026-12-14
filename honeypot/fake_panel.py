"""Honeypot شبکه‌ای: پنل ادمین فیک روی IP داخلی.

هر درخواست (ورود، POST فرم، هر URL) → رویداد honeypot.touch روی MQTT.
اجرا:  python fake_panel.py --host 10.0.0.99 --port 8088 --mqtt 10.0.0.5:1883
نکته:  فقط روی شبکه داخلی bind شود؛ هرگز به اینترنت نچسبانید.
"""

import argparse
import hashlib
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import paho.mqtt.client as mqtt

PAGE = """<!doctype html><html dir="rtl"><head><title>Admin Panel</title></head>
<body style="background:#111;color:#0f0;font-family:monospace">
<h2>ADMIN CONSOLE v3.1</h2>
<form method="post" action="/login">
  <input name="username" placeholder="username"><br>
  <input name="password" type="password" placeholder="password"><br>
  <button>Sign in</button>
</form>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    canary = "CANARY-" + hashlib.sha256(time.ctime().encode()).hexdigest()[:11]

    def log_request(self, *a, **kw):  # خاموش کردن log فاحش
        pass

    def _publish(self, etype: str, payload: dict) -> None:
        payload = dict(payload, canary=self.canary, path=self.path)
        evt = {
            "host_id": "HONEY-PANEL",
            "user": "",
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "type": etype,
            "payload": payload,
        }
        self.mqtt.publish("itsentry/HONEY-PANEL/" + etype, json.dumps(evt))
        print(f"[honeypot] {etype} from {self.client_address[0]} {self.path} "
              f"ua={self.headers.get('User-Agent','?')[:60]}", flush=True)

    def do_GET(self):
        self._publish("honeypot.touch", {"action": "get", "remote": self.client_address[0]})
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(PAGE.encode())

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        # لاگ نام کاربری — هرگز password واقعی نیست (فرم فیک است)
        creds = {k: v[:20] for k, v in
                 (t.split(b"=", 1) for t in body.decode(errors="ignore").split("&"))
                 if len(t.split(b"=", 1)) == 2}
        self._publish("honeypot.touch", {
            "action": "login_attempt",
            "remote": self.client_address[0],
            "creds": creds,
        })
        self.send_response(403)
        self.end_headers()
        self.wfile.write(b"Access denied.")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="10.0.0.99")
    ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--mqtt", default="10.0.0.5:1883")
    args = ap.parse_args()

    client = mqtt.Client(client_id="itsentry-honeypot")
    host, port = args.mqtt.rsplit(":", 1)
    client.connect(host, int(port))
    client.loop_start()
    Handler.mqtt = client

    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"[honeypot] fake admin panel on {args.host}:{args.port} — CRITICAL on any access")
    srv.serve_forever()


if __name__ == "__main__":
    main()

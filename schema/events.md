# سکیمه مشترک رویدادها (Itsentry Event Schema v1)

هر رویداد یک JSON است که روی topic `itsentry/{host_id}/{type}` منتشر می‌شود.

```jsonc
{
  "host_id": "PC-ENG-07",      // نام ثابت هاست (در آژان تنظیم می‌شود)
  "user": "mohammadi",         // کاربر لاگین‌شده فعلی
  "ts": "2026-12-14T09:41:22Z",
  "type": "net.sample",        // نوع رویداد (زیر)
  "payload": { }
}
```

## انواع رویداد

| type | payload | توضیح |
|---|---|---|
| `heartbeat` | `{machine, os, os_ver, uptime_sec, ip}` | هر ۳۰ ثانیه؛ آخرین `last_seen` سرور |
| `net.sample` | `{top: [{pid, name, conns, remotes}], total_conns, note}` | نمونه‌ی هر ۱۰ ثانیه؛ top talkers بر اساس تعداد اتصال |
| `fim.event` | `{path, action, sha256, size, proc}` | تغییر فایل در مسیر حساس |
| `behavior.event` | `{pid, name, category}` | پروسه‌ی جدید مشکوک |
| `honeypot.plant` | `{canary, path}` | ثبت کاشت تله در سرور |
| `honeypot.touch` | `{canary, path, action, proc?}` | **CRITICAL** — هر دسترسی به تله |
| `policy.violation` | `{target, proc, pid}` | تلاش به پنل/آدرس حساس (لیست policy داخل آژان) |
| `yara.match` | `{path, rule, score}` | (فاز ۱) |

## دسته‌بندی هشدارها (Alert Engine سرور)

`TRAFFIC_SPIKE` · `PANEL_ACCESS_ATTEMPT` · `FIM_VIOLATION` · `HONEYPOT_TOUCHED` ·
`SUSPICIOUS_PROC` · `MALWARE` · `PRIVILEGE_ESCALATION`

هر alert: `{id, severity, category, host_id, user, detail, ai_summary, ts}` در جدول `alerts`
+ یک رکورد زنجیره‌ای در `audit_log`.

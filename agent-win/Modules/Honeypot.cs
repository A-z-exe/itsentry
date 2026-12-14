using System.IO;

namespace Itsentry.Agent;

/// Honeypot endpoint: کاشتن فایل‌های تله با کاناری-توکن + رصد هر دسترسی به آن‌ها.
public class Honeypot
{
    private readonly AgentConfig _cfg;
    private readonly MqttService _mqtt;
    private readonly Dictionary<string, string> _canaries = new();

    public Honeypot(AgentConfig cfg, MqttService mqtt) { _cfg = cfg; _mqtt = mqtt; }

    public void Start()
    {
        var dir = _cfg.HoneypotDir;
        Directory.CreateDirectory(dir);

        var entries = new (string Name, string Content)[]
        {
            ("Credentials.txt",  "admin:Zx8!Kp2Q... (DECOY)"),
            ("db_backup.sql",    "-- decoy dump\nINSERT INTO users (login, hash) VALUES ('root','x');"),
            (".env",             "DB_PASSWORD=canary-placeholder"),
            ("ssh_config",       "Host prod\n  User deploy\n  IdentityFile ~/.ssh/id_rsa"),
        };

        foreach (var (name, content) in entries)
        {
            var p = Path.Combine(dir, name);
            if (!_canaries.TryGetValue(p, out var c))
            {
                c = $"CANARY-{Guid.NewGuid():N}"[..11];
                _canaries[p] = c;
                if (!File.Exists(p))
                    File.WriteAllText(p, content + "\n# canary: " + c);
            }
            _mqtt.Publish("honeypot.plant", new { canary = c, path = p });
        }

        var w = new FileSystemWatcher(dir)
        {
            NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName | NotifyFilters.FileAttributes,
        };
        w.Changed += (s, e) => Touch(e, "changed");
        w.Deleted += (s, e) => Touch(e, "deleted");
        w.Created += (s, e) => Touch(e, "created");
        w.EnableRaisingEvents = true;
        Console.WriteLine($"[itsentry/honeypot] planted in {dir}");
    }

    private void Touch(FileSystemEventArgs e, string action)
    {
        if (!_canaries.ContainsKey(e.FullPath)) return;
        _mqtt.Publish("honeypot.touch", new
        {
            canary = _canaries[e.FullPath],
            path = e.FullPath,
            action,
            proc = (string?)null, // TODO فاز ۱: پروسه‌ی متنبه با ETW
        });
    }
}

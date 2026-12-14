using System.Security.Cryptography;
using System.IO;

namespace Itsentry.Agent;

/// File Integrity Monitoring: هر تغییر فایل در مسیرهای حساس → رویداد fim.event
public class Fim
{
    private readonly AgentConfig _cfg;
    private readonly MqttService _mqtt;

    public Fim(AgentConfig cfg, MqttService mqtt) { _cfg = cfg; _mqtt = mqtt; }

    public void Start()
    {
        foreach (var path in _cfg.SensitivePaths)
        {
            if (!Directory.Exists(path))
            {
                Console.WriteLine($"[itsentry/fim] path not found, skipping: {path}");
                continue;
            }
            var w = new FileSystemWatcher(path)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite
                              | NotifyFilters.Size | NotifyFilters.FileAttributes,
            };
            w.Changed += OnEvent;
            w.Created += OnEvent;
            w.Deleted += OnEvent;
            w.EnableRaisingEvents = true;
            Console.WriteLine($"[itsentry/fim] watching {path}");
        }
    }

    private void OnEvent(object sender, FileSystemEventArgs e)
    {
        string? sha = null;
        long size = 0;
        if (File.Exists(e.FullPath))
        {
            try
            {
                using var fs = File.OpenRead(e.FullPath);
                sha = Convert.ToHexString(SHA256.HashData(fs));
                size = new FileInfo(e.FullPath).Length;
            }
            catch { /* فایل در حال نوشتن است */ }
        }
        // TODO فاز ۱: شناسایی پروسه‌ی سازنده (ETW process creation)
        _mqtt.Publish("fim.event", new
        {
            path = e.FullPath,
            action = e.ChangeType.ToString().ToLower(),
            sha256 = sha,
            size,
            proc = (string?)null,
        });
    }
}

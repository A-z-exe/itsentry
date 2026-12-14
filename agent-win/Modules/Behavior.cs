using System.Diagnostics;

namespace Itsentry.Agent;

/// رصد پروسه‌های جدید مشکوک (نسخه‌ی ساده؛ فاز ۱: ETW process-creation با درخت والد-فرزند)
public class Behavior
{
    private static readonly HashSet<string> Suspicious = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell", "pwsh", "mshta", "wscript", "cscript",
        "certutil", "bitsadmin", "regedit", "schtasks", "wmic", "rundll32",
    };

    private readonly AgentConfig _cfg;
    private readonly MqttService _mqtt;
    private readonly HashSet<int> _known = new();
    private int _seeded;

    public Behavior(AgentConfig cfg, MqttService mqtt) { _cfg = cfg; _mqtt = mqtt; }

    public void Tick()
    {
        var snapshot = Process.GetProcesses()
            .Select(p => (p.Id, p.ProcessName))
            .ToList();

        // فقط در تیک‌های اولیه baseline بساز؛ بعد فقط پروسه‌های جدید را رصد کن
        if (_seeded < 2)
        {
            foreach (var (id, _) in snapshot) _known.Add(id);
            _seeded++;
            return;
        }

        var currentIds = new HashSet<int>(snapshot.Select(s => s.Id));
        foreach (var (id, name) in snapshot)
        {
            if (_known.Contains(id)) continue;      // پروسه‌ی شناخته‌شده
            _known.Add(id);
            if (Suspicious.Contains(name))
            {
                _mqtt.Publish("behavior.event", new
                {
                    pid = id,
                    name,
                    category = "suspicious_process",
                    parent = (string?)null, // TODO فاز ۱: درخت والد-فرزند با ETW
                });
            }
        }
        // پاکسازی pidهای مرده
        foreach (var gone in _known.Where(id => !currentIds.Contains(id)).ToList())
            _known.Remove(gone);
        if (_known.Count > 8000) { _known.Clear(); _seeded = 0; }
    }
}

using System.Diagnostics;

namespace Itsentry.Agent;

public class Heartbeat
{
    private readonly AgentConfig _cfg;
    private readonly MqttService _mqtt;

    public Heartbeat(AgentConfig cfg, MqttService mqtt) { _cfg = cfg; _mqtt = mqtt; }

    public void Start()
    {
        Tick();
        var timer = new Timer(_ => Tick(), null,
            TimeSpan.FromSeconds(_cfg.HeartbeatSec), TimeSpan.FromSeconds(_cfg.HeartbeatSec));
        GC.KeepAlive(timer);
    }

    private void Tick()
    {
        _mqtt.Publish("heartbeat", new
        {
            machine = Environment.MachineName,
            os = "windows",
            os_ver = OperatingSystem.VersionString,
            uptime_sec = Environment.TickCount64 / 1000,
        });
    }
}

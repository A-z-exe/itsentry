using MQTTnet;
using MQTTnet.Client;

namespace Itsentry.Agent;

/// رویدادها روی topic: itsentry/{hostId}/{type} — مطابق schema/events.md
public class MqttService : IDisposable
{
    private readonly IMqttClient _client;
    private readonly AgentConfig _cfg;

    public MqttService(AgentConfig cfg)
    {
        _cfg = cfg;
        var factory = new MqttFactory();
        _client = factory.CreateMqttClient();
        var options = new MqttClientOptionsBuilder()
            .WithTcpServer(cfg.MqttHost, cfg.MqttPort)
            .WithClientId($"itsentry-{Environment.MachineName}")
            .WithKeepAlivePeriod(TimeSpan.FromSeconds(30))
            .Build();
        _client.ConnectAsync(options).GetAwaiter().GetResult();
        Console.WriteLine($"[itsentry] connected to {cfg.MqttHost}:{cfg.MqttPort}");
    }

    public void Publish(string type, object payload)
    {
        var evt = new Dictionary<string, object>
        {
            ["host_id"] = _cfg.HostId,
            ["user"] = Environment.UserName,
            ["ts"] = DateTime.UtcNow.ToString("o"),
            ["type"] = type,
            ["payload"] = payload,
        };
        var msg = new MqttApplicationMessage($"itsentry/{_cfg.HostId}/{type}")
            .WithPayload(System.Text.Json.JsonSerializer.Serialize(evt));
        _client.PublishAsync(msg);
    }

    public void Dispose() => _client.DisconnectAsync().GetAwaiter().GetResult();
}

using System.Text.Json;

namespace Itsentry.Agent;

public class PanelPolicy
{
    public string Host { get; set; } = "";
    public int Port { get; set; }
    public string UrlPattern { get; set; } = "";
}

public class AgentConfig
{
    public string HostId { get; set; } = Environment.MachineName;
    public string MqttHost { get; set; } = "127.0.0.1";
    public int MqttPort { get; set; } = 1883;
    public int HeartbeatSec { get; set; } = 30;
    public int NetSampleSec { get; set; } = 10;
    public string HoneypotDir { get; set; } = @"C:\Admin";
    public string[] SensitivePaths { get; set; } = Array.Empty<string>();
    public PanelPolicy[] PanelPolicy { get; set; } = Array.Empty<PanelPolicy>();

    public static AgentConfig Load(string file = "appsettings.json")
    {
        var def = new AgentConfig();
        if (!File.Exists(file)) return def;
        try
        {
            var json = File.ReadAllText(file);
            return JsonSerializer.Deserialize<AgentConfig>(json,
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? def;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[itsentry] config error: {ex.Message} — using defaults");
            return def;
        }
    }
}

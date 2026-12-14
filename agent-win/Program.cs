using Itsentry.Agent;

// Itsentry Agent (Windows) — فاز ۰
// اجرا دستی:  itsentry.exe  (appsettings.json در کنار باینری)
// سرویس:      sc create itsentry-agent binPath= "C:\itsentry\itsentry.exe"
//             sc failure itsentry-agent reset= 86400 actions= restart/5000
internal static class Program
{
    static int Main()
    {
        var cfg = AgentConfig.Load();
        Console.WriteLine($"[itsentry] host_id={cfg.HostId} mqtt={cfg.MqttHost}:{cfg.MqttPort}");

        try
        {
            using var mqtt = new MqttService(cfg);

            new Heartbeat(cfg, mqtt).Start();
            new NetworkTelemetry(cfg, mqtt).Start();
            new Fim(cfg, mqtt).Start();
            new Honeypot(cfg, mqtt).Start();

            var behavior = new Behavior(cfg, mqtt);
            using var behTimer = new System.Threading.Timer(
                _ => behavior.Tick(), null,
                TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));

            // TODO فاز ۳: ماژول Live Response (کانال امن درخواستی، آدیت + واترمارک)
            Console.WriteLine("[itsentry] all modules running (press Ctrl+C to stop)");

            using var stop = new ManualResetEventSlim(false);
            Console.CancelKeyPress += (_, e) => { e.Handled = true; stop.Set(); };
            stop.Wait();
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[itsentry] fatal: {ex.Message}");
            return 1;
        }
        return 0;
    }
}

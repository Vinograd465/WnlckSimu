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
        try
        {
            if (!AdminHelper.IsAdmin())
            {
                if (!AdminHelper.RelaunchAsAdmin())
                    MessageBox.Show("Не удалось получить права администратора.",
                        "WinLocker", MessageBoxButtons.OK, MessageBoxIcon.Error);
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

            // если форма закрылась но Unlocked не выставлен — рестартим локер, не выходим
            if (!Unlocked)
            {
                Application.Run(new LockerForm());
            }

            if (Unlocked)
            {
                SystemGuard.StopWatchdog();
                RegistryGuard.Restore();
                SafeModeGuard.Restore();
                SystemGuard.RestartExplorer();
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.ToString(), "WinLocker fatal",
                MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    public static void Unlock()
    {
        Unlocked = true;
        Application.Exit();
    }
}

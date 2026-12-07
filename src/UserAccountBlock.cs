namespace Winlocker;

internal static class UserAccountBlock
{
    public static void DisableOtherAdmins()
    {
        var r = Shell.Run("net", "localgroup Administrators");
        if (r.exit != 0) { Logger.Write($"admins query fail: {r.stderr}"); return; }
        string current = Environment.UserName;
        foreach (var raw in r.stdout.Split('\n'))
        {
            var line = raw.Trim();
            if (string.IsNullOrEmpty(line)) continue;
            if (line.StartsWith("Alias") || line.StartsWith("Comment") || line.StartsWith("Members") ||
                line.StartsWith("---") || line.StartsWith("The command")) continue;
            var name = line.TrimEnd('\r');
            if (string.IsNullOrWhiteSpace(name)) continue;
            if (name.Equals(current, StringComparison.OrdinalIgnoreCase)) continue;
            if (name.Equals("Administrator", StringComparison.OrdinalIgnoreCase)) continue;
            Shell.RunQuiet("net", $"user \"{name}\" /active:no");
            Logger.Write($"disabled admin {name}");
        }
    }

    public static void DisableRdp()
    {
        RegistryBlock.Set("HKLM", @"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections", 1);
        Shell.RunQuiet("sc.exe", "config TermService start= disabled");
        Shell.RunQuiet("sc.exe", "stop TermService");
    }

    public static void RestoreRdp()
    {
        Shell.RunQuiet("sc.exe", "config TermService start= demand");
        Shell.RunQuiet("sc.exe", "start TermService");
    }
}

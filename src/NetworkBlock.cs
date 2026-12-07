namespace Winlocker;

internal static class NetworkBlock
{
    public static void Apply()
    {
        Shell.RunQuiet("sc.exe", "config WinRM start= disabled");
        Shell.RunQuiet("sc.exe", "config LanmanServer start= disabled");
        Shell.RunQuiet("sc.exe", "config RemoteRegistry start= disabled");
        Shell.RunQuiet("netsh", "advfirewall firewall add rule name=\"BlockSMB\" dir=in action=block protocol=TCP localport=445");
        Shell.RunQuiet("netsh", "advfirewall firewall add rule name=\"BlockWinRM\" dir=in action=block protocol=TCP localport=5985,5986");
        Logger.Write("network blocked");
    }

    public static void Restore()
    {
        Shell.RunQuiet("sc.exe", "config WinRM start= demand");
        Shell.RunQuiet("sc.exe", "config LanmanServer start= auto");
        Shell.RunQuiet("sc.exe", "config RemoteRegistry start= disabled");
        Shell.RunQuiet("netsh", "advfirewall firewall delete rule name=\"BlockSMB\"");
        Shell.RunQuiet("netsh", "advfirewall firewall delete rule name=\"BlockWinRM\"");
        Logger.Write("network restored");
    }
}

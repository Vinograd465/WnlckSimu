namespace Winlocker;

internal static class PolicyBlock
{
    private const string SystemPolicy = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    private const string ExplorerPolicy = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";

    public static readonly (string key, string val, object value)[] Policies =
    {
        (SystemPolicy, "DisableTaskMgr", 1),
        (SystemPolicy, "DisableRegistryTools", 1),
        (SystemPolicy, "DisableCMD", 1),
        (SystemPolicy, "NoLogoff", 1),
        (SystemPolicy, "DisableLockWorkstation", 1),
        (SystemPolicy, "EnableLUA", 0),
        (SystemPolicy, "FilterAdministratorToken", 0),
        (ExplorerPolicy, "NoRun", 1),
        (ExplorerPolicy, "NoViewContextMenu", 1),
        (ExplorerPolicy, "NoTrayContextMenu", 1),
        (ExplorerPolicy, "NoWinKeys", 1),
        (ExplorerPolicy, "NoFileMenu", 1),
        (ExplorerPolicy, "NoClose", 1),
        (ExplorerPolicy, "NoDesktop", 1),
        (ExplorerPolicy, "HideClock", 1),
        (ExplorerPolicy, "NoControlPanel", 1),
        (ExplorerPolicy, "NoSetFolders", 1),
        (ExplorerPolicy, "NoSetTaskbar", 1),
        (ExplorerPolicy, "NoFind", 1),
        (ExplorerPolicy, "NoStartMenuSubFolders", 1),
        (ExplorerPolicy, "StartMenuLogOff", 1),
        (ExplorerPolicy, "NoChangeStartMenu", 1),
        (ExplorerPolicy, "NoViewOnDrive", 1),
    };

    public static void ApplyAll()
    {
        foreach (var (k, v, val) in Policies)
            RegistryBlock.BackupAndSet("HKLM", k, v, val);
        Logger.Write("policies applied");
    }

    public static void RestoreAll()
    {
        foreach (var (k, v, _) in Policies)
            RegistryBlock.Restore("HKLM", k, v);
        RegistryBlock.DeleteKey("HKLM", Config.RegBackupSub);
        Logger.Write("policies restored");
    }
}

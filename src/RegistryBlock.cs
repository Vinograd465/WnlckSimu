using Microsoft.Win32;

namespace Winlocker;

internal static class RegistryBlock
{
    public static void BackupAndSet(string hive, string subKey, string valueName, object newValue)
    {
        try
        {
            var root = hive == "HKLM" ? Registry.LocalMachine : Registry.CurrentUser;
            using var key = root.CreateSubKey(subKey, writable: true);
            if (key == null) return;

            string backupKey = Config.RegBackupSub + "\\" + Sanitize(subKey) + "\\" + Sanitize(valueName);
            using var b = Registry.LocalMachine.CreateSubKey(backupKey, writable: true);
            if (b != null && b.GetValue("__saved__") == null)
            {
                var old = key.GetValue(valueName);
                if (old != null) b.SetValue("value", old);
                b.SetValue("__saved__", 1);
            }
            key.SetValue(valueName, newValue);
        }
        catch (Exception ex) { Logger.Write($"reg set {subKey}\\{valueName}: {ex.Message}"); }
    }

    public static void Restore(string hive, string subKey, string valueName)
    {
        try
        {
            var root = hive == "HKLM" ? Registry.LocalMachine : Registry.CurrentUser;
            using var key = root.OpenSubKey(subKey, writable: true);
            if (key == null) return;

            string backupKey = Config.RegBackupSub + "\\" + Sanitize(subKey) + "\\" + Sanitize(valueName);
            using var b = Registry.LocalMachine.OpenSubKey(backupKey);
            if (b == null) return;
            var old = b.GetValue("value");
            if (old == null) key.DeleteValue(valueName, false);
            else key.SetValue(valueName, old);
        }
        catch (Exception ex) { Logger.Write($"reg restore {subKey}\\{valueName}: {ex.Message}"); }
    }

    public static void Set(string hive, string subKey, string valueName, object value)
    {
        try
        {
            var root = hive == "HKLM" ? Registry.LocalMachine : Registry.CurrentUser;
            using var key = root.CreateSubKey(subKey, writable: true);
            key?.SetValue(valueName, value);
        }
        catch (Exception ex) { Logger.Write($"reg write {subKey}\\{valueName}: {ex.Message}"); }
    }

    public static object? Get(string hive, string subKey, string valueName)
    {
        try
        {
            var root = hive == "HKLM" ? Registry.LocalMachine : Registry.CurrentUser;
            using var key = root.OpenSubKey(subKey);
            return key?.GetValue(valueName);
        }
        catch { return null; }
    }

    public static void DeleteKey(string hive, string subKey)
    {
        try
        {
            var root = hive == "HKLM" ? Registry.LocalMachine : Registry.CurrentUser;
            root.DeleteSubKeyTree(subKey, false);
        }
        catch { }
    }

    public static void DeleteValue(string hive, string subKey, string valueName)
    {
        try
        {
            var root = hive == "HKLM" ? Registry.LocalMachine : Registry.CurrentUser;
            using var key = root.OpenSubKey(subKey, writable: true);
            key?.DeleteValue(valueName, false);
        }
        catch { }
    }

    private static string Sanitize(string s) => s.Replace('\\', '_');
}

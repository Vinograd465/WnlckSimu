using System.Security.Cryptography;

namespace Winlocker;

internal static class IntegrityCheck
{
    public static string ComputeHash(string path)
    {
        try
        {
            using var sha = SHA256.Create();
            using var fs = File.OpenRead(path);
            return Convert.ToHexString(sha.ComputeHash(fs));
        }
        catch { return ""; }
    }

    public static void SaveHash()
    {
        try
        {
            Directory.CreateDirectory(Config.InstallDir);
            var h = ComputeHash(Config.ExePath);
            if (h.Length == 0) return;
            RegistryBlock.Set("HKLM", Config.RegRoot, Config.RegHashValue, h);
        }
        catch (Exception ex) { Logger.Write($"hash save: {ex.Message}"); }
    }

    public static void Verify()
    {
        try
        {
            var stored = RegistryBlock.Get("HKLM", Config.RegRoot, Config.RegHashValue) as string;
            if (string.IsNullOrEmpty(stored)) return;
            var cur = ComputeHash(Config.ExePath);
            if (cur.Length > 0 && cur != stored)
            {
                // exe replaced — attempt to restore from hidden copy
                var hidden = Config.ExePath + ".orig";
                if (File.Exists(hidden))
                {
                    File.Copy(hidden, Config.ExePath, true);
                    Logger.Write("integrity restored from hidden copy");
                }
            }
        }
        catch (Exception ex) { Logger.Write($"integrity verify: {ex.Message}"); }
    }
}

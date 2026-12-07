using System.Text;

namespace Winlocker;

internal static class Logger
{
    private static readonly object _lock = new();
    public static void Write(string msg)
    {
        try
        {
            Directory.CreateDirectory(Config.InstallDir);
            lock (_lock)
                File.AppendAllText(Config.LogPath,
                    $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {msg}{Environment.NewLine}", Encoding.UTF8);
        }
        catch { }
    }
    public static void Bypass(string msg)
    {
        try
        {
            Directory.CreateDirectory(Config.InstallDir);
            lock (_lock)
                File.AppendAllText(Config.BypassLog,
                    $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {msg}{Environment.NewLine}", Encoding.UTF8);
        }
        catch { }
    }
}

using System.Diagnostics;

namespace Winlocker;

internal static class Shell
{
    public static (int exit, string stdout, string stderr) Run(string exe, string args, bool hidden = true)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = exe,
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = hidden,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var p = Process.Start(psi);
            if (p == null) return (-1, "", "failed to start");
            string o = p.StandardOutput.ReadToEnd();
            string e = p.StandardError.ReadToEnd();
            p.WaitForExit();
            return (p.ExitCode, o, e);
        }
        catch (Exception ex)
        {
            Logger.Write($"shell {exe} {args} -> {ex.Message}");
            return (-1, "", ex.Message);
        }
    }

    public static void RunQuiet(string exe, string args)
    {
        var r = Run(exe, args);
        if (r.exit != 0) Logger.Write($"quiet fail {exe} {args} rc={r.exit} err={r.stderr}");
    }
}

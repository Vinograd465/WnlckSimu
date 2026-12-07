using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Winlocker;

internal sealed class KeyboardHook : IDisposable
{
    private delegate IntPtr LowLevelKeyboardProc(int nCode, IntPtr wParam, IntPtr lParam);
    private const int WH_KEYBOARD_LL = 13;
    private const int WM_KEYDOWN = 0x0100;
    private const int WM_SYSKEYDOWN = 0x0104;
    private const int WM_KEYUP = 0x0101;
    private const int WM_SYSKEYUP = 0x0105;

    private readonly LowLevelKeyboardProc _proc;
    private IntPtr _hook = IntPtr.Zero;
    public event Action<Keys>? OnBlocked;

    public KeyboardHook()
    {
        _proc = HookCallback;
        _hook = SetWindowsHookEx(WH_KEYBOARD_LL, _proc, GetModuleHandle(null), 0);
    }

    private IntPtr HookCallback(int nCode, IntPtr wParam, IntPtr lParam)
    {
        if (nCode >= 0)
        {
            int msg = wParam.ToInt32();
            if (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN || msg == WM_KEYUP || msg == WM_SYSKEYUP)
            {
                var info = Marshal.PtrToStructure<KBDLLHOOKSTRUCT>(lParam);
                var key = (Keys)info.vkCode;
                bool ctrl = (GetKeyState(0x11) & 0x8000) != 0;
                bool alt = (GetKeyState(0x12) & 0x8000) != 0;
                bool shift = (GetKeyState(0x10) & 0x8000) != 0;
                if (ShouldBlock(key, ctrl, alt, shift))
                {
                    OnBlocked?.Invoke(key);
                    return (IntPtr)1;
                }
            }
        }
        return CallNextHookEx(_hook, nCode, wParam, lParam);
    }

    private static bool ShouldBlock(Keys k, bool ctrl, bool alt, bool shift)
    {
        if (alt && k == Keys.F4) return true;
        if (alt && k == Keys.Tab) return true;
        if (alt && k == Keys.Escape) return true;
        if (alt && k == Keys.Space) return true;
        if (ctrl && k == Keys.Escape) return true;
        if (ctrl && shift && k == Keys.Escape) return true;
        if (k == Keys.LWin || k == Keys.RWin) return true;
        if (k == Keys.LWin && alt) return true;
        return false;
    }

    public void Dispose()
    {
        if (_hook != IntPtr.Zero) UnhookWindowsHookEx(_hook);
        _hook = IntPtr.Zero;
    }

    [DllImport("user32.dll")] private static extern IntPtr SetWindowsHookEx(int id, LowLevelKeyboardProc cb, IntPtr hMod, uint tid);
    [DllImport("user32.dll")] private static extern bool UnhookWindowsHookEx(IntPtr h);
    [DllImport("user32.dll")] private static extern IntPtr CallNextHookEx(IntPtr h, int n, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] private static extern short GetKeyState(int vk);
    [DllImport("kernel32.dll")] private static extern IntPtr GetModuleHandle(string? name);

    [StructLayout(LayoutKind.Sequential)]
    private struct KBDLLHOOKSTRUCT { public uint vkCode; public uint scanCode; public uint flags; public uint time; public IntPtr dwExtraInfo; }
}

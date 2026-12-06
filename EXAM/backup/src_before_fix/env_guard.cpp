#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00

#include "env_guard.h"
#include "obf.h"
#include "stealth_api.h"

#include <shobjidl.h>
#include <algorithm>
#include <cstdio>
#include <cwctype>
#include <unordered_set>

#ifndef WDA_NONE
#define WDA_NONE 0x00000000
#endif
#ifndef DWMWA_CLOAKED
#define DWMWA_CLOAKED 14
#endif

namespace guard {

namespace {

constexpr CLSID kClsidVirtualDesktopManager = {
    0xAA509086, 0x5CA9, 0x4C25, { 0x8F, 0x95, 0x58, 0x9D, 0x3C, 0x07, 0xB4, 0x8A }
};

// 最小 TCP 监听表结构体（避免引入 winsock2/iphlpapi 静态导入）
struct TcpRowPid {
    DWORD state;
    DWORD localAddr;
    DWORD localPort;
    DWORD remoteAddr;
    DWORD remotePort;
    DWORD owningPid;
};
struct TcpTablePid {
    DWORD numEntries;
    TcpRowPid table[1];
};
struct Tcp6RowPid {
    BYTE localAddr[16];
    DWORD localScopeId;
    DWORD localPort;
    BYTE remoteAddr[16];
    DWORD remoteScopeId;
    DWORD remotePort;
    DWORD state;
    DWORD owningPid;
};
struct Tcp6TablePid {
    DWORD numEntries;
    Tcp6RowPid table[1];
};

inline USHORT SwapPort16(DWORD rawPort) {
    uint16_t p = static_cast<uint16_t>(rawPort & 0xFFFFu);
    return static_cast<USHORT>((p >> 8) | (p << 8));
}

std::wstring ToLower(std::wstring s) {
    for (wchar_t& c : s) {
        c = static_cast<wchar_t>(std::towlower(c));
    }
    return s;
}

struct ProcessEntry {
    DWORD pid = 0;
    std::wstring exeLower;
    std::wstring fullPath;
};

std::vector<ProcessEntry> EnumProcessesSnapshot() {
    std::vector<ProcessEntry> out;
    const auto& api = stealth::GetApi();
    if (!api.CreateToolhelp32Snapshot || !api.Process32FirstW || !api.Process32NextW) return out;

    HANDLE snap = api.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (api.Process32FirstW(snap, &pe)) {
        do {
            ProcessEntry e;
            e.pid = pe.th32ProcessID;
            e.exeLower = ToLower(pe.szExeFile);
            e.fullPath = GetProcessFullPath(pe.th32ProcessID);
            out.push_back(std::move(e));
        } while (api.Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return out;
}

ThreatCategory ClassifyExecutable(const std::wstring& exeLower, bool isNewDuringExam) {
    const uint64_t h = obf::RuntimeHashLowerW(exeLower);

    static constexpr uint64_t kBrowsers[] = {
        HASH_IW(L"chrome.exe"), HASH_IW(L"msedge.exe"), HASH_IW(L"firefox.exe"), HASH_IW(L"opera.exe"),
        HASH_IW(L"brave.exe"), HASH_IW(L"vivaldi.exe"), HASH_IW(L"360se.exe"), HASH_IW(L"360chrome.exe"),
        HASH_IW(L"360chromex.exe"), HASH_IW(L"qqbrowser.exe"), HASH_IW(L"sogouexplorer.exe"),
        HASH_IW(L"browser.exe"), HASH_IW(L"2345explorer.exe"), HASH_IW(L"liebao.exe"),
        HASH_IW(L"ucbrowser.exe"), HASH_IW(L"tor.exe"), HASH_IW(L"waterfox.exe"),
        HASH_IW(L"arc.exe"), HASH_IW(L"zen.exe"), HASH_IW(L"iexplore.exe")
    };
    for (uint64_t bh : kBrowsers) if (h == bh) return ThreatCategory::Browser;

    static constexpr uint64_t kAiApps[] = {
        HASH_IW(L"ollama.exe"), HASH_IW(L"ollama app.exe"), HASH_IW(L"ollama_llama_server.exe"),
        HASH_IW(L"llama-server.exe"), HASH_IW(L"llama-cli.exe"), HASH_IW(L"lm studio.exe"),
        HASH_IW(L"lmstudio.exe"), HASH_IW(L"jan.exe"), HASH_IW(L"anythingllm.exe"),
        HASH_IW(L"cherry-studio.exe"), HASH_IW(L"cherrystudio.exe"), HASH_IW(L"chatbox.exe"),
        HASH_IW(L"cursor.exe"), HASH_IW(L"trae.exe"), HASH_IW(L"windsurf.exe"),
        HASH_IW(L"claude.exe"), HASH_IW(L"chatgpt.exe"), HASH_IW(L"doubao.exe"),
        HASH_IW(L"yuanbao.exe"), HASH_IW(L"kimi.exe"), HASH_IW(L"qwen.exe"),
        HASH_IW(L"tongyi.exe"), HASH_IW(L"deepseek.exe"), HASH_IW(L"cluely.exe"),
        HASH_IW(L"interviewcoder.exe"), HASH_IW(L"finalround.exe"),
        HASH_IW(L"koboldcpp.exe"), HASH_IW(L"vllm.exe")
    };
    for (uint64_t ah : kAiApps) if (h == ah) return ThreatCategory::AiAssistant;

    static constexpr uint64_t kCaptureApps[] = {
        HASH_IW(L"obs64.exe"), HASH_IW(L"obs32.exe"), HASH_IW(L"sharex.exe"), HASH_IW(L"snipaste.exe"),
        HASH_IW(L"fscapture.exe"), HASH_IW(L"faststonecapture.exe"), HASH_IW(L"bandicam.exe"),
        HASH_IW(L"camtasia.exe"), HASH_IW(L"camtasiastudio.exe"), HASH_IW(L"screenrec.exe"),
        HASH_IW(L"loom.exe"), HASH_IW(L"snippingtool.exe"), HASH_IW(L"screenclippinghost.exe")
    };
    for (uint64_t ch : kCaptureApps) if (h == ch) return ThreatCategory::ScreenCapture;

    static constexpr uint64_t kRemoteApps[] = {
        HASH_IW(L"todesk.exe"), HASH_IW(L"todesk_service.exe"), HASH_IW(L"sunloginclient.exe"),
        HASH_IW(L"orayremote.exe"), HASH_IW(L"teamviewer.exe"), HASH_IW(L"anydesk.exe"),
        HASH_IW(L"rustdesk.exe"), HASH_IW(L"parsec.exe"), HASH_IW(L"parsecd.exe"),
        HASH_IW(L"moonlight.exe"), HASH_IW(L"vncviewer.exe"), HASH_IW(L"tvnviewer.exe"),
        HASH_IW(L"mstsc.exe")
    };
    for (uint64_t rh : kRemoteApps) if (h == rh) return ThreatCategory::RemoteControl;

    static constexpr uint64_t kAutoDbg[] = {
        HASH_IW(L"autohotkey.exe"), HASH_IW(L"autohotkey64.exe"), HASH_IW(L"autohotkeyu64.exe"),
        HASH_IW(L"x64dbg.exe"), HASH_IW(L"x32dbg.exe"), HASH_IW(L"ollydbg.exe"),
        HASH_IW(L"ida.exe"), HASH_IW(L"ida64.exe"), HASH_IW(L"windbg.exe"), HASH_IW(L"windbgx.exe"),
        HASH_IW(L"binaryninja.exe"), HASH_IW(L"cutter.exe"), HASH_IW(L"pestudio.exe"),
        HASH_IW(L"die.exe"), HASH_IW(L"dnspy.exe"),
        HASH_IW(L"frida.exe"), HASH_IW(L"frida-server.exe"), HASH_IW(L"frida-ps.exe"), HASH_IW(L"frida-trace.exe"),
        HASH_IW(L"procmon.exe"), HASH_IW(L"procmon64.exe"),
        HASH_IW(L"apimonitor-x64.exe"), HASH_IW(L"apimonitor-x86.exe"),
        HASH_IW(L"procdump.exe"), HASH_IW(L"procdump64.exe"),
        HASH_IW(L"cheatengine.exe"), HASH_IW(L"cheatengine-x86_64.exe"),
        HASH_IW(L"processhacker.exe"), HASH_IW(L"systeminformer.exe"),
        HASH_IW(L"procexp.exe"), HASH_IW(L"procexp64.exe"),
        HASH_IW(L"fiddler.exe"), HASH_IW(L"charles.exe"), HASH_IW(L"reqable.exe"),
        HASH_IW(L"mitmproxy.exe"), HASH_IW(L"mitmdump.exe"), HASH_IW(L"wireshark.exe"), HASH_IW(L"tshark.exe")
    };
    for (uint64_t dh : kAutoDbg) if (h == dh) return ThreatCategory::AutomationOrDebugger;

    if (isNewDuringExam) {
        static constexpr uint64_t kShellTools[] = {
            HASH_IW(L"taskmgr.exe"), HASH_IW(L"cmd.exe"), HASH_IW(L"powershell.exe"),
            HASH_IW(L"pwsh.exe"), HASH_IW(L"wt.exe"), HASH_IW(L"regedit.exe"), HASH_IW(L"mmc.exe")
        };
        for (uint64_t sh : kShellTools) if (h == sh) return ThreatCategory::ShellOrTaskMgr;
    }

    static constexpr uint64_t kComms[] = {
        HASH_IW(L"wechat.exe"), HASH_IW(L"weixin.exe"), HASH_IW(L"wechatappex.exe"),
        HASH_IW(L"qq.exe"), HASH_IW(L"tim.exe"), HASH_IW(L"wxwork.exe"),
        HASH_IW(L"dingtalk.exe"), HASH_IW(L"feishu.exe"), HASH_IW(L"lark.exe"),
        HASH_IW(L"telegram.exe"), HASH_IW(L"discord.exe"), HASH_IW(L"slack.exe"),
        HASH_IW(L"teams.exe"), HASH_IW(L"ms-teams.exe"), HASH_IW(L"zoom.exe"),
        HASH_IW(L"wemeetapp.exe"), HASH_IW(L"aliwangwang.exe")
    };
    for (uint64_t ch : kComms) if (h == ch) return ThreatCategory::Communication;

    static constexpr uint64_t kEditorsAndApps[] = {
        HASH_IW(L"antigravity.exe"), HASH_IW(L"code.exe"), HASH_IW(L"devenv.exe"),
        HASH_IW(L"clion64.exe"), HASH_IW(L"pycharm64.exe"), HASH_IW(L"idea64.exe"),
        HASH_IW(L"goland64.exe"), HASH_IW(L"webstorm64.exe"), HASH_IW(L"wps.exe"),
        HASH_IW(L"winword.exe"), HASH_IW(L"excel.exe"), HASH_IW(L"powerpnt.exe"),
        HASH_IW(L"obsidian.exe"), HASH_IW(L"notion.exe"), HASH_IW(L"typora.exe"),
        HASH_IW(L"notepad++.exe"), HASH_IW(L"sublime_text.exe")
    };
    for (uint64_t eh : kEditorsAndApps) if (h == eh) return ThreatCategory::OpenDesktopApp;

    return ThreatCategory::None;
}

bool IsProtectedSecurityOrShellExe(const std::wstring& exeLower) {
    if (exeLower.empty()) return false;
    const uint64_t h = obf::RuntimeHashLowerW(exeLower);
    static constexpr uint64_t kProtected[] = {
        HASH_IW(L"explorer.exe"), HASH_IW(L"360safe.exe"), HASH_IW(L"360tray.exe"),
        HASH_IW(L"360sd.exe"), HASH_IW(L"360rp.exe"), HASH_IW(L"zhudongfangyu.exe"),
        HASH_IW(L"hipstray.exe"), HASH_IW(L"hipsdaemon.exe"), HASH_IW(L"usysdiag.exe"),
        HASH_IW(L"wsctrl.exe"), HASH_IW(L"qqpctray.exe"), HASH_IW(L"qqpcconfig.exe"),
        HASH_IW(L"msmpeng.exe"), HASH_IW(L"securityhealthsystray.exe"),
        HASH_IW(L"shellexperiencehost.exe"), HASH_IW(L"startmenuexperiencehost.exe"),
        HASH_IW(L"lockapp.exe"), HASH_IW(L"systemsettings.exe"),
        HASH_IW(L"nvidia overlay.exe"), HASH_IW(L"nvcontainer.exe")
    };
    for (uint64_t ph : kProtected) if (h == ph) return true;
    return false;
}

std::unordered_set<DWORD> CollectPidsWithVisibleWindows() {
    std::unordered_set<DWORD> pids;
    const auto& api = stealth::GetApi();
    if (!api.EnumWindows || !api.GetWindowThreadProcessId) return pids;

    struct Ctx {
        std::unordered_set<DWORD>* set;
        const stealth::ApiTable* api;
    } ctx{ &pids, &api };

    api.EnumWindows([](HWND h, LPARAM lp) -> BOOL {
        auto* c = reinterpret_cast<Ctx*>(lp);
        if (!IsWindowVisible(h)) return TRUE;
        LONG_PTR ex = GetWindowLongPtrW(h, GWL_EXSTYLE);
        if (ex & WS_EX_TOOLWINDOW) return TRUE;
        if (GetWindowTextLengthW(h) <= 0) return TRUE;
        RECT rc{};
        if (!IsIconic(h)) {
            if (!GetWindowRect(h, &rc) || (rc.right - rc.left) < 160 || (rc.bottom - rc.top) < 90) {
                return TRUE;
            }
        }
        DWORD pid = 0;
        c->api->GetWindowThreadProcessId(h, &pid);
        if (pid) c->set->insert(pid);
        return TRUE;
    }, reinterpret_cast<LPARAM>(&ctx));
    return pids;
}

bool IsBenignShellOrImeWindow(const std::wstring& cls, const std::wstring& exeLower, const std::wstring& fullPath) {
    const uint64_t ch = obf::RuntimeHashLowerW(cls);
    static constexpr uint64_t kSafeClasses[] = {
        HASH_IW(L"Shell_TrayWnd"), HASH_IW(L"Shell_SecondaryTrayWnd"),
        HASH_IW(L"Progman"), HASH_IW(L"WorkerW"),
        HASH_IW(L"MSCTFIME UI"), HASH_IW(L"IME"),
        HASH_IW(L"CiceroUIWndFrame"), HASH_IW(L"SysShadow"), HASH_IW(L"tooltips_class32")
    };
    for (uint64_t s : kSafeClasses) if (ch == s) return true;

    const uint64_t eh = obf::RuntimeHashLowerW(exeLower);
    if ((eh == HASH_IW(L"textinputhost.exe") || eh == HASH_IW(L"ctfmon.exe")) &&
        IsTrustedWindowsPath(fullPath)) {
        return true;
    }
    if (eh == HASH_IW(L"explorer.exe") &&
        (ch == HASH_IW(L"NotifyIconOverflowWindow") ||
         ch == HASH_IW(L"TopLevelWindowForOverflowXamlIsland"))) {
        return true;
    }
    return false;
}

bool IsBenignSystemNoiseExe(const std::wstring& exeLower) {
    const uint64_t h = obf::RuntimeHashLowerW(exeLower);
    static constexpr uint64_t kNoise[] = {
        HASH_IW(L"conhost.exe"), HASH_IW(L"backgroundtaskhost.exe"), HASH_IW(L"runtimebroker.exe"),
        HASH_IW(L"svchost.exe"), HASH_IW(L"searchprotocolhost.exe"), HASH_IW(L"searchfilterhost.exe"),
        HASH_IW(L"taskhostw.exe"), HASH_IW(L"ctfmon.exe"), HASH_IW(L"dllhost.exe"),
        HASH_IW(L"audiodg.exe"), HASH_IW(L"wmiprvse.exe"), HASH_IW(L"spoolsv.exe"),
        HASH_IW(L"smartscreen.exe"), HASH_IW(L"trustedinstaller.exe"), HASH_IW(L"tiworker.exe"),
        HASH_IW(L"musnotification.exe"), HASH_IW(L"sihost.exe"), HASH_IW(L"searchhost.exe"),
        HASH_IW(L"textinputhost.exe"), HASH_IW(L"applicationframehost.exe")
    };
    for (uint64_t nh : kNoise) if (h == nh) return true;
    return false;
}

std::vector<ProcessFinding> ScanLocalAiPortsInternal(DWORD selfPid) {
    std::vector<ProcessFinding> findings;
    const auto& api = stealth::GetApi();
    if (!api.GetExtendedTcpTable) return findings;

    auto checkPort = [&](USHORT port, const std::wstring& exeLower) -> bool {
        if (port == MASK_U16(11434u, 0x5A31u) ||
            port == MASK_U16(1234u,  0x9C47u) ||
            port == MASK_U16(11435u, 0x3E7Bu) ||
            port == MASK_U16(3001u,  0xD182u) ||
            port == MASK_U16(27042u, 0x6B9Fu)) {
            return true;
        }
        if ((port == MASK_U16(8000u, 0xA42Cu) ||
             port == MASK_U16(5000u, 0x71E5u) ||
             port == MASK_U16(7860u, 0x2D68u)) &&
            (MATCH_SUB_IW(exeLower, L"python") ||
             MATCH_SUB_IW(exeLower, L"llama") ||
             MATCH_SUB_IW(exeLower, L"ollama") ||
             MATCH_SUB_IW(exeLower, L"vllm"))) {
            return true;
        }
        return false;
    };

    constexpr ULONG kAfInet = 2;
    constexpr ULONG kAfInet6 = 23;
    constexpr int kTcpTableOwnerPidListener = 3;

    ULONG sz = 0;
    if (api.GetExtendedTcpTable(nullptr, &sz, FALSE, kAfInet, kTcpTableOwnerPidListener, 0) == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
        std::vector<BYTE> buf(sz);
        if (api.GetExtendedTcpTable(buf.data(), &sz, FALSE, kAfInet, kTcpTableOwnerPidListener, 0) == NO_ERROR) {
            const auto* tbl = reinterpret_cast<const TcpTablePid*>(buf.data());
            for (DWORD i = 0; i < tbl->numEntries; ++i) {
                const auto& row = tbl->table[i];
                if (row.owningPid == selfPid) continue;
                USHORT port = SwapPort16(row.localPort);
                std::wstring full = GetProcessFullPath(row.owningPid);
                std::wstring exe = BaseNameLower(full);
                if (checkPort(port, exe)) {
                    wchar_t detail[64];
                    std::swprintf(detail, 64, L"P4:%u", static_cast<unsigned>(port));
                    findings.push_back({ row.owningPid, ThreatCategory::LocalAiPort, exe, full, detail });
                }
            }
        }
    }

    sz = 0;
    if (api.GetExtendedTcpTable(nullptr, &sz, FALSE, kAfInet6, kTcpTableOwnerPidListener, 0) == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
        std::vector<BYTE> buf(sz);
        if (api.GetExtendedTcpTable(buf.data(), &sz, FALSE, kAfInet6, kTcpTableOwnerPidListener, 0) == NO_ERROR) {
            const auto* tbl = reinterpret_cast<const Tcp6TablePid*>(buf.data());
            for (DWORD i = 0; i < tbl->numEntries; ++i) {
                const auto& row = tbl->table[i];
                if (row.owningPid == selfPid) continue;
                USHORT port = SwapPort16(row.localPort);
                std::wstring full = GetProcessFullPath(row.owningPid);
                std::wstring exe = BaseNameLower(full);
                if (checkPort(port, exe)) {
                    wchar_t detail[64];
                    std::swprintf(detail, 64, L"P6:%u", static_cast<unsigned>(port));
                    findings.push_back({ row.owningPid, ThreatCategory::LocalAiPort, exe, full, detail });
                }
            }
        }
    }
    return findings;
}

} // namespace

bool IsCurrentProcessElevated() {
    const auto& api = stealth::GetApi();
    if (!api.OpenProcessToken || !api.GetTokenInformation) return false;
    HANDLE token = nullptr;
    if (!api.OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elev{};
    DWORD retLen = 0;
    bool elevated = false;
    if (api.GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &retLen)) {
        elevated = (elev.TokenIsElevated != 0);
    }
    CloseHandle(token);
    return elevated;
}

std::wstring GetExecutablePathOfCurrentProcess() {
    wchar_t buf[MAX_PATH] = {};
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    return std::wstring(buf, n);
}

std::wstring GetProcessFullPath(DWORD pid) {
    if (pid == 0 || pid == 4) return L"";
    const auto& api = stealth::GetApi();
    if (!api.OpenProcess || !api.QueryFullProcessImageNameW) return L"";
    HANDLE h = api.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return L"";
    wchar_t buf[1024] = {};
    DWORD sz = 1024;
    std::wstring path;
    if (api.QueryFullProcessImageNameW(h, 0, buf, &sz)) {
        path.assign(buf, sz);
    }
    CloseHandle(h);
    return path;
}

std::wstring BaseNameLower(const std::wstring& path) {
    if (path.empty()) return L"";
    size_t pos = path.find_last_of(L"\\/");
    std::wstring base = (pos == std::wstring::npos) ? path : path.substr(pos + 1);
    return ToLower(std::move(base));
}

bool IsTrustedWindowsPath(const std::wstring& fullPath) {
    if (fullPath.empty()) return false;
    const auto& api = stealth::GetApi();
    if (!api.GetWindowsDirectoryW) return false;
    wchar_t winDir[MAX_PATH] = {};
    UINT n = api.GetWindowsDirectoryW(winDir, MAX_PATH);
    if (n == 0) return false;
    std::wstring w = ToLower(std::wstring(winDir, n));
    std::wstring p = ToLower(fullPath);
    if (p.size() <= w.size()) return false;
    if (p.compare(0, w.size(), w) != 0) return false;
    std::wstring sub = p.substr(w.size());
    return MATCH_PREFIX_IW(sub, L"\\system32\\") ||
           MATCH_PREFIX_IW(sub, L"\\syswow64\\") ||
           MATCH_PREFIX_IW(sub, L"\\systemapps\\");
}

EnvGuard::~EnvGuard() {
    Shutdown();
}

void EnvGuard::Initialize() {
    selfPid_ = GetCurrentProcessId();
    if (!vdmRaw_) {
        IVirtualDesktopManager* vdm = nullptr;
        if (SUCCEEDED(CoCreateInstance(kClsidVirtualDesktopManager, nullptr, CLSCTX_INPROC_SERVER,
                                     IID_IVirtualDesktopManager, reinterpret_cast<void**>(&vdm)))) {
            vdmRaw_ = vdm;
        }
    }
}

void EnvGuard::Shutdown() {
    if (vdmRaw_) {
        reinterpret_cast<IVirtualDesktopManager*>(vdmRaw_)->Release();
        vdmRaw_ = nullptr;
    }
}

const wchar_t* EnvGuard::CategoryName(ThreatCategory cat) {
    switch (cat) {
    case ThreatCategory::Browser:              return L"C-01";
    case ThreatCategory::AiAssistant:          return L"C-02";
    case ThreatCategory::ScreenCapture:        return L"C-03";
    case ThreatCategory::RemoteControl:        return L"C-04";
    case ThreatCategory::AutomationOrDebugger: return L"C-05";
    case ThreatCategory::ShellOrTaskMgr:       return L"C-06";
    case ThreatCategory::LocalAiPort:          return L"C-07";
    case ThreatCategory::StealthOverlay:       return L"C-08";
    case ThreatCategory::ForeignWdaWindow:     return L"C-09";
    case ThreatCategory::Communication:        return L"C-10";
    case ThreatCategory::OpenDesktopApp:       return L"C-11";
    default:                                   return L"C-00";
    }
}

std::vector<ProcessFinding> EnvGuard::ScanPreExamConflicts() {
    std::vector<ProcessFinding> out;
    auto procs = EnumProcessesSnapshot();
    auto visiblePids = CollectPidsWithVisibleWindows();
    std::unordered_set<std::wstring> seenNames;

    for (const auto& p : procs) {
        if (p.pid == selfPid_) continue;
        if (IsProtectedSecurityOrShellExe(p.exeLower)) continue;

        ThreatCategory cat = ClassifyExecutable(p.exeLower, false);
        if (cat == ThreatCategory::None) {
            if (visiblePids.find(p.pid) != visiblePids.end() &&
                !IsBenignSystemNoiseExe(p.exeLower) &&
                !IsTrustedWindowsPath(p.fullPath)) {
                cat = ThreatCategory::OpenDesktopApp;
            } else {
                continue;
            }
        }

        if (cat == ThreatCategory::Browser && visiblePids.find(p.pid) == visiblePids.end()) {
            continue;
        }
        if (obf::RuntimeHashLowerW(p.exeLower) == HASH_IW(L"snippingtool.exe") &&
            visiblePids.find(p.pid) == visiblePids.end()) {
            continue;
        }

        if (seenNames.insert(p.exeLower).second) {
            out.push_back({ p.pid, cat, p.exeLower, p.fullPath, CategoryName(cat) });
        }
    }

    auto portFindings = ScanLocalAiPortsInternal(selfPid_);
    for (auto& pf : portFindings) {
        out.push_back(std::move(pf));
    }
    return out;
}

int EnvGuard::CloseConflicts(const std::vector<ProcessFinding>& conflicts) {
    if (conflicts.empty()) return 0;
    const auto& api = stealth::GetApi();

    std::unordered_set<DWORD> targetPids;
    std::unordered_set<std::wstring> targetNames;
    for (const auto& c : conflicts) {
        if (c.pid != 0 && c.pid != selfPid_) targetPids.insert(c.pid);
        if (!c.exeName.empty()) targetNames.insert(ToLower(c.exeName));
    }

    auto collectTargetPids = [&]() {
        std::unordered_set<DWORD> pids = targetPids;
        for (const auto& p : EnumProcessesSnapshot()) {
            if (p.pid == 0 || p.pid == selfPid_) continue;
            if (targetNames.find(p.exeLower) != targetNames.end()) {
                pids.insert(p.pid);
            }
        }
        return pids;
    };

    // 第一阶段：先礼貌投递 WM_CLOSE 让浏览器/通讯软件正常落盘退出
    auto pids = collectTargetPids();
    if (api.EnumWindows && api.GetWindowThreadProcessId && !pids.empty()) {
        struct CloseCtx {
            const std::unordered_set<DWORD>* pids;
            const stealth::ApiTable* api;
        } ctx{ &pids, &api };
        api.EnumWindows([](HWND h, LPARAM lp) -> BOOL {
            auto* c = reinterpret_cast<CloseCtx*>(lp);
            DWORD pid = 0;
            c->api->GetWindowThreadProcessId(h, &pid);
            if (pid && c->pids->find(pid) != c->pids->end()) {
                PostMessageW(h, WM_CLOSE, 0, 0);
            }
            return TRUE;
        }, reinterpret_cast<LPARAM>(&ctx));
        Sleep(450);
    }

    // 第二阶段：对仍驻留托盘或未退出的冲突进程进行定向清理
    int closedCount = 0;
    if (api.OpenProcess && api.TerminateProcess) {
        auto remain = collectTargetPids();
        for (DWORD pid : remain) {
            HANDLE h = api.OpenProcess(PROCESS_TERMINATE, FALSE, pid);
            if (h) {
                if (api.TerminateProcess(h, 0)) {
                    closedCount++;
                }
                CloseHandle(h);
            }
        }
        if (closedCount > 0) Sleep(200);
    }
    return closedCount;
}

void EnvGuard::CaptureProcessBaseline() {
    baselinePids_.clear();
    reportedNewPids_.clear();
    for (const auto& p : EnumProcessesSnapshot()) {
        baselinePids_[p.pid] = p.exeLower;
    }
    baselineCaptured_ = true;
}

RuntimeEnvAudit EnvGuard::AuditRuntime(HWND examHwnd, bool strictLock) {
    RuntimeEnvAudit audit;
    const auto& api = stealth::GetApi();

    if (vdmRaw_ && examHwnd) {
        BOOL onCurrent = TRUE;
        if (SUCCEEDED(reinterpret_cast<IVirtualDesktopManager*>(vdmRaw_)
                          ->IsWindowOnCurrentVirtualDesktop(examHwnd, &onCurrent))) {
            audit.onCurrentVirtualDesktop = (onCurrent != FALSE);
        }
    }

    if (examHwnd && api.GetForegroundWindow && api.GetWindowThreadProcessId) {
        HWND fg = api.GetForegroundWindow();
        if (fg && fg != examHwnd && !IsChild(examHwnd, fg)) {
            DWORD fgPid = 0;
            api.GetWindowThreadProcessId(fg, &fgPid);
            if (fgPid != 0 && fgPid != selfPid_) {
                wchar_t cls[128] = {}, title[256] = {};
                if (api.GetClassNameW) api.GetClassNameW(fg, cls, 128);
                if (api.GetWindowTextW) api.GetWindowTextW(fg, title, 256);
                std::wstring full = GetProcessFullPath(fgPid);
                std::wstring exe = BaseNameLower(full);
                if (!IsBenignShellOrImeWindow(cls, exe, full)) {
                    audit.foregroundHijacked = true;
                    audit.foregroundPid = fgPid;
                    audit.foregroundExe = exe;
                    audit.foregroundOffender = exe.empty() ? L"?" : exe;
                    if (title[0]) {
                        audit.foregroundOffender += L" [";
                        audit.foregroundOffender += title;
                        audit.foregroundOffender += L"]";
                    }
                }
            }
        }
    }

    auto procs = EnumProcessesSnapshot();
    if (baselineCaptured_) {
        auto visiblePids = CollectPidsWithVisibleWindows();
        for (const auto& p : procs) {
            if (p.pid == selfPid_) continue;
            if (baselinePids_.find(p.pid) != baselinePids_.end()) continue;
            if (IsProtectedSecurityOrShellExe(p.exeLower)) continue;

            ThreatCategory cat = ClassifyExecutable(p.exeLower, true);
            if (cat == ThreatCategory::None &&
                visiblePids.find(p.pid) != visiblePids.end() &&
                !IsBenignSystemNoiseExe(p.exeLower) &&
                !IsTrustedWindowsPath(p.fullPath)) {
                cat = ThreatCategory::OpenDesktopApp;
            }
            if (cat != ThreatCategory::None) {
                audit.activeThreats.push_back({ p.pid, cat, p.exeLower, p.fullPath, CategoryName(cat) });
            }

            if (reportedNewPids_.find(p.pid) != reportedNewPids_.end()) continue;
            reportedNewPids_[p.pid] = p.exeLower;
            if (cat != ThreatCategory::None) {
                audit.newThreats.push_back({ p.pid, cat, p.exeLower, p.fullPath, CategoryName(cat) });
            } else if (!IsBenignSystemNoiseExe(p.exeLower) && !IsTrustedWindowsPath(p.fullPath)) {
                audit.newThreats.push_back({ p.pid, ThreatCategory::None, p.exeLower, p.fullPath, L"N-3P" });
            }
        }
    }

    audit.activeAiPorts = ScanLocalAiPortsInternal(selfPid_);

    if (api.EnumWindows && api.GetWindowThreadProcessId) {
        RECT examRect{};
        if (examHwnd) GetWindowRect(examHwnd, &examRect);

        struct EnumCtx {
            HWND examHwnd;
            DWORD selfPid;
            bool strictLock;
            RECT examRect;
            std::vector<OverlayFinding>* overlays;
            const stealth::ApiTable* api;
        } ctx{ examHwnd, selfPid_, strictLock, examRect, &audit.overlays, &api };

        api.EnumWindows([](HWND h, LPARAM lp) -> BOOL {
            auto* c = reinterpret_cast<EnumCtx*>(lp);
            if (h == c->examHwnd || !IsWindowVisible(h)) return TRUE;

            BOOL cloaked = FALSE;
            if (c->api->DwmGetWindowAttribute &&
                SUCCEEDED(c->api->DwmGetWindowAttribute(h, DWMWA_CLOAKED, &cloaked, sizeof(cloaked))) && cloaked) {
                return TRUE;
            }

            DWORD pid = 0;
            c->api->GetWindowThreadProcessId(h, &pid);
            if (pid == 0 || pid == c->selfPid) return TRUE;

            RECT rc{};
            if (!GetWindowRect(h, &rc)) return TRUE;
            if ((rc.right - rc.left) < 24 || (rc.bottom - rc.top) < 16) return TRUE;

            wchar_t cls[128] = {}, title[256] = {};
            if (c->api->GetClassNameW) c->api->GetClassNameW(h, cls, 128);
            if (c->api->GetWindowTextW) c->api->GetWindowTextW(h, title, 256);
            std::wstring full = GetProcessFullPath(pid);
            std::wstring exe = BaseNameLower(full);

            if (IsBenignShellOrImeWindow(cls, exe, full)) return TRUE;

            DWORD aff = WDA_NONE;
            BOOL hasAff = c->api->GetWindowDisplayAffinity ? c->api->GetWindowDisplayAffinity(h, &aff) : FALSE;
            bool foreignWda = (hasAff && aff != WDA_NONE);

            LONG_PTR ex = GetWindowLongPtrW(h, GWL_EXSTYLE);
            bool isTopmost = (ex & WS_EX_TOPMOST) != 0;
            bool isLayered = (ex & WS_EX_LAYERED) != 0;
            bool isTransparent = (ex & WS_EX_TRANSPARENT) != 0;
            bool isNoActivate = (ex & WS_EX_NOACTIVATE) != 0;
            bool isToolWin = (ex & WS_EX_TOOLWINDOW) != 0;

            RECT inter{};
            bool overlapsExam = (IntersectRect(&inter, &rc, &c->examRect) != FALSE);

            ThreatCategory procCat = ClassifyExecutable(exe, false);
            if (procCat == ThreatCategory::None &&
                !isToolWin && title[0] != 0 &&
                (rc.right - rc.left) >= 160 && (rc.bottom - rc.top) >= 90 &&
                !IsProtectedSecurityOrShellExe(exe) &&
                !IsBenignSystemNoiseExe(exe) &&
                !IsTrustedWindowsPath(full)) {
                procCat = ThreatCategory::OpenDesktopApp;
            }
            bool visibleRiskApp = (procCat == ThreatCategory::Browser ||
                                   procCat == ThreatCategory::AiAssistant ||
                                   procCat == ThreatCategory::ScreenCapture ||
                                   procCat == ThreatCategory::RemoteControl ||
                                   procCat == ThreatCategory::Communication ||
                                   procCat == ThreatCategory::OpenDesktopApp);

            bool suspiciousOverlay = overlapsExam && isTopmost &&
                                     (c->strictLock || isLayered || isTransparent || isNoActivate || isToolWin);

            if (foreignWda || suspiciousOverlay || (visibleRiskApp && overlapsExam)) {
                OverlayFinding f;
                f.hwnd = h;
                f.pid = pid;
                f.exeName = exe.empty() ? L"?" : exe;
                f.title = title;
                f.className = cls;
                f.hasForeignWda = foreignWda;
                f.isTopmostOverlay = suspiciousOverlay;

                if (foreignWda) f.reason += L"[O-W] ";
                if (isTopmost) f.reason += L"[O-T] ";
                if (isTransparent) f.reason += L"[O-P] ";
                if (isNoActivate) f.reason += L"[O-N] ";
                if (isLayered) f.reason += L"[O-L] ";
                if (visibleRiskApp) {
                    f.reason += L"[";
                    f.reason += EnvGuard::CategoryName(procCat);
                    f.reason += L"] ";
                }
                c->overlays->push_back(std::move(f));
            }
            return TRUE;
        }, reinterpret_cast<LPARAM>(&ctx));
    }

    return audit;
}

} // namespace guard

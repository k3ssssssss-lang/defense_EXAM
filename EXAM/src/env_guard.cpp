#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00

#include "env_guard.h"
#include "obf.h"
#include "stealth_api.h"

#include <shobjidl.h>
#include <algorithm>
#include <cstddef>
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

// NtQuerySystemInformation(SystemProcessInformation) 的 x64 记录头（只取需要的字段）
struct SysProcInfo {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    USHORT ImageNameLength;
    USHORT ImageNameMaxLength;
    PWSTR ImageNameBuffer;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
};
static_assert(offsetof(SysProcInfo, CreateTime) == 32, "SysProcInfo layout");
static_assert(offsetof(SysProcInfo, UniqueProcessId) == 80, "SysProcInfo layout");
static_assert(offsetof(SysProcInfo, SessionId) == 100, "SysProcInfo layout");

constexpr LONG kStatusInfoLengthMismatch = static_cast<LONG>(0xC0000004L);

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

inline uint64_t ProcKey(DWORD pid, uint64_t createTime) {
    return (createTime * 0x9E3779B97F4A7C15ULL) ^ (static_cast<uint64_t>(pid) * 0xC2B2AE3D27D4EB4FULL) ^ pid;
}

struct ProcessEntry {
    DWORD pid = 0;
    DWORD ppid = 0;
    DWORD sessionId = 0;
    uint64_t createTime = 0;
    std::wstring exeLower;
    std::wstring fullPath;
    std::wstring origLower; // 版本资源里的 OriginalFilename（改名检测）
    uint64_t Key() const { return ProcKey(pid, createTime); }
};

// 读取 PE 版本资源中的 OriginalFilename（小写，补全 .exe）
std::wstring QueryOriginalFilenameLower(const std::wstring& path) {
    if (path.empty()) return L"";
    const auto& api = stealth::GetApi();
    if (!api.GetFileVersionInfoSizeW || !api.GetFileVersionInfoW || !api.VerQueryValueW) return L"";

    DWORD dummy = 0;
    DWORD sz = api.GetFileVersionInfoSizeW(path.c_str(), &dummy);
    if (sz == 0 || sz > 4u * 1024u * 1024u) return L"";
    std::vector<BYTE> buf(sz);
    if (!api.GetFileVersionInfoW(path.c_str(), 0, sz, buf.data())) return L"";

    std::vector<std::wstring> queries;
    struct LangCp { WORD lang; WORD cp; };
    LangCp* tr = nullptr;
    UINT trLen = 0;
    if (api.VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation", reinterpret_cast<LPVOID*>(&tr), &trLen) &&
        tr && trLen >= sizeof(LangCp)) {
        for (UINT i = 0; i < trLen / sizeof(LangCp) && i < 4; ++i) {
            wchar_t q[96];
            std::swprintf(q, 96, L"\\StringFileInfo\\%04x%04x\\OriginalFilename", tr[i].lang, tr[i].cp);
            queries.emplace_back(q);
        }
    }
    queries.emplace_back(L"\\StringFileInfo\\040904b0\\OriginalFilename");
    queries.emplace_back(L"\\StringFileInfo\\040904e4\\OriginalFilename");

    for (const auto& q : queries) {
        wchar_t* val = nullptr;
        UINT len = 0;
        if (api.VerQueryValueW(buf.data(), q.c_str(), reinterpret_cast<LPVOID*>(&val), &len) && val && len > 1) {
            std::wstring out = ToLower(std::wstring(val, wcsnlen(val, len)));
            while (!out.empty() && (out.back() == L' ' || out.back() == L'\0')) out.pop_back();
            if (out.size() > 4 && out.compare(out.size() - 4, 4, L".mui") == 0) out.resize(out.size() - 4);
            if (!out.empty() && out.find(L'.') == std::wstring::npos) out += L".exe";
            return out;
        }
    }
    return L"";
}

// 进程路径/原始名缓存：按 (pid, 创建时间) 索引，只在新进程出现时 OpenProcess + 读版本资源
struct ProcCacheEntry {
    std::wstring fullPath;
    std::wstring origLower;
    bool seen = false;
};
std::unordered_map<uint64_t, ProcCacheEntry> g_procCache;

std::vector<ProcessEntry> EnumProcessesSnapshot() {
    std::vector<ProcessEntry> out;
    const auto& api = stealth::GetApi();
    if (!api.NtQuerySystemInformation) return out;

    ULONG size = 512 * 1024;
    std::vector<BYTE> buf;
    LONG st = kStatusInfoLengthMismatch;
    for (int tries = 0; tries < 6 && st == kStatusInfoLengthMismatch; ++tries) {
        buf.resize(size);
        ULONG need = 0;
        st = api.NtQuerySystemInformation(5 /*SystemProcessInformation*/, buf.data(), size, &need);
        if (st == kStatusInfoLengthMismatch) size = std::max<ULONG>(size * 2, need + 64 * 1024);
    }
    if (st < 0) return out;

    for (auto& kv : g_procCache) kv.second.seen = false;

    size_t off = 0;
    out.reserve(256);
    for (;;) {
        if (off + sizeof(SysProcInfo) > buf.size()) break;
        const auto* p = reinterpret_cast<const SysProcInfo*>(buf.data() + off);
        ProcessEntry e;
        e.pid = static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(p->UniqueProcessId));
        e.ppid = static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(p->InheritedFromUniqueProcessId));
        e.sessionId = p->SessionId;
        e.createTime = static_cast<uint64_t>(p->CreateTime.QuadPart);
        if (p->ImageNameBuffer && p->ImageNameLength) {
            e.exeLower = ToLower(std::wstring(p->ImageNameBuffer, p->ImageNameLength / sizeof(wchar_t)));
        }

        if (e.pid != 0 && e.pid != 4) {
            auto& c = g_procCache[e.Key()];
            if (!c.seen && c.fullPath.empty() && c.origLower.empty()) {
                c.fullPath = GetProcessFullPath(e.pid);
                c.origLower = QueryOriginalFilenameLower(c.fullPath);
            }
            c.seen = true;
            e.fullPath = c.fullPath;
            e.origLower = c.origLower;
        }
        out.push_back(std::move(e));

        if (p->NextEntryOffset == 0) break;
        off += p->NextEntryOffset;
    }

    // 淘汰已退出进程的缓存
    for (auto it = g_procCache.begin(); it != g_procCache.end();) {
        if (!it->second.seen) it = g_procCache.erase(it);
        else ++it;
    }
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


// 名字命中 + 来源路径受信，才视为系统/安全软件（防止把作弊程序改名为 explorer.exe 等）
bool IsProtectedSecurityOrShellExe(const std::wstring& exeLower, const std::wstring& fullPath) {
    if (exeLower.empty()) return false;
    const uint64_t h = obf::RuntimeHashLowerW(exeLower);

    static constexpr uint64_t kWindowsShell[] = {
        HASH_IW(L"explorer.exe"), HASH_IW(L"shellexperiencehost.exe"),
        HASH_IW(L"startmenuexperiencehost.exe"), HASH_IW(L"lockapp.exe"),
        HASH_IW(L"systemsettings.exe"), HASH_IW(L"securityhealthsystray.exe")
    };
    for (uint64_t ph : kWindowsShell) {
        if (h == ph) return IsTrustedWindowsPath(fullPath);
    }

    // Defender 平台进程位于 ProgramData\Microsoft\Windows Defender\Platform 或 Program Files
    if (h == HASH_IW(L"msmpeng.exe")) {
        if (fullPath.empty()) return true; // PPL 进程可能拿不到路径
        return IsProgramFilesPath(fullPath) ||
               MATCH_SUB_IW(fullPath, L"\\microsoft\\windows defender\\");
    }

    static constexpr uint64_t kThirdPartySecurity[] = {
        HASH_IW(L"360safe.exe"), HASH_IW(L"360tray.exe"),
        HASH_IW(L"360sd.exe"), HASH_IW(L"360rp.exe"), HASH_IW(L"zhudongfangyu.exe"),
        HASH_IW(L"hipstray.exe"), HASH_IW(L"hipsdaemon.exe"), HASH_IW(L"usysdiag.exe"),
        HASH_IW(L"wsctrl.exe"), HASH_IW(L"qqpctray.exe"), HASH_IW(L"qqpcconfig.exe"),
        HASH_IW(L"nvidia overlay.exe"), HASH_IW(L"nvcontainer.exe")
    };
    for (uint64_t ph : kThirdPartySecurity) {
        if (h == ph) return IsProgramFilesPath(fullPath);
    }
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
        // GetWindowTextLengthW 对其他进程的窗口会发送 WM_GETTEXTLENGTH，目标进程卡死时会拖住巡检；
        // GetWindowTextW 对跨进程窗口只读内核里缓存的标题，不发消息
        wchar_t t1[2] = {};
        if (!c->api->GetWindowTextW || c->api->GetWindowTextW(h, t1, 2) <= 0) return TRUE;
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
    const bool trusted = IsTrustedWindowsPath(fullPath);
    const uint64_t ch = obf::RuntimeHashLowerW(cls);
    static constexpr uint64_t kSafeClasses[] = {
        HASH_IW(L"Shell_TrayWnd"), HASH_IW(L"Shell_SecondaryTrayWnd"),
        HASH_IW(L"Progman"), HASH_IW(L"WorkerW"),
        HASH_IW(L"MSCTFIME UI"), HASH_IW(L"IME"),
        HASH_IW(L"CiceroUIWndFrame"), HASH_IW(L"SysShadow"), HASH_IW(L"tooltips_class32")
    };
    // 类名可被任意程序伪造，所以同样要求进程来自受信 Windows 路径（输入法 IME 类窗口除外：
    // 第三方输入法会在各自进程里创建 IME / MSCTFIME UI 窗口）
    for (uint64_t s : kSafeClasses) {
        if (ch == s) {
            if (trusted) return true;
            if (ch == HASH_IW(L"MSCTFIME UI") || ch == HASH_IW(L"IME") || ch == HASH_IW(L"CiceroUIWndFrame")) return true;
        }
    }

    const uint64_t eh = obf::RuntimeHashLowerW(exeLower);
    if ((eh == HASH_IW(L"textinputhost.exe") || eh == HASH_IW(L"ctfmon.exe")) && trusted) {
        return true;
    }
    if (eh == HASH_IW(L"explorer.exe") && trusted &&
        (ch == HASH_IW(L"NotifyIconOverflowWindow") ||
         ch == HASH_IW(L"TopLevelWindowForOverflowXamlIsland"))) {
        return true;
    }
    return false;
}

bool IsBenignSystemNoiseExe(const std::wstring& exeLower, const std::wstring& fullPath) {
    const uint64_t h = obf::RuntimeHashLowerW(exeLower);
    static constexpr uint64_t kNoise[] = {
        HASH_IW(L"conhost.exe"), HASH_IW(L"backgroundtaskhost.exe"), HASH_IW(L"runtimebroker.exe"),
        HASH_IW(L"svchost.exe"), HASH_IW(L"searchprotocolhost.exe"), HASH_IW(L"searchfilterhost.exe"),
        HASH_IW(L"taskhostw.exe"), HASH_IW(L"ctfmon.exe"), HASH_IW(L"dllhost.exe"),
        HASH_IW(L"audiodg.exe"), HASH_IW(L"wmiprvse.exe"), HASH_IW(L"spoolsv.exe"),
        HASH_IW(L"smartscreen.exe"), HASH_IW(L"trustedinstaller.exe"), HASH_IW(L"tiworker.exe"),
        HASH_IW(L"musnotification.exe"), HASH_IW(L"sihost.exe"), HASH_IW(L"searchhost.exe"),
        HASH_IW(L"textinputhost.exe"), HASH_IW(L"applicationframehost.exe"),
        HASH_IW(L"csrss.exe"), HASH_IW(L"smss.exe"), HASH_IW(L"wininit.exe"),
        HASH_IW(L"winlogon.exe"), HASH_IW(L"services.exe"), HASH_IW(L"lsass.exe"),
        HASH_IW(L"fontdrvhost.exe"), HASH_IW(L"dwm.exe"), HASH_IW(L"registry"),
        HASH_IW(L"memory compression"), HASH_IW(L"secure system")
    };
    for (uint64_t nh : kNoise) {
        if (h == nh) {
            // 受保护的系统进程（csrss/smss/Registry 等）可能拿不到路径，此时按名放行
            return fullPath.empty() || IsTrustedWindowsPath(fullPath);
        }
    }
    return false;
}

// 先按进程名分类，未命中再用版本资源里的原始文件名分类（识别 chrome.exe 改名为 study.exe 之类）
ThreatCategory ClassifyEntry(const ProcessEntry& p, bool isNewDuringExam, bool* renamed) {
    if (renamed) *renamed = false;
    ThreatCategory cat = ClassifyExecutable(p.exeLower, isNewDuringExam);
    if (cat == ThreatCategory::None && !p.origLower.empty() && p.origLower != p.exeLower) {
        cat = ClassifyExecutable(p.origLower, isNewDuringExam);
        if (cat != ThreatCategory::None && renamed) *renamed = true;
    }
    return cat;
}

std::wstring FindingDetail(ThreatCategory cat, bool renamed) {
    std::wstring d = EnvGuard::CategoryName(cat);
    if (renamed) d += L"-R";
    return d;
}

std::vector<ProcessFinding> ScanLocalAiPortsInternal(DWORD selfPid,
                                                     const std::unordered_map<DWORD, const ProcessEntry*>& byPid) {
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

    auto lookup = [&](DWORD pid, std::wstring& full, std::wstring& exe, uint64_t& ct, DWORD& sess) {
        auto it = byPid.find(pid);
        if (it != byPid.end()) {
            full = it->second->fullPath;
            exe = it->second->exeLower;
            ct = it->second->createTime;
            sess = it->second->sessionId;
        } else {
            full = GetProcessFullPath(pid);
            exe = BaseNameLower(full);
        }
    };

    constexpr ULONG kAfInet = 2;
    constexpr ULONG kAfInet6 = 23;
    constexpr int kTcpTableOwnerPidListener = 3;

    ULONG sz = 0;
    if (api.GetExtendedTcpTable(nullptr, &sz, FALSE, kAfInet, kTcpTableOwnerPidListener, 0) == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
        std::vector<BYTE> buf(sz + 4096);
        sz = static_cast<ULONG>(buf.size());
        if (api.GetExtendedTcpTable(buf.data(), &sz, FALSE, kAfInet, kTcpTableOwnerPidListener, 0) == NO_ERROR) {
            const auto* tbl = reinterpret_cast<const TcpTablePid*>(buf.data());
            for (DWORD i = 0; i < tbl->numEntries; ++i) {
                const auto& row = tbl->table[i];
                if (row.owningPid == selfPid) continue;
                USHORT port = SwapPort16(row.localPort);
                std::wstring full, exe;
                uint64_t ct = 0;
                DWORD sess = 0xFFFFFFFFu;
                lookup(row.owningPid, full, exe, ct, sess);
                if (checkPort(port, exe)) {
                    wchar_t detail[64];
                    std::swprintf(detail, 64, L"P4:%u", static_cast<unsigned>(port));
                    findings.push_back({ row.owningPid, ThreatCategory::LocalAiPort, exe, full, detail, ct, sess });
                }
            }
        }
    }

    sz = 0;
    if (api.GetExtendedTcpTable(nullptr, &sz, FALSE, kAfInet6, kTcpTableOwnerPidListener, 0) == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
        std::vector<BYTE> buf(sz + 4096);
        sz = static_cast<ULONG>(buf.size());
        if (api.GetExtendedTcpTable(buf.data(), &sz, FALSE, kAfInet6, kTcpTableOwnerPidListener, 0) == NO_ERROR) {
            const auto* tbl = reinterpret_cast<const Tcp6TablePid*>(buf.data());
            for (DWORD i = 0; i < tbl->numEntries; ++i) {
                const auto& row = tbl->table[i];
                if (row.owningPid == selfPid) continue;
                USHORT port = SwapPort16(row.localPort);
                std::wstring full, exe;
                uint64_t ct = 0;
                DWORD sess = 0xFFFFFFFFu;
                lookup(row.owningPid, full, exe, ct, sess);
                if (checkPort(port, exe)) {
                    wchar_t detail[64];
                    std::swprintf(detail, 64, L"P6:%u", static_cast<unsigned>(port));
                    findings.push_back({ row.owningPid, ThreatCategory::LocalAiPort, exe, full, detail, ct, sess });
                }
            }
        }
    }
    return findings;
}

std::unordered_map<DWORD, const ProcessEntry*> IndexByPid(const std::vector<ProcessEntry>& procs) {
    std::unordered_map<DWORD, const ProcessEntry*> m;
    m.reserve(procs.size() * 2);
    for (const auto& p : procs) m[p.pid] = &p;
    return m;
}

std::wstring LowerWindowsDir() {
    static std::wstring cached;
    if (!cached.empty()) return cached;
    const auto& api = stealth::GetApi();
    wchar_t winDir[MAX_PATH] = {};
    UINT n = api.GetWindowsDirectoryW ? api.GetWindowsDirectoryW(winDir, MAX_PATH)
                                      : GetWindowsDirectoryW(winDir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return L"";
    cached = ToLower(std::wstring(winDir, n));
    while (!cached.empty() && cached.back() == L'\\') cached.pop_back();
    return cached;
}

} // namespace

ThreatCategory ClassifyProcessName(const std::wstring& exeLower, const std::wstring& origLower, bool* renamed) {
    ProcessEntry e;
    e.exeLower = exeLower;
    e.origLower = origLower;
    return ClassifyEntry(e, false, renamed);
}

bool IsWhitelistedSystemProcess(const std::wstring& exeLower, const std::wstring& fullPath) {
    return IsProtectedSecurityOrShellExe(exeLower, fullPath) || IsBenignSystemNoiseExe(exeLower, fullPath);
}

std::vector<ProcInfo> EnvGuard::SnapshotForBehavior() {
    std::vector<ProcInfo> out;
    auto procs = EnumProcessesSnapshot();
    out.reserve(procs.size());
    for (auto& p : procs) {
        ProcInfo i;
        i.pid = p.pid;
        i.ppid = p.ppid;
        i.sessionId = p.sessionId;
        i.createTime = p.createTime;
        i.key = p.Key();
        i.inBaseline = baselineProcs_.count(i.key) != 0;
        i.exeLower = std::move(p.exeLower);
        i.fullPath = std::move(p.fullPath);
        i.origLower = std::move(p.origLower);
        out.push_back(std::move(i));
    }
    return out;
}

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
    std::wstring w = LowerWindowsDir();
    if (w.empty()) return false;
    std::wstring p = ToLower(fullPath);
    if (p.size() <= w.size() + 1) return false;
    if (p.compare(0, w.size(), w) != 0 || p[w.size()] != L'\\') return false;
    if (p.find(L"..") != std::wstring::npos) return false;
    std::wstring sub = p.substr(w.size());
    // %windir% 根目录下的文件（explorer.exe、HelpPane.exe 等），普通用户无写权限
    if (sub.find(L'\\', 1) == std::wstring::npos) return true;
    return MATCH_PREFIX_IW(sub, L"\\system32\\") ||
           MATCH_PREFIX_IW(sub, L"\\syswow64\\") ||
           MATCH_PREFIX_IW(sub, L"\\systemapps\\") ||
           MATCH_PREFIX_IW(sub, L"\\immersivecontrolpanel\\");
}

bool IsProgramFilesPath(const std::wstring& fullPath) {
    if (fullPath.empty()) return false;
    std::wstring p = ToLower(fullPath);
    if (p.find(L"..") != std::wstring::npos) return false;
    wchar_t buf[MAX_PATH] = {};
    for (const wchar_t* var : { L"ProgramFiles", L"ProgramFiles(x86)", L"ProgramW6432" }) {
        DWORD n = GetEnvironmentVariableW(var, buf, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) continue;
        std::wstring pf = ToLower(std::wstring(buf, n));
        while (!pf.empty() && pf.back() == L'\\') pf.pop_back();
        if (p.size() > pf.size() + 1 && p.compare(0, pf.size(), pf) == 0 && p[pf.size()] == L'\\') return true;
    }
    return false;
}

bool IsSystemPromptProcess(const std::wstring& exeLower, const std::wstring& fullPath) {
    const uint64_t h = obf::RuntimeHashLowerW(exeLower);
    static constexpr uint64_t kPrompts[] = {
        HASH_IW(L"consent.exe"), HASH_IW(L"lockapp.exe"), HASH_IW(L"logonui.exe"),
        HASH_IW(L"credentialuibroker.exe"), HASH_IW(L"musnotificationux.exe"),
        HASH_IW(L"shellexperiencehost.exe")
    };
    for (uint64_t ph : kPrompts) {
        if (h == ph) return IsTrustedWindowsPath(fullPath);
    }
    return false;
}

EnvGuard::~EnvGuard() {
    Shutdown();
}

void EnvGuard::Initialize() {
    selfPid_ = GetCurrentProcessId();
    DWORD sess = 0;
    const auto& api = stealth::GetApi();
    if (api.ProcessIdToSessionId && api.ProcessIdToSessionId(selfPid_, &sess)) selfSession_ = sess;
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
    auto byPid = IndexByPid(procs);
    auto visiblePids = CollectPidsWithVisibleWindows();
    std::unordered_set<std::wstring> seenNames;

    for (const auto& p : procs) {
        if (p.pid == selfPid_ || p.pid == 0 || p.pid == 4) continue;
        if (IsProtectedSecurityOrShellExe(p.exeLower, p.fullPath)) continue;

        bool renamed = false;
        ThreatCategory cat = ClassifyEntry(p, false, &renamed);
        if (cat == ThreatCategory::None) {
            if (visiblePids.find(p.pid) != visiblePids.end() &&
                !IsBenignSystemNoiseExe(p.exeLower, p.fullPath) &&
                !IsTrustedWindowsPath(p.fullPath)) {
                cat = ThreatCategory::OpenDesktopApp;
            } else {
                continue;
            }
        }

        if (cat == ThreatCategory::Browser && !renamed && visiblePids.find(p.pid) == visiblePids.end()) {
            continue;
        }
        if (obf::RuntimeHashLowerW(p.exeLower) == HASH_IW(L"snippingtool.exe") &&
            visiblePids.find(p.pid) == visiblePids.end()) {
            continue;
        }

        if (seenNames.insert(p.exeLower).second) {
            out.push_back({ p.pid, cat, p.exeLower, p.fullPath, FindingDetail(cat, renamed), p.createTime, p.sessionId });
        }
    }

    auto portFindings = ScanLocalAiPortsInternal(selfPid_, byPid);
    for (auto& pf : portFindings) {
        out.push_back(std::move(pf));
    }
    return out;
}

CloseResult EnvGuard::CloseConflicts(const std::vector<ProcessFinding>& conflicts) {
    CloseResult res;
    if (conflicts.empty()) return res;
    const auto& api = stealth::GetApi();

    // 只处理当前会话；编辑器/办公类只发送关闭请求（由软件自己弹“是否保存”），绝不强杀
    std::unordered_set<std::wstring> killNames;   // 允许强制结束的进程名（同会话内同名子进程一起处理）
    std::unordered_set<std::wstring> askNames;    // 只请求关闭
    std::unordered_set<uint64_t> exactKeys;
    std::unordered_set<std::wstring> manual;

    auto procs = EnumProcessesSnapshot();
    auto byPid = IndexByPid(procs);

    for (const auto& c : conflicts) {
        if (c.pid == 0 || c.pid == selfPid_) continue;
        auto it = byPid.find(c.pid);
        if (it == byPid.end()) continue; // 已退出
        const ProcessEntry& e = *it->second;
        if (c.createTime != 0 && e.createTime != c.createTime) continue; // PID 已被复用
        if (e.sessionId != selfSession_) {
            res.otherSession++;
            manual.insert(e.exeLower);
            continue;
        }
        exactKeys.insert(e.Key());
        if (c.category == ThreatCategory::OpenDesktopApp) askNames.insert(e.exeLower);
        else killNames.insert(e.exeLower);
    }

    auto collectTargets = [&]() {
        std::vector<const ProcessEntry*> t;
        for (const auto& p : procs) {
            if (p.pid == 0 || p.pid == selfPid_ || p.sessionId != selfSession_) continue;
            if (exactKeys.count(p.Key()) || killNames.count(p.exeLower) || askNames.count(p.exeLower)) {
                t.push_back(&p);
            }
        }
        return t;
    };

    // 第一阶段：给目标进程的顶层窗口投递 WM_CLOSE，让软件自行保存并退出
    {
        std::unordered_set<DWORD> pids;
        for (const auto* p : collectTargets()) pids.insert(p->pid);
        if (api.EnumWindows && api.GetWindowThreadProcessId && !pids.empty()) {
            struct CloseCtx {
                const std::unordered_set<DWORD>* pids;
                const stealth::ApiTable* api;
            } ctx{ &pids, &api };
            api.EnumWindows([](HWND h, LPARAM lp) -> BOOL {
                auto* c = reinterpret_cast<CloseCtx*>(lp);
                DWORD pid = 0;
                c->api->GetWindowThreadProcessId(h, &pid);
                if (pid && c->pids->count(pid) && IsWindowVisible(h)) {
                    PostMessageW(h, WM_CLOSE, 0, 0);
                }
                return TRUE;
            }, reinterpret_cast<LPARAM>(&ctx));
        }
    }

    // 第二阶段：最多等待约 3 秒，期间轮询是否已退出
    size_t initial = collectTargets().size();
    for (int i = 0; i < 12; ++i) {
        Sleep(250);
        procs = EnumProcessesSnapshot();
        if (collectTargets().empty()) break;
    }

    // 第三阶段：仍未退出的，仅对“可强杀类别”强制结束；编辑器类交给考生手动处理
    size_t forced = 0;
    for (const auto* p : collectTargets()) {
        if (askNames.count(p->exeLower) && !killNames.count(p->exeLower)) {
            res.askedOnly++;
            manual.insert(p->exeLower);
            continue;
        }
        if (!api.OpenProcess || !api.TerminateProcess) continue;
        HANDLE h = api.OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, p->pid);
        if (!h) {
            manual.insert(p->exeLower);
            continue;
        }
        // 二次确认创建时间，防止 PID 在等待期间被复用
        FILETIME ct{}, et{}, kt{}, ut{};
        bool same = true;
        if (api.GetProcessTimes && api.GetProcessTimes(h, &ct, &et, &kt, &ut)) {
            uint64_t c64 = (static_cast<uint64_t>(ct.dwHighDateTime) << 32) | ct.dwLowDateTime;
            same = (c64 == p->createTime);
        }
        if (same && api.TerminateProcess(h, 0)) forced++;
        else manual.insert(p->exeLower);
        CloseHandle(h);
    }
    if (forced > 0) Sleep(200);

    procs = EnumProcessesSnapshot();
    size_t remain = collectTargets().size();
    res.closed = static_cast<int>(initial > remain ? initial - remain : 0);
    for (const auto* p : collectTargets()) manual.insert(p->exeLower);
    res.manualNames.assign(manual.begin(), manual.end());
    std::sort(res.manualNames.begin(), res.manualNames.end());
    return res;
}

void EnvGuard::CaptureProcessBaseline() {
    baselineProcs_.clear();
    reportedNewProcs_.clear();
    for (const auto& p : EnumProcessesSnapshot()) {
        baselineProcs_[p.Key()] = p.exeLower;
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

    auto procs = EnumProcessesSnapshot();
    auto byPid = IndexByPid(procs);
    auto pathOf = [&](DWORD pid) -> std::wstring {
        auto it = byPid.find(pid);
        return it != byPid.end() ? it->second->fullPath : GetProcessFullPath(pid);
    };

    if (examHwnd && api.GetForegroundWindow && api.GetWindowThreadProcessId) {
        HWND fg = api.GetForegroundWindow();
        if (fg && fg != examHwnd && !IsChild(examHwnd, fg)) {
            DWORD fgPid = 0;
            api.GetWindowThreadProcessId(fg, &fgPid);
            if (fgPid != 0 && fgPid != selfPid_) {
                wchar_t cls[128] = {}, title[256] = {};
                if (api.GetClassNameW) api.GetClassNameW(fg, cls, 128);
                if (api.GetWindowTextW) api.GetWindowTextW(fg, title, 256);
                std::wstring full = pathOf(fgPid);
                std::wstring exe = BaseNameLower(full);
                if (IsSystemPromptProcess(exe, full)) {
                    audit.foregroundIsSystemPrompt = true;
                    audit.foregroundExe = exe;
                } else if (!IsBenignShellOrImeWindow(cls, exe, full)) {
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

    if (baselineCaptured_) {
        auto visiblePids = CollectPidsWithVisibleWindows();
        for (const auto& p : procs) {
            if (p.pid == selfPid_ || p.pid == 0 || p.pid == 4) continue;
            const uint64_t key = p.Key();
            if (baselineProcs_.count(key)) continue;
            if (IsProtectedSecurityOrShellExe(p.exeLower, p.fullPath)) continue;

            bool renamed = false;
            ThreatCategory cat = ClassifyEntry(p, true, &renamed);
            // 浏览器 / 截图工具的无窗口后台进程（Edge 启动加速、更新、系统组件拉起、截图工具常驻）
            // 不算“考中打开”：暂不登记，等它真正出现可见窗口时再按新增威胁上报；
            // 期间仍由行为复核（中档）持续观察网络等行为
            if (!renamed && !visiblePids.count(p.pid) &&
                (cat == ThreatCategory::Browser ||
                 obf::RuntimeHashLowerW(p.exeLower) == HASH_IW(L"snippingtool.exe"))) {
                continue;
            }
            if (cat == ThreatCategory::None &&
                visiblePids.count(p.pid) &&
                !IsBenignSystemNoiseExe(p.exeLower, p.fullPath) &&
                !IsTrustedWindowsPath(p.fullPath)) {
                cat = ThreatCategory::OpenDesktopApp;
            }
            if (cat != ThreatCategory::None) {
                audit.activeThreats.push_back({ p.pid, cat, p.exeLower, p.fullPath, FindingDetail(cat, renamed),
                                                p.createTime, p.sessionId });
            }

            if (reportedNewProcs_.count(key)) continue;
            reportedNewProcs_[key] = p.exeLower;
            if (cat != ThreatCategory::None) {
                audit.newThreats.push_back({ p.pid, cat, p.exeLower, p.fullPath, FindingDetail(cat, renamed),
                                             p.createTime, p.sessionId });
            } else if (!IsBenignSystemNoiseExe(p.exeLower, p.fullPath) && !IsTrustedWindowsPath(p.fullPath)) {
                audit.newThreats.push_back({ p.pid, ThreatCategory::None, p.exeLower, p.fullPath, L"N-3P",
                                             p.createTime, p.sessionId });
            }
        }
        // 清掉已退出进程的“已报告”标记，避免表无限增长
        if (reportedNewProcs_.size() > 512) {
            std::unordered_set<uint64_t> live;
            for (const auto& p : procs) live.insert(p.Key());
            for (auto it = reportedNewProcs_.begin(); it != reportedNewProcs_.end();) {
                if (!live.count(it->first)) it = reportedNewProcs_.erase(it);
                else ++it;
            }
        }
    }

    audit.activeAiPorts = ScanLocalAiPortsInternal(selfPid_, byPid);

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
            const std::unordered_map<DWORD, const ProcessEntry*>* byPid;
        } ctx{ examHwnd, selfPid_, strictLock, examRect, &audit.overlays, &api, &byPid };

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

            std::wstring full, exe, orig;
            auto it = c->byPid->find(pid);
            if (it != c->byPid->end()) {
                full = it->second->fullPath;
                exe = it->second->exeLower;
                orig = it->second->origLower;
            } else {
                full = GetProcessFullPath(pid);
                exe = BaseNameLower(full);
            }

            if (IsBenignShellOrImeWindow(cls, exe, full)) return TRUE;

            DWORD aff = WDA_NONE;
            BOOL hasAff = c->api->GetWindowDisplayAffinity ? c->api->GetWindowDisplayAffinity(h, &aff) : FALSE;
            bool foreignWda = (hasAff && aff != WDA_NONE);

            // 来自受信 Windows 路径（资源管理器托盘弹出、系统通知、输入面板等）且没有设置防截屏属性的窗口，
            // 不作为“悬浮遮挡”处理——它们的置顶/分层属性是系统 UI 的正常形态
            const bool trustedSystem = IsTrustedWindowsPath(full);
            if (trustedSystem && !foreignWda) return TRUE;

            LONG_PTR ex = GetWindowLongPtrW(h, GWL_EXSTYLE);
            bool isTopmost = (ex & WS_EX_TOPMOST) != 0;
            bool isLayered = (ex & WS_EX_LAYERED) != 0;
            bool isTransparent = (ex & WS_EX_TRANSPARENT) != 0;
            bool isNoActivate = (ex & WS_EX_NOACTIVATE) != 0;
            bool isToolWin = (ex & WS_EX_TOOLWINDOW) != 0;

            RECT inter{};
            bool overlapsExam = (IntersectRect(&inter, &rc, &c->examRect) != FALSE);

            ThreatCategory procCat = ClassifyExecutable(exe, false);
            if (procCat == ThreatCategory::None && !orig.empty() && orig != exe) {
                procCat = ClassifyExecutable(orig, false);
            }
            if (procCat == ThreatCategory::None &&
                !isToolWin && title[0] != 0 &&
                (rc.right - rc.left) >= 160 && (rc.bottom - rc.top) >= 90 &&
                !IsProtectedSecurityOrShellExe(exe, full) &&
                !IsBenignSystemNoiseExe(exe, full)) {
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

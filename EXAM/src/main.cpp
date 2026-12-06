#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <objbase.h>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

#include "anti_re.h"
#include "exam_data.h"
#include "exam_ui.h"
#include "guard_core.h"
#include "obf.h"
#include "stealth_api.h"
#include "ui_dialog.h"

namespace {

HDESK g_origDesktop = nullptr;
HDESK g_secureDesktop = nullptr;

// ---------- 父子进程握手（安全桌面模式） ----------
// 父进程（看门狗）通过“可继承的匿名共享内存”把握手块交给子进程：
//   * 句柄只通过 PROC_THREAD_ATTRIBUTE_HANDLE_LIST 精确继承给这一个子进程，外部无法凭命令行伪造；
//   * 子进程 PID 在挂起创建后才写入，块与具体子进程绑定；
//   * 子进程再核对：真实父 PID、父进程映像路径 == 自身路径、看门狗句柄指向的就是父进程。
// 直接带 --desktop-child 启动（跳过全部门禁）会因拿不到握手块而退出。
constexpr uint64_t kHandoffMagic = 0x4558432D48414E44ULL; // "EXC-HAND"
constexpr uint64_t kHandoffSalt = 0x5A17C3E94B2D8F61ULL;

struct HandoffBlock {
    uint64_t magic;
    uint32_t version;
    uint32_t parentPid;
    uint32_t childPid;
    uint32_t reserved;
    uint64_t parentCreateTime;
    uint64_t watchdogHandle;   // 子进程中可用的父进程句柄值（SYNCHRONIZE | QUERY_LIMITED）
    uint8_t token[16];
    uint64_t mac;
};

uint64_t ComputeHandoffMac(const HandoffBlock& b) {
    uint64_t h = kHandoffSalt;
    auto mix = [&](uint64_t v) { h = obf::detail::MixStep(h, v); };
    mix(b.magic);
    mix(b.version);
    mix(b.parentPid);
    mix(b.childPid);
    mix(b.parentCreateTime);
    mix(b.watchdogHandle);
    for (uint8_t t : b.token) mix(t);
    return obf::detail::Finalize(h);
}

void FillRandom(void* buf, ULONG len) {
    const auto& api = stealth::GetApi();
    if (api.RtlGenRandom && api.RtlGenRandom(buf, len)) return;
    // 兜底：高精度计时器 + 进程信息混合（不应走到这里）
    auto* p = static_cast<uint8_t*>(buf);
    LARGE_INTEGER q{};
    for (ULONG i = 0; i < len; ++i) {
        QueryPerformanceCounter(&q);
        uint64_t v = obf::detail::Finalize(static_cast<uint64_t>(q.QuadPart) ^ (static_cast<uint64_t>(i) << 40) ^
                                           GetCurrentProcessId());
        p[i] = static_cast<uint8_t>(v);
    }
}

uint64_t GetProcessCreateTime(HANDLE h) {
    const auto& api = stealth::GetApi();
    FILETIME ct{}, et{}, kt{}, ut{};
    if (!api.GetProcessTimes || !api.GetProcessTimes(h, &ct, &et, &kt, &ut)) return 0;
    return (static_cast<uint64_t>(ct.dwHighDateTime) << 32) | ct.dwLowDateTime;
}

DWORD GetRealParentPid() {
    const auto& api = stealth::GetApi();
    if (!api.NtQueryInformationProcess) return 0;
    struct Pbi {
        LONG_PTR ExitStatus;
        PVOID PebBaseAddress;
        ULONG_PTR AffinityMask;
        LONG_PTR BasePriority;
        ULONG_PTR UniqueProcessId;
        ULONG_PTR InheritedFromUniqueProcessId;
    } pbi{};
    if (api.NtQueryInformationProcess(GetCurrentProcess(), 0, &pbi, sizeof(pbi), nullptr) != 0) return 0;
    return static_cast<DWORD>(pbi.InheritedFromUniqueProcessId);
}

std::wstring QueryImagePath(HANDLE h) {
    const auto& api = stealth::GetApi();
    if (!api.QueryFullProcessImageNameW) return L"";
    wchar_t buf[1024] = {};
    DWORD sz = 1024;
    if (!api.QueryFullProcessImageNameW(h, 0, buf, &sz)) return L"";
    return std::wstring(buf, sz);
}

// 子进程：校验握手；成功时返回看门狗（父进程）句柄
bool VerifyDesktopChildHandoff(const std::wstring& handleArg, HANDLE& outWatchdog, int& outReason) {
    outWatchdog = nullptr;
    outReason = 1;
    if (handleArg.empty()) return false;

    unsigned long long hv = std::wcstoull(handleArg.c_str(), nullptr, 16);
    HANDLE mapping = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(hv));
    DWORD flags = 0;
    outReason = 2;
    if (!mapping || !GetHandleInformation(mapping, &flags)) return false;

    outReason = 3;
    auto* blk = static_cast<const HandoffBlock*>(MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, sizeof(HandoffBlock)));
    if (!blk) return false;
    HandoffBlock b = *blk;
    UnmapViewOfFile(blk);
    CloseHandle(mapping);

    outReason = 4;
    if (b.magic != kHandoffMagic || b.version != 1 || b.mac != ComputeHandoffMac(b)) return false;
    outReason = 5;
    if (b.childPid != GetCurrentProcessId()) return false;
    outReason = 6;
    DWORD realParent = GetRealParentPid();
    if (realParent == 0 || realParent != b.parentPid) return false;

    outReason = 7;
    HANDLE wd = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(b.watchdogHandle));
    if (!wd || !GetHandleInformation(wd, &flags) || GetProcessId(wd) != b.parentPid) return false;
    outReason = 8;
    if (GetProcessCreateTime(wd) != b.parentCreateTime || b.parentCreateTime == 0) return false;

    outReason = 9;
    std::wstring parentImage = QueryImagePath(wd);
    std::wstring selfImage = guard::GetExecutablePathOfCurrentProcess();
    if (parentImage.empty() || _wcsicmp(parentImage.c_str(), selfImage.c_str()) != 0) return false;

    outReason = 0;
    outWatchdog = wd;
    return true;
}

void SwitchToDefaultDesktop() {
    const auto& api = stealth::GetApi();
    HDESK def = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_SWITCHDESKTOP);
    if (def) {
        if (api.SwitchDesktop) api.SwitchDesktop(def);
        else SwitchDesktop(def);
        CloseDesktop(def);
    }
}

void RestoreOriginalDesktop() {
    const auto& api = stealth::GetApi();
    if (g_origDesktop) {
        if (api.SwitchDesktop) api.SwitchDesktop(g_origDesktop);
        if (api.CloseDesktop) api.CloseDesktop(g_origDesktop);
        g_origDesktop = nullptr;
    } else {
        SwitchToDefaultDesktop();
    }
    if (g_secureDesktop) {
        if (api.CloseDesktop) api.CloseDesktop(g_secureDesktop);
        g_secureDesktop = nullptr;
    }
}

LONG WINAPI WatchdogUnhandledFilter(EXCEPTION_POINTERS*) {
    RestoreOriginalDesktop();
    return EXCEPTION_EXECUTE_HANDLER;
}

LONG WINAPI DesktopChildUnhandledFilter(EXCEPTION_POINTERS*) {
    // 子进程崩溃时也要把用户送回默认桌面，否则会被困在空白的安全桌面上
    SwitchToDefaultDesktop();
    return EXCEPTION_EXECUTE_HANDLER;
}

void HardenDllSearch() {
    // 之后所有 LoadLibrary（包括系统 DLL 内部的延迟加载）只搜 System32，不再搜 exe 目录 / 当前目录 / PATH
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    SetDllDirectoryW(L"");
}

void EnableDpiAwareness() {
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (u32) {
        using SetDpiCtxFn = BOOL(WINAPI*)(HANDLE);
        auto fn = reinterpret_cast<SetDpiCtxFn>(
            stealth::ResolveExportByHash(u32, HASH_A("SetProcessDpiAwarenessContext")));
        if (fn && fn(reinterpret_cast<HANDLE>(static_cast<LONG_PTR>(-4)))) {
            return;
        }
    }
    SetProcessDPIAware();
}

std::vector<std::wstring> SplitArgsSimple(const wchar_t* cmdLine) {
    std::vector<std::wstring> args;
    if (!cmdLine) return args;
    const wchar_t* p = cmdLine;
    while (*p) {
        while (*p == L' ' || *p == L'\t') ++p;
        if (!*p) break;
        std::wstring arg;
        if (*p == L'"') {
            ++p;
            while (*p && *p != L'"') arg.push_back(*p++);
            if (*p == L'"') ++p;
        } else {
            while (*p && *p != L' ' && *p != L'\t') arg.push_back(*p++);
        }
        args.push_back(std::move(arg));
    }
    return args;
}

void ShowDesktopInitFailed(const wchar_t* code) {
    ui::ModernDialogSpec dlg;
    dlg.tone = ui::DialogTone::Danger;
    dlg.windowTitle = L"安全模式提示";
    dlg.badge = L"初始化失败";
    dlg.code = code;
    dlg.title = L"安全桌面环境初始化失败";
    dlg.message = L"当前系统权限或桌面策略不允许创建独立安全桌面，请以管理员身份重新运行，或联系考务技术支持。";
    dlg.primaryText = L"我知道了";
    ui::ShowModernDialog(dlg);
}

int RunSecureDesktopWatchdog(bool startLocked) {
    const auto& api = stealth::GetApi();
    if (!api.OpenInputDesktop || !api.CreateDesktopW || !api.SwitchDesktop || !api.CloseDesktop) {
        return 4;
    }

    // 随机桌面名：避免外部程序按固定名字 OpenDesktop 后往里注入窗口或切换
    uint8_t rnd[6] = {};
    FillRandom(rnd, sizeof(rnd));
    wchar_t deskId[32];
    std::swprintf(deskId, 32, L"EXD-%02X%02X%02X%02X%02X%02X", rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5]);

    g_origDesktop = api.OpenInputDesktop(0, FALSE, DESKTOP_SWITCHDESKTOP);
    g_secureDesktop = api.CreateDesktopW(deskId, nullptr, nullptr, 0, GENERIC_ALL, nullptr);
    if (!g_secureDesktop) {
        RestoreOriginalDesktop();
        ShowDesktopInitFailed(L"E-404");
        return 4;
    }

    SetUnhandledExceptionFilter(WatchdogUnhandledFilter);

    // 1) 握手块：可继承的匿名共享内存
    SECURITY_ATTRIBUTES sa{ sizeof(sa), nullptr, TRUE };
    HANDLE mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, sizeof(HandoffBlock), nullptr);
    // 2) 给子进程的看门狗句柄（只能等待/查询，不能操作父进程）
    HANDLE selfForChild = nullptr;
    DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &selfForChild,
                    SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, TRUE, 0);
    auto* blk = mapping ? static_cast<HandoffBlock*>(MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, sizeof(HandoffBlock)))
                        : nullptr;
    if (!mapping || !selfForChild || !blk) {
        if (blk) UnmapViewOfFile(blk);
        if (mapping) CloseHandle(mapping);
        if (selfForChild) CloseHandle(selfForChild);
        RestoreOriginalDesktop();
        ShowDesktopInitFailed(L"E-405");
        return 4;
    }

    static constexpr obf::PackedW pChild(L" --desktop-child", 0x51A1);
    static constexpr obf::PackedW pLock(L" --lock", 0x52B2);
    static constexpr obf::PackedW pHand(L" --h ", 0x54D4);
    static constexpr obf::PackedW pWinSta(L"WinSta0\\", 0x53C3);

    std::wstring exe = guard::GetExecutablePathOfCurrentProcess();
    std::wstring cmd = L"\"" + exe + L"\"" + obf::UnpackW(pChild.data, sizeof(pChild.data) / sizeof(uint16_t), 0x51A1);
    if (startLocked) cmd += obf::UnpackW(pLock.data, sizeof(pLock.data) / sizeof(uint16_t), 0x52B2);
    wchar_t hbuf[32];
    std::swprintf(hbuf, 32, L"%llX", static_cast<unsigned long long>(reinterpret_cast<ULONG_PTR>(mapping)));
    cmd += obf::UnpackW(pHand.data, sizeof(pHand.data) / sizeof(uint16_t), 0x54D4);
    cmd += hbuf;

    std::wstring deskName = obf::UnpackW(pWinSta.data, sizeof(pWinSta.data) / sizeof(uint16_t), 0x53C3) + deskId;

    // 3) 只把这两个句柄继承给子进程
    HANDLE inherit[2] = { mapping, selfForChild };
    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize);
    std::vector<BYTE> attrBuf(attrSize);
    auto* attrList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrBuf.data());
    bool attrOk = InitializeProcThreadAttributeList(attrList, 1, 0, &attrSize) &&
                  UpdateProcThreadAttribute(attrList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                            inherit, sizeof(inherit), nullptr, nullptr);

    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(si);
    si.StartupInfo.lpDesktop = deskName.data();
    si.lpAttributeList = attrOk ? attrList : nullptr;

    PROCESS_INFORMATION pi{};
    BOOL created = attrOk && CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, TRUE,
                                            EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED,
                                            nullptr, nullptr, &si.StartupInfo, &pi);
    if (attrOk) DeleteProcThreadAttributeList(attrList);
    if (!created) {
        UnmapViewOfFile(blk);
        CloseHandle(mapping);
        CloseHandle(selfForChild);
        RestoreOriginalDesktop();
        return 5;
    }

    // 4) 子进程挂起期间写入握手块（绑定子进程 PID），再放行
    HandoffBlock b{};
    b.magic = kHandoffMagic;
    b.version = 1;
    b.parentPid = GetCurrentProcessId();
    b.childPid = pi.dwProcessId;
    b.parentCreateTime = GetProcessCreateTime(GetCurrentProcess());
    b.watchdogHandle = static_cast<uint64_t>(reinterpret_cast<ULONG_PTR>(selfForChild));
    FillRandom(b.token, sizeof(b.token));
    b.mac = ComputeHandoffMac(b);
    std::memcpy(blk, &b, sizeof(b));
    FlushViewOfFile(blk, sizeof(b));
    UnmapViewOfFile(blk);

    api.SwitchDesktop(g_secureDesktop);
    ResumeThread(pi.hThread);
    WaitForSingleObject(pi.hProcess, INFINITE);

    DWORD childExit = 0;
    GetExitCodeProcess(pi.hProcess, &childExit);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(mapping);
    CloseHandle(selfForChild);

    RestoreOriginalDesktop();
    return static_cast<int>(childExit);
}

#ifdef EXAM_DEV_BUILD
// 开发版有效期：以编译日期（__DATE__ = "Mmm dd yyyy"）为起点，超过 kDevValidDays 天或系统时钟早于编译日期即拒绝运行，
// 防止带 --no-protect 等调试开关的开发版被长期留存、外泄后当作“无防护考试端”使用。
constexpr int kDevValidDays = 30;

ULONGLONG DaysFromCivil(int y, unsigned m, unsigned d) {
    y -= m <= 2;
    const int era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return static_cast<ULONGLONG>(era * 146097 + static_cast<int>(doe));
}

bool DevBuildExpired(int& ageDays) {
    static const char kMon[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    const char* d = __DATE__;
    unsigned mon = 1;
    for (unsigned i = 0; i < 12; ++i) {
        if (d[0] == kMon[i * 3] && d[1] == kMon[i * 3 + 1] && d[2] == kMon[i * 3 + 2]) { mon = i + 1; break; }
    }
    unsigned day = static_cast<unsigned>((d[4] == ' ' ? 0 : d[4] - '0') * 10 + (d[5] - '0'));
    int year = (d[7] - '0') * 1000 + (d[8] - '0') * 100 + (d[9] - '0') * 10 + (d[10] - '0');

    SYSTEMTIME st{};
    GetSystemTime(&st);
    long long built = static_cast<long long>(DaysFromCivil(year, mon, day));
    long long now = static_cast<long long>(DaysFromCivil(st.wYear, st.wMonth, st.wDay));
    ageDays = static_cast<int>(now - built);
    return ageDays > kDevValidDays || ageDays < -1;
}
#endif

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    HardenDllSearch();
    antire::CaptureCodeIntegrityBaseline();
    EnableDpiAwareness();
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

#ifdef EXAM_DEV_BUILD
    {
        int ageDays = 0;
        if (DevBuildExpired(ageDays)) {
            ui::ModernDialogSpec dlg;
            dlg.tone = ui::DialogTone::Warning;
            dlg.windowTitle = L"开发版";
            dlg.badge = L"开发版已过期";
            dlg.code = L"E-011";
            dlg.title = L"此开发构建已超过有效期";
            wchar_t msg[160];
            std::swprintf(msg, 160, L"开发版仅在编译后 %d 天内可用（当前距编译 %d 天）。\r\n请重新运行 build.ps1 生成新的开发版。",
                          kDevValidDays, ageDays);
            dlg.message = msg;
            dlg.primaryText = L"退出";
            ui::ShowModernDialog(dlg);
            CoUninitialize();
            return 11;
        }
    }
#endif

    auto args = SplitArgsSimple(GetCommandLineW());
    bool wantSecureDesktop = false;
    bool isDesktopChild = false;
    bool startLocked = false;
    std::wstring handoffArg;
    bool devNoProtect = false;
    for (size_t i = 1; i < args.size(); ++i) {
        uint64_t h = obf::RuntimeHashLowerW(args[i]);
        if (h == HASH_IW(L"--secure-desktop")) wantSecureDesktop = true;
        else if (h == HASH_IW(L"--desktop-child")) isDesktopChild = true;
        else if (h == HASH_IW(L"--lock")) startLocked = true;
        else if (h == HASH_IW(L"--h") && i + 1 < args.size()) handoffArg = args[++i];
#ifdef EXAM_DEV_BUILD
        else if (h == HASH_IW(L"--no-protect")) devNoProtect = true;
#endif
    }

    HANDLE watchdog = nullptr;
    if (isDesktopChild) {
        SetUnhandledExceptionFilter(DesktopChildUnhandledFilter);
        int reason = 0;
        if (!VerifyDesktopChildHandoff(handoffArg, watchdog, reason)) {
            // 非法的子进程启动（试图绕过门禁），写日志后退出并把用户送回默认桌面
            guard::AntiCheatEngine probe;
            probe.InitializeLog(true);
            wchar_t ev[48];
            std::swprintf(ev, 48, L"EV-459 R=%d", reason);
            probe.LogEvent(ev);
            probe.Shutdown();
            SwitchToDefaultDesktop();
            ui::ModernDialogSpec dlg;
            dlg.tone = ui::DialogTone::Danger;
            dlg.windowTitle = L"启动校验";
            dlg.badge = L"启动方式无效";
            dlg.code = L"E-459";
            dlg.title = L"请通过考试客户端的正常入口启动";
            dlg.message = L"当前启动方式未通过完整性校验，客户端将退出。\r\n请直接双击考试客户端重新进入。";
            dlg.primaryText = L"退出";
            ui::ShowModernDialog(dlg);
            CoUninitialize();
            return 10;
        }
    }

    HANDLE singleMutex = nullptr;
    if (!isDesktopChild) {
#ifdef EXAM_DEV_BUILD
        singleMutex = CreateMutexW(nullptr, TRUE, L"Local\\EXClient_Dev_Single_Mtx");
#else
        singleMutex = CreateMutexW(nullptr, TRUE, L"Local\\EXClient_Single_Mtx");
#endif
        if (singleMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
            ui::ModernDialogSpec dlg;
            dlg.tone = ui::DialogTone::Info;
            dlg.windowTitle = L"运行提示";
            dlg.badge = L"单实例限制";
            dlg.title = L"考试客户端已经在运行";
            dlg.message = L"请切换到已打开的作答窗口，不要同时开启多个客户端。";
            dlg.primaryText = L"我知道了";
            ui::ShowModernDialog(dlg);
            CloseHandle(singleMutex);
            CoUninitialize();
            return 0;
        }
    }

    guard::AntiCheatEngine engine;
    engine.InitializeLog(isDesktopChild);

    auto bail = [&](int rc) {
        engine.Shutdown();
        if (singleMutex) CloseHandle(singleMutex);
        CoUninitialize();
        return rc;
    };

    if (!isDesktopChild) {
        int sessionRc = engine.RunStartupSessionGate();
        if (sessionRc != 0) return bail(sessionRc);
        if (!engine.RunStartupVmGate()) return bail(3);
        if (!engine.RunStartupScreenGate()) return bail(2);
        if (!engine.RunStartupCleanroomGate()) return bail(6);

        if (wantSecureDesktop) {
            engine.LogEvent(L"EV-450");
            engine.Shutdown();
            int rc = RunSecureDesktopWatchdog(true);
            if (singleMutex) CloseHandle(singleMutex);
            CoUninitialize();
            return rc;
        }
    } else {
        engine.PrepareDesktopChild();
        engine.SetWatchdogProcess(watchdog);
    }

    int exitCode = 1;
    {
        ui::ExamWindow window(engine, exam::CreateSamplePaper());
#ifdef EXAM_DEV_BUILD
        // 开发版允许以非锁定模式调试；--lock 或安全桌面子进程仍强制锁定
        if (startLocked || isDesktopChild) window.SetStartLocked(true);
        window.SetDevNoProtect(devNoProtect);
#else
        // 正式版：始终以竞赛锁定模式进入，考生无法自行退出锁定
        (void)startLocked;
        (void)devNoProtect;
        window.SetStartLocked(true);
#endif
        if (window.CreateAndShow(hInstance, nCmdShow)) {
            exitCode = window.RunMessageLoop();
        } else {
            MessageBoxW(nullptr, L"界面初始化失败。", L"提示", MB_ICONERROR);
        }
    }

    engine.Shutdown();
    if (isDesktopChild) {
        // 无论看门狗是否还活着，子进程退出前都主动切回默认桌面
        SwitchToDefaultDesktop();
        if (watchdog) CloseHandle(watchdog);
    }
    if (singleMutex) CloseHandle(singleMutex);
    CoUninitialize();
    return exitCode;
}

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

void RestoreOriginalDesktop() {
    const auto& api = stealth::GetApi();
    if (g_origDesktop) {
        if (api.SwitchDesktop) api.SwitchDesktop(g_origDesktop);
        if (api.CloseDesktop) api.CloseDesktop(g_origDesktop);
        g_origDesktop = nullptr;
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

int RunSecureDesktopWatchdog(bool startLocked) {
    const auto& api = stealth::GetApi();
    if (!api.OpenInputDesktop || !api.CreateDesktopW || !api.SwitchDesktop || !api.CloseDesktop) {
        return 4;
    }

    g_origDesktop = api.OpenInputDesktop(0, FALSE, DESKTOP_SWITCHDESKTOP);
    if (!g_origDesktop) {
        g_origDesktop = GetThreadDesktop(GetCurrentThreadId());
    }
    wchar_t deskId[] = L"EX-D";
    g_secureDesktop = api.CreateDesktopW(deskId, nullptr, nullptr, 0, GENERIC_ALL, nullptr);
    if (!g_secureDesktop) {
        RestoreOriginalDesktop();
        ui::ModernDialogSpec dlg;
        dlg.tone = ui::DialogTone::Danger;
        dlg.windowTitle = L"安全模式提示";
        dlg.badge = L"初始化失败";
        dlg.code = L"E-404";
        dlg.title = L"安全桌面环境初始化失败";
        dlg.message = L"当前系统权限或桌面策略不允许创建独立安全桌面，请尝试以常规模式运行或联系考务支持。";
        dlg.primaryText = L"我知道了";
        ui::ShowModernDialog(dlg);
        return 4;
    }

    SetUnhandledExceptionFilter(WatchdogUnhandledFilter);

    static constexpr obf::PackedW pChild(L" --desktop-child", 0x51A1);
    static constexpr obf::PackedW pLock(L" --lock", 0x52B2);
    static constexpr obf::PackedW pWinStaDesk(L"WinSta0\\EX-D", 0x53C3);

    std::wstring exe = guard::GetExecutablePathOfCurrentProcess();
    std::wstring cmd = L"\"" + exe + L"\"" + obf::UnpackW(pChild.data, sizeof(pChild.data) / sizeof(uint16_t), 0x51A1);
    if (startLocked) cmd += obf::UnpackW(pLock.data, sizeof(pLock.data) / sizeof(uint16_t), 0x52B2);

    std::wstring deskName = obf::UnpackW(pWinStaDesk.data, sizeof(pWinStaDesk.data) / sizeof(uint16_t), 0x53C3);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.lpDesktop = deskName.data();

    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        RestoreOriginalDesktop();
        return 5;
    }

    api.SwitchDesktop(g_secureDesktop);
    WaitForSingleObject(pi.hProcess, INFINITE);

    DWORD childExit = 0;
    GetExitCodeProcess(pi.hProcess, &childExit);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    RestoreOriginalDesktop();
    return static_cast<int>(childExit);
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    EnableDpiAwareness();
    antire::CaptureCodeIntegrityBaseline();
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    auto args = SplitArgsSimple(GetCommandLineW());
    bool wantSecureDesktop = false;
    bool isDesktopChild = false;
    bool startLocked = false;
    for (size_t i = 1; i < args.size(); ++i) {
        uint64_t h = obf::RuntimeHashLowerW(args[i]);
        if (h == HASH_IW(L"--secure-desktop")) wantSecureDesktop = true;
        else if (h == HASH_IW(L"--desktop-child")) isDesktopChild = true;
        else if (h == HASH_IW(L"--lock")) startLocked = true;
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
            dlg.title = L"竞赛客户端已经在运行中";
            dlg.message = L"请切换至已打开的作答窗口，请勿同时开启多个客户端实例。";
            dlg.primaryText = L"我知道了";
            ui::ShowModernDialog(dlg);
            CloseHandle(singleMutex);
            CoUninitialize();
            return 0;
        }
    }

    guard::AntiCheatEngine engine;
    engine.InitializeLog(isDesktopChild);

    if (!isDesktopChild) {
        if (!engine.RunStartupVmGate()) {
            engine.Shutdown();
            if (singleMutex) CloseHandle(singleMutex);
            CoUninitialize();
            return 3;
        }

        if (!engine.RunStartupScreenGate()) {
            engine.Shutdown();
            if (singleMutex) CloseHandle(singleMutex);
            CoUninitialize();
            return 2;
        }

        if (!engine.RunStartupCleanroomGate()) {
            engine.Shutdown();
            if (singleMutex) CloseHandle(singleMutex);
            CoUninitialize();
            return 6;
        }

        if (wantSecureDesktop) {
            engine.LogEvent(L"EV-450");
            engine.Shutdown();
            int rc = RunSecureDesktopWatchdog(true);
            if (singleMutex) CloseHandle(singleMutex);
            CoUninitialize();
            return rc;
        }
    }

    int exitCode = 1;
    {
        ui::ExamWindow window(engine, exam::CreateSamplePaper());
        if (startLocked || isDesktopChild) {
            window.SetStartLocked(true);
        }
        if (window.CreateAndShow(hInstance, nCmdShow)) {
            exitCode = window.RunMessageLoop();
        } else {
            MessageBoxW(nullptr, L"界面初始化失败。", L"提示", MB_ICONERROR);
        }
    }

    engine.Shutdown();
    if (singleMutex) CloseHandle(singleMutex);
    CoUninitialize();
    return exitCode;
}

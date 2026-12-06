#pragma once

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <string>
#include <unordered_map>
#include <vector>

namespace guard {

enum class ThreatCategory {
    None = 0,
    Browser,
    AiAssistant,
    ScreenCapture,
    RemoteControl,
    AutomationOrDebugger,
    ShellOrTaskMgr,
    Communication,
    OpenDesktopApp,
    LocalAiPort,
    StealthOverlay,
    ForeignWdaWindow
};

struct ProcessFinding {
    DWORD pid = 0;
    ThreatCategory category = ThreatCategory::None;
    std::wstring exeName;
    std::wstring fullPath;
    std::wstring detail;
};

struct OverlayFinding {
    HWND hwnd = nullptr;
    DWORD pid = 0;
    std::wstring exeName;
    std::wstring title;
    std::wstring className;
    std::wstring reason;
    bool hasForeignWda = false;
    bool isTopmostOverlay = false;
};

struct RuntimeEnvAudit {
    bool onCurrentVirtualDesktop = true;
    bool foregroundHijacked = false;
    DWORD foregroundPid = 0;
    std::wstring foregroundExe;
    std::wstring foregroundOffender;
    std::vector<ProcessFinding> newThreats;
    std::vector<ProcessFinding> activeThreats;
    std::vector<ProcessFinding> activeAiPorts;
    std::vector<OverlayFinding> overlays;
};

bool IsCurrentProcessElevated();
std::wstring GetExecutablePathOfCurrentProcess();
std::wstring GetProcessFullPath(DWORD pid);
std::wstring BaseNameLower(const std::wstring& path);
bool IsTrustedWindowsPath(const std::wstring& fullPath);

class EnvGuard {
public:
    EnvGuard() = default;
    ~EnvGuard();

    EnvGuard(const EnvGuard&) = delete;
    EnvGuard& operator=(const EnvGuard&) = delete;

    void Initialize();
    void Shutdown();

    // 启动前扫描（浏览器/通讯软件/本地AI/录屏/远程/本地AI端口）
    std::vector<ProcessFinding> ScanPreExamConflicts();
    int CloseConflicts(const std::vector<ProcessFinding>& conflicts);

    // 建立考中进程基线
    void CaptureProcessBaseline();

    // 考中周期巡检：新增违规进程 + 本地AI端口 + 悬浮窗/WDA + 虚拟桌面 + 抢焦识别
    RuntimeEnvAudit AuditRuntime(HWND examHwnd, bool strictLock);

    static const wchar_t* CategoryName(ThreatCategory cat);

private:
    void* vdmRaw_ = nullptr; // IVirtualDesktopManager*
    std::unordered_map<DWORD, std::wstring> baselinePids_;
    std::unordered_map<DWORD, std::wstring> reportedNewPids_;
    bool baselineCaptured_ = false;
    DWORD selfPid_ = 0;
};

} // namespace guard

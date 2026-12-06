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
#include <cstdint>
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
    uint64_t createTime = 0;   // 与 pid 组合唯一标识进程，防 PID 复用误杀
    DWORD sessionId = 0xFFFFFFFFu;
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
    bool foregroundIsSystemPrompt = false; // UAC / 锁屏 / 凭据框等系统界面抢焦点
    DWORD foregroundPid = 0;
    std::wstring foregroundExe;
    std::wstring foregroundOffender;
    std::vector<ProcessFinding> newThreats;
    std::vector<ProcessFinding> activeThreats;
    std::vector<ProcessFinding> activeAiPorts;
    std::vector<OverlayFinding> overlays;
};

struct CloseResult {
    int closed = 0;          // 已退出（含正常关闭和强制结束）
    int askedOnly = 0;       // 编辑器/办公软件：只发关闭请求，不强杀（防丢未保存内容）
    int otherSession = 0;    // 不属于当前会话，未处理
    std::vector<std::wstring> manualNames; // 需要考生手动处理的程序
};

// 行为复核用的进程快照项（不含任何判定结论）
struct ProcInfo {
    DWORD pid = 0;
    DWORD ppid = 0;
    DWORD sessionId = 0;
    uint64_t createTime = 0;
    std::wstring exeLower;
    std::wstring fullPath;
    std::wstring origLower;   // 版本资源 OriginalFilename；空表示无版本信息
    bool inBaseline = false;  // 进入考试时已在运行
    uint64_t key = 0;         // (pid, createTime) 唯一键
};

bool IsCurrentProcessElevated();
// 按进程名 / 原始文件名分类（renamed：仅原始名命中）
ThreatCategory ClassifyProcessName(const std::wstring& exeLower, const std::wstring& origLower, bool* renamed);
// 受信系统进程 / 安全软件 / 系统噪声进程（名字 + 路径双重校验）
bool IsWhitelistedSystemProcess(const std::wstring& exeLower, const std::wstring& fullPath);
std::wstring GetExecutablePathOfCurrentProcess();
std::wstring GetProcessFullPath(DWORD pid);
std::wstring BaseNameLower(const std::wstring& path);

// %windir% 根目录文件，以及 System32 / SysWOW64 / SystemApps / ImmersiveControlPanel 下的文件
bool IsTrustedWindowsPath(const std::wstring& fullPath);
// Program Files / Program Files (x86)（第三方安全软件、驱动面板等）
bool IsProgramFilesPath(const std::wstring& fullPath);
// 系统级弹窗（UAC、锁屏、登录、凭据、更新提示、操作中心），且必须位于受信 Windows 路径
bool IsSystemPromptProcess(const std::wstring& exeLower, const std::wstring& fullPath);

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
    CloseResult CloseConflicts(const std::vector<ProcessFinding>& conflicts);

    // 建立考中进程基线（按 pid + 创建时间）
    void CaptureProcessBaseline();
    bool HasBaseline() const { return baselineCaptured_; }

    // 考中周期巡检：新增违规进程 + 本地AI端口 + 悬浮窗/WDA + 虚拟桌面 + 抢焦识别
    RuntimeEnvAudit AuditRuntime(HWND examHwnd, bool strictLock);

    // 全量进程快照（含基线进程），供行为复核使用；必须在主线程调用
    std::vector<ProcInfo> SnapshotForBehavior();

    static const wchar_t* CategoryName(ThreatCategory cat);

private:
    void* vdmRaw_ = nullptr; // IVirtualDesktopManager*
    std::unordered_map<uint64_t, std::wstring> baselineProcs_;
    std::unordered_map<uint64_t, std::wstring> reportedNewProcs_;
    bool baselineCaptured_ = false;
    DWORD selfPid_ = 0;
    DWORD selfSession_ = 0;
};

} // namespace guard

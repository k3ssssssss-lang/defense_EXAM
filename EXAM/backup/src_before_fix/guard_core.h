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
#include <vector>

#include "env_guard.h"
#include "net_lock.h"

namespace guard {

struct GuardSnapshot {
    // 1. 权限与运行环境
    bool isElevated = false;
    bool isSecureDesktop = false;

    // 2. 屏幕保护
    bool protectOk = false;
    std::wstring protectStatus = L"P-0";

    // 3. 远程桌面与会话
    bool rdpActive = false;

    // 4. 输入注入与设备归因
    long injMouse = 0;
    long injKbd = 0;
    long rawNullMouse = 0;
    long rawNullKbd = 0;
    long realMouse = 0;
    long realKbd = 0;
    long virtMouse = 0;
    long virtKbd = 0;

    // 5. 硬件与显示拓扑
    int activeDisplays = 0;
    int virtDisplays = 0;
    int inputDevices = 0;
    int virtDevices = 0;
    int newDevices = 0;

    // 6. 单屏门禁与巡检
    int screenCount = 1;
    bool screenClone = false;
    bool screenLocked = false;
    int screenViolations = 0;

    // 7. 虚拟机检测
    bool vmBlocked = false;
    int vmScoreB = 0;
    bool vmRootPartition = false;
    std::wstring vmStatus = L"未发现";

    // 8. 本地反作弊增强（悬浮窗 / 进程 / AI端口 / 虚拟桌面 / 网络锁 / 完整性）
    bool strictLock = false;
    bool wfpActive = false;
    std::wstring wfpStatus = L"N-OFF";

    int focusLossCount = 0;
    int totalAwaySeconds = 0;
    bool isCurrentlyAway = false;
    int blockedKeyCount = 0;
    int blockedPasteCount = 0;
    int screenshotAlerts = 0;
    int overlayAlerts = 0;
    int newThreatProcesses = 0;
    int aiPortAlerts = 0;
    int virtualDesktopViolations = 0;
    int tamperAlerts = 0;
    int preExamConflicts = 0;
    std::wstring devConflictSummary;

    // 9. 当前阻断遮罩状态（考中发现悬浮窗/切换虚拟桌面/强抢焦点/防截屏被篡改时立即遮罩题目）
    bool shieldRequired = false;
    std::wstring shieldReason;
    std::vector<ProcessFinding> shieldOffenders;
    std::wstring shieldOffenderSummary;

    // 10. 综合风险判定 (0=正常, 1=可疑, 2=高风险)
    int verdictLevel = 0;
    std::wstring verdictHeadline = L"状态正常 · S0";
    std::wstring verdictDetail = L"P:1 W:0";

    // 11. 日志
    std::wstring logFilePath;
    std::vector<std::wstring> recentLogs;
    uint64_t totalLogSeq = 0;
};

class AntiCheatEngine {
public:
    AntiCheatEngine() = default;
    ~AntiCheatEngine();

    AntiCheatEngine(const AntiCheatEngine&) = delete;
    AntiCheatEngine& operator=(const AntiCheatEngine&) = delete;

    // 启动前门禁（应在创建主窗口之前调用）
    bool InitializeLog(bool isSecureDesktop = false);
    bool RunStartupVmGate();
    bool RunStartupScreenGate();
    bool RunStartupCleanroomGate();

    // 绑定主窗口并开启全部防护
    bool AttachAndProtect(HWND hwnd);
    void Shutdown();

    // 控制接口
    bool SetProtectionEnabled(bool on);
    void SetStrictLock(bool on);
    bool IsStrictLock() const { return strictLock_; }
    void ResetCounters();
    bool RevalidateEnvironment(); // 手动/按钮触发重新校验以解除遮罩
    bool CloseShieldOffendersAndRevalidate();

    // 事件回调
    void OnRawInput(HRAWINPUT raw);
    void OnDisplayChange(UINT width, UINT height);
    void OnFocusLost();
    void OnFocusRegained();
    void OnExternalPasteBlocked();
    bool OnClipboardUpdate();
    void Tick(); // 建议每 250ms 调用一次

    // 快照与状态查询
    const GuardSnapshot& Snapshot() const { return snapshot_; }
    void LogEvent(const std::wstring& msg);
    void FileLog(const std::wstring& msg);
    bool IsExiting() const { return exiting_; }

private:
    static LRESULT CALLBACK MouseLLProc(int code, WPARAM wp, LPARAM lp);
    static LRESULT CALLBACK KeyboardLLProc(int code, WPARAM wp, LPARAM lp);

    void UpdateVerdict();
    void UpdateAwayState(bool awayNow, const std::wstring& offender);
    void CheckRdp();
    void CheckDisplays(bool initial);
    void CheckInputDevices(bool initial);
    bool CheckScreensDuringExam();
    void RunIntegrityCheck();
    void RunRuntimeEnvAudit();

    HWND hwnd_ = nullptr;
    HHOOK hkMouse_ = nullptr;
    HHOOK hkKbd_ = nullptr;
    HANDLE logFile_ = INVALID_HANDLE_VALUE;
    bool strictLock_ = false;
    bool expectedProtect_ = true;
    bool exiting_ = false;
    int tickCount_ = 0;

    EnvGuard envGuard_;
    NetworkLock netLock_;
    GuardSnapshot snapshot_;
};

} // namespace guard

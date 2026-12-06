#pragma once

// 考中行为监测（三档巡检中的“中档 / 慢档”，快档仍由 EnvGuard::AuditRuntime 负责）：
//   中档（5~10 秒随机）：对全部进程（含进入考试时已存在的基线进程）做行为复核——
//                       对外连接 / 公网监听 / 可见窗口 / 置顶窗口 / 防截屏窗口 / 身份特征
//   慢档（30~60 秒随机，后台低优先级线程）：谁持有考试进程的内存读写句柄 / 可执行文件签名
// 每个进程按 (pid, 创建时间) 累计风险分：强信号单项即可越线，弱信号叠加越线；
// 清场与名单只作为“表层”，真正的判定依据是这里的持续行为观察。

#include "env_guard.h"

#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace guard {

enum BehaviorSignal : uint32_t {
    kSigNetLocked    = 1u << 0,  // 网络锁生效期间仍有对外 TCP 连接（中强：叠加任一弱信号即越线）
    kSigNetOut       = 1u << 1,  // 有对外 TCP 连接
    kSigListen       = 1u << 2,  // 在非回环地址监听端口
    kSigRiskHigh     = 1u << 3,  // 远程控制 / AI / 录屏 / 调试自动化（强）
    kSigRiskMid      = 1u << 4,  // 浏览器 / 通讯 / 编辑器等
    kSigRenamed      = 1u << 5,  // 原始文件名命中风险名单但进程名被改
    kSigNameMismatch = 1u << 6,  // 进程名与原始文件名不一致
    kSigNoVersion    = 1u << 7,  // 无版本信息
    kSigUserPath     = 1u << 8,  // 从用户可写目录运行（AppData / Temp / 下载 / 桌面）
    kSigVisibleWin   = 1u << 9,  // 有可见应用窗口
    kSigTopmostWin   = 1u << 10, // 有可见置顶窗口
    kSigForeignWda   = 1u << 11, // 窗口设置了防截屏属性（强）
    kSigHandleRead   = 1u << 12, // 持有考试进程的内存读取句柄
    kSigHandleWrite  = 1u << 13, // 持有考试进程的写内存 / 建线程句柄（强）
    kSigUnsigned     = 1u << 14, // 可执行文件没有有效签名
    kSigNewProc      = 1u << 15, // 考试开始后才启动
    kSigRiskLatent   = 1u << 16  // 录屏 / AI 类程序在后台常驻（无窗口、无网络）
};

struct BehaviorFinding {
    DWORD pid = 0;
    uint64_t key = 0;
    std::wstring exeName;
    std::wstring fullPath;
    uint32_t signals = 0;     // 累计信号
    uint32_t newSignals = 0;  // 本次新增信号
    int score = 0;
    bool crossed = false;     // 本次首次越过拦截阈值
    bool firstReport = false; // 该进程第一次被报告
};

class BehaviorMonitor {
public:
    static constexpr int kFlagThreshold = 80; // 越线即遮罩
    static constexpr int kLogThreshold = 30;  // 低于此分只累计不写日志（避免普通软件刷屏）

    BehaviorMonitor() = default;
    ~BehaviorMonitor();
    BehaviorMonitor(const BehaviorMonitor&) = delete;
    BehaviorMonitor& operator=(const BehaviorMonitor&) = delete;

    void Start();
    void Stop();
    bool Started() const { return started_; }

    // ---- 中档（主线程） ----
    bool MidDue(ULONGLONG now) const { return started_ && now >= nextMidMs_; }
    std::vector<BehaviorFinding> RunMidTier(const std::vector<ProcInfo>& procs, HWND examHwnd,
                                            bool wfpActive, ULONGLONG now);

    // ---- 慢档（后台线程执行，主线程投递 / 收取） ----
    void MaybeKickSlow(ULONGLONG now);
    std::vector<BehaviorFinding> CollectSlowResults();

    // 剔除已退出进程后，返回仍存活且已越线的进程
    std::vector<ProcessFinding> RefreshFlagged(const std::vector<ProcInfo>& procs);
    std::vector<ProcessFinding> FlaggedAlive() const;
    int FlaggedCount() const;

    // ---- 自身开销预算 ----
    void RecordFast(ULONGLONG us);
    int FastStride() const { return fastStride_; }
    // 取出待写日志的事件（EV-340 统计 / EV-341 降频）
    std::vector<std::wstring> TakeEvents(ULONGLONG now);

    static std::wstring SignalNames(uint32_t sig);
    static int ScoreOf(uint32_t sig);

private:
    struct ProcState {
        DWORD pid = 0;
        std::wstring exe;
        std::wstring path;
        uint32_t signals = 0;
        uint32_t staticSigs = 0;
        int nameLevel = 0;   // 0 无 / 1 一般名单 / 2 录屏·AI / 3 远程·调试（无需窗口即计强信号）
        bool staticDone = false;
        bool trusted = false;
        bool skip = false;
        bool flagged = false;
        bool reported = false;
    };

    struct SlowCandidate {
        uint64_t key;
        DWORD pid;
        std::wstring path;
    };
    struct SlowResult {
        uint64_t key;
        uint32_t sigs;
    };

    struct TierStats {
        ULONGLONG runs = 0;
        ULONGLONG totalUs = 0;
        ULONGLONG maxUs = 0;
        ULONGLONG winRuns = 0;
        ULONGLONG winUs = 0;
        void Add(ULONGLONG us) {
            runs++; totalUs += us; if (us > maxUs) maxUs = us;
            winRuns++; winUs += us;
        }
        double WinAvgMs() const { return winRuns ? (winUs / 1000.0) / winRuns : 0.0; }
        void ResetWin() { winRuns = 0; winUs = 0; }
        void ResetAll() { runs = totalUs = maxUs = 0; ResetWin(); }
        double AvgMs() const { return runs ? (totalUs / 1000.0) / runs : 0.0; }
        double MaxMs() const { return maxUs / 1000.0; }
    };

    static DWORD WINAPI WorkerEntry(LPVOID self);
    void WorkerLoop();
    void RunSlowJob(const std::vector<SlowCandidate>& job, std::vector<SlowResult>& out);
    uint32_t ScanHandlesToSelf(const std::vector<SlowCandidate>& job,
                               std::unordered_map<DWORD, uint32_t>& outByPid);
    bool VerifySignature(const std::wstring& path, bool& signedOk);

    ProcState& StateFor(const ProcInfo& p);
    void ComputeStatic(ProcState& st, const ProcInfo& p);
    bool Apply(uint64_t key, uint32_t sigs, BehaviorFinding& out);
    ULONGLONG Jitter(ULONGLONG loMs, ULONGLONG hiMs, double scale);

    bool started_ = false;
    DWORD selfPid_ = 0;
    std::wstring selfPathLower_;

    std::unordered_map<uint64_t, ProcState> states_;
    std::vector<SlowCandidate> lastCandidates_;

    ULONGLONG nextMidMs_ = 0;
    ULONGLONG nextSlowMs_ = 0;
    ULONGLONG nextStatsMs_ = 0;
    uint64_t rng_ = 0;

    // 预算
    int fastStride_ = 3;      // 快档每 N 个 250ms tick 跑一次（3 = 750ms）
    double midScale_ = 1.0;
    double slowScale_ = 1.0;
    TierStats fast_, mid_, slow_;
    std::vector<std::wstring> events_;

    // 后台线程
    HANDLE thread_ = nullptr;
    HANDLE kick_ = nullptr;
    CRITICAL_SECTION cs_{};
    bool csInit_ = false;
    volatile LONG stop_ = 0;
    volatile LONG busy_ = 0;
    std::vector<SlowCandidate> job_;          // cs_ 保护
    std::vector<SlowResult> results_;         // cs_ 保护
    std::vector<ULONGLONG> slowElapsedUs_;    // cs_ 保护
    bool resultsReady_ = false;               // cs_ 保护

    // 仅后台线程访问
    struct SigCacheEntry { ULONGLONG mtime; bool signedOk; };
    std::unordered_map<std::wstring, SigCacheEntry> sigCache_;
    void* winVerifyTrust_ = nullptr;
    bool wtLoaded_ = false;
};

} // namespace guard

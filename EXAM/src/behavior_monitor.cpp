#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00

#include "behavior_monitor.h"
#include "obf.h"
#include "stealth_api.h"

#include <objbase.h>
#include <wintrust.h>
#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <cwctype>

#ifndef DWMWA_CLOAKED
#define DWMWA_CLOAKED 14
#endif

namespace guard {

namespace {

constexpr LONG kStatusInfoLengthMismatch = static_cast<LONG>(0xC0000004L);

// GetExtendedTcpTable 行结构（避免引入 iphlpapi 头文件与静态导入）
struct TcpRow4 {
    DWORD state;
    DWORD localAddr;
    DWORD localPort;
    DWORD remoteAddr;
    DWORD remotePort;
    DWORD owningPid;
};
struct TcpRow6 {
    BYTE localAddr[16];
    DWORD localScopeId;
    DWORD localPort;
    BYTE remoteAddr[16];
    DWORD remoteScopeId;
    DWORD remotePort;
    DWORD state;
    DWORD owningPid;
};

// NtQuerySystemInformation(SystemExtendedHandleInformation = 64) 的 x64 记录
struct HandleEntryEx {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
};
static_assert(sizeof(HandleEntryEx) == 40, "HandleEntryEx layout");
struct HandleInfoEx {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    HandleEntryEx Handles[1];
};

constexpr DWORD kTcpStateEstablished = 5;
constexpr int kTcpTableOwnerPidListener = 3;
constexpr int kTcpTableOwnerPidConnections = 4;
constexpr ULONG kAfInet = 2;
constexpr ULONG kAfInet6 = 23;

bool IsLoopOrAny4(DWORD addrNetOrder) {
    return addrNetOrder == 0 || (addrNetOrder & 0xFFu) == 127u;
}

bool IsLoopOrAny6(const BYTE a[16]) {
    bool zero10 = true;
    for (int i = 0; i < 10; ++i) if (a[i]) { zero10 = false; break; }
    if (!zero10) return false;
    // ::  /  ::1
    bool zero15 = (a[10] == 0 && a[11] == 0 && a[12] == 0 && a[13] == 0 && a[14] == 0);
    if (zero15 && (a[15] == 0 || a[15] == 1)) return true;
    // ::ffff:127.x.x.x / ::ffff:0.0.0.0
    if (a[10] == 0xFF && a[11] == 0xFF && (a[12] == 127 || (a[12] == 0 && a[13] == 0 && a[14] == 0 && a[15] == 0))) {
        return true;
    }
    return false;
}

std::wstring Lower(std::wstring s) {
    for (auto& c : s) c = static_cast<wchar_t>(std::towlower(c));
    return s;
}

template <typename Row, typename Fn>
void ForEachTcpRow(ULONG af, int tableClass, Fn&& fn) {
    const auto& api = stealth::GetApi();
    if (!api.GetExtendedTcpTable) return;
    DWORD sz = 0;
    if (api.GetExtendedTcpTable(nullptr, &sz, FALSE, af, tableClass, 0) != ERROR_INSUFFICIENT_BUFFER || sz == 0) return;
    std::vector<BYTE> buf(sz + 8192);
    sz = static_cast<DWORD>(buf.size());
    if (api.GetExtendedTcpTable(buf.data(), &sz, FALSE, af, tableClass, 0) != NO_ERROR) return;
    DWORD n = *reinterpret_cast<const DWORD*>(buf.data());
    size_t maxRows = (buf.size() - sizeof(DWORD)) / sizeof(Row);
    if (n > maxRows) n = static_cast<DWORD>(maxRows);
    // 行数组从 4 字节计数之后开始（两种行结构都按 DWORD 对齐）
    const Row* rows = reinterpret_cast<const Row*>(buf.data() + sizeof(DWORD));
    for (DWORD i = 0; i < n; ++i) fn(rows[i]);
}

ULONGLONG QpcUs() {
    static LARGE_INTEGER freq{};
    if (freq.QuadPart == 0) QueryPerformanceFrequency(&freq);
    LARGE_INTEGER c{};
    QueryPerformanceCounter(&c);
    return static_cast<ULONGLONG>((c.QuadPart * 1000000LL) / (freq.QuadPart ? freq.QuadPart : 1));
}

struct SigWeight { uint32_t sig; int w; const wchar_t* name; };
// 名称只写日志，不展示给考生
const SigWeight kWeights[] = {
    { kSigNetLocked,     60, L"NL" },
    { kSigNetOut,        15, L"NO" },
    { kSigListen,        15, L"LS" },
    { kSigRiskHigh,     100, L"RH" },
    { kSigRiskMid,       40, L"RM" },
    { kSigRenamed,       30, L"RN" },
    { kSigNameMismatch,  10, L"NM" },
    { kSigNoVersion,     15, L"NV" },
    { kSigUserPath,      15, L"UP" },
    { kSigVisibleWin,    10, L"VW" },
    { kSigTopmostWin,    25, L"TW" },
    { kSigForeignWda,   100, L"WD" },
    { kSigHandleRead,    60, L"HR" },
    { kSigHandleWrite,  100, L"HW" },
    { kSigUnsigned,      20, L"US" },
    { kSigNewProc,       10, L"NP" },
    { kSigRiskLatent,    30, L"RL" },
};

} // namespace

// ============================== 基础 ==============================

BehaviorMonitor::~BehaviorMonitor() {
    Stop();
}

void BehaviorMonitor::Start() {
    if (started_) return;
    selfPid_ = GetCurrentProcessId();
    wchar_t self[MAX_PATH] = {};
    DWORD n = GetModuleFileNameW(nullptr, self, MAX_PATH);
    selfPathLower_ = Lower(std::wstring(self, n));

    LARGE_INTEGER c{};
    QueryPerformanceCounter(&c);
    rng_ = static_cast<uint64_t>(c.QuadPart) ^ (static_cast<uint64_t>(selfPid_) << 32) ^ 0x9E3779B97F4A7C15ULL;
    const auto& api = stealth::GetApi();
    if (api.RtlGenRandom) {
        uint64_t r = 0;
        if (api.RtlGenRandom(&r, sizeof(r))) rng_ ^= r;
    }
    if (rng_ == 0) rng_ = 0x2545F4914F6CDD1DULL;

    ULONGLONG now = GetTickCount64();
    nextMidMs_ = now + Jitter(2500, 4500, 1.0);    // 首轮尽快完成一次全量复核
    nextSlowMs_ = now + Jitter(12000, 20000, 1.0);
    nextStatsMs_ = now + 5ULL * 60ULL * 1000ULL;

    InitializeCriticalSection(&cs_);
    csInit_ = true;
    stop_ = 0;
    busy_ = 0;
    kick_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (kick_) thread_ = CreateThread(nullptr, 0, &BehaviorMonitor::WorkerEntry, this, 0, nullptr);
    started_ = true;
}

void BehaviorMonitor::Stop() {
    if (!started_) return;
    started_ = false;
    InterlockedExchange(&stop_, 1);
    if (kick_) SetEvent(kick_);
    bool workerGone = true;
    if (thread_) {
        // 慢档单次最多数百毫秒；超时说明系统异常：不阻塞退出，也不释放后台线程仍在用的对象
        workerGone = (WaitForSingleObject(thread_, 3000) != WAIT_TIMEOUT);
        if (!workerGone) return;
        CloseHandle(thread_);
        thread_ = nullptr;
    }
    if (kick_) { CloseHandle(kick_); kick_ = nullptr; }
    if (csInit_) { DeleteCriticalSection(&cs_); csInit_ = false; }
}

ULONGLONG BehaviorMonitor::Jitter(ULONGLONG loMs, ULONGLONG hiMs, double scale) {
    rng_ ^= rng_ << 13;
    rng_ ^= rng_ >> 7;
    rng_ ^= rng_ << 17;
    ULONGLONG span = hiMs > loMs ? hiMs - loMs : 1;
    ULONGLONG v = loMs + (rng_ % span);
    return static_cast<ULONGLONG>(static_cast<double>(v) * scale);
}

int BehaviorMonitor::ScoreOf(uint32_t sig) {
    int s = 0;
    for (const auto& w : kWeights) if (sig & w.sig) s += w.w;
    return s;
}

std::wstring BehaviorMonitor::SignalNames(uint32_t sig) {
    std::wstring out;
    for (const auto& w : kWeights) {
        if (sig & w.sig) {
            if (!out.empty()) out += L",";
            out += w.name;
        }
    }
    return out;
}

// ============================== 进程状态与计分 ==============================

void BehaviorMonitor::ComputeStatic(ProcState& st, const ProcInfo& p) {
    st.staticDone = true;
    st.pid = p.pid;
    st.exe = p.exeLower;
    st.path = p.fullPath;

    if (p.pid == 0 || p.pid == 4 || p.pid == selfPid_ || p.fullPath.empty()) { st.skip = true; return; }
    if (Lower(p.fullPath) == selfPathLower_) { st.skip = true; return; } // 安全桌面看门狗（同一 exe）
    if (IsWhitelistedSystemProcess(p.exeLower, p.fullPath)) { st.skip = true; return; }

    st.trusted = IsTrustedWindowsPath(p.fullPath);

    uint32_t s = 0;
    bool renamed = false;
    ThreatCategory cat = ClassifyProcessName(p.exeLower, p.origLower, &renamed);
    // 名单只决定“风险等级”，是否计分要看实际行为（见 RunMidTier 合并步骤）：
    // 浏览器后台进程、常驻的截图工具不应仅凭名字就被判越线
    switch (cat) {
    case ThreatCategory::RemoteControl:
    case ThreatCategory::AutomationOrDebugger:
        st.nameLevel = 3;
        break;
    case ThreatCategory::AiAssistant:
    case ThreatCategory::ScreenCapture:
        st.nameLevel = 2;
        break;
    case ThreatCategory::Browser:
    case ThreatCategory::Communication:
    case ThreatCategory::OpenDesktopApp:
        st.nameLevel = 1;
        break;
    default:
        break;
    }
    if (!p.inBaseline) s |= kSigNewProc;

    if (!st.trusted) {
        if (renamed) s |= kSigRenamed;
        if (p.origLower.empty()) {
            s |= kSigNoVersion;
        } else if (p.origLower != p.exeLower) {
            s |= kSigNameMismatch;
        }
        if (MATCH_SUB_IW(p.fullPath, L"\\appdata\\") || MATCH_SUB_IW(p.fullPath, L"\\temp\\") ||
            MATCH_SUB_IW(p.fullPath, L"\\downloads\\") || MATCH_SUB_IW(p.fullPath, L"\\desktop\\") ||
            MATCH_SUB_IW(p.fullPath, L"\\users\\public\\")) {
            s |= kSigUserPath;
        }
    }
    st.staticSigs = s;
}

BehaviorMonitor::ProcState& BehaviorMonitor::StateFor(const ProcInfo& p) {
    auto& st = states_[p.key];
    if (!st.staticDone) ComputeStatic(st, p);
    return st;
}

bool BehaviorMonitor::Apply(uint64_t key, uint32_t sigs, BehaviorFinding& out) {
    auto it = states_.find(key);
    if (it == states_.end()) return false;
    ProcState& st = it->second;
    if (st.skip) return false;

    uint32_t before = st.signals;
    st.signals |= sigs;
    uint32_t added = st.signals & ~before;
    int score = ScoreOf(st.signals);
    int prevScore = ScoreOf(before);

    bool crossed = false;
    if (!st.flagged && score >= kFlagThreshold) {
        st.flagged = true;
        crossed = true;
    }
    // 只在“新增信号且已达记录线”或“首次越线”时上报，普通软件的零散弱信号只累计不刷日志
    bool report = crossed || (added != 0 && score >= kLogThreshold) ||
                  (prevScore < kLogThreshold && score >= kLogThreshold);
    if (!report) return false;

    out.pid = st.pid;
    out.key = key;
    out.exeName = st.exe.empty() ? L"?" : st.exe;
    out.fullPath = st.path;
    out.signals = st.signals;
    out.newSignals = st.reported ? added : st.signals;
    out.score = score;
    out.crossed = crossed;
    out.firstReport = !st.reported;
    st.reported = true;
    return true;
}

// ============================== 中档 ==============================

std::vector<BehaviorFinding> BehaviorMonitor::RunMidTier(const std::vector<ProcInfo>& procs, HWND examHwnd,
                                                         bool wfpActive, ULONGLONG now) {
    std::vector<BehaviorFinding> out;
    if (!started_) return out;
    ULONGLONG t0 = QpcUs();

    // 1) 更新进程状态表，淘汰已退出进程
    std::unordered_set<uint64_t> live;
    live.reserve(procs.size() * 2);
    std::unordered_map<DWORD, uint64_t> keyByPid;
    keyByPid.reserve(procs.size() * 2);
    std::vector<SlowCandidate> cands;
    for (const auto& p : procs) {
        live.insert(p.key);
        keyByPid[p.pid] = p.key;
        ProcState& st = StateFor(p);
        if (!st.skip && !st.trusted) cands.push_back({ p.key, p.pid, p.fullPath });
    }
    for (auto it = states_.begin(); it != states_.end();) {
        if (!live.count(it->first)) it = states_.erase(it);
        else ++it;
    }
    lastCandidates_ = std::move(cands);

    std::unordered_map<DWORD, uint32_t> dyn; // pid -> 动态信号

    // 2) 网络：对外已建立连接 + 非回环监听
    ForEachTcpRow<TcpRow4>(kAfInet, kTcpTableOwnerPidConnections, [&](const TcpRow4& r) {
        if (r.owningPid == selfPid_ || r.owningPid == 0 || r.owningPid == 4) return;
        if (r.state != kTcpStateEstablished) return;
        if (IsLoopOrAny4(r.remoteAddr)) return;
        dyn[r.owningPid] |= wfpActive ? kSigNetLocked : kSigNetOut;
    });
    ForEachTcpRow<TcpRow6>(kAfInet6, kTcpTableOwnerPidConnections, [&](const TcpRow6& r) {
        if (r.owningPid == selfPid_ || r.owningPid == 0 || r.owningPid == 4) return;
        if (r.state != kTcpStateEstablished) return;
        if (IsLoopOrAny6(r.remoteAddr)) return;
        dyn[r.owningPid] |= wfpActive ? kSigNetLocked : kSigNetOut;
    });
    ForEachTcpRow<TcpRow4>(kAfInet, kTcpTableOwnerPidListener, [&](const TcpRow4& r) {
        if (r.owningPid == selfPid_ || r.owningPid == 0 || r.owningPid == 4) return;
        if ((r.localAddr & 0xFFu) == 127u) return;
        dyn[r.owningPid] |= kSigListen;
    });
    ForEachTcpRow<TcpRow6>(kAfInet6, kTcpTableOwnerPidListener, [&](const TcpRow6& r) {
        if (r.owningPid == selfPid_ || r.owningPid == 0 || r.owningPid == 4) return;
        bool loop = true;
        for (int i = 0; i < 15; ++i) if (r.localAddr[i]) { loop = false; break; }
        if (loop && r.localAddr[15] == 1) return; // ::1
        dyn[r.owningPid] |= kSigListen;
    });

    // 3) 窗口：可见应用窗口 / 可见置顶窗口 / 外部防截屏属性
    const auto& api = stealth::GetApi();
    if (api.EnumWindows && api.GetWindowThreadProcessId) {
        struct Ctx {
            HWND exam;
            DWORD self;
            const stealth::ApiTable* api;
            std::unordered_map<DWORD, uint32_t>* dyn;
        } ctx{ examHwnd, selfPid_, &api, &dyn };
        api.EnumWindows([](HWND h, LPARAM lp) -> BOOL {
            auto* c = reinterpret_cast<Ctx*>(lp);
            if (h == c->exam || !IsWindowVisible(h)) return TRUE;
            BOOL cloaked = FALSE;
            if (c->api->DwmGetWindowAttribute &&
                SUCCEEDED(c->api->DwmGetWindowAttribute(h, DWMWA_CLOAKED, &cloaked, sizeof(cloaked))) && cloaked) {
                return TRUE;
            }
            DWORD pid = 0;
            c->api->GetWindowThreadProcessId(h, &pid);
            if (pid == 0 || pid == c->self) return TRUE;
            RECT rc{};
            if (!GetWindowRect(h, &rc)) return TRUE;
            LONG w = rc.right - rc.left, hgt = rc.bottom - rc.top;
            if (w < 24 || hgt < 16) return TRUE;

            uint32_t s = 0;
            DWORD aff = 0;
            if (c->api->GetWindowDisplayAffinity && c->api->GetWindowDisplayAffinity(h, &aff) && aff != 0) {
                s |= kSigForeignWda;
            }
            LONG_PTR ex = GetWindowLongPtrW(h, GWL_EXSTYLE);
            if (!IsIconic(h)) {
                if ((ex & WS_EX_TOPMOST) && w >= 64 && hgt >= 32) s |= kSigTopmostWin;
                wchar_t t1[2] = {};
                if (!(ex & WS_EX_TOOLWINDOW) && w >= 160 && hgt >= 90 &&
                    c->api->GetWindowTextW && c->api->GetWindowTextW(h, t1, 2) > 0) {
                    s |= kSigVisibleWin;
                }
            }
            if (s) (*c->dyn)[pid] |= s;
            return TRUE;
        }, reinterpret_cast<LPARAM>(&ctx));
    }

    // 4) 合并计分（受信 Windows 路径进程只计强信号：防截屏窗口 / 风险名单）
    for (const auto& p : procs) {
        auto sit = states_.find(p.key);
        if (sit == states_.end() || sit->second.skip) continue;
        uint32_t s = sit->second.staticSigs;
        uint32_t ds = 0;
        auto d = dyn.find(p.pid);
        if (d != dyn.end()) {
            ds = d->second;
            if (sit->second.trusted) ds &= kSigForeignWda;
            s |= ds;
        }
        const bool hasWin = (ds & (kSigVisibleWin | kSigTopmostWin | kSigForeignWda)) != 0;
        const bool hasNet = (ds & (kSigNetOut | kSigNetLocked | kSigListen)) != 0;
        switch (sit->second.nameLevel) {
        case 3: s |= kSigRiskHigh; break;                                   // 远程 / 调试：后台也算
        case 2: s |= (hasWin || hasNet) ? kSigRiskHigh : kSigRiskLatent; break;
        case 1: if (hasWin) s |= kSigRiskMid; break;                         // 浏览器等：有窗口才算
        default: break;
        }
        if (s == 0) continue;
        BehaviorFinding f;
        if (Apply(p.key, s, f)) out.push_back(std::move(f));
    }

    ULONGLONG us = QpcUs() - t0;
    mid_.Add(us);
    if (mid_.winRuns >= 6) {
        double avg = mid_.WinAvgMs();
        if (avg > 30.0 && midScale_ < 3.0) {
            midScale_ = std::min(3.0, midScale_ * 1.5);
            wchar_t b[96];
            std::swprintf(b, 96, L"EV-341 M avg=%.1fms scale=%.2f", avg, midScale_);
            events_.emplace_back(b);
        } else if (avg < 8.0 && midScale_ > 1.0) {
            midScale_ = std::max(1.0, midScale_ / 1.5);
        }
        mid_.ResetWin();
    }
    nextMidMs_ = now + Jitter(5000, 10000, midScale_);
    return out;
}

// ============================== 慢档（后台线程） ==============================

void BehaviorMonitor::MaybeKickSlow(ULONGLONG now) {
    if (!started_ || !thread_ || now < nextSlowMs_) return;
    if (InterlockedCompareExchange(&busy_, 1, 0) != 0) return; // 上一轮还没做完：顺延
    EnterCriticalSection(&cs_);
    job_ = lastCandidates_;
    LeaveCriticalSection(&cs_);
    SetEvent(kick_);
    nextSlowMs_ = now + Jitter(30000, 60000, slowScale_);
}

std::vector<BehaviorFinding> BehaviorMonitor::CollectSlowResults() {
    std::vector<BehaviorFinding> out;
    if (!started_ || !csInit_) return out;
    std::vector<SlowResult> res;
    std::vector<ULONGLONG> elapsed;
    EnterCriticalSection(&cs_);
    if (resultsReady_) {
        res.swap(results_);
        elapsed.swap(slowElapsedUs_);
        resultsReady_ = false;
    }
    LeaveCriticalSection(&cs_);

    for (ULONGLONG us : elapsed) {
        slow_.Add(us);
        if (slow_.winRuns >= 3) {
            double avg = slow_.WinAvgMs();
            if (avg > 400.0 && slowScale_ < 3.0) {
                slowScale_ = std::min(3.0, slowScale_ * 1.5);
                wchar_t b[96];
                std::swprintf(b, 96, L"EV-341 S avg=%.1fms scale=%.2f", avg, slowScale_);
                events_.emplace_back(b);
            } else if (avg < 100.0 && slowScale_ > 1.0) {
                slowScale_ = std::max(1.0, slowScale_ / 1.5);
            }
            slow_.ResetWin();
        }
    }
    for (const auto& r : res) {
        BehaviorFinding f;
        if (Apply(r.key, r.sigs, f)) out.push_back(std::move(f));
    }
    return out;
}

DWORD WINAPI BehaviorMonitor::WorkerEntry(LPVOID self) {
    // 后台模式：降低 CPU 与磁盘 IO 优先级，不和答题界面抢资源
    SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    static_cast<BehaviorMonitor*>(self)->WorkerLoop();
    CoUninitialize();
    return 0;
}

void BehaviorMonitor::WorkerLoop() {
    for (;;) {
        WaitForSingleObject(kick_, INFINITE);
        if (stop_) break;
        std::vector<SlowCandidate> job;
        EnterCriticalSection(&cs_);
        job.swap(job_);
        LeaveCriticalSection(&cs_);

        ULONGLONG t0 = QpcUs();
        std::vector<SlowResult> local;
        RunSlowJob(job, local);
        ULONGLONG us = QpcUs() - t0;

        EnterCriticalSection(&cs_);
        results_.insert(results_.end(), local.begin(), local.end());
        slowElapsedUs_.push_back(us);
        resultsReady_ = true;
        LeaveCriticalSection(&cs_);
        InterlockedExchange(&busy_, 0);
        if (stop_) break;
    }
}

void BehaviorMonitor::RunSlowJob(const std::vector<SlowCandidate>& job, std::vector<SlowResult>& out) {
    if (job.empty()) return;
    std::unordered_map<uint64_t, uint32_t> sigs;

    // 1) 谁持有考试进程的内存读写句柄
    std::unordered_map<DWORD, uint32_t> byPid;
    ScanHandlesToSelf(job, byPid);
    for (const auto& c : job) {
        auto it = byPid.find(c.pid);
        if (it != byPid.end()) sigs[c.key] |= it->second;
    }

    // 2) 签名复核：按“路径 + 修改时间”缓存，每轮最多新验 8 个文件，其余顺延到下一轮
    int fresh = 0;
    for (const auto& c : job) {
        if (stop_) break;
        if (c.path.empty()) continue;
        std::wstring lp = Lower(c.path);
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        ULONGLONG mtime = 0;
        if (GetFileAttributesExW(c.path.c_str(), GetFileExInfoStandard, &fad)) {
            mtime = (static_cast<ULONGLONG>(fad.ftLastWriteTime.dwHighDateTime) << 32) | fad.ftLastWriteTime.dwLowDateTime;
        }
        auto it = sigCache_.find(lp);
        bool signedOk = true;
        if (it != sigCache_.end() && it->second.mtime == mtime) {
            signedOk = it->second.signedOk;
        } else {
            if (fresh >= 8) continue;
            ++fresh;
            if (!VerifySignature(c.path, signedOk)) continue; // 无法验证：不计信号
            sigCache_[lp] = { mtime, signedOk };
        }
        if (!signedOk) sigs[c.key] |= kSigUnsigned;
    }
    if (sigCache_.size() > 2048) sigCache_.clear();

    out.reserve(sigs.size());
    for (const auto& kv : sigs) out.push_back({ kv.first, kv.second });
}

uint32_t BehaviorMonitor::ScanHandlesToSelf(const std::vector<SlowCandidate>& job,
                                            std::unordered_map<DWORD, uint32_t>& outByPid) {
    const auto& api = stealth::GetApi();
    if (!api.NtQuerySystemInformation || !api.OpenProcess) return 0;

    std::unordered_set<DWORD> candPids;
    for (const auto& c : job) candPids.insert(c.pid);
    if (candPids.empty()) return 0;

    // 先给自己开一个句柄，在全局句柄表里找到它，得到“进程对象”的类型号（与内核地址）
    HANDLE probe = api.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, selfPid_);
    if (!probe) return 0;

    ULONG size = 2u * 1024u * 1024u;
    std::vector<BYTE> buf;
    LONG st = kStatusInfoLengthMismatch;
    for (int tries = 0; tries < 8 && st == kStatusInfoLengthMismatch; ++tries) {
        buf.resize(size);
        ULONG need = 0;
        st = api.NtQuerySystemInformation(64 /*SystemExtendedHandleInformation*/, buf.data(), size, &need);
        if (st == kStatusInfoLengthMismatch) {
            ULONG next = std::max<ULONG>(size * 2, need + 512u * 1024u);
            if (next > 256u * 1024u * 1024u) break;
            size = next;
        }
    }
    if (st < 0) { CloseHandle(probe); return 0; }

    const auto* info = reinterpret_cast<const HandleInfoEx*>(buf.data());
    size_t maxEntries = (buf.size() - offsetof(HandleInfoEx, Handles)) / sizeof(HandleEntryEx);
    size_t count = std::min<size_t>(static_cast<size_t>(info->NumberOfHandles), maxEntries);

    PVOID selfObj = nullptr;
    int typeIdx = -1;
    for (size_t i = 0; i < count; ++i) {
        const auto& e = info->Handles[i];
        if (e.UniqueProcessId == selfPid_ && e.HandleValue == reinterpret_cast<ULONG_PTR>(probe)) {
            selfObj = e.Object;
            typeIdx = e.ObjectTypeIndex;
            break;
        }
    }
    CloseHandle(probe);
    if (typeIdx < 0) return 0;

    constexpr ULONG kWriteMask = PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD;
    constexpr ULONG kReadMask = PROCESS_VM_READ;

    // 新系统对非调试权限进程隐藏内核地址：此时改为把句柄复制过来比对 PID（每轮最多 200 次）
    std::unordered_map<DWORD, HANDLE> srcCache;
    int dupBudget = 200;
    uint32_t hits = 0;
    for (size_t i = 0; i < count; ++i) {
        if (stop_) break;
        const auto& e = info->Handles[i];
        if (e.ObjectTypeIndex != typeIdx) continue;
        DWORD pid = static_cast<DWORD>(e.UniqueProcessId);
        if (pid == selfPid_ || !candPids.count(pid)) continue;
        ULONG acc = e.GrantedAccess & (kWriteMask | kReadMask);
        if (!acc) continue;

        bool targetsUs = false;
        if (selfObj) {
            targetsUs = (e.Object == selfObj);
        } else if (dupBudget > 0) {
            --dupBudget;
            HANDLE src = nullptr;
            auto it = srcCache.find(pid);
            if (it != srcCache.end()) {
                src = it->second;
            } else {
                src = api.OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid);
                srcCache[pid] = src;
            }
            if (src) {
                HANDLE dup = nullptr;
                if (DuplicateHandle(src, reinterpret_cast<HANDLE>(e.HandleValue), GetCurrentProcess(), &dup,
                                    PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0) && dup) {
                    targetsUs = (GetProcessId(dup) == selfPid_);
                    CloseHandle(dup);
                }
            }
        }
        if (!targetsUs) continue;
        outByPid[pid] |= (acc & kWriteMask) ? kSigHandleWrite : kSigHandleRead;
        ++hits;
    }
    for (auto& kv : srcCache) if (kv.second) CloseHandle(kv.second);
    return hits;
}

bool BehaviorMonitor::VerifySignature(const std::wstring& path, bool& signedOk) {
    using WvtFn = LONG(WINAPI*)(HWND, GUID*, LPVOID);
    if (!wtLoaded_) {
        wtLoaded_ = true;
        static constexpr obf::PackedW<sizeof(L"wintrust.dll") / sizeof(wchar_t)> kName(L"wintrust.dll", 0x2A0B);
        std::wstring name = obf::UnpackW(kName.data, sizeof(L"wintrust.dll") / sizeof(wchar_t), 0x2A0B);
        HMODULE wt = stealth::LoadSystemDll(name.c_str());
        if (wt) winVerifyTrust_ = stealth::ResolveExportByHash(wt, HASH_A("WinVerifyTrust"));
    }
    if (!winVerifyTrust_) return false;
    auto wvt = reinterpret_cast<WvtFn>(winVerifyTrust_);

    // WINTRUST_ACTION_GENERIC_VERIFY_V2
    GUID action = { 0x00AAC56B, 0xCD44, 0x11D0, { 0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };

    WINTRUST_FILE_INFO fi{};
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = path.c_str();

    WINTRUST_DATA wd{};
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

    LONG r = wvt(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    wvt(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wd);

    signedOk = (r == 0);
    return true;
}

// ============================== 越线进程 ==============================

std::vector<ProcessFinding> BehaviorMonitor::RefreshFlagged(const std::vector<ProcInfo>& procs) {
    std::unordered_set<uint64_t> live;
    for (const auto& p : procs) live.insert(p.key);
    for (auto it = states_.begin(); it != states_.end();) {
        if (!live.count(it->first)) it = states_.erase(it);
        else ++it;
    }
    return FlaggedAlive();
}

std::vector<ProcessFinding> BehaviorMonitor::FlaggedAlive() const {
    std::vector<ProcessFinding> out;
    for (const auto& kv : states_) {
        const auto& st = kv.second;
        if (!st.flagged || st.skip) continue;
        ProcessFinding f;
        f.pid = st.pid;
        f.category = ThreatCategory::None;
        f.exeName = st.exe;
        f.fullPath = st.path;
        f.detail = L"B-" + SignalNames(st.signals);
        out.push_back(std::move(f));
    }
    return out;
}

int BehaviorMonitor::FlaggedCount() const {
    // 按程序路径计数（浏览器 / Electron 的多个子进程算一个程序）
    std::unordered_set<std::wstring> paths;
    for (const auto& kv : states_) {
        if (kv.second.flagged && !kv.second.skip) paths.insert(Lower(kv.second.path));
    }
    return static_cast<int>(paths.size());
}

// ============================== 预算与统计 ==============================

void BehaviorMonitor::RecordFast(ULONGLONG us) {
    fast_.Add(us);
    if (fast_.winRuns < 40) return;
    double avg = fast_.WinAvgMs();
    if (avg > 12.0 && fastStride_ < 6) {
        ++fastStride_;
        wchar_t b[96];
        std::swprintf(b, 96, L"EV-341 F avg=%.1fms stride=%d", avg, fastStride_);
        events_.emplace_back(b);
    } else if (avg < 5.0 && fastStride_ > 3) {
        --fastStride_;
    }
    fast_.ResetWin();
}

std::vector<std::wstring> BehaviorMonitor::TakeEvents(ULONGLONG now) {
    if (started_ && now >= nextStatsMs_) {
        nextStatsMs_ = now + 5ULL * 60ULL * 1000ULL;
        wchar_t b[200];
        std::swprintf(b, 200, L"EV-340 F=%.1f/%.1f M=%.1f/%.1f S=%.1f/%.1f K=%d/%.2f/%.2f P=%zu",
                      fast_.AvgMs(), fast_.MaxMs(), mid_.AvgMs(), mid_.MaxMs(), slow_.AvgMs(), slow_.MaxMs(),
                      fastStride_, midScale_, slowScale_, states_.size());
        events_.emplace_back(b);
        fast_.ResetAll();
        mid_.ResetAll();
        slow_.ResetAll();
    }
    std::vector<std::wstring> out;
    out.swap(events_);
    return out;
}

} // namespace guard

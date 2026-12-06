#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00

#include "guard_core.h"
#include "anti_re.h"
#include "obf.h"
#include "stealth_api.h"
#include "ui_dialog.h"

#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <unordered_map>
#include <unordered_set>

#ifndef WDA_NONE
#define WDA_NONE 0x00000000
#endif
#ifndef WDA_MONITOR
#define WDA_MONITOR 0x00000001
#endif
#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif
#ifndef LLKHF_LOWER_IL_INJECTED
#define LLKHF_LOWER_IL_INJECTED 0x00000002
#endif
#ifndef LLMHF_LOWER_IL_INJECTED
#define LLMHF_LOWER_IL_INJECTED 0x00000002
#endif

namespace guard {

namespace {

AntiCheatEngine* g_instance = nullptr;

struct BurstState {
    long seen = 0;
    long start = 0;
    bool active = false;
};

struct InternalRuntime {
    long injMouse = 0;
    long injKbd = 0;
    long realMouse = 0;
    long realKbd = 0;
    long rawNullMouse = 0;
    long rawNullKbd = 0;
    long rawDevMouse = 0;
    long rawDevKbd = 0;
    long virtMouse = 0;
    long virtKbd = 0;

    DWORD lastInjMouse = 0;
    DWORD lastInjKbd = 0;
    DWORD lastRawNull = 0;
    DWORD lastVirt = 0;
    HANDLE lastVirtDev = nullptr;

    BurstState bMouse;
    BurstState bKbd;
    BurstState bRaw;
    BurstState bVirt;

    enum DevClass { DC_UNKNOWN = 0, DC_PHYSICAL, DC_VIRTUAL, DC_RDP, DC_VM };
    std::unordered_map<HANDLE, int> devCache;
    std::vector<RAWINPUTDEVICELIST> prevDevices;
    std::wstring lastDispSig;
    std::wstring lastScreenSig;

    int rdpState = -1;
    bool screenLocked = false;
    int screenViolations = 0;
    int newDevices = 0;
    int virtDevices = 0;
    int virtDisplays = 0;

    int hvBit = 0;
    char hvVendor[13] = {};
    char subVendor[13] = {};
    UINT hvPriv = 0;
    bool hvRoot = false;
    char brand[49] = {};
    int vmScoreA = 0;
    int vmScoreB = 0;
    bool vmBlocked = false;

    std::unordered_set<std::wstring> loggedOverlayKeys;
    std::unordered_set<std::wstring> loggedAiPortKeys;
    DWORD lastPhysicalTouchpadTick = 0;
    bool loggedTouchpadNote = false;
    bool hookTamperReported = false;
    bool lastVirtualDesktopState = true;
    int antiReReportedMask = 0;
    bool devScreenAlerted = false;

    bool awayActive = false;
    ULONGLONG awayStartMs = 0;
    ULONGLONG awayAccumMs = 0;
    std::wstring awayOffender;

    bool pendingClipImageWipe = false;
    DWORD lastWipedClipSeq = 0;

    ULONGLONG pausedAccumMs = 0;     // 多屏暂停累计时长（计时扣除）
    ULONGLONG pauseStartMs = 0;
    std::wstring lastWeakReDetail;
    std::unordered_set<std::wstring> logged312Paths;
    std::unordered_set<std::wstring> loggedBehaviorKeys;   // 路径|信号：同一程序的多个子进程只记一次
    std::unordered_set<std::wstring> crossedBehaviorPaths; // 越线按程序路径计数
    bool sessionShieldLogged = false;
    bool wfpShieldLogged = false;
};

InternalRuntime g_rt;

std::wstring FormatW(const wchar_t* fmt, ...) {
    wchar_t buf[2048];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf(buf, 2047, fmt, ap);
    va_end(ap);
    buf[2047] = L'\0';
    return std::wstring(buf);
}

std::wstring AsciiToW(const char* s) {
    std::wstring out;
    if (!s) return out;
    for (size_t i = 0; s[i] && i < 300; ++i) {
        out.push_back(static_cast<wchar_t>(static_cast<unsigned char>(s[i])));
    }
    return out;
}

// 当前输入桌面状态：0=与本线程桌面相同，1=系统安全桌面（UAC/锁屏/Ctrl+Alt+Del，无法打开或名为 Winlogon），
// 2=其他普通桌面（例如在独立安全桌面模式下被切回 Default 桌面）
int InputDesktopState() {
    const auto& api = stealth::GetApi();
    if (!api.OpenInputDesktop) return 0;
    HDESK in = api.OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (!in) return 1;
    wchar_t inName[128] = {}, myName[128] = {};
    DWORD need = 0;
    GetUserObjectInformationW(in, UOI_NAME, inName, sizeof(inName) - sizeof(wchar_t), &need);
    if (api.CloseDesktop) api.CloseDesktop(in);
    HDESK mine = GetThreadDesktop(GetCurrentThreadId());
    if (mine) GetUserObjectInformationW(mine, UOI_NAME, myName, sizeof(myName) - sizeof(wchar_t), &need);
    if (!inName[0] || !myName[0]) return 0;
    if (_wcsicmp(inName, myName) == 0) return 0;
    if (_wcsicmp(inName, L"Winlogon") == 0 || _wcsicmp(inName, L"Screen-saver") == 0) return 1;
    return 2;
}

std::wstring GetRawDeviceName(HANDLE h) {
    const auto& api = stealth::GetApi();
    if (!api.GetRawInputDeviceInfoW) return L"?";
    UINT cch = 590;
    wchar_t buf[600] = {};
    if (api.GetRawInputDeviceInfoW(h, RIDI_DEVICENAME, buf, &cch) == static_cast<UINT>(-1) || buf[0] == 0) {
        return L"?";
    }
    return std::wstring(buf);
}

int ClassifyInputPath(const std::wstring& path, std::wstring* outChain) {
    const auto& api = stealth::GetApi();
    if (!api.CM_Locate_DevNodeW || !api.CM_Get_Device_IDW || !api.CM_Get_Parent) {
        return InternalRuntime::DC_UNKNOWN;
    }

    std::wstring p = path;
    if (p.size() >= 4 && p[0] == L'\\' && (p[1] == L'\\' || p[1] == L'?') && p[2] == L'?' && p[3] == L'\\') {
        p = p.substr(4);
    }
    size_t lastHash = p.rfind(L'#');
    std::wstring instId = (lastHash != std::wstring::npos && lastHash > 0) ? p.substr(0, lastHash) : p;
    for (wchar_t& ch : instId) {
        if (ch == L'#') ch = L'\\';
    }

    std::wstring chain;
    DEVINST dn = 0;
    std::vector<wchar_t> instBuf(instId.begin(), instId.end());
    instBuf.push_back(L'\0');

    if (api.CM_Locate_DevNodeW(&dn, instBuf.data(), 0) != CR_SUCCESS) {
        if (outChain) *outChain = instId;
        return InternalRuntime::DC_UNKNOWN;
    }

    bool phys = false, rdp = false, vm = false;
    wchar_t nodeId[600] = {};
    for (int depth = 0; depth < 20; ++depth) {
        if (api.CM_Get_Device_IDW(dn, nodeId, 590, 0) != CR_SUCCESS) break;
        std::wstring nid(nodeId);
        if (chain.size() + nid.size() + 8 < 2300) {
            if (depth > 0) chain += L" < ";
            chain += nid;
        }
        if (MATCH_PREFIX_IW(nid, L"PCI\\") || MATCH_PREFIX_IW(nid, L"ACPI\\")) phys = true;
        if (MATCH_SUB_IW(nid, L"RDP_") || MATCH_SUB_IW(nid, L"TS_INPT") || MATCH_SUB_IW(nid, L"TERMINPUT")) rdp = true;
        if (MATCH_PREFIX_IW(nid, L"VMBUS\\")) vm = true;

        DEVINST parent = 0;
        if (api.CM_Get_Parent(&parent, dn, 0) != CR_SUCCESS) break;
        dn = parent;
    }
    if (outChain) *outChain = chain;
    if (rdp) return InternalRuntime::DC_RDP;
    if (vm) return InternalRuntime::DC_VM;
    return phys ? InternalRuntime::DC_PHYSICAL : InternalRuntime::DC_VIRTUAL;
}

std::wstring GetDevNodeSummary(const std::wstring& path) {
    const auto& api = stealth::GetApi();
    if (!api.CM_Locate_DevNodeW || !api.CM_Get_DevNode_Registry_PropertyW) return L"";

    std::wstring p = path;
    if (p.size() >= 4 && p[0] == L'\\' && (p[1] == L'\\' || p[1] == L'?') && p[2] == L'?' && p[3] == L'\\') {
        p = p.substr(4);
    }
    size_t lastHash = p.rfind(L'#');
    std::wstring instId = (lastHash != std::wstring::npos && lastHash > 0) ? p.substr(0, lastHash) : p;
    for (wchar_t& ch : instId) {
        if (ch == L'#') ch = L'\\';
    }
    DEVINST dn = 0;
    std::vector<wchar_t> instBuf(instId.begin(), instId.end());
    instBuf.push_back(L'\0');
    if (api.CM_Locate_DevNodeW(&dn, instBuf.data(), 0) != CR_SUCCESS) return L"";

    auto readProp = [&](ULONG prop) -> std::wstring {
        wchar_t buf[256] = {};
        ULONG sz = sizeof(buf);
        ULONG type = 0;
        if (api.CM_Get_DevNode_Registry_PropertyW(dn, prop, &type, buf, &sz, 0) == CR_SUCCESS && buf[0]) {
            return std::wstring(buf);
        }
        return L"";
    };
    std::wstring svc = readProp(CM_DRP_SERVICE);
    std::wstring mfg = readProp(CM_DRP_MFG);
    std::wstring out;
    if (!svc.empty()) out += svc;
    if (!mfg.empty()) { if (!out.empty()) out += L"/"; out += mfg; }
    return out;
}

int GetDevClassCached(HANDLE h) {
    auto it = g_rt.devCache.find(h);
    if (it != g_rt.devCache.end()) return it->second;
    int cls = ClassifyInputPath(GetRawDeviceName(h), nullptr);
    if (g_rt.devCache.size() < 512) {
        g_rt.devCache[h] = cls;
    }
    return cls;
}

int ClassifyDisplay(const DISPLAY_DEVICEW& dd) {
    std::wstring id(dd.DeviceID);
    if (MATCH_SUB_IW(id, L"RDP")) return InternalRuntime::DC_RDP;
    if (MATCH_PREFIX_IW(id, L"VMBUS\\")) return InternalRuntime::DC_VM;
    if (MATCH_PREFIX_IW(id, L"PCI\\") || MATCH_PREFIX_IW(id, L"USB\\")) return InternalRuntime::DC_PHYSICAL;
    if (id.empty()) return InternalRuntime::DC_UNKNOWN;
    return InternalRuntime::DC_VIRTUAL;
}

struct ScreenInfo {
    bool qdcOk = false;
    int qdcTargets = 0;
    int qdcSources = 0;
    int smMonitors = 0;
    int enumMonitors = 0;
    int total = 1;
    bool clone = false;
};

void DetectScreens(ScreenInfo& si) {
    si = ScreenInfo{};
    const auto& api = stealth::GetApi();

    si.smMonitors = GetSystemMetrics(SM_CMONITORS);

    if (api.EnumDisplayDevicesW) {
        DISPLAY_DEVICEW ad{}, mon{};
        for (DWORD i = 0; i < 32; ++i) {
            std::memset(&ad, 0, sizeof(ad));
            ad.cb = sizeof(ad);
            if (!api.EnumDisplayDevicesW(nullptr, i, &ad, 0)) break;
            if (!(ad.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP)) continue;
            for (DWORD j = 0; j < 16; ++j) {
                std::memset(&mon, 0, sizeof(mon));
                mon.cb = sizeof(mon);
                if (!api.EnumDisplayDevicesW(ad.DeviceName, j, &mon, 0)) break;
                if (mon.StateFlags & DISPLAY_DEVICE_ACTIVE) si.enumMonitors++;
            }
        }
    }

    constexpr UINT kMaxPaths = 64;
    constexpr UINT kMaxModes = 128;
    std::vector<DISPLAYCONFIG_PATH_INFO> paths(kMaxPaths);
    std::vector<DISPLAYCONFIG_MODE_INFO> modes(kMaxModes);
    UINT np = 0, nm = 0;
    LONG r = -1;

    if (api.GetDisplayConfigBufferSizes && api.QueryDisplayConfig) {
        for (int tries = 0; tries < 4; ++tries) {
            r = api.GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &np, &nm);
            if (r != ERROR_SUCCESS) break;
            if (np > kMaxPaths || nm > kMaxModes) { r = -2; break; }
            r = api.QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, paths.data(), &nm, modes.data(), nullptr);
            if (r != ERROR_INSUFFICIENT_BUFFER) break;
        }
    }

    if (r == ERROR_SUCCESS) {
        si.qdcOk = true;
        for (UINT i = 0; i < np; ++i) {
            const auto& p = paths[i];
            if (!(p.flags & DISPLAYCONFIG_PATH_ACTIVE)) continue;
            bool dupT = false, dupS = false;
            for (UINT k = 0; k < i; ++k) {
                const auto& q = paths[k];
                if (!(q.flags & DISPLAYCONFIG_PATH_ACTIVE)) continue;
                if (q.targetInfo.adapterId.LowPart == p.targetInfo.adapterId.LowPart &&
                    q.targetInfo.adapterId.HighPart == p.targetInfo.adapterId.HighPart &&
                    q.targetInfo.id == p.targetInfo.id) {
                    dupT = true;
                }
                if (q.sourceInfo.adapterId.LowPart == p.sourceInfo.adapterId.LowPart &&
                    q.sourceInfo.adapterId.HighPart == p.sourceInfo.adapterId.HighPart &&
                    q.sourceInfo.id == p.sourceInfo.id) {
                    dupS = true;
                }
            }
            if (!dupS) si.qdcSources++;
            if (!dupT) si.qdcTargets++;
        }
    }

    int t = si.qdcTargets;
    if (si.smMonitors > t) t = si.smMonitors;
    if (si.enumMonitors > t) t = si.enumMonitors;
    si.clone = si.qdcOk && si.qdcTargets > si.qdcSources;
    if (!si.qdcOk || si.qdcTargets == 0) {
        t = 99;
    }
    si.total = t;
}

#ifndef EXAM_DEV_BUILD
std::wstring BuildScreenCode(const ScreenInfo& si) {
    return FormatW(L"E-20%d", si.total == 99 ? 9 : (si.clone ? 2 : 1));
}

std::wstring BuildScreenMsg(const ScreenInfo& si, bool duringExam) {
    (void)si;
    std::wstring m = L"当前显示输出拓扑不符合竞赛规范，请断开外接或扩展/复制显示设备，仅保留标准主显示器后重新检测。";
    if (duringExam) {
        m += L"\r\n本次异常切换已记录；暂停期间不计入考试用时。";
    }
    return m;
}
#endif

// ---------- 环境合规检查（零明文特征） ----------
void Cpuid(UINT leaf, UINT sub, UINT r[4]) {
    __asm__ __volatile__("cpuid"
                         : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3])
                         : "a"(leaf), "c"(sub));
}

bool KnownHvVendor(const char* v) {
    return MATCH_PREFIX_A(v, "VMwareVMware") ||
           MATCH_PREFIX_A(v, "VBoxVBoxVBox") ||
           MATCH_PREFIX_A(v, "KVMKVMKVM") ||
           MATCH_PREFIX_A(v, "TCGTCGTCGTCG") ||
           MATCH_PREFIX_A(v, "Microsoft Hv") ||
           MATCH_PREFIX_A(v, " lrpepyh  vr") ||
           MATCH_PREFIX_A(v, "prl hyperv  ") ||
           MATCH_PREFIX_A(v, "XenVMMXenVMM") ||
           MATCH_PREFIX_A(v, "bhyve bhyve ") ||
           MATCH_PREFIX_A(v, "ACRNACRNACRN") ||
           MATCH_PREFIX_A(v, "QNXQVMBSQG") ||
           MATCH_PREFIX_A(v, "Linux KVM Hv") ||
           MATCH_PREFIX_A(v, "Jailhouse") ||
           MATCH_PREFIX_A(v, "VirtualApple") ||
           MATCH_PREFIX_A(v, "UnisysSpar64") ||
           MATCH_PREFIX_A(v, "SRESRESRESRE") ||
           MATCH_PREFIX_A(v, "EVMMEVMMEVMM");
}

void ReadVendor(UINT leaf, char out[13]) {
    UINT r[4] = {};
    Cpuid(leaf, 0, r);
    std::memcpy(out, &r[1], 4);
    std::memcpy(out + 4, &r[2], 4);
    std::memcpy(out + 8, &r[3], 4);
    out[12] = 0;
    for (int i = 0; i < 12; ++i) {
        if (out[i] && (out[i] < 0x20 || out[i] > 0x7E)) out[i] = '?';
    }
}

void EnvSignalHit(AntiCheatEngine* eng, int level, int code, const wchar_t* tag = nullptr) {
    if (level == 2) g_rt.vmScoreA++;
    else g_rt.vmScoreB++;
    eng->FileLog(FormatW(L"EV-1%02d L%d %s", code, level, tag ? tag : L""));
}

inline DWORD GetCaptureProtectFlag() {
    return static_cast<DWORD>(MASK_U32(0x11u, 0x7E4C91A3u));
}

void VmCheckCpu(AntiCheatEngine* eng) {
    UINT r[4] = {};
    Cpuid(1, 0, r);
    g_rt.hvBit = (r[2] >> 31) & 1;
    ReadVendor(MASK_U32(0x40000000u, 0x13572468u), g_rt.hvVendor);
    ReadVendor(MASK_U32(0x40000100u, 0x24681357u), g_rt.subVendor);

    Cpuid(MASK_U32(0x80000000u, 0x31415926u), 0, r);
    if (r[0] >= MASK_U32(0x80000004u, 0x51739246u)) {
        for (UINT i = 0; i < 3; ++i) {
            Cpuid(MASK_U32(0x80000002u, 0x27182818u) + i, 0, r);
            std::memcpy(g_rt.brand + 16 * i, r, 16);
        }
        g_rt.brand[48] = 0;
    }

    bool known = KnownHvVendor(g_rt.hvVendor);
    bool isMsHv = (obf::RuntimeHashA(g_rt.hvVendor) == HASH_A("Microsoft Hv"));
    if (isMsHv) {
        Cpuid(MASK_U32(0x40000003u, 0xCAFEBABEu), 0, r);
        g_rt.hvPriv = r[1];
        g_rt.hvRoot = g_rt.hvBit && (r[1] & 0x1) && (r[1] & 0x1000);
    }

    if (g_rt.hvBit) {
        if (isMsHv && g_rt.hvRoot) {
            eng->FileLog(L"EV-100 ROOT");
        } else if (isMsHv) {
            EnvSignalHit(eng, 2, 1);
        } else if (known) {
            EnvSignalHit(eng, 2, 2);
        } else {
            EnvSignalHit(eng, 2, 3);
        }
    } else if (known) {
        EnvSignalHit(eng, 2, 4);
    }

    if (KnownHvVendor(g_rt.subVendor) && obf::RuntimeHashA(g_rt.subVendor) != HASH_A("Microsoft Hv")) {
        EnvSignalHit(eng, 2, 5);
    }

    if (MATCH_SUB_IA(g_rt.brand, "QEMU") || MATCH_SUB_IA(g_rt.brand, "KVM") ||
        MATCH_SUB_IA(g_rt.brand, "VIRTUAL CPU") || MATCH_SUB_IA(g_rt.brand, "BOCHS")) {
        EnvSignalHit(eng, 2, 6);
    }
}

bool MatchFwVm(const char* s) {
    if (!s || !*s) return false;
    return MATCH_SUB_IA(s, "VMWARE") ||
           MATCH_SUB_IA(s, "VIRTUALBOX") ||
           MATCH_SUB_IA(s, "INNOTEK") ||
           MATCH_SUB_IA(s, "QEMU") ||
           MATCH_SUB_IA(s, "BOCHS") ||
           MATCH_SUB_IA(s, "SEABIOS") ||
           MATCH_SUB_IA(s, "PARALLELS") ||
           MATCH_SUB_IA(s, "XEN") ||
           MATCH_SUB_IA(s, "KVM") ||
           MATCH_SUB_IA(s, "BHYVE") ||
           MATCH_SUB_IA(s, "VIRTUAL MACHINE") ||
           MATCH_SUB_IA(s, "HVM DOMU") ||
           MATCH_SUB_IA(s, "AMAZON EC2") ||
           MATCH_SUB_IA(s, "GOOGLE COMPUTE ENGINE") ||
           MATCH_SUB_IA(s, "OPENSTACK") ||
           MATCH_SUB_IA(s, "NUTANIX AHV") ||
           MATCH_SUB_IA(s, "CLOUD PC");
}

const char* SmbStr(const BYTE* st, const BYTE* end, int idx) {
    if (idx <= 0) return "";
    const char* s = reinterpret_cast<const char*>(st) + st[1];
    for (int i = 1; reinterpret_cast<const BYTE*>(s) < end && *s; ++i) {
        if (i == idx) return s;
        while (reinterpret_cast<const BYTE*>(s) < end && *s) ++s;
        ++s;
    }
    return "";
}

void CheckSmbField(AntiCheatEngine* eng, int tag, const char* val) {
    if (MatchFwVm(val)) {
        EnvSignalHit(eng, 2, 10 + tag, AsciiToW(val).c_str());
    }
}

void VmCheckSmbios(AntiCheatEngine* eng) {
    const auto& api = stealth::GetApi();
    if (!api.GetSystemFirmwareTable) { EnvSignalHit(eng, 1, 19); return; }

    const DWORD kRsmb = MASK_U32(0x52534D42u, 0x91827364u);
    UINT need = api.GetSystemFirmwareTable(kRsmb, 0, nullptr, 0);
    if (need < 8 || need > 4 * 1024 * 1024) {
        EnvSignalHit(eng, 1, 20);
        return;
    }
    std::vector<BYTE> buf(need);
    if (api.GetSystemFirmwareTable(kRsmb, 0, buf.data(), need) != need) {
        EnvSignalHit(eng, 1, 21);
        return;
    }

    DWORD len = *reinterpret_cast<const DWORD*>(buf.data() + 4);
    const BYTE* p = buf.data() + 8;
    const BYTE* end = std::min(buf.data() + 8 + len, buf.data() + need);
    int memDevices = 0;

    while (p + 4 <= end) {
        BYTE type = p[0], slen = p[1];
        if (slen < 4 || p + slen > end) break;
        switch (type) {
        case 0:
            CheckSmbField(eng, 1, SmbStr(p, end, p[4]));
            if (slen > 5) CheckSmbField(eng, 2, SmbStr(p, end, p[5]));
            break;
        case 1:
            CheckSmbField(eng, 3, SmbStr(p, end, p[4]));
            if (slen > 5) CheckSmbField(eng, 4, SmbStr(p, end, p[5]));
            if (slen > 6) CheckSmbField(eng, 5, SmbStr(p, end, p[6]));
            if (slen > 0x1A) CheckSmbField(eng, 6, SmbStr(p, end, p[0x1A]));
            break;
        case 2:
            CheckSmbField(eng, 7, SmbStr(p, end, p[4]));
            if (slen > 5) CheckSmbField(eng, 8, SmbStr(p, end, p[5]));
            break;
        case 3:
            CheckSmbField(eng, 9, SmbStr(p, end, p[4]));
            break;
        case 17:
            if (slen > 0x0D && (p[0x0C] | (p[0x0D] << 8)) != 0) memDevices++;
            if (slen > 0x17) CheckSmbField(eng, 10, SmbStr(p, end, p[0x17]));
            if (slen > 0x1A) CheckSmbField(eng, 11, SmbStr(p, end, p[0x1A]));
            break;
        }
        if (type == 127) break;
        const BYTE* q = p + slen;
        while (q + 1 < end && !(q[0] == 0 && q[1] == 0)) ++q;
        p = q + 2;
    }
    if (memDevices == 0) EnvSignalHit(eng, 1, 22);
}

void VmCheckAcpi(AntiCheatEngine* eng) {
    const auto& api = stealth::GetApi();
    if (!api.EnumSystemFirmwareTables || !api.GetSystemFirmwareTable) {
        EnvSignalHit(eng, 1, 25);
        return;
    }

    const DWORD kAcpi = MASK_U32(0x41435049u, 0x48372615u);
    DWORD ids[512] = {};
    UINT n = api.EnumSystemFirmwareTables(kAcpi, ids, sizeof(ids));
    if (n == 0 || n > sizeof(ids)) {
        EnvSignalHit(eng, 1, 26);
        return;
    }
    n /= 4;
    auto matchAcpi = [&](const char* f) {
        return MATCH_SUB_IA(f, "VBOX") || MATCH_SUB_IA(f, "BOCHS") ||
               MATCH_SUB_IA(f, "BXPC") || MATCH_SUB_IA(f, "VMWARE") ||
               MATCH_SUB_IA(f, "VRTUAL") || MATCH_SUB_IA(f, "QEMU") ||
               MATCH_SUB_IA(f, "PRLS") || MATCH_SUB_IA(f, "PARALLEL") ||
               MATCH_SUB_IA(f, "XEN") || MATCH_SUB_IA(f, "ACRN");
    };
    std::vector<BYTE> buf;
    bool reported = false;

    for (UINT i = 0; i < n && !reported; ++i) {
        UINT need = api.GetSystemFirmwareTable(kAcpi, ids[i], nullptr, 0);
        if (need < 36 || need > 2 * 1024 * 1024) continue;
        if (buf.size() < need) buf.resize(need);
        if (api.GetSystemFirmwareTable(kAcpi, ids[i], buf.data(), need) < 36) continue;

        char f[24] = {};
        std::memcpy(f, buf.data() + 10, 6); f[6] = ' ';
        std::memcpy(f + 7, buf.data() + 16, 8); f[15] = ' ';
        std::memcpy(f + 16, buf.data() + 28, 4); f[20] = 0;
        for (int k = 0; k < 20; ++k) if (f[k] == 0) f[k] = ' ';

        if (matchAcpi(f)) {
            EnvSignalHit(eng, 2, 27, AsciiToW(f).c_str());
            reported = true;
        }
    }
}

void VmCheckDevices(AntiCheatEngine* eng) {
    const auto& api = stealth::GetApi();
    if (!api.CM_Get_Device_ID_List_SizeW || !api.CM_Get_Device_ID_ListW) {
        EnvSignalHit(eng, 1, 30);
        return;
    }
    ULONG len = 0;
    if (api.CM_Get_Device_ID_List_SizeW(&len, nullptr, CM_GETIDLIST_FILTER_PRESENT) != CR_SUCCESS ||
        len == 0 || len > 8 * 1024 * 1024) {
        EnvSignalHit(eng, 1, 31);
        return;
    }
    std::vector<wchar_t> list(len);
    if (api.CM_Get_Device_ID_ListW(nullptr, list.data(), len, CM_GETIDLIST_FILTER_PRESENT) != CR_SUCCESS) {
        EnvSignalHit(eng, 1, 32);
        return;
    }

    struct DevPatHash {
        size_t prefixLen;
        uint64_t prefixHash;
        size_t needleLen;
        uint64_t needleHash;
        bool needGuest;
    };
    #define DEVPAT(pfx, ndl, ng) \
        { (sizeof(pfx) / sizeof(wchar_t)) - 1, HASH_IW(pfx), (sizeof(ndl) / sizeof(wchar_t)) - 1, HASH_IW(ndl), ng }
    static constexpr DevPatHash kPats[] = {
        DEVPAT(L"PCI\\",   L"VEN_15AD",          false),
        DEVPAT(L"PCI\\",   L"VEN_80EE",          false),
        DEVPAT(L"PCI\\",   L"VEN_1AF4",          false),
        DEVPAT(L"PCI\\",   L"VEN_1B36",          false),
        DEVPAT(L"PCI\\",   L"VEN_1234&DEV_1111", false),
        DEVPAT(L"PCI\\",   L"VEN_1AB8",          false),
        DEVPAT(L"PCI\\",   L"VEN_5853",          false),
        DEVPAT(L"PCI\\",   L"VEN_1414",          true),
        DEVPAT(L"VMBUS\\", L"",                  true),
        DEVPAT(L"ACPI\\",  L"VBOX",              false),
        DEVPAT(L"ACPI\\",  L"QEMU",              false),
        DEVPAT(L"ACPI\\",  L"VMW0",              false),
        DEVPAT(L"ACPI\\",  L"PRL",               false),
        DEVPAT(L"USB\\",   L"VID_0E0F",          false),
        DEVPAT(L"HID\\",   L"VID_0E0F",          false),
        DEVPAT(L"USB\\",   L"VID_80EE",          false),
        DEVPAT(L"USB\\",   L"VID_0627",          false),
        DEVPAT(L"SCSI\\",  L"VMWARE",            false),
        DEVPAT(L"SCSI\\",  L"VBOX",              false),
        DEVPAT(L"SCSI\\",  L"QEMU",              false),
        DEVPAT(L"SCSI\\",  L"RED_HAT",           false),
        DEVPAT(L"IDE\\",   L"VMWARE",            false),
        DEVPAT(L"IDE\\",   L"VBOX",              false),
        DEVPAT(L"IDE\\",   L"QEMU",              false),
    };
    #undef DEVPAT

    uint32_t seenMask = 0;
    const wchar_t* end = list.data() + len;
    for (const wchar_t* id = list.data(); id < end && *id; id += std::wcslen(id) + 1) {
        std::wstring sid(id);
        for (size_t k = 0; k < sizeof(kPats) / sizeof(kPats[0]); ++k) {
            if (seenMask & (1u << k)) continue;
            if (kPats[k].needGuest && g_rt.hvRoot) continue;
            if (!obf::StartsWithHashIW(sid, kPats[k].prefixLen, kPats[k].prefixHash)) continue;
            if (kPats[k].needleLen > 0 && !obf::ContainsSubHashIW(sid, kPats[k].needleLen, kPats[k].needleHash)) continue;
            seenMask |= (1u << k);
            EnvSignalHit(eng, 2, 40 + static_cast<int>(k), id);
        }
    }
}

void VmCheckDisplayAdapters(AntiCheatEngine* eng) {
    const auto& api = stealth::GetApi();
    if (!api.EnumDisplayDevicesW) return;

    DISPLAY_DEVICEW dd{};
    int attached = 0, basic = 0;
    for (DWORD i = 0; i < 32; ++i) {
        std::memset(&dd, 0, sizeof(dd));
        dd.cb = sizeof(dd);
        if (!api.EnumDisplayDevicesW(nullptr, i, &dd, 0)) break;
        if (!(dd.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP)) continue;
        attached++;
        std::wstring s(dd.DeviceString);
        if (MATCH_SUB_IW(s, L"VMware SVGA") || MATCH_SUB_IW(s, L"VirtualBox") ||
            MATCH_SUB_IW(s, L"QXL") || MATCH_SUB_IW(s, L"Hyper-V Video") ||
            MATCH_SUB_IW(s, L"Parallels") || MATCH_SUB_IW(s, L"Virtio GPU")) {
            EnvSignalHit(eng, 2, 70, dd.DeviceString);
        }
        if (MATCH_SUB_IW(s, L"Basic Display") || MATCH_SUB_IW(s, L"Basic Render")) {
            basic++;
        }
    }
    if (attached > 0 && basic == attached) {
        EnvSignalHit(eng, 1, 71);
    }
}

void VmCheckGuestTools(AntiCheatEngine* eng) {
    const auto& api = stealth::GetApi();
    if (!api.OpenSCManagerW || !api.OpenServiceW || !api.CloseServiceHandle) {
        EnvSignalHit(eng, 1, 80);
        return;
    }
    SC_HANDLE scm = api.OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        EnvSignalHit(eng, 1, 81);
        return;
    }
    auto checkSvc = [&](int idx, const wchar_t* svc) {
        SC_HANDLE s = api.OpenServiceW(scm, svc, SERVICE_QUERY_STATUS);
        if (s) {
            EnvSignalHit(eng, 2, 82 + idx);
            api.CloseServiceHandle(s);
        }
    };
    #define CHK_SVC(idx, lit, k) do { \
        static constexpr obf::PackedW<sizeof(lit) / sizeof(wchar_t)> p_(lit, (k)); \
        std::wstring s_ = obf::UnpackW(p_.data, sizeof(lit) / sizeof(wchar_t), (k)); \
        checkSvc((idx), s_.c_str()); \
    } while (0)
    CHK_SVC(0,  L"VMTools", 0x31A1);     CHK_SVC(1,  L"vm3dservice", 0x32A2); CHK_SVC(2,  L"vmvss", 0x33A3);
    CHK_SVC(3,  L"VBoxService", 0x34A4); CHK_SVC(4,  L"VBoxGuest", 0x35A5);   CHK_SVC(5,  L"VBoxMouse", 0x36A6);
    CHK_SVC(6,  L"VBoxSF", 0x37A7);      CHK_SVC(7,  L"VBoxWddm", 0x38A8);    CHK_SVC(8,  L"QEMU-GA", 0x39A9);
    CHK_SVC(9,  L"vioscsi", 0x3AAA);     CHK_SVC(10, L"viostor", 0x3BAB);     CHK_SVC(11, L"netkvm", 0x3CAC);
    CHK_SVC(12, L"vioser", 0x3DAD);      CHK_SVC(13, L"VirtIO-FS Service", 0x3EAE);
    CHK_SVC(14, L"prl_tools", 0x3FAF);   CHK_SVC(15, L"prl_fs", 0x40B0);      CHK_SVC(16, L"prl_tg", 0x41B1);
    CHK_SVC(17, L"xenbus", 0x42B2);      CHK_SVC(18, L"xenfilt", 0x43B3);     CHK_SVC(19, L"xenvbd", 0x44B4);
    #undef CHK_SVC
    api.CloseServiceHandle(scm);
}

bool IsAddressInTrustedSystemDll(const void* addr) {
    if (!addr) return false;
    HMODULE mod = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(addr), &mod) || !mod) {
        return false;
    }
    wchar_t path[MAX_PATH] = {};
    DWORD n = GetModuleFileNameW(mod, path, MAX_PATH);
    if (n == 0) return false;
    return IsTrustedWindowsPath(std::wstring(path, n));
}

bool HasInlineHookPrologue(HMODULE mod, uint64_t apiHash) {
    const auto& api = stealth::GetApi();
    if (!mod || !api.VirtualQuery) return false;
    const auto* p = reinterpret_cast<const BYTE*>(stealth::ResolveExportByHash(mod, apiHash));
    if (!p) return false;

    if (p[0] == 0xE9) {
        INT32 disp = 0;
        std::memcpy(&disp, p + 1, sizeof(disp));
        const BYTE* target = p + 5 + disp;
        return !IsAddressInTrustedSystemDll(target);
    }

    if (p[0] == 0xFF && p[1] == 0x25) {
        INT32 disp = 0;
        std::memcpy(&disp, p + 2, sizeof(disp));
        const BYTE* slot = p + 6 + disp;
        MEMORY_BASIC_INFORMATION mbi{};
        if (api.VirtualQuery(slot, &mbi, sizeof(mbi)) == sizeof(mbi) &&
            mbi.State == MEM_COMMIT &&
            (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE))) {
            const void* target = *reinterpret_cast<const void* const*>(slot);
            return !IsAddressInTrustedSystemDll(target);
        }
        return false;
    }

    if (p[0] == 0x48 && p[1] == 0xB8 && p[10] == 0xFF && p[11] == 0xE0) {
        UINT64 addr = 0;
        std::memcpy(&addr, p + 2, sizeof(addr));
        return !IsAddressInTrustedSystemDll(reinterpret_cast<const void*>(addr));
    }

    return false;
}

} // namespace

AntiCheatEngine::~AntiCheatEngine() {
    Shutdown();
}

bool AntiCheatEngine::InitializeLog(bool isSecureDesktop) {
    g_instance = this;
    stealth::GetApi();
    snapshot_.isElevated = IsCurrentProcessElevated();
    snapshot_.isSecureDesktop = isSecureDesktop;
    envGuard_.Initialize();

    wchar_t path[MAX_PATH] = {};
    DWORD n = GetModuleFileNameW(nullptr, path, MAX_PATH - 32);
    while (n > 0 && path[n - 1] != L'\\') --n;
    path[n] = L'\0';
    std::wstring logPath = std::wstring(path) + L"session_events.log";
    snapshot_.logFilePath = logPath;

    logFile_ = CreateFileW(logPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (logFile_ != INVALID_HANDLE_VALUE && GetLastError() != ERROR_ALREADY_EXISTS) {
        static const char bom[3] = { '\xEF', '\xBB', '\xBF' };
        DWORD w = 0;
        WriteFile(logFile_, bom, 3, &w, nullptr);
    }

    FileLog(FormatW(L"EV-001 P=%d D=%d", snapshot_.isElevated ? 1 : 0, isSecureDesktop ? 1 : 0));
    return true;
}

void AntiCheatEngine::FileLog(const std::wstring& msg) {
    if (logFile_ == INVALID_HANDLE_VALUE) return;
    SYSTEMTIME st{};
    GetLocalTime(&st);
    std::wstring line = FormatW(L"%04d-%02d-%02d %02d:%02d:%02d.%03d  %s\r\n",
                                st.wYear, st.wMonth, st.wDay,
                                st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
                                msg.c_str());
    int bytes = WideCharToMultiByte(CP_UTF8, 0, line.c_str(), static_cast<int>(line.size()),
                                    nullptr, 0, nullptr, nullptr);
    if (bytes > 0) {
        std::string utf8(bytes, '\0');
        WideCharToMultiByte(CP_UTF8, 0, line.c_str(), static_cast<int>(line.size()),
                            utf8.data(), bytes, nullptr, nullptr);
        DWORD w = 0;
        WriteFile(logFile_, utf8.data(), static_cast<DWORD>(utf8.size()), &w, nullptr);
    }
}

void AntiCheatEngine::LogEvent(const std::wstring& msg) {
    FileLog(msg);
    SYSTEMTIME st{};
    GetLocalTime(&st);
    std::wstring uiLine = FormatW(L"[%02d:%02d:%02d] %s", st.wHour, st.wMinute, st.wSecond, msg.c_str());
    snapshot_.recentLogs.push_back(std::move(uiLine));
    snapshot_.totalLogSeq++;
    if (snapshot_.recentLogs.size() > 300) {
        snapshot_.recentLogs.erase(snapshot_.recentLogs.begin());
    }
}

bool AntiCheatEngine::RunStartupVmGate() {
    g_rt.vmScoreA = 0;
    g_rt.vmScoreB = 0;
    g_rt.hvBit = 0;
    g_rt.hvPriv = 0;
    g_rt.hvRoot = false;
    std::memset(g_rt.hvVendor, 0, sizeof(g_rt.hvVendor));
    std::memset(g_rt.subVendor, 0, sizeof(g_rt.subVendor));
    std::memset(g_rt.brand, 0, sizeof(g_rt.brand));

    VmCheckCpu(this);
    VmCheckSmbios(this);
    VmCheckAcpi(this);
    VmCheckDevices(this);
    VmCheckDisplayAdapters(this);
    VmCheckGuestTools(this);

    g_rt.vmBlocked = (g_rt.vmScoreA > 0 || g_rt.vmScoreB >= 2);
    FileLog(FormatW(L"EV-199 A=%d B=%d BLK=%d", g_rt.vmScoreA, g_rt.vmScoreB, g_rt.vmBlocked ? 1 : 0));

    snapshot_.vmBlocked = g_rt.vmBlocked;
    snapshot_.vmScoreB = g_rt.vmScoreB;
    snapshot_.vmRootPartition = g_rt.hvRoot;
    if (g_rt.vmBlocked) snapshot_.vmStatus = L"E-101";
    else if (g_rt.vmScoreB > 0) snapshot_.vmStatus = FormatW(L"W-1(%d)", g_rt.vmScoreB);
    else snapshot_.vmStatus = L"OK";

    if (!g_rt.vmBlocked) {
        if (g_rt.vmScoreB > 0) {
            LogEvent(FormatW(L"EV-198 B=%d", g_rt.vmScoreB));
        }
#ifdef EXAM_DEV_BUILD
        LogEvent(FormatW(L"EV-199 [DEV] 准入检查通过 (B=%d)", g_rt.vmScoreB));
#endif
        return true;
    }

    SYSTEMTIME st{};
    GetLocalTime(&st);
    std::wstring eventId = FormatW(L"E101-%02d%02d%02d-%04X",
        st.wHour, st.wMinute, st.wSecond,
        static_cast<UINT>(GetTickCount() ^ (g_rt.vmScoreA << 8) ^ g_rt.vmScoreB) & 0xFFFFu);

    LogEvent(FormatW(L"EV-190 %s", eventId.c_str()));

#ifdef EXAM_DEV_BUILD
    LogEvent(FormatW(L"EV-199 [DEV放行] 检测到环境限制(A=%d B=%d)，开发模式跳过拦截", g_rt.vmScoreA, g_rt.vmScoreB));
    return true;
#else
    ui::ModernDialogSpec dlg;
    dlg.tone = ui::DialogTone::Danger;
    dlg.windowTitle = L"环境准入未通过";
    dlg.badge = L"环境准入拦截";
    dlg.code = L"E-101";
    dlg.title = L"当前设备环境不符合竞赛规则";
    dlg.message = L"系统检测到当前运行环境未通过准入基线核验。\r\n请更换合规物理主机设备或联系考务技术支持核验。";
    dlg.footnote = L"事件编号：" + eventId;
    dlg.primaryText = L"退出程序";
    ui::ShowModernDialog(dlg);
    return false;
#endif
}

int AntiCheatEngine::RunStartupSessionGate() {
    const bool remote = GetSystemMetrics(SM_REMOTESESSION) != 0 || GetSystemMetrics(0x2001 /*SM_REMOTECONTROL*/) != 0;
    snapshot_.rdpActive = remote;
    FileLog(FormatW(L"EV-611 R=%d P=%d", remote ? 1 : 0, snapshot_.isElevated ? 1 : 0));

#ifdef EXAM_DEV_BUILD
    if (remote) LogEvent(L"EV-611 [DEV放行] 当前为远程会话，正式版将拦截");
    if (!snapshot_.isElevated) LogEvent(L"EV-612 [DEV放行] 非管理员运行，网络隔离不可用");
    return 0;
#else
    if (remote) {
        LogEvent(L"EV-611");
        ui::ModernDialogSpec dlg;
        dlg.tone = ui::DialogTone::Danger;
        dlg.windowTitle = L"会话环境校验";
        dlg.badge = L"远程会话拦截";
        dlg.code = L"E-611";
        dlg.title = L"不支持在远程桌面会话中参加考试";
        dlg.message = L"检测到当前 Windows 会话来自远程桌面或处于远程控制状态。\r\n请在考试电脑本机上直接登录后重新打开客户端。";
        dlg.primaryText = L"退出程序";
        ui::ShowModernDialog(dlg);
        return 8;
    }
    if (!snapshot_.isElevated) {
        LogEvent(L"EV-612");
        ui::ModernDialogSpec dlg;
        dlg.tone = ui::DialogTone::Warning;
        dlg.windowTitle = L"权限校验";
        dlg.badge = L"需要管理员权限";
        dlg.code = L"E-612";
        dlg.title = L"请以管理员身份运行考试客户端";
        dlg.message = L"考试期间的网络隔离与安全防护需要管理员权限。\r\n请右键点击客户端，选择“以管理员身份运行”，或联系考场技术人员。";
        dlg.primaryText = L"退出程序";
        ui::ShowModernDialog(dlg);
        return 9;
    }
    return 0;
#endif
}

void AntiCheatEngine::PrepareDesktopChild() {
    envGuard_.CaptureProcessBaseline();
    LogEvent(L"EV-451");
    UpdateVerdict();
}

ULONGLONG AntiCheatEngine::PausedMs() const {
    ULONGLONG ms = g_rt.pausedAccumMs;
    if (g_rt.screenLocked && g_rt.pauseStartMs) ms += GetTickCount64() - g_rt.pauseStartMs;
    return ms;
}

bool AntiCheatEngine::RunStartupScreenGate() {
    ScreenInfo si;
    for (int round = 0;; ++round) {
        DetectScreens(si);
        snapshot_.screenCount = si.total;
        snapshot_.screenClone = si.clone;

        std::wstring sig = FormatW(L"%d|%d|%d|%d|%d", si.qdcTargets, si.qdcSources,
                                   si.smMonitors, si.enumMonitors, si.qdcOk ? 1 : 0);
        if (round == 0 || sig != g_rt.lastScreenSig) {
            g_rt.lastScreenSig = sig;
            FileLog(FormatW(L"EV-201 T=%d S=%d M=%d E=%d OK=%d R=%d C=%d",
                            si.qdcTargets, si.qdcSources, si.smMonitors, si.enumMonitors,
                            si.qdcOk ? 1 : 0, si.total, si.clone ? 1 : 0));
        }

        if (si.total <= 1) {
            if (round > 0) LogEvent(L"EV-209");
#ifdef EXAM_DEV_BUILD
            LogEvent(L"EV-201 [DEV] 启动单屏核验通过");
#endif
            return true;
        }
        if (round == 0) {
            LogEvent(FormatW(L"EV-202 N=%d C=%d", si.total, si.clone ? 1 : 0));
        }
#ifdef EXAM_DEV_BUILD
        g_rt.devScreenAlerted = true;
        LogEvent(FormatW(L"EV-202 [DEV放行] 启动检测到多屏(N=%d C=%d)，开发模式跳过拦截", si.total, si.clone ? 1 : 0));
        return true;
#else
        ui::ModernDialogSpec dlg;
        dlg.tone = ui::DialogTone::Warning;
        dlg.windowTitle = L"显示环境校验";
        dlg.badge = L"显示拓扑异常";
        dlg.code = BuildScreenCode(si);
        dlg.title = L"请恢复为单屏主显示输出";
        dlg.message = BuildScreenMsg(si, false);
        dlg.footnote = L"恢复主屏幕后点击“重新检测”即可继续启动。";
        dlg.primaryText = L"重新检测";
        dlg.secondaryText = L"退出程序";
        if (ui::ShowModernDialog(dlg) != ui::DialogResult::Primary) {
            LogEvent(L"EV-208");
            return false;
        }
#endif
    }
}

bool AntiCheatEngine::RunStartupCleanroomGate() {
#ifndef EXAM_DEV_BUILD
    bool autoCloseTried = false;
#endif
    for (int round = 0;; ++round) {
        auto conflicts = envGuard_.ScanPreExamConflicts();
        if (conflicts.empty()) {
            if (round > 0) LogEvent(L"EV-309");
#ifdef EXAM_DEV_BUILD
            snapshot_.preExamConflicts = 0;
            snapshot_.devConflictSummary.clear();
            LogEvent(L"EV-309 [DEV] 启动清场无冲突进程");
#endif
            envGuard_.CaptureProcessBaseline();
            UpdateVerdict();
            return true;
        }

#ifdef EXAM_DEV_BUILD
        snapshot_.preExamConflicts = static_cast<int>(conflicts.size());
        snapshot_.devConflictSummary.clear();
        for (size_t i = 0; i < conflicts.size() && i < 4; ++i) {
            if (i > 0) snapshot_.devConflictSummary += L"、";
            snapshot_.devConflictSummary += conflicts[i].exeName;
        }
        if (conflicts.size() > 4) {
            snapshot_.devConflictSummary += FormatW(L" 等%zu项", conflicts.size());
        }
        envGuard_.CaptureProcessBaseline();
        LogEvent(FormatW(L"EV-301 [DEV放行] 发现 %zu 个冲突/开启应用（不强制关闭）", conflicts.size()));
        for (size_t i = 0; i < conflicts.size(); ++i) {
            const auto& c = conflicts[i];
            LogEvent(FormatW(L"EV-301 [%s] %s (%lu)",
                             c.detail.c_str(),
                             c.exeName.empty() ? L"未知进程" : c.exeName.c_str(),
                             c.pid));
        }
        UpdateVerdict();
        return true;
#else
        ui::ModernDialogSpec dlg;
        dlg.tone = ui::DialogTone::Warning;
        dlg.windowTitle = L"赛前环境大提醒";
        dlg.badge = L"后台软件清场";
        dlg.code = L"E-301";
        dlg.title = L"检测到以下后台软件正在运行，请先关闭";
        dlg.message = L"竞赛前检测到浏览器、即时通讯（微信/QQ等）、录屏或调试类程序仍在后台运行。\r\n请先保存好未完成内容后手动关闭，或点击左下角“一键全部关闭”自动清理后再继续。";
        for (size_t i = 0; i < conflicts.size(); ++i) {
            const auto& c = conflicts[i];
            dlg.items.push_back({ c.detail, c.exeName.empty() ? L"未知进程" : c.exeName });
            if (round == 0 && i < 16) {
                FileLog(FormatW(L"EV-301 %s %s (%lu)",
                                c.detail.c_str(),
                                c.fullPath.empty() ? c.exeName.c_str() : c.fullPath.c_str(),
                                c.pid));
            }
        }
        if (autoCloseTried) {
            dlg.footnote = FormatW(L"仍有 %zu 项未退出：编辑器/办公软件只会收到关闭请求（避免丢失未保存内容），请保存后手动关闭再点“重新检测”。", conflicts.size());
        } else {
            dlg.footnote = FormatW(L"共 %zu 项。“一键关闭”会先请求程序正常退出，约 3 秒后结束仍未退出的程序；编辑器和办公软件不会被强制结束。", conflicts.size());
        }
        dlg.actionText = L"一键关闭";
        dlg.primaryText = L"已关闭，重新检测";
        dlg.secondaryText = L"退出程序";

        ui::DialogResult res = ui::ShowModernDialog(dlg);
        if (res == ui::DialogResult::Action) {
            autoCloseTried = true;
            LogEvent(FormatW(L"EV-305 N=%zu", conflicts.size()));
            CloseResult cr = envGuard_.CloseConflicts(conflicts);
            FileLog(FormatW(L"EV-306 C=%d A=%d O=%d M=%zu", cr.closed, cr.askedOnly, cr.otherSession, cr.manualNames.size()));
            continue;
        }
        if (res != ui::DialogResult::Primary) {
            LogEvent(L"EV-308");
            return false;
        }
#endif
    }
}

bool AntiCheatEngine::AttachAndProtect(HWND hwnd) {
    hwnd_ = hwnd;
    g_instance = this;
    const auto& api = stealth::GetApi();

    expectedProtect_ = true;
    bool protOk = SetProtectionEnabled(true);

    HINSTANCE inst = GetModuleHandleW(nullptr);
    if (api.SetWindowsHookExW) {
        hkMouse_ = api.SetWindowsHookExW(WH_MOUSE_LL, MouseLLProc, inst, 0);
        hkKbd_ = api.SetWindowsHookExW(WH_KEYBOARD_LL, KeyboardLLProc, inst, 0);
    }
    if (hkMouse_ && hkKbd_) {
        LogEvent(L"EV-010");
    } else {
        LogEvent(FormatW(L"EV-011 %lu", GetLastError()));
    }

    if (api.RegisterRawInputDevices) {
        RAWINPUTDEVICE rid[3]{};
        rid[0].usUsagePage = 1;    rid[0].usUsage = 2; rid[0].dwFlags = RIDEV_INPUTSINK; rid[0].hwndTarget = hwnd_;
        rid[1].usUsagePage = 1;    rid[1].usUsage = 6; rid[1].dwFlags = RIDEV_INPUTSINK; rid[1].hwndTarget = hwnd_;
        rid[2].usUsagePage = 0x0D; rid[2].usUsage = 5; rid[2].dwFlags = RIDEV_INPUTSINK; rid[2].hwndTarget = hwnd_;
        if (api.RegisterRawInputDevices(rid, 3, sizeof(RAWINPUTDEVICE)) ||
            api.RegisterRawInputDevices(rid, 2, sizeof(RAWINPUTDEVICE))) {
            LogEvent(L"EV-012");
        } else {
            LogEvent(FormatW(L"EV-013 %lu", GetLastError()));
        }
    }

    CheckRdp();
    CheckDisplays(true);
    CheckInputDevices(true);
    CheckScreensDuringExam();
    RunIntegrityCheck(true);
    UpdateVerdict();
    behavior_.Start();
    return protOk;
}

void AntiCheatEngine::Shutdown() {
    const auto& api = stealth::GetApi();
    behavior_.Stop();
    netLock_.Disable();
    snapshot_.wfpActive = false;
    snapshot_.wfpStatus = L"N-OFF";
    envGuard_.Shutdown();

    if (api.UnhookWindowsHookEx) {
        if (hkMouse_) { api.UnhookWindowsHookEx(hkMouse_); hkMouse_ = nullptr; }
        if (hkKbd_) { api.UnhookWindowsHookEx(hkKbd_); hkKbd_ = nullptr; }
    }
    if (logFile_ != INVALID_HANDLE_VALUE) {
        FileLog(FormatW(L"EV-999 IM=%ld IK=%ld RN=%ld VI=%ld FL=%d OV=%d TP=%d",
                        g_rt.injMouse, g_rt.injKbd, g_rt.rawNullMouse + g_rt.rawNullKbd,
                        g_rt.virtMouse + g_rt.virtKbd, snapshot_.focusLossCount,
                        snapshot_.overlayAlerts, snapshot_.tamperAlerts));
        CloseHandle(logFile_);
        logFile_ = INVALID_HANDLE_VALUE;
    }
    hwnd_ = nullptr;
}

bool AntiCheatEngine::SetProtectionEnabled(bool on) {
    const auto& api = stealth::GetApi();
    if (!hwnd_ || !api.SetWindowDisplayAffinity) return false;
    expectedProtect_ = on;
    if (!on) {
        api.SetWindowDisplayAffinity(hwnd_, WDA_NONE);
        snapshot_.protectOk = false;
        snapshot_.protectStatus = L"P-0";
        LogEvent(L"EV-020");
        UpdateVerdict();
        return true;
    }
    if (api.SetWindowDisplayAffinity(hwnd_, GetCaptureProtectFlag())) {
        snapshot_.protectOk = true;
        snapshot_.protectStatus = L"P-2";
        LogEvent(L"EV-022");
    } else if (api.SetWindowDisplayAffinity(hwnd_, WDA_MONITOR)) {
        snapshot_.protectOk = true;
        snapshot_.protectStatus = L"P-1";
        LogEvent(L"EV-021");
    } else {
        snapshot_.protectOk = false;
        snapshot_.protectStatus = L"P-ERR";
        LogEvent(FormatW(L"EV-029 %lu", GetLastError()));
        UpdateVerdict();
        return false;
    }
    UpdateVerdict();
    return true;
}

void AntiCheatEngine::SetStrictLock(bool on) {
    if (strictLock_ == on) return;
    strictLock_ = on;
    snapshot_.strictLock = on;
    if (on) {
        std::wstring wfpMsg;
        bool wfpOk = netLock_.Enable(GetExecutablePathOfCurrentProcess(), wfpMsg);
        snapshot_.wfpActive = wfpOk;
        snapshot_.wfpStatus = wfpMsg;
        LogEvent(FormatW(L"EV-401 %s", wfpMsg.c_str()));
#ifndef EXAM_DEV_BUILD
        if (!wfpOk) {
            snapshot_.shieldRequired = true;
            snapshot_.shieldReason = FormatW(L"安全校验未通过（代码：E-401）：考试网络隔离未能启用（%s）。请联系考场技术人员。", wfpMsg.c_str());
        }
#endif
    } else {
        netLock_.Disable();
        snapshot_.wfpActive = false;
        snapshot_.wfpStatus = L"N-OFF";
        snapshot_.shieldRequired = false;
        snapshot_.shieldReason.clear();
        snapshot_.shieldOffenders.clear();
        snapshot_.shieldOffenderSummary.clear();
        LogEvent(L"EV-400");
    }
    UpdateVerdict();
}

void AntiCheatEngine::ResetCounters() {
    g_rt.injMouse = g_rt.injKbd = g_rt.realMouse = g_rt.realKbd = 0;
    g_rt.rawNullMouse = g_rt.rawNullKbd = g_rt.rawDevMouse = g_rt.rawDevKbd = 0;
    g_rt.virtMouse = g_rt.virtKbd = 0;
    g_rt.bMouse = BurstState{};
    g_rt.bKbd = BurstState{};
    g_rt.bRaw = BurstState{};
    g_rt.bVirt = BurstState{};
    g_rt.newDevices = 0;
    g_rt.loggedOverlayKeys.clear();
    g_rt.loggedAiPortKeys.clear();
    snapshot_.focusLossCount = 0;
    snapshot_.totalAwaySeconds = 0;
    g_rt.awayAccumMs = 0;
    snapshot_.blockedKeyCount = 0;
    snapshot_.blockedPasteCount = 0;
    snapshot_.screenshotAlerts = 0;
    snapshot_.overlayAlerts = 0;
    snapshot_.newThreatProcesses = 0;
    snapshot_.aiPortAlerts = 0;
    snapshot_.virtualDesktopViolations = 0;
    snapshot_.tamperAlerts = 0;
    LogEvent(L"EV-002");
    UpdateVerdict();
}

bool IsSafeToAutoClose(const std::wstring& exeLower) {
    if (exeLower.empty() || exeLower == L"?") return false;
    const uint64_t h = obf::RuntimeHashLowerW(exeLower);
    static constexpr uint64_t kProtectedSys[] = {
        HASH_IW(L"explorer.exe"), HASH_IW(L"dwm.exe"), HASH_IW(L"csrss.exe"),
        HASH_IW(L"lsass.exe"), HASH_IW(L"winlogon.exe"), HASH_IW(L"services.exe"),
        HASH_IW(L"svchost.exe"), HASH_IW(L"smss.exe"), HASH_IW(L"wininit.exe"),
        HASH_IW(L"ctfmon.exe"), HASH_IW(L"textinputhost.exe"), HASH_IW(L"runtimebroker.exe"),
        HASH_IW(L"applicationframehost.exe"), HASH_IW(L"shellexperiencehost.exe"),
        HASH_IW(L"startmenuexperiencehost.exe"), HASH_IW(L"searchhost.exe"),
        HASH_IW(L"lockapp.exe"), HASH_IW(L"sihost.exe"), HASH_IW(L"conhost.exe"),
        HASH_IW(L"360safe.exe"), HASH_IW(L"360tray.exe"), HASH_IW(L"360sd.exe"),
        HASH_IW(L"hipstray.exe"), HASH_IW(L"msmpeng.exe"), HASH_IW(L"securityhealthsystray.exe")
    };
    for (uint64_t ph : kProtectedSys) {
        if (h == ph) return false;
    }
    return true;
}

void PopulateShieldOffenders(const RuntimeEnvAudit& audit, bool strictLock, GuardSnapshot& snap) {
    snap.shieldOffenders.clear();
    snap.shieldOffenderSummary.clear();
    std::unordered_set<std::wstring> seenExes;
    auto pushOffender = [&](DWORD pid, ThreatCategory cat, const std::wstring& exe,
                            const std::wstring& fullPath, const std::wstring& detail) {
        if (!IsSafeToAutoClose(exe)) return;
        if (!seenExes.insert(exe).second) return;
        snap.shieldOffenders.push_back({ pid, cat, exe, fullPath, detail });
    };

    for (const auto& t : audit.activeThreats) {
        if (strictLock || t.category == ThreatCategory::ScreenCapture) {
            pushOffender(t.pid, t.category, t.exeName, t.fullPath, t.detail);
        }
    }
    if (strictLock) {
        for (const auto& p : audit.activeAiPorts) {
            pushOffender(p.pid, p.category, p.exeName, p.fullPath, p.detail);
        }
    }
    for (const auto& ov : audit.overlays) {
        if (strictLock || ov.hasForeignWda) {
            pushOffender(ov.pid, ThreatCategory::StealthOverlay, ov.exeName, L"", ov.reason);
        }
    }
    if (strictLock && audit.foregroundHijacked && audit.foregroundPid != 0) {
        pushOffender(audit.foregroundPid, ThreatCategory::None, audit.foregroundExe, L"", L"FG");
    }

    for (size_t i = 0; i < snap.shieldOffenders.size() && i < 3; ++i) {
        if (i > 0) snap.shieldOffenderSummary += L"、";
        snap.shieldOffenderSummary += snap.shieldOffenders[i].exeName;
    }
    if (snap.shieldOffenders.size() > 3) {
        snap.shieldOffenderSummary += FormatW(L" 等 %zu 项", snap.shieldOffenders.size());
    }
}

bool AntiCheatEngine::RevalidateEnvironment() {
    const auto& api = stealth::GetApi();
    if (expectedProtect_ && hwnd_ && api.SetWindowDisplayAffinity) {
        api.SetWindowDisplayAffinity(hwnd_, GetCaptureProtectFlag());
    }
    if (hwnd_ && strictLock_) {
        SetWindowPos(hwnd_, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
        SetForegroundWindow(hwnd_);
    }

    auto audit = envGuard_.AuditRuntime(hwnd_, strictLock_);
#ifdef EXAM_DEV_BUILD
    bool enforceAppShield = strictLock_;
#else
    bool enforceAppShield = true;
#endif
    PopulateShieldOffenders(audit, enforceAppShield, snapshot_);

#ifndef EXAM_DEV_BUILD
    CheckRdp();
    if (snapshot_.rdpActive) {
        snapshot_.shieldRequired = true;
        snapshot_.shieldReason = L"安全校验未通过（代码：E-610）：当前处于远程桌面/远程控制会话，请断开后重试。";
        return false;
    }
    if (strictLock_ && !netLock_.IsActive()) {
        std::wstring wfpMsg;
        bool wfpOk = netLock_.Enable(GetExecutablePathOfCurrentProcess(), wfpMsg);
        snapshot_.wfpActive = wfpOk;
        snapshot_.wfpStatus = wfpMsg;
        LogEvent(FormatW(L"EV-401 %s", wfpMsg.c_str()));
        if (!wfpOk) {
            snapshot_.shieldRequired = true;
            snapshot_.shieldReason = FormatW(L"安全校验未通过（代码：E-401）：考试网络隔离未能启用（%s）。请联系考场技术人员。", wfpMsg.c_str());
            return false;
        }
    }
    {
        auto re = antire::RunFullAntiReAudit();
        if (re.HasStrong()) {
            snapshot_.shieldRequired = true;
            snapshot_.shieldReason = FormatW(L"安全校验未通过（代码：E-701）：%s", re.detail.c_str());
            return false;
        }
    }
#endif
    if (InputDesktopState() == 2) {
        snapshot_.shieldRequired = true;
        snapshot_.shieldReason = L"安全校验未通过（代码：E-452）：检测到已切换至其他桌面，请返回考试桌面。";
        return false;
    }

    if (!audit.onCurrentVirtualDesktop) {
        snapshot_.shieldRequired = true;
        snapshot_.shieldReason = L"安全校验未通过（代码：E-502），请切回主工作桌面后重试。";
        return false;
    }
    if (!audit.overlays.empty()) {
        const auto& ov = audit.overlays.front();
        if (enforceAppShield || ov.hasForeignWda) {
            snapshot_.shieldRequired = true;
            snapshot_.shieldReason = FormatW(L"安全校验未通过（代码：E-503）：%s 的窗口遮挡了作答区 %s",
                                             ov.exeName.c_str(), ov.reason.c_str());
            return false;
        }
    }
    for (const auto& t : audit.activeThreats) {
        if (enforceAppShield || t.category == ThreatCategory::ScreenCapture) {
            snapshot_.shieldRequired = true;
            snapshot_.shieldReason = FormatW(L"安全校验未通过（代码：E-310）：%s [%s] 仍在运行",
                                             t.exeName.c_str(), t.detail.c_str());
            return false;
        }
    }
    if (enforceAppShield && !audit.activeAiPorts.empty()) {
        const auto& p = audit.activeAiPorts.front();
        snapshot_.shieldRequired = true;
        snapshot_.shieldReason = FormatW(L"安全校验未通过（代码：E-320）：%s", p.exeName.c_str());
        return false;
    }
    if (strictLock_ && audit.foregroundHijacked) {
        snapshot_.shieldRequired = true;
        snapshot_.shieldReason = FormatW(L"安全校验未通过（代码：E-504）：%s", audit.foregroundOffender.c_str());
        return false;
    }
    if (behavior_.Started()) {
        auto flagged = behavior_.RefreshFlagged(envGuard_.SnapshotForBehavior());
        snapshot_.behaviorFlagged = static_cast<int>(flagged.size());
        if (enforceAppShield && !flagged.empty()) {
            snapshot_.shieldRequired = true;
            snapshot_.shieldReason = FormatW(L"安全校验未通过（代码：E-330）：检测到异常的后台程序 %s，请关闭后点击重新检测。",
                                             flagged.front().exeName.c_str());
            AppendBehaviorOffenders(flagged);
            return false;
        }
    }

    snapshot_.shieldRequired = false;
    snapshot_.shieldReason.clear();
    snapshot_.shieldOffenders.clear();
    snapshot_.shieldOffenderSummary.clear();
    UpdateAwayState(false, L"");
    LogEvent(L"EV-500");
    UpdateVerdict();
    return true;
}

bool AntiCheatEngine::CloseShieldOffendersAndRevalidate() {
    auto audit = envGuard_.AuditRuntime(hwnd_, strictLock_);
#ifdef EXAM_DEV_BUILD
    bool enforceAppShield = strictLock_;
#else
    bool enforceAppShield = true;
#endif
    PopulateShieldOffenders(audit, enforceAppShield, snapshot_);
    if (enforceAppShield && behavior_.Started()) {
        AppendBehaviorOffenders(behavior_.RefreshFlagged(envGuard_.SnapshotForBehavior()));
    }
    if (!snapshot_.shieldOffenders.empty()) {
        LogEvent(FormatW(L"EV-505 %s", snapshot_.shieldOffenderSummary.c_str()));
        CloseResult cr = envGuard_.CloseConflicts(snapshot_.shieldOffenders);
        FileLog(FormatW(L"EV-506 C=%d A=%d O=%d M=%zu", cr.closed, cr.askedOnly, cr.otherSession, cr.manualNames.size()));
    }
    return RevalidateEnvironment();
}

LRESULT CALLBACK AntiCheatEngine::MouseLLProc(int code, WPARAM wp, LPARAM lp) {
    if (code == HC_ACTION && lp) {
        const auto* m = reinterpret_cast<const MSLLHOOKSTRUCT*>(lp);
        if (m->flags & (LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED)) {
            g_rt.injMouse++;
            g_rt.lastInjMouse = GetTickCount();
        } else {
            g_rt.realMouse++;
        }
    }
    const auto& api = stealth::GetApi();
    return api.CallNextHookEx ? api.CallNextHookEx(nullptr, code, wp, lp) : 0;
}

LRESULT CALLBACK AntiCheatEngine::KeyboardLLProc(int code, WPARAM wp, LPARAM lp) {
    if (code == HC_ACTION && lp) {
        const auto* k = reinterpret_cast<const KBDLLHOOKSTRUCT*>(lp);
        bool isDown = (wp == WM_KEYDOWN || wp == WM_SYSKEYDOWN);
        if (isDown) {
            if (k->flags & (LLKHF_INJECTED | LLKHF_LOWER_IL_INJECTED)) {
                g_rt.injKbd++;
                g_rt.lastInjKbd = GetTickCount();
            } else {
                g_rt.realKbd++;
            }
        }

        if (g_instance && g_instance->strictLock_) {
            bool altDown = (k->flags & LLKHF_ALTDOWN) != 0;
            bool ctrlDown = (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0;
            bool shiftDown = (GetAsyncKeyState(VK_SHIFT) & 0x8000) != 0;
            int kCode = 0;

            if (k->vkCode == VK_LWIN || k->vkCode == VK_RWIN) kCode = 1;
            else if (k->vkCode == VK_SNAPSHOT) kCode = 2;
            else if (altDown && k->vkCode == VK_TAB) kCode = 3;
            else if (altDown && k->vkCode == VK_ESCAPE) kCode = 4;
            else if (ctrlDown && shiftDown && k->vkCode == VK_ESCAPE) kCode = 6;
            else if (ctrlDown && k->vkCode == VK_ESCAPE) kCode = 5;
            else if (altDown && k->vkCode == VK_F4) kCode = 7;

            if (kCode != 0) {
                if (isDown) {
                    g_instance->snapshot_.blockedKeyCount++;
                    g_instance->LogEvent(FormatW(L"EV-41%d", kCode));
                }
                return 1;
            }
        }
    }
    const auto& api = stealth::GetApi();
    return api.CallNextHookEx ? api.CallNextHookEx(nullptr, code, wp, lp) : 0;
}

void AntiCheatEngine::OnRawInput(HRAWINPUT raw) {
    const auto& api = stealth::GetApi();
    if (!api.GetRawInputData || !api.GetRawInputDeviceInfoW) return;

    RAWINPUTHEADER hdr{};
    UINT sz = sizeof(hdr);
    if (api.GetRawInputData(raw, RID_HEADER, &hdr, &sz, sizeof(RAWINPUTHEADER)) == static_cast<UINT>(-1)) {
        return;
    }

    if (hdr.dwType == RIM_TYPEHID && hdr.hDevice) {
        RID_DEVICE_INFO info{};
        info.cbSize = sizeof(info);
        UINT isz = sizeof(info);
        if (api.GetRawInputDeviceInfoW(hdr.hDevice, RIDI_DEVICEINFO, &info, &isz) != static_cast<UINT>(-1) &&
            info.dwType == RIM_TYPEHID &&
            info.hid.usUsagePage == 0x0D && info.hid.usUsage == 0x05 &&
            GetDevClassCached(hdr.hDevice) == InternalRuntime::DC_PHYSICAL) {
            g_rt.lastPhysicalTouchpadTick = GetTickCount();
            if (!g_rt.loggedTouchpadNote) {
                g_rt.loggedTouchpadNote = true;
                FileLog(FormatW(L"EV-600 %s", GetRawDeviceName(hdr.hDevice).c_str()));
            }
        }
        return;
    }

    if (hdr.dwType != RIM_TYPEMOUSE && hdr.dwType != RIM_TYPEKEYBOARD) return;

    bool isMouse = (hdr.dwType == RIM_TYPEMOUSE);
    if (!hdr.hDevice) {
        if (isMouse && g_rt.lastPhysicalTouchpadTick != 0 &&
            (GetTickCount() - g_rt.lastPhysicalTouchpadTick) < 350 && g_rt.injMouse == 0) {
            return;
        }
        if (isMouse) g_rt.rawNullMouse++;
        else g_rt.rawNullKbd++;
        g_rt.lastRawNull = GetTickCount();
    } else {
        if (isMouse) g_rt.rawDevMouse++;
        else g_rt.rawDevKbd++;
        int cls = GetDevClassCached(hdr.hDevice);
        if (cls == InternalRuntime::DC_VIRTUAL || cls == InternalRuntime::DC_RDP) {
            if (isMouse) g_rt.virtMouse++;
            else g_rt.virtKbd++;
            g_rt.lastVirt = GetTickCount();
            g_rt.lastVirtDev = hdr.hDevice;
        }
    }
}

void AntiCheatEngine::OnDisplayChange(UINT width, UINT height) {
    FileLog(FormatW(L"EV-210 %ux%u", width, height));
    CheckScreensDuringExam();
    UpdateVerdict();
}

void AntiCheatEngine::UpdateAwayState(bool awayNow, const std::wstring& offender) {
    if (g_rt.screenLocked || exiting_ || examFinished_) return;
    if (awayNow) {
        if (!g_rt.awayActive) {
            g_rt.awayActive = true;
            g_rt.awayStartMs = GetTickCount64();
            g_rt.awayOffender = offender.empty() ? L"?" : offender;
            snapshot_.isCurrentlyAway = true;
            snapshot_.focusLossCount++;
            LogEvent(FormatW(L"EV-420-ON #%d %s", snapshot_.focusLossCount, g_rt.awayOffender.c_str()));
        }
        if (strictLock_) {
            snapshot_.shieldRequired = true;
            snapshot_.shieldReason = FormatW(L"安全校验未通过（代码：E-420）：检测到切出作答窗口（%s）。",
                                             g_rt.awayOffender.c_str());
        }
    } else if (g_rt.awayActive) {
        ULONGLONG durMs = GetTickCount64() - g_rt.awayStartMs;
        g_rt.awayAccumMs += durMs;
        g_rt.awayActive = false;
        snapshot_.isCurrentlyAway = false;
        snapshot_.totalAwaySeconds = static_cast<int>(g_rt.awayAccumMs / 1000ULL);
        LogEvent(FormatW(L"EV-420-OFF %.1fs (%s)",
                         static_cast<double>(durMs) / 1000.0,
                         g_rt.awayOffender.c_str()));
        g_rt.awayOffender.clear();
    }
}

void AntiCheatEngine::OnFocusLost() {
    if (g_rt.screenLocked || exiting_ || examFinished_) return;
    const auto& api = stealth::GetApi();
    std::wstring offender = L"?";
    HWND fg = api.GetForegroundWindow ? api.GetForegroundWindow() : nullptr;

    if (!fg) {
        // 没有前台窗口：通常是 UAC / 锁屏 / Ctrl+Alt+Del 等系统安全桌面；
        // 但如果是切到了另一个普通桌面（安全桌面模式下被切回 Default），必须计入
        int ds = InputDesktopState();
        if (ds == 1) {
            LogEvent(L"EV-421 SECURE-DESKTOP");
            return;
        }
        if (ds == 2) offender = L"切换至其他桌面";
    } else if (fg != hwnd_ && !IsChild(hwnd_, fg) && api.GetWindowThreadProcessId) {
        DWORD pid = 0;
        api.GetWindowThreadProcessId(fg, &pid);
        if (pid == GetCurrentProcessId()) {
            return; // 本进程自己的对话框（多屏暂停框等）
        }
        std::wstring full = GetProcessFullPath(pid);
        std::wstring exe = BaseNameLower(full);
        if (IsSystemPromptProcess(exe, full)) {
            LogEvent(FormatW(L"EV-421 %s", exe.c_str()));
            return;
        }
        wchar_t title[128] = {};
        if (api.GetWindowTextW) api.GetWindowTextW(fg, title, 128);
        if (!exe.empty()) offender = exe;
        if (title[0]) offender += FormatW(L" [%s]", title);
    } else if (hwnd_ && IsIconic(hwnd_)) {
        offender = L"窗口最小化";
    }
    UpdateAwayState(true, offender);
    UpdateVerdict();
}

void AntiCheatEngine::OnFocusRegained() {
    if (g_rt.awayActive) {
        UpdateAwayState(false, L"");
        UpdateVerdict();
    }
}

void AntiCheatEngine::OnExternalPasteBlocked() {
    snapshot_.blockedPasteCount++;
    LogEvent(FormatW(L"EV-430 #%d", snapshot_.blockedPasteCount));
}

bool AntiCheatEngine::OnClipboardUpdate() {
    if (exiting_) return false;
    const auto& api = stealth::GetApi();
    DWORD seq = api.GetClipboardSequenceNumber ? api.GetClipboardSequenceNumber() : 0;
    if (seq != 0 && seq == g_rt.lastWipedClipSeq) return false;

    bool hasImg = (IsClipboardFormatAvailable(CF_BITMAP) != FALSE) ||
                  (IsClipboardFormatAvailable(CF_DIB) != FALSE) ||
                  (IsClipboardFormatAvailable(CF_DIBV5) != FALSE);
    if (!hasImg) return false;

    snapshot_.screenshotAlerts++;
    LogEvent(FormatW(L"EV-435 #%d", snapshot_.screenshotAlerts));

    if (hwnd_ && OpenClipboard(hwnd_)) {
        EmptyClipboard();
        CloseClipboard();
        if (api.GetClipboardSequenceNumber) {
            g_rt.lastWipedClipSeq = api.GetClipboardSequenceNumber();
        }
        g_rt.pendingClipImageWipe = false;
    } else {
        g_rt.pendingClipImageWipe = true;
    }

    if (strictLock_) {
        snapshot_.shieldRequired = true;
        snapshot_.shieldReason = L"安全校验未通过（代码：E-435）：检测到剪贴板出现截图图像并已清除。";
    }
    UpdateVerdict();
    return true;
}

void AntiCheatEngine::CheckRdp() {
    int r = (GetSystemMetrics(SM_REMOTESESSION) || GetSystemMetrics(0x2001 /*SM_REMOTECONTROL*/)) ? 1 : 0;
    snapshot_.rdpActive = (r != 0);
    if (r != g_rt.rdpState) {
        LogEvent(r ? L"EV-610 1" : L"EV-610 0");
        g_rt.rdpState = r;
    }
#ifndef EXAM_DEV_BUILD
    if (r) {
        snapshot_.shieldRequired = true;
        snapshot_.shieldReason = L"安全校验未通过（代码：E-610）：检测到远程桌面/远程控制会话，作答已暂停。";
    }
#endif
}

void AntiCheatEngine::CheckDisplays(bool initial) {
    const auto& api = stealth::GetApi();
    if (!api.EnumDisplayDevicesW) return;

    DISPLAY_DEVICEW dd{};
    int attached = 0, virt = 0;
    std::wstring sig;

    for (DWORD i = 0; i < 32; ++i) {
        std::memset(&dd, 0, sizeof(dd));
        dd.cb = sizeof(dd);
        if (!api.EnumDisplayDevicesW(nullptr, i, &dd, 0)) break;
        if (!(dd.StateFlags & (DISPLAY_DEVICE_ATTACHED_TO_DESKTOP | DISPLAY_DEVICE_MIRRORING_DRIVER))) continue;
        if (dd.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) {
            attached++;
            int c = ClassifyDisplay(dd);
            if (c == InternalRuntime::DC_VIRTUAL || c == InternalRuntime::DC_RDP) virt++;
        }
        sig += dd.DeviceName;
        sig += L"|";
        sig += dd.DeviceString;
        sig += (dd.StateFlags & DISPLAY_DEVICE_MIRRORING_DRIVER) ? L"|M;" : L";";
    }

    g_rt.virtDisplays = virt;
    snapshot_.activeDisplays = attached;
    snapshot_.virtDisplays = virt;

    if (sig == g_rt.lastDispSig) return;
    if (!initial) LogEvent(L"EV-220");
    g_rt.lastDispSig = sig;

    for (DWORD i = 0; i < 32; ++i) {
        std::memset(&dd, 0, sizeof(dd));
        dd.cb = sizeof(dd);
        if (!api.EnumDisplayDevicesW(nullptr, i, &dd, 0)) break;
        if (!(dd.StateFlags & (DISPLAY_DEVICE_ATTACHED_TO_DESKTOP | DISPLAY_DEVICE_MIRRORING_DRIVER))) continue;
        int c = ClassifyDisplay(dd);
        FileLog(FormatW(L"EV-221 C=%d %s %s %s", c, dd.DeviceName, dd.DeviceString, dd.DeviceID));
    }
}

void AntiCheatEngine::CheckInputDevices(bool initial) {
    const auto& api = stealth::GetApi();
    if (!api.GetRawInputDeviceList) return;

    UINT n = 0;
    if (api.GetRawInputDeviceList(nullptr, &n, sizeof(RAWINPUTDEVICELIST)) == static_cast<UINT>(-1) || n == 0) return;
    std::vector<RAWINPUTDEVICELIST> cur(n);
    if (api.GetRawInputDeviceList(cur.data(), &n, sizeof(RAWINPUTDEVICELIST)) == static_cast<UINT>(-1)) return;
    cur.resize(n);

    int virt = 0;
    for (const auto& d : cur) {
        if (d.dwType != RIM_TYPEMOUSE && d.dwType != RIM_TYPEKEYBOARD) continue;
        if (GetDevClassCached(d.hDevice) == InternalRuntime::DC_VIRTUAL) virt++;
    }
    g_rt.virtDevices = virt;
    snapshot_.inputDevices = static_cast<int>(n);
    snapshot_.virtDevices = virt;

    if (initial) {
        LogEvent(FormatW(L"EV-620 N=%u V=%d", n, virt));
        for (const auto& d : cur) {
            std::wstring name = GetRawDeviceName(d.hDevice);
            std::wstring chain;
            int c = ClassifyInputPath(name, &chain);
            FileLog(FormatW(L"EV-621 T=%lu C=%d %s", d.dwType, c, name.c_str()));
            FileLog(FormatW(L"EV-622 %s", chain.c_str()));
            if ((d.dwType == RIM_TYPEMOUSE || d.dwType == RIM_TYPEKEYBOARD) && c == InternalRuntime::DC_VIRTUAL) {
                std::wstring desc = GetDevNodeSummary(name);
                LogEvent(FormatW(L"EV-623 T=%lu %s (%s)", d.dwType, name.c_str(), desc.c_str()));
            }
        }
    } else {
        for (const auto& d : cur) {
            bool found = false;
            for (const auto& p : g_rt.prevDevices) {
                if (p.hDevice == d.hDevice) { found = true; break; }
            }
            if (!found) {
                std::wstring name = GetRawDeviceName(d.hDevice);
                std::wstring chain;
                int c = ClassifyInputPath(name, &chain);
                if (c != InternalRuntime::DC_RDP) g_rt.newDevices++;
                LogEvent(FormatW(L"EV-624 T=%lu C=%d %s", d.dwType, c, name.c_str()));
                FileLog(FormatW(L"EV-622 %s", chain.c_str()));
            }
        }
        for (const auto& p : g_rt.prevDevices) {
            bool found = false;
            for (const auto& d : cur) {
                if (p.hDevice == d.hDevice) { found = true; break; }
            }
            if (!found) {
                LogEvent(FormatW(L"EV-625 T=%lu", p.dwType));
            }
        }
    }
    g_rt.prevDevices = std::move(cur);
}

bool AntiCheatEngine::CheckScreensDuringExam() {
    if (g_rt.screenLocked || exiting_) return !exiting_;
    ScreenInfo si;
    DetectScreens(si);
    snapshot_.screenCount = si.total;
    snapshot_.screenClone = si.clone;

    std::wstring sig = FormatW(L"%d|%d|%d|%d|%d", si.qdcTargets, si.qdcSources,
                               si.smMonitors, si.enumMonitors, si.qdcOk ? 1 : 0);
    if (sig != g_rt.lastScreenSig) {
        g_rt.lastScreenSig = sig;
        FileLog(FormatW(L"EV-201 T=%d S=%d M=%d E=%d OK=%d R=%d C=%d",
                        si.qdcTargets, si.qdcSources, si.smMonitors, si.enumMonitors,
                        si.qdcOk ? 1 : 0, si.total, si.clone ? 1 : 0));
    }

    if (si.total <= 1) {
#ifdef EXAM_DEV_BUILD
        if (g_rt.devScreenAlerted) {
            g_rt.devScreenAlerted = false;
            LogEvent(L"EV-206 [DEV] 屏幕输出已恢复单屏");
        }
#endif
        return true;
    }

#ifdef EXAM_DEV_BUILD
    if (!g_rt.devScreenAlerted) {
        g_rt.devScreenAlerted = true;
        g_rt.screenViolations++;
        snapshot_.screenViolations = g_rt.screenViolations;
        LogEvent(FormatW(L"EV-205 [DEV未阻断] 检测到多屏 N=%d C=%d #%d", si.total, si.clone ? 1 : 0, g_rt.screenViolations));
    }
    return true;
#else
    g_rt.screenLocked = true;
    g_rt.screenViolations++;
    snapshot_.screenLocked = true;
    snapshot_.screenViolations = g_rt.screenViolations;

    DWORD t0 = GetTickCount();
    g_rt.pauseStartMs = GetTickCount64();
    if (hwnd_) ShowWindow(hwnd_, SW_HIDE);
    LogEvent(FormatW(L"EV-205 N=%d C=%d #%d", si.total, si.clone ? 1 : 0, g_rt.screenViolations));

    for (;;) {
        ui::ModernDialogSpec dlg;
        dlg.tone = ui::DialogTone::Danger;
        dlg.windowTitle = L"竞赛已暂停";
        dlg.badge = L"安全暂停保护";
        dlg.code = BuildScreenCode(si);
        dlg.title = L"竞赛已暂停：显示环境发生变化";
        dlg.message = BuildScreenMsg(si, true);
        dlg.footnote = L"若放弃检测并退出，当前未提交的异常状态将被记录。";
        dlg.primaryText = L"重新检测并继续";
        dlg.secondaryText = L"退出考试";

        if (ui::ShowModernDialog(dlg) != ui::DialogResult::Primary) {
            LogEvent(L"EV-208");
            g_rt.pausedAccumMs += GetTickCount64() - g_rt.pauseStartMs;
            g_rt.pauseStartMs = 0;
            exiting_ = true;
            if (hwnd_) DestroyWindow(hwnd_);
            return false;
        }
        DetectScreens(si);
        snapshot_.screenCount = si.total;
        snapshot_.screenClone = si.clone;
        if (si.total <= 1) break;
    }

    LogEvent(FormatW(L"EV-206 %lu", (GetTickCount() - t0) / 1000));
    g_rt.pausedAccumMs += GetTickCount64() - g_rt.pauseStartMs;
    g_rt.pauseStartMs = 0;
    g_rt.screenLocked = false;
    snapshot_.screenLocked = false;
    if (hwnd_) {
        ShowWindow(hwnd_, SW_SHOW);
        SetForegroundWindow(hwnd_);
    }
    return true;
#endif
}

void AntiCheatEngine::RunIntegrityCheck(bool fullAntiRe) {
    if (fullAntiRe) {
        auto re = antire::RunFullAntiReAudit();
        int reMask = (re.debuggerDetected ? 1 : 0) |
                     (re.codeIntegrityBroken ? 2 : 0) |
                     (re.injectedModuleDetected ? 4 : 0) |
                     (re.tracingPipeOrSteppingDetected ? 8 : 0);
        if (reMask != 0) {
            int newBits = reMask & ~g_rt.antiReReportedMask;
            if (newBits != 0) {
                g_rt.antiReReportedMask |= reMask;
                snapshot_.tamperAlerts++;
                LogEvent(FormatW(L"EV-701 %s", re.detail.c_str()));
            }
            snapshot_.shieldRequired = true;
            snapshot_.shieldReason = FormatW(L"安全校验未通过（代码：E-701）：%s", re.detail.c_str());
        }
        // 弱信号：只记录（同一内容只记一次），不遮罩、不计入篡改次数
        if (re.weakSignal && re.weakDetail != g_rt.lastWeakReDetail) {
            g_rt.lastWeakReDetail = re.weakDetail;
            FileLog(FormatW(L"EV-704 %s", re.weakDetail.c_str()));
        }
    }

    const auto& api = stealth::GetApi();
    if (expectedProtect_ && hwnd_ && api.GetWindowDisplayAffinity && api.SetWindowDisplayAffinity) {
        DWORD cur = WDA_NONE;
        if (api.GetWindowDisplayAffinity(hwnd_, &cur) && cur == WDA_NONE) {
            snapshot_.tamperAlerts++;
            LogEvent(L"EV-702");
            api.SetWindowDisplayAffinity(hwnd_, GetCaptureProtectFlag());
            snapshot_.shieldRequired = true;
            snapshot_.shieldReason = L"安全校验未通过（代码：E-702）。";
        }
    }

    if (!g_rt.hookTamperReported && api.user32Mod) {
        if (HasInlineHookPrologue(api.user32Mod, HASH_A("SetWindowDisplayAffinity")) ||
            HasInlineHookPrologue(api.user32Mod, HASH_A("QueryDisplayConfig")) ||
            HasInlineHookPrologue(api.user32Mod, HASH_A("SetWindowsHookExW"))) {
            g_rt.hookTamperReported = true;
            snapshot_.tamperAlerts++;
            LogEvent(L"EV-703");
        }
    }
}

void AntiCheatEngine::RunRuntimeEnvAudit() {
    if (!hwnd_ || g_rt.screenLocked || exiting_) return;
    auto audit = envGuard_.AuditRuntime(hwnd_, strictLock_);
#ifdef EXAM_DEV_BUILD
    bool enforceAppShield = strictLock_;
#else
    bool enforceAppShield = true;
#endif

    if (!audit.onCurrentVirtualDesktop) {
        if (g_rt.lastVirtualDesktopState) {
            g_rt.lastVirtualDesktopState = false;
            snapshot_.virtualDesktopViolations++;
            LogEvent(FormatW(L"EV-502 #%d", snapshot_.virtualDesktopViolations));
        }
        snapshot_.shieldRequired = true;
        snapshot_.shieldReason = L"安全校验未通过（代码：E-502），请返回主工作区后点击重试。";
    } else {
        g_rt.lastVirtualDesktopState = true;
    }

    for (const auto& t : audit.newThreats) {
        if (t.category != ThreatCategory::None) {
            snapshot_.newThreatProcesses++;
            LogEvent(FormatW(L"EV-310 %s %s (%lu)",
                             t.detail.c_str(), t.exeName.c_str(), t.pid));
            FileLog(FormatW(L"EV-311 %s", t.fullPath.c_str()));
            if (enforceAppShield || t.category == ThreatCategory::ScreenCapture) {
                snapshot_.shieldRequired = true;
                snapshot_.shieldReason = FormatW(L"安全校验未通过（代码：E-310）：%s [%s]",
                                                 t.exeName.c_str(), t.detail.c_str());
            }
        } else {
            // 自动重启的后台程序（VPN 客户端、厂商助手等）每次都是新 PID：同一路径只记一次
            std::wstring pk = t.fullPath.empty() ? t.exeName : t.fullPath;
            for (auto& ch : pk) ch = static_cast<wchar_t>(std::towlower(ch));
            if (g_rt.logged312Paths.insert(pk).second) {
                LogEvent(FormatW(L"EV-312 %s (%lu)", t.exeName.c_str(), t.pid));
                FileLog(FormatW(L"EV-311 %s", t.fullPath.c_str()));
            }
        }
    }

    for (const auto& p : audit.activeAiPorts) {
        std::wstring key = FormatW(L"%lu|%s", p.pid, p.detail.c_str());
        if (g_rt.loggedAiPortKeys.insert(key).second) {
            snapshot_.aiPortAlerts++;
            LogEvent(FormatW(L"EV-320 %s %s", p.detail.c_str(), p.exeName.c_str()));
            if (enforceAppShield) {
                snapshot_.shieldRequired = true;
                snapshot_.shieldReason = FormatW(L"安全校验未通过（代码：E-320）：%s", p.exeName.c_str());
            }
        }
    }

    for (const auto& ov : audit.overlays) {
        std::wstring key = FormatW(L"%p|%s|%s", ov.hwnd, ov.exeName.c_str(), ov.reason.c_str());
        if (g_rt.loggedOverlayKeys.insert(key).second) {
            snapshot_.overlayAlerts++;
            LogEvent(FormatW(L"EV-503 %s {%s} %s", ov.exeName.c_str(), ov.className.c_str(), ov.reason.c_str()));
        }
        if (enforceAppShield || ov.hasForeignWda) {
            snapshot_.shieldRequired = true;
            snapshot_.shieldReason = FormatW(L"安全校验未通过（代码：E-503）：%s 的窗口遮挡了作答区 %s",
                                             ov.exeName.c_str(), ov.reason.c_str());
        }
    }

    PopulateShieldOffenders(audit, enforceAppShield, snapshot_);
    if (enforceAppShield && !snapshot_.shieldRequired) {
        for (const auto& t : audit.activeThreats) {
            snapshot_.shieldRequired = true;
            snapshot_.shieldReason = FormatW(L"安全校验未通过（代码：E-310）：%s [%s] 仍在运行",
                                             t.exeName.c_str(), t.detail.c_str());
            break;
        }
    }

    bool minimized = (hwnd_ && IsIconic(hwnd_) != FALSE);
    int deskState = InputDesktopState();
    if (minimized) {
        UpdateAwayState(true, L"窗口最小化");
    } else if (deskState == 2) {
        UpdateAwayState(true, L"切换至其他桌面");
        snapshot_.shieldRequired = true;
        snapshot_.shieldReason = L"安全校验未通过（代码：E-452）：检测到已切换至其他桌面，请返回考试桌面。";
    } else if (audit.foregroundIsSystemPrompt || deskState == 1) {
        // 系统安全界面（UAC/锁屏等）：不计切屏，等待其关闭
    } else if (audit.foregroundHijacked) {
        UpdateAwayState(true, audit.foregroundOffender);
    } else if (hwnd_) {
        const auto& api = stealth::GetApi();
        HWND fg = api.GetForegroundWindow ? api.GetForegroundWindow() : nullptr;
        if (fg == hwnd_ || (fg && IsChild(hwnd_, fg))) {
            UpdateAwayState(false, L"");
        }
    }
}

void AntiCheatEngine::Tick() {
    if (examFinished_) {
        // 已交卷：只保留状态刷新，不再巡检 / 计切屏 / 弹遮罩
        UpdateVerdict();
        return;
    }
    DWORD now = GetTickCount();
    if (g_rt.pendingClipImageWipe && hwnd_ && OpenClipboard(hwnd_)) {
        EmptyClipboard();
        CloseClipboard();
        const auto& api = stealth::GetApi();
        if (api.GetClipboardSequenceNumber) {
            g_rt.lastWipedClipSeq = api.GetClipboardSequenceNumber();
        }
        g_rt.pendingClipImageWipe = false;
    }
    if (g_rt.awayActive) {
        snapshot_.totalAwaySeconds = static_cast<int>(
            (g_rt.awayAccumMs + (GetTickCount64() - g_rt.awayStartMs)) / 1000ULL);
    }
    auto checkBurst = [&](BurstState& b, long cur, DWORD last, int code) {
        if (cur != b.seen) {
            if (!b.active) {
                b.active = true;
                b.start = b.seen;
                LogEvent(FormatW(L"EV-%d-ON", code));
            }
            b.seen = cur;
        } else if (b.active && (now - last > 3000)) {
            b.active = false;
            LogEvent(FormatW(L"EV-%d-OFF %ld", code, cur - b.start));
        }
    };

    checkBurst(g_rt.bMouse, g_rt.injMouse, g_rt.lastInjMouse, 631);
    checkBurst(g_rt.bKbd, g_rt.injKbd, g_rt.lastInjKbd, 632);
    checkBurst(g_rt.bRaw, g_rt.rawNullMouse + g_rt.rawNullKbd, g_rt.lastRawNull, 633);

    long virtTotal = g_rt.virtMouse + g_rt.virtKbd;
    if (virtTotal != g_rt.bVirt.seen && !g_rt.bVirt.active) {
        int c = GetDevClassCached(g_rt.lastVirtDev);
        LogEvent(FormatW(L"EV-634-ON C=%d %s", c, GetRawDeviceName(g_rt.lastVirtDev).c_str()));
        g_rt.bVirt.active = true;
        g_rt.bVirt.start = g_rt.bVirt.seen;
        g_rt.bVirt.seen = virtTotal;
    } else {
        checkBurst(g_rt.bVirt, virtTotal, g_rt.lastVirt, 634);
    }

    tickCount_++;
    if (watchdog_ && !watchdogLost_ && WaitForSingleObject(watchdog_, 0) == WAIT_OBJECT_0) {
        // 安全桌面看门狗被结束：考生可能试图脱离独立桌面，记为篡改
        watchdogLost_ = true;
        snapshot_.watchdogLost = true;
        snapshot_.tamperAlerts++;
        LogEvent(L"EV-455");
    }
    if (tickCount_ % 3 == 0) {
        // 防截屏属性 / API hook 每 750ms 复查；完整反调试审计约每 10 秒一次（39 = 3 的倍数，CRC、模块枚举成本较高）
        RunIntegrityCheck(tickCount_ % 39 == 0);
    }
    // 快档：进程增量 / 前台 / 悬浮窗 / AI 端口。默认 750ms，自身耗时超预算时自动放慢（最慢 1.5s）
    if (tickCount_ % behavior_.FastStride() == 0) {
        LARGE_INTEGER f{}, a{}, b{};
        QueryPerformanceFrequency(&f);
        QueryPerformanceCounter(&a);
        RunRuntimeEnvAudit();
        QueryPerformanceCounter(&b);
        if (f.QuadPart > 0) {
            behavior_.RecordFast(static_cast<ULONGLONG>(((b.QuadPart - a.QuadPart) * 1000000LL) / f.QuadPart));
        }
    }
    // 中档 / 慢档：全量进程行为复核（含基线进程）
    RunBehaviorTiers();
    if (tickCount_ % 8 == 0) {
#ifdef EXAM_DEV_BUILD
        auto curConflicts = envGuard_.ScanPreExamConflicts();
        snapshot_.preExamConflicts = static_cast<int>(curConflicts.size());
        snapshot_.devConflictSummary.clear();
        for (size_t i = 0; i < curConflicts.size() && i < 4; ++i) {
            if (i > 0) snapshot_.devConflictSummary += L"、";
            snapshot_.devConflictSummary += curConflicts[i].exeName;
        }
        if (curConflicts.size() > 4) {
            snapshot_.devConflictSummary += FormatW(L" 等%zu项", curConflicts.size());
        }
#endif
        CheckRdp();
        CheckDisplays(false);
        CheckInputDevices(false);
        if (!CheckScreensDuringExam()) return;
    }

    UpdateVerdict();
}

void AntiCheatEngine::OnExamFinished() {
    if (examFinished_) return;
    UpdateAwayState(false, L"");   // 结束进行中的离屏段（计入离屏时长）
    examFinished_ = true;
    snapshot_.shieldRequired = false;
    snapshot_.shieldReason.clear();
    snapshot_.shieldOffenders.clear();
    snapshot_.shieldOffenderSummary.clear();
    LogEvent(FormatW(L"EV-910 F=%d AW=%ds", snapshot_.focusLossCount, snapshot_.totalAwaySeconds));
    UpdateVerdict();
}

void AntiCheatEngine::RunBehaviorTiers() {
    if (!hwnd_ || exiting_ || examFinished_ || !behavior_.Started()) return;
    ULONGLONG now = GetTickCount64();

    HandleBehaviorFindings(behavior_.CollectSlowResults());
    if (behavior_.MidDue(now)) {
        auto procs = envGuard_.SnapshotForBehavior();
        HandleBehaviorFindings(behavior_.RunMidTier(procs, hwnd_, netLock_.IsActive(), now));
        behavior_.MaybeKickSlow(now);
        snapshot_.behaviorFlagged = behavior_.FlaggedCount();
    }
    for (const auto& e : behavior_.TakeEvents(now)) {
        if (e.compare(0, 6, L"EV-341") == 0) LogEvent(e);
        else FileLog(e);
    }
    ApplyBehaviorShield();
}

void AntiCheatEngine::HandleBehaviorFindings(const std::vector<BehaviorFinding>& findings) {
    // 浏览器 / Electron 程序一开就是十几个同路径子进程：按“路径 + 信号”合并日志，计分仍按进程独立进行
    for (const auto& f : findings) {
        std::wstring pathKey = f.fullPath.empty() ? f.exeName : f.fullPath;
        for (auto& ch : pathKey) ch = static_cast<wchar_t>(std::towlower(ch));
        std::wstring sigKey = pathKey + L"|" + std::to_wstring(f.signals);
        bool firstForPath = g_rt.loggedBehaviorKeys.insert(pathKey).second;
        if (g_rt.loggedBehaviorKeys.insert(sigKey).second) {
            LogEvent(FormatW(L"EV-330 %s (%lu) +%s =%d", f.exeName.c_str(), f.pid,
                             BehaviorMonitor::SignalNames(f.newSignals).c_str(), f.score));
            if (firstForPath && !f.fullPath.empty()) {
                FileLog(FormatW(L"EV-311 %s", f.fullPath.c_str()));
            }
        }
        if (f.crossed && g_rt.crossedBehaviorPaths.insert(pathKey).second) {
            snapshot_.behaviorAlerts++;
            LogEvent(FormatW(L"EV-331 %s (%lu) %s =%d", f.exeName.c_str(), f.pid,
                             BehaviorMonitor::SignalNames(f.signals).c_str(), f.score));
        }
    }
}

void AntiCheatEngine::AppendBehaviorOffenders(const std::vector<ProcessFinding>& flagged) {
    // 同一程序的所有子进程都要交给“一键关闭”，摘要里只列不重复的程序名
    for (const auto& f : flagged) {
        if (!IsSafeToAutoClose(f.exeName)) continue;
        bool dupPid = false, dupName = false;
        for (const auto& o : snapshot_.shieldOffenders) {
            if (o.pid == f.pid) { dupPid = true; break; }
            if (o.exeName == f.exeName) dupName = true;
        }
        if (dupPid) continue;
        snapshot_.shieldOffenders.push_back(f);
        if (!dupName && snapshot_.shieldOffenderSummary.find(f.exeName) == std::wstring::npos) {
            if (!snapshot_.shieldOffenderSummary.empty()) snapshot_.shieldOffenderSummary += L"、";
            snapshot_.shieldOffenderSummary += f.exeName;
        }
    }
}

void AntiCheatEngine::ApplyBehaviorShield() {
#ifdef EXAM_DEV_BUILD
    bool enforce = strictLock_;
#else
    bool enforce = true;
#endif
    if (!enforce || g_rt.screenLocked) return;
    auto flagged = behavior_.FlaggedAlive();
    if (flagged.empty()) return;
    if (!snapshot_.shieldRequired) {
        // 只给考生程序名和通用代码，不暴露是哪条行为规则触发
        snapshot_.shieldRequired = true;
        snapshot_.shieldReason = FormatW(L"安全校验未通过（代码：E-330）：检测到异常的后台程序 %s，请关闭后点击重新检测。",
                                         flagged.front().exeName.c_str());
    }
    AppendBehaviorOffenders(flagged);
}

void AntiCheatEngine::UpdateVerdict() {
    snapshot_.injMouse = g_rt.injMouse;
    snapshot_.injKbd = g_rt.injKbd;
    snapshot_.rawNullMouse = g_rt.rawNullMouse;
    snapshot_.rawNullKbd = g_rt.rawNullKbd;
    snapshot_.realMouse = g_rt.realMouse;
    snapshot_.realKbd = g_rt.realKbd;
    snapshot_.virtMouse = g_rt.virtMouse;
    snapshot_.virtKbd = g_rt.virtKbd;
    snapshot_.newDevices = g_rt.newDevices;

    long total = g_rt.injMouse + g_rt.injKbd + g_rt.rawNullMouse + g_rt.rawNullKbd +
                 g_rt.virtMouse + g_rt.virtKbd;

    int level = 0;
    std::wstring headline;
    if (g_rt.screenLocked) {
        level = 2; headline = L"状态异常 · E-205";
    } else if (snapshot_.shieldRequired) {
        level = 2; headline = L"状态异常 · E-500";
    } else if (snapshot_.rdpActive || g_rt.bVirt.active || g_rt.bMouse.active ||
               g_rt.bKbd.active || g_rt.bRaw.active || snapshot_.tamperAlerts > 0 ||
               snapshot_.overlayAlerts > 0 || snapshot_.newThreatProcesses > 0 ||
               snapshot_.aiPortAlerts > 0 || snapshot_.virtualDesktopViolations > 0 ||
               snapshot_.screenshotAlerts > 0 || snapshot_.screenCount > 1 ||
               snapshot_.preExamConflicts > 0 || snapshot_.vmBlocked || snapshot_.behaviorAlerts > 0) {
        level = 2; headline = L"状态异常 · S2";
    } else if (total > 0 || snapshot_.focusLossCount > 0 || snapshot_.blockedPasteCount > 0 ||
               snapshot_.totalAwaySeconds > 0 || g_rt.virtDevices > 0 ||
               g_rt.virtDisplays > 0 || snapshot_.vmScoreB > 0) {
        level = 1; headline = L"状态提示 · S1";
    } else {
        level = 0; headline = L"状态正常 · S0";
    }

#ifdef EXAM_DEV_BUILD
    std::wstring detail = snapshot_.devConflictSummary.empty()
        ? FormatW(L"后台冲突:0 · %d屏 · 虚拟:%d+%d · 切屏:%d",
                  snapshot_.screenCount,
                  g_rt.virtDevices, g_rt.virtDisplays,
                  snapshot_.focusLossCount)
        : FormatW(L"后台:%s · %d屏 · 虚拟:%d+%d",
                  snapshot_.devConflictSummary.c_str(),
                  snapshot_.screenCount,
                  g_rt.virtDevices, g_rt.virtDisplays);
#else
    std::wstring detail = FormatW(L"P:%d W:%d D:%d+%d O:%d T:%d B:%d",
                                  snapshot_.isElevated ? 1 : 0,
                                  snapshot_.wfpActive ? 1 : 0,
                                  g_rt.virtDevices, g_rt.virtDisplays,
                                  snapshot_.overlayAlerts, snapshot_.tamperAlerts, snapshot_.behaviorAlerts);
#endif

    snapshot_.verdictLevel = level;
    snapshot_.verdictHeadline = headline;
    snapshot_.verdictDetail = detail;
}

} // namespace guard

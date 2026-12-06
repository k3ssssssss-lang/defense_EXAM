#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00

#include "net_lock.h"
#include "stealth_api.h"

#include <fwpmu.h>
#include <cstdint>
#include <cstdio>
#include <vector>

#ifndef FWPM_SESSION_FLAG_DYNAMIC
#define FWPM_SESSION_FLAG_DYNAMIC 0x00000001u
#endif

namespace guard {

namespace {

struct MaskedGuid {
    uint32_t w0, w1, w2, w3;
    uint32_t mask;
};

template <uint32_t D1, uint16_t D2, uint16_t D3,
          uint8_t B0, uint8_t B1, uint8_t B2, uint8_t B3,
          uint8_t B4, uint8_t B5, uint8_t B6, uint8_t B7, uint32_t Mask>
constexpr MaskedGuid MakeMaskedGuid() {
    constexpr uint32_t p1 = static_cast<uint32_t>(D2) | (static_cast<uint32_t>(D3) << 16);
    constexpr uint32_t p2 = static_cast<uint32_t>(B0) | (static_cast<uint32_t>(B1) << 8) |
                            (static_cast<uint32_t>(B2) << 16) | (static_cast<uint32_t>(B3) << 24);
    constexpr uint32_t p3 = static_cast<uint32_t>(B4) | (static_cast<uint32_t>(B5) << 8) |
                            (static_cast<uint32_t>(B6) << 16) | (static_cast<uint32_t>(B7) << 24);
    constexpr uint32_t m0 = Mask;
    constexpr uint32_t m1 = Mask ^ 0xA55A3C69u;
    constexpr uint32_t m2 = (Mask * 0x9E3779B1u) ^ 0x5A3C69A5u;
    constexpr uint32_t m3 = (Mask ^ 0x13579BDFu) + 0x2468ACE1u;
    return { D1 ^ m0, p1 ^ m1, p2 ^ m2, p3 ^ m3, Mask };
}

__attribute__((noinline)) GUID UnmaskGuid(const MaskedGuid& mg) {
    volatile uint32_t mask = mg.mask;
    uint32_t m0 = mask;
    uint32_t m1 = m0 ^ 0xA55A3C69u;
    uint32_t m2 = (m0 * 0x9E3779B1u) ^ 0x5A3C69A5u;
    uint32_t m3 = (m0 ^ 0x13579BDFu) + 0x2468ACE1u;

    uint32_t d1 = mg.w0 ^ m0;
    uint32_t p1 = mg.w1 ^ m1;
    uint32_t p2 = mg.w2 ^ m2;
    uint32_t p3 = mg.w3 ^ m3;

    GUID g{};
    g.Data1 = d1;
    g.Data2 = static_cast<unsigned short>(p1 & 0xFFFFu);
    g.Data3 = static_cast<unsigned short>((p1 >> 16) & 0xFFFFu);
    g.Data4[0] = static_cast<unsigned char>(p2 & 0xFFu);
    g.Data4[1] = static_cast<unsigned char>((p2 >> 8) & 0xFFu);
    g.Data4[2] = static_cast<unsigned char>((p2 >> 16) & 0xFFu);
    g.Data4[3] = static_cast<unsigned char>((p2 >> 24) & 0xFFu);
    g.Data4[4] = static_cast<unsigned char>(p3 & 0xFFu);
    g.Data4[5] = static_cast<unsigned char>((p3 >> 8) & 0xFFu);
    g.Data4[6] = static_cast<unsigned char>((p3 >> 16) & 0xFFu);
    g.Data4[7] = static_cast<unsigned char>((p3 >> 24) & 0xFFu);
    return g;
}

constexpr MaskedGuid kLayerAleAuthConnectV4 = MakeMaskedGuid<
    0xc38d57d1u, 0x05a7u, 0x4c33u, 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82, 0x5F3A91C7u>();
constexpr MaskedGuid kLayerAleAuthConnectV6 = MakeMaskedGuid<
    0x4a72393bu, 0x319fu, 0x44bcu, 0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4, 0x8C2E7B19u>();
constexpr MaskedGuid kCondAleAppId = MakeMaskedGuid<
    0xd78e1e87u, 0x8644u, 0x4ea5u, 0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71, 0x3B94D265u>();
constexpr MaskedGuid kCondIpProtocol = MakeMaskedGuid<
    0x3971ef2bu, 0x623eu, 0x4f9au, 0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7, 0x7D16A84Bu>();
constexpr MaskedGuid kCondIpRemotePort = MakeMaskedGuid<
    0xc35a604du, 0xd22bu, 0x4e1au, 0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b, 0xC492E531u>();
constexpr MaskedGuid kLayerAleRecvAcceptV4 = MakeMaskedGuid<
    0xe1cd9fe7u, 0xf4b5u, 0x4273u, 0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50, 0x2B7E1516u>();
constexpr MaskedGuid kLayerAleRecvAcceptV6 = MakeMaskedGuid<
    0xa3b42c97u, 0x9f04u, 0x4672u, 0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f, 0x6A09E667u>();
constexpr MaskedGuid kCondFlags = MakeMaskedGuid<
    0x632ce23bu, 0x5167u, 0x435cu, 0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c, 0xBB67AE85u>();
constexpr MaskedGuid kExamSubLayer = MakeMaskedGuid<
    0x7e4c19a2u, 0x5b3du, 0x4f8eu, 0x91, 0x24, 0x6a, 0x0b, 0x83, 0xc1, 0x42, 0x77, 0x91A75C23u>();

using FnEngineOpen = DWORD(WINAPI*)(const wchar_t*, UINT32, SEC_WINNT_AUTH_IDENTITY_W*, const FWPM_SESSION0*, HANDLE*);
using FnEngineClose = DWORD(WINAPI*)(HANDLE);
using FnGetAppId = DWORD(WINAPI*)(const wchar_t*, FWP_BYTE_BLOB**);
using FnSubLayerAdd = DWORD(WINAPI*)(HANDLE, const FWPM_SUBLAYER0*, PSECURITY_DESCRIPTOR);
using FnFilterAdd = DWORD(WINAPI*)(HANDLE, const FWPM_FILTER0*, PSECURITY_DESCRIPTOR, UINT64*);
using FnFreeMem = void(WINAPI*)(void**);

DWORD AddAppPermitFilter(FnFilterAdd fnAdd, HANDLE engine, const GUID& layer, const GUID& subLayer, FWP_BYTE_BLOB* appId, wchar_t* tag) {
    FWPM_FILTER_CONDITION0 cond{};
    cond.fieldKey = UnmaskGuid(kCondAleAppId);
    cond.matchType = FWP_MATCH_EQUAL;
    cond.conditionValue.type = FWP_BYTE_BLOB_TYPE;
    cond.conditionValue.byteBlob = appId;

    FWPM_FILTER0 filter{};
    filter.displayData.name = tag;
    filter.layerKey = layer;
    filter.subLayerKey = subLayer;
    filter.weight.type = FWP_UINT8;
    filter.weight.uint8 = 15;
    filter.numFilterConditions = 1;
    filter.filterCondition = &cond;
    filter.action.type = FWP_ACTION_PERMIT;

    UINT64 id = 0;
    return fnAdd(engine, &filter, nullptr, &id);
}

// DNS 只放行系统 DNS 客户端（Dnscache 所在的 svchost），其他进程不能借 53 端口直连外网
DWORD AddDnsPermitFilter(FnFilterAdd fnAdd, HANDLE engine, const GUID& layer, const GUID& subLayer,
                         FWP_BYTE_BLOB* svchostAppId, UINT16 port, wchar_t* tag) {
    FWPM_FILTER_CONDITION0 conds[2]{};
    conds[0].fieldKey = UnmaskGuid(kCondAleAppId);
    conds[0].matchType = FWP_MATCH_EQUAL;
    conds[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
    conds[0].conditionValue.byteBlob = svchostAppId;

    conds[1].fieldKey = UnmaskGuid(kCondIpRemotePort);
    conds[1].matchType = FWP_MATCH_EQUAL;
    conds[1].conditionValue.type = FWP_UINT16;
    conds[1].conditionValue.uint16 = port;

    FWPM_FILTER0 filter{};
    filter.displayData.name = tag;
    filter.layerKey = layer;
    filter.subLayerKey = subLayer;
    filter.weight.type = FWP_UINT8;
    filter.weight.uint8 = 12;
    filter.numFilterConditions = 2;
    filter.filterCondition = conds;
    filter.action.type = FWP_ACTION_PERMIT;

    UINT64 id = 0;
    return fnAdd(engine, &filter, nullptr, &id);
}

// 入站放行回环流量（本机 IPC 不受影响）
DWORD AddLoopbackPermitFilter(FnFilterAdd fnAdd, HANDLE engine, const GUID& layer, const GUID& subLayer, wchar_t* tag) {
    FWPM_FILTER_CONDITION0 cond{};
    cond.fieldKey = UnmaskGuid(kCondFlags);
    cond.matchType = FWP_MATCH_FLAGS_ALL_SET;
    cond.conditionValue.type = FWP_UINT32;
    cond.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;

    FWPM_FILTER0 filter{};
    filter.displayData.name = tag;
    filter.layerKey = layer;
    filter.subLayerKey = subLayer;
    filter.weight.type = FWP_UINT8;
    filter.weight.uint8 = 14;
    filter.numFilterConditions = 1;
    filter.filterCondition = &cond;
    filter.action.type = FWP_ACTION_PERMIT;

    UINT64 id = 0;
    return fnAdd(engine, &filter, nullptr, &id);
}

// 锁定生效前已经建立的 IPv4 TCP 连接（如远程协助、网页长连接）直接复位
int ResetEstablishedTcpV4(DWORD selfPid) {
    const auto& api = stealth::GetApi();
    if (!api.GetExtendedTcpTable || !api.SetTcpEntry) return 0;
    struct Row { DWORD state, localAddr, localPort, remoteAddr, remotePort, owningPid; };
    struct SetRow { DWORD state, localAddr, localPort, remoteAddr, remotePort; };
    constexpr ULONG kAfInet = 2;
    constexpr int kTcpTableOwnerPidConnections = 4;
    constexpr DWORD kStateEstablished = 5;
    constexpr DWORD kStateDeleteTcb = 12;

    ULONG sz = 0;
    if (api.GetExtendedTcpTable(nullptr, &sz, FALSE, kAfInet, kTcpTableOwnerPidConnections, 0) != ERROR_INSUFFICIENT_BUFFER || sz == 0) {
        return 0;
    }
    std::vector<BYTE> buf(sz + 4096);
    sz = static_cast<ULONG>(buf.size());
    if (api.GetExtendedTcpTable(buf.data(), &sz, FALSE, kAfInet, kTcpTableOwnerPidConnections, 0) != NO_ERROR) return 0;

    DWORD n = *reinterpret_cast<const DWORD*>(buf.data());
    const Row* rows = reinterpret_cast<const Row*>(buf.data() + sizeof(DWORD));
    int reset = 0;
    for (DWORD i = 0; i < n; ++i) {
        const Row& r = rows[i];
        if (r.state != kStateEstablished || r.owningPid == selfPid) continue;
        if ((r.remoteAddr & 0xFFu) == 127u) continue; // 回环
        SetRow sr{ kStateDeleteTcb, r.localAddr, r.localPort, r.remoteAddr, r.remotePort };
        if (api.SetTcpEntry(&sr) == NO_ERROR) reset++;
    }
    return reset;
}

DWORD AddDefaultBlockFilter(FnFilterAdd fnAdd, HANDLE engine, const GUID& layer, const GUID& subLayer, wchar_t* tag) {
    FWPM_FILTER0 filter{};
    filter.displayData.name = tag;
    filter.layerKey = layer;
    filter.subLayerKey = subLayer;
    filter.weight.type = FWP_UINT8;
    filter.weight.uint8 = 1;
    filter.numFilterConditions = 0;
    filter.filterCondition = nullptr;
    filter.action.type = FWP_ACTION_BLOCK;

    UINT64 id = 0;
    return fnAdd(engine, &filter, nullptr, &id);
}

} // namespace

NetworkLock::~NetworkLock() {
    Disable();
}

bool NetworkLock::Enable(const std::wstring& selfExePath, std::wstring& outStatus) {
    if (engine_) {
        outStatus = status_;
        return true;
    }

    const auto& api = stealth::GetApi();
    auto fnOpen = reinterpret_cast<FnEngineOpen>(api.FwpmEngineOpen0);
    auto fnClose = reinterpret_cast<FnEngineClose>(api.FwpmEngineClose0);
    auto fnGetApp = reinterpret_cast<FnGetAppId>(api.FwpmGetAppIdFromFileName0);
    auto fnSubAdd = reinterpret_cast<FnSubLayerAdd>(api.FwpmSubLayerAdd0);
    auto fnFltAdd = reinterpret_cast<FnFilterAdd>(api.FwpmFilterAdd0);
    auto fnFree = reinterpret_cast<FnFreeMem>(api.FwpmFreeMemory0);

    if (!fnOpen || !fnClose || !fnGetApp || !fnSubAdd || !fnFltAdd || !fnFree) {
        status_ = L"N-NA";
        outStatus = status_;
        return false;
    }

    wchar_t sessName[] = L"EX-S";
    FWPM_SESSION0 session{};
    session.displayData.name = sessName;
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;

    HANDLE eng = nullptr;
    DWORD err = fnOpen(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &eng);
    if (err != ERROR_SUCCESS || !eng) {
        wchar_t buf[48];
        std::swprintf(buf, 48, L"N-DENY(%08lX)", err);
        status_ = buf;
        outStatus = status_;
        return false;
    }

    FWP_BYTE_BLOB* appId = nullptr;
    err = fnGetApp(selfExePath.c_str(), &appId);
    if (err != ERROR_SUCCESS || !appId) {
        fnClose(eng);
        status_ = L"N-ERR1";
        outStatus = status_;
        return false;
    }

    const GUID examSubLayer = UnmaskGuid(kExamSubLayer);
    const GUID layerV4 = UnmaskGuid(kLayerAleAuthConnectV4);
    const GUID layerV6 = UnmaskGuid(kLayerAleAuthConnectV6);

    wchar_t subName[] = L"EX-L";
    FWPM_SUBLAYER0 subLayer{};
    subLayer.subLayerKey = examSubLayer;
    subLayer.displayData.name = subName;
    subLayer.weight = 0xFFFF;

    err = fnSubAdd(eng, &subLayer, nullptr);
    if (err != ERROR_SUCCESS) {
        fnFree(reinterpret_cast<void**>(&appId));
        fnClose(eng);
        status_ = L"N-ERR2";
        outStatus = status_;
        return false;
    }

    // DNS 只放行 svchost（Dnscache）
    FWP_BYTE_BLOB* svcAppId = nullptr;
    {
        wchar_t sysDir[MAX_PATH] = {};
        UINT sn = GetSystemDirectoryW(sysDir, MAX_PATH);
        if (sn > 0 && sn < MAX_PATH - 16) {
            std::wstring svc(sysDir, sn);
            svc += L"\\svchost.exe";
            if (fnGetApp(svc.c_str(), &svcAppId) != ERROR_SUCCESS) svcAppId = nullptr;
        }
    }

    wchar_t t1[] = L"R1", t2[] = L"R2", t3[] = L"R3", t4[] = L"R4", t5[] = L"R5", t6[] = L"R6";
    wchar_t t7[] = L"R7", t8[] = L"R8", t9[] = L"R9", t10[] = L"R10", t11[] = L"R11", t12[] = L"R12";
    const USHORT dnsPort = static_cast<USHORT>(
        static_cast<uint16_t>(53u ^ 0x3A19u) ^ ([]() { volatile uint16_t k = 0x3A19u; return k; }()));
    bool ok =
        AddAppPermitFilter(fnFltAdd, eng, layerV4, examSubLayer, appId, t1) == ERROR_SUCCESS &&
        AddAppPermitFilter(fnFltAdd, eng, layerV6, examSubLayer, appId, t2) == ERROR_SUCCESS &&
        AddDefaultBlockFilter(fnFltAdd, eng, layerV4, examSubLayer, t5) == ERROR_SUCCESS &&
        AddDefaultBlockFilter(fnFltAdd, eng, layerV6, examSubLayer, t6) == ERROR_SUCCESS;
    if (ok && svcAppId) {
        AddDnsPermitFilter(fnFltAdd, eng, layerV4, examSubLayer, svcAppId, dnsPort, t3);
        AddDnsPermitFilter(fnFltAdd, eng, layerV6, examSubLayer, svcAppId, dnsPort, t4);
    }

    // 入站：只放行本程序与回环，其余拒绝（阻止远程协助/反向连接类工具接入）
    bool inboundOk = false;
    if (ok) {
        const GUID inV4 = UnmaskGuid(kLayerAleRecvAcceptV4);
        const GUID inV6 = UnmaskGuid(kLayerAleRecvAcceptV6);
        inboundOk =
            AddAppPermitFilter(fnFltAdd, eng, inV4, examSubLayer, appId, t7) == ERROR_SUCCESS &&
            AddAppPermitFilter(fnFltAdd, eng, inV6, examSubLayer, appId, t8) == ERROR_SUCCESS &&
            AddLoopbackPermitFilter(fnFltAdd, eng, inV4, examSubLayer, t9) == ERROR_SUCCESS &&
            AddLoopbackPermitFilter(fnFltAdd, eng, inV6, examSubLayer, t10) == ERROR_SUCCESS &&
            AddDefaultBlockFilter(fnFltAdd, eng, inV4, examSubLayer, t11) == ERROR_SUCCESS &&
            AddDefaultBlockFilter(fnFltAdd, eng, inV6, examSubLayer, t12) == ERROR_SUCCESS;
    }

    const bool dnsOk = (svcAppId != nullptr);
    fnFree(reinterpret_cast<void**>(&appId));
    if (svcAppId) fnFree(reinterpret_cast<void**>(&svcAppId));

    if (!ok) {
        fnClose(eng);
        status_ = L"N-ERR3";
        outStatus = status_;
        return false;
    }

    int resetCount = ResetEstablishedTcpV4(GetCurrentProcessId());

    engine_ = eng;
    wchar_t sb[64];
    std::swprintf(sb, 64, L"N-ON I%d D%d K%d", inboundOk ? 1 : 0, dnsOk ? 1 : 0, resetCount);
    status_ = sb;
    outStatus = status_;
    return true;
}

void NetworkLock::Disable() {
    if (engine_) {
        const auto& api = stealth::GetApi();
        auto fnClose = reinterpret_cast<FnEngineClose>(api.FwpmEngineClose0);
        if (fnClose) fnClose(engine_);
        engine_ = nullptr;
    }
    status_ = L"N-OFF";
}

} // namespace guard

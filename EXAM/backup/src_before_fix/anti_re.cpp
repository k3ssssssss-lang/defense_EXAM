#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00

#include "anti_re.h"
#include "obf.h"
#include "stealth_api.h"

#include <tlhelp32.h>
#include <cstring>

namespace antire {

namespace {

uint32_t g_textCrc32 = 0;
const BYTE* g_textBase = nullptr;
DWORD g_textSize = 0;
bool g_baselineReady = false;

uint32_t ComputeCrc32(const BYTE* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = static_cast<uint32_t>(-static_cast<int32_t>(crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

bool IsDebuggerAttached() {
    const auto& api = stealth::GetApi();
    if (api.IsDebuggerPresent && api.IsDebuggerPresent()) return true;

    BOOL remoteDbg = FALSE;
    if (api.CheckRemoteDebuggerPresent &&
        api.CheckRemoteDebuggerPresent(GetCurrentProcess(), &remoteDbg) && remoteDbg) {
        return true;
    }

    if (api.NtQueryInformationProcess) {
        ULONG_PTR debugPort = 0;
        if (api.NtQueryInformationProcess(GetCurrentProcess(), 7, &debugPort, sizeof(debugPort), nullptr) == 0 && debugPort != 0) {
            return true;
        }
        HANDLE debugObj = nullptr;
        if (api.NtQueryInformationProcess(GetCurrentProcess(), 30, &debugObj, sizeof(debugObj), nullptr) == 0 && debugObj != nullptr) {
            return true;
        }
        ULONG debugFlags = 1;
        if (api.NtQueryInformationProcess(GetCurrentProcess(), 31, &debugFlags, sizeof(debugFlags), nullptr) == 0 && debugFlags == 0) {
            return true;
        }
    }

    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (api.GetThreadContext && api.GetThreadContext(GetCurrentThread(), &ctx)) {
        if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3) return true;
    }
    return false;
}

bool CheckInjectedModules(std::wstring& outName) {
    const auto& api = stealth::GetApi();
    if (!api.CreateToolhelp32Snapshot || !api.Module32FirstW || !api.Module32NextW) return false;

    HANDLE snap = api.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return false;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    bool hit = false;

    if (api.Module32FirstW(snap, &me)) {
        do {
            std::wstring mod(me.szModule);
            std::wstring path(me.szExePath);

            if (MATCH_SUB_IW(mod, L"frida") ||
                MATCH_SUB_IW(mod, L"gum-js") ||
                MATCH_SUB_IW(mod, L"apimonitor") ||
                MATCH_SUB_IW(mod, L"scyllahide") ||
                MATCH_SUB_IW(mod, L"titanengine") ||
                MATCH_SUB_IW(mod, L"vehdebug") ||
                MATCH_SUB_IW(mod, L"minhook") ||
                MATCH_SUB_IW(mod, L"easyhook") ||
                MATCH_SUB_IW(mod, L"detours") ||
                MATCH_SUB_IW(mod, L"cheatengine")) {
                outName = me.szModule;
                hit = true;
                break;
            }

            if (MATCH_SUB_IW(path, L"\\appdata\\local\\temp\\") && MATCH_SUB_IW(mod, L".dll")) {
                outName = me.szExePath;
                hit = true;
                break;
            }
        } while (api.Module32NextW(snap, &me));
    }

    CloseHandle(snap);
    return hit;
}

bool CheckTracingPipes(std::wstring& outPipe) {
    static constexpr obf::PackedW pPipe(L"\\\\.\\pipe\\*", 0x2A11);
    std::wstring pat = obf::UnpackW(pPipe.data, sizeof(pPipe.data) / sizeof(uint16_t), 0x2A11);

    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(pat.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return false;
    bool hit = false;
    do {
        std::wstring p(fd.cFileName);
        if (MATCH_SUB_IW(p, L"frida") ||
            MATCH_SUB_IW(p, L"linjector") ||
            MATCH_SUB_IW(p, L"apimonitor") ||
            MATCH_SUB_IW(p, L"procmon")) {
            outPipe = fd.cFileName;
            hit = true;
            break;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return hit;
}

inline uint64_t ReadTsc() {
    unsigned int lo = 0, hi = 0;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return (static_cast<uint64_t>(hi) << 32) | lo;
}

bool CheckSingleStepTiming() {
    int slowHits = 0;
    for (int round = 0; round < 3; ++round) {
        uint64_t t0 = ReadTsc();
        volatile uint64_t acc = 0x12345678ULL;
        for (int i = 0; i < 8; ++i) {
            acc = (acc * 1664525ULL + 1013904223ULL) ^ static_cast<uint64_t>(i);
        }
        (void)acc;
        uint64_t dt = ReadTsc() - t0;
        if (dt > 250000ULL) slowHits++;
    }
    return slowHits == 3;
}

} // namespace

void CaptureCodeIntegrityBaseline() {
    HMODULE self = GetModuleHandleW(nullptr);
    if (!self) return;
    const auto* base = reinterpret_cast<const BYTE*>(self);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;

    const auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (std::memcmp(sec->Name, ".text", 5) == 0 && sec->Misc.VirtualSize > 0) {
            g_textBase = base + sec->VirtualAddress;
            g_textSize = sec->Misc.VirtualSize;
            g_textCrc32 = ComputeCrc32(g_textBase, g_textSize);
            g_baselineReady = true;
            break;
        }
    }
}

ReAuditResult RunFullAntiReAudit() {
    ReAuditResult res;

    if (IsDebuggerAttached()) {
        res.debuggerDetected = true;
        res.detail += L"R-DBG ";
    }

    if (g_baselineReady && g_textBase && g_textSize > 0) {
        uint32_t nowCrc = ComputeCrc32(g_textBase, g_textSize);
        if (nowCrc != g_textCrc32) {
            res.codeIntegrityBroken = true;
            res.detail += L"R-CRC ";
        }
    }

    std::wstring modName;
    if (CheckInjectedModules(modName)) {
        res.injectedModuleDetected = true;
        res.detail += L"R-MOD(" + modName + L") ";
    }

    std::wstring pipeName;
    if (CheckTracingPipes(pipeName)) {
        res.tracingPipeOrSteppingDetected = true;
        res.detail += L"R-PIP(" + pipeName + L") ";
    } else if (CheckSingleStepTiming()) {
        res.tracingPipeOrSteppingDetected = true;
        res.detail += L"R-STP ";
    }

    return res;
}

} // namespace antire

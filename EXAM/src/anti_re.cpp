#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00

#include "anti_re.h"
#include "obf.h"
#include "stealth_api.h"

#include <tlhelp32.h>
#include <cstring>
#include <string>
#include <cstdio>

extern "C" {
extern char __RUNTIME_PSEUDO_RELOC_LIST__;
extern char __RUNTIME_PSEUDO_RELOC_LIST_END__;
}

namespace antire {

namespace {

uint32_t g_textCrc32 = 0;
const BYTE* g_textBase = nullptr;
DWORD g_textSize = 0;
bool g_baselineReady = false;

int g_diskCompare = -1;
DWORD g_diskDiffBytes = 0;
DWORD g_diskFirstDiff = 0;

uint32_t g_crcTable[256];
bool g_crcTableReady = false;

void InitCrcTable() {
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int k = 0; k < 8; ++k) c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        g_crcTable[i] = c;
    }
    g_crcTableReady = true;
}

uint32_t ComputeCrc32(const BYTE* data, size_t len) {
    if (!g_crcTableReady) InitCrcTable();
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc = g_crcTable[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
    }
    return ~crc;
}

struct PseudoRelocV2 {
    DWORD sym;
    DWORD target;
    DWORD flags;
};

void MaskPseudoRelocs(const BYTE* imageBase, DWORD textRva, DWORD textSize, std::string& disk) {
    const BYTE* beg = reinterpret_cast<const BYTE*>(&__RUNTIME_PSEUDO_RELOC_LIST__);
    const BYTE* end = reinterpret_cast<const BYTE*>(&__RUNTIME_PSEUDO_RELOC_LIST_END__);
    __asm__("" : "+r"(beg), "+r"(end)); // 链接器符号：阻止编译器按 char[1] 推断越界
    if (end <= beg) return;
    // v2 头：{0, 0, 1}
    if (static_cast<size_t>(end - beg) >= 12) {
        const DWORD* hdr = reinterpret_cast<const DWORD*>(beg);
        if (hdr[0] == 0 && hdr[1] == 0 && hdr[2] == 1) beg += 12;
        else return; // v1 格式（老工具链），不处理
    }
    for (const BYTE* p = beg; p + sizeof(PseudoRelocV2) <= end; p += sizeof(PseudoRelocV2)) {
        const auto* r = reinterpret_cast<const PseudoRelocV2*>(p);
        DWORD bits = r->flags & 0xFFu;
        DWORD bytes = bits / 8;
        if (bytes == 0 || bytes > 8) continue;
        if (r->target < textRva || r->target + bytes > textRva + textSize) continue;
        DWORD off = r->target - textRva;
        std::memcpy(disk.data() + off, imageBase + r->target, bytes);
    }
}

// 读取磁盘上的自身映像，取出 .text 原始字节并按 .reloc 修正到当前加载基址，与内存比对
int CompareTextWithDisk(const BYTE* imageBase, const IMAGE_NT_HEADERS64* nt, const IMAGE_SECTION_HEADER* textSec) {
    wchar_t path[MAX_PATH] = {};
    DWORD n = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return -1;

    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return -1;

    const DWORD rawSize = textSec->SizeOfRawData;
    const DWORD cmpSize = (textSec->Misc.VirtualSize < rawSize) ? textSec->Misc.VirtualSize : rawSize;
    if (cmpSize == 0 || cmpSize > 64u * 1024u * 1024u) { CloseHandle(f); return -1; }

    // 内存中的 OptionalHeader.ImageBase 已被加载器改写为实际基址，必须从磁盘头读取原始首选基址
    ULONGLONG diskImageBase = 0;
    {
        BYTE hdr[4096] = {};
        DWORD hgot = 0;
        if (!ReadFile(f, hdr, sizeof(hdr), &hgot, nullptr) || hgot < 512) {
            CloseHandle(f);
            return -1;
        }
        LONG lfanew = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr)->e_lfanew;
        if (lfanew <= 0 || static_cast<DWORD>(lfanew) + sizeof(IMAGE_NT_HEADERS64) > hgot) {
            CloseHandle(f);
            return -1;
        }
        diskImageBase = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr + lfanew)->OptionalHeader.ImageBase;
    }

    std::string disk(cmpSize, '\0');
    LARGE_INTEGER off{};
    off.QuadPart = textSec->PointerToRawData;
    DWORD got = 0;
    bool ok = SetFilePointerEx(f, off, nullptr, FILE_BEGIN) &&
              ReadFile(f, disk.data(), cmpSize, &got, nullptr) && got == cmpSize;
    CloseHandle(f);
    if (!ok) return -1;

    // 应用基址重定位（仅 DIR64，落在 .text 内的项）
    const ULONGLONG delta = reinterpret_cast<ULONGLONG>(imageBase) - diskImageBase;
    const auto& relDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (delta != 0 && relDir.VirtualAddress && relDir.Size) {
        const BYTE* p = imageBase + relDir.VirtualAddress;
        const BYTE* end = p + relDir.Size;
        while (p + sizeof(IMAGE_BASE_RELOCATION) <= end) {
            const auto* blk = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(p);
            if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) break;
            const WORD* e = reinterpret_cast<const WORD*>(p + sizeof(IMAGE_BASE_RELOCATION));
            size_t cnt = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
            for (size_t i = 0; i < cnt; ++i) {
                WORD type = static_cast<WORD>(e[i] >> 12);
                DWORD rva = blk->VirtualAddress + (e[i] & 0x0FFFu);
                if (type != IMAGE_REL_BASED_DIR64) continue;
                if (rva < textSec->VirtualAddress || rva + 8 > textSec->VirtualAddress + cmpSize) continue;
                size_t o = rva - textSec->VirtualAddress;
                ULONGLONG v = 0;
                std::memcpy(&v, disk.data() + o, 8);
                v += delta;
                std::memcpy(disk.data() + o, &v, 8);
            }
            p += blk->SizeOfBlock;
        }
    }

    // MinGW 运行时伪重定位（auto-import）会在 main 之前改写 .text 中的引用位移：按链接器给出的
    // 伪重定位表把这些位置用内存值覆盖，只比较其余字节
    MaskPseudoRelocs(imageBase, textSec->VirtualAddress, cmpSize, disk);

    const BYTE* mem = imageBase + textSec->VirtualAddress;
    DWORD diff = 0;
    for (DWORD i = 0; i < cmpSize; ++i) {
        if (static_cast<BYTE>(disk[i]) != mem[i]) {
            if (diff == 0) g_diskFirstDiff = i;
            diff++;
        }
    }
    g_diskDiffBytes = diff;
    return diff == 0 ? 0 : 1;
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

// 强特征：明确的逆向/注入框架；弱特征：常见 hook 库（输入法、录屏防护、杀软也会用）与临时目录 DLL
bool CheckInjectedModules(std::wstring& outStrong, std::wstring& outWeak) {
    const auto& api = stealth::GetApi();
    if (!api.CreateToolhelp32Snapshot || !api.Module32FirstW || !api.Module32NextW) return false;

    HANDLE snap = api.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return false;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    bool strong = false;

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
                MATCH_SUB_IW(mod, L"cheatengine") ||
                MATCH_SUB_IW(mod, L"speedhack")) {
                outStrong = me.szModule;
                strong = true;
                break;
            }

            if (outWeak.empty()) {
                if (MATCH_SUB_IW(mod, L"minhook") ||
                    MATCH_SUB_IW(mod, L"easyhook") ||
                    MATCH_SUB_IW(mod, L"detours")) {
                    outWeak = me.szModule;
                } else if (MATCH_SUB_IW(path, L"\\appdata\\local\\temp\\") && MATCH_SUB_IW(mod, L".dll")) {
                    outWeak = me.szExePath;
                }
            }
        } while (api.Module32NextW(snap, &me));
    }

    CloseHandle(snap);
    return strong;
}

// frida / linjector 为强特征；procmon 管道只说明机器上开着 Sysinternals 监控，记弱信号
bool CheckTracingPipes(std::wstring& outStrong, std::wstring& outWeak) {
    static constexpr obf::PackedW pPipe(L"\\\\.\\pipe\\*", 0x2A11);
    std::wstring pat = obf::UnpackW(pPipe.data, sizeof(pPipe.data) / sizeof(uint16_t), 0x2A11);

    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(pat.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return false;
    bool hit = false;
    do {
        std::wstring p(fd.cFileName);
        if (MATCH_SUB_IW(p, L"frida") || MATCH_SUB_IW(p, L"linjector")) {
            outStrong = fd.cFileName;
            hit = true;
            break;
        }
        if (outWeak.empty() && (MATCH_SUB_IW(p, L"apimonitor") || MATCH_SUB_IW(p, L"procmon"))) {
            outWeak = fd.cFileName;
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
            g_diskCompare = CompareTextWithDisk(base, nt, sec);
            break;
        }
    }
}

int StartupDiskCompareResult() {
    return g_diskCompare;
}

ReAuditResult RunFullAntiReAudit() {
    ReAuditResult res;

    if (IsDebuggerAttached()) {
        res.debuggerDetected = true;
        res.detail += L"R-DBG ";
    }

    if (g_diskCompare == 1) {
        res.codeIntegrityBroken = true;
        wchar_t b[64];
        std::swprintf(b, 64, L"R-DSK(%lu@%lX) ", static_cast<unsigned long>(g_diskDiffBytes),
                      static_cast<unsigned long>(g_diskFirstDiff));
        res.detail += b;
    }
    if (g_baselineReady && g_textBase && g_textSize > 0) {
        uint32_t nowCrc = ComputeCrc32(g_textBase, g_textSize);
        if (nowCrc != g_textCrc32) {
            res.codeIntegrityBroken = true;
            res.detail += L"R-CRC ";
        }
    }

    std::wstring modStrong, modWeak;
    if (CheckInjectedModules(modStrong, modWeak)) {
        res.injectedModuleDetected = true;
        res.detail += L"R-MOD(" + modStrong + L") ";
    }
    if (!modWeak.empty()) {
        res.weakSignal = true;
        res.weakDetail += L"W-MOD(" + modWeak + L") ";
    }

    std::wstring pipeStrong, pipeWeak;
    if (CheckTracingPipes(pipeStrong, pipeWeak)) {
        res.tracingPipeOrSteppingDetected = true;
        res.detail += L"R-PIP(" + pipeStrong + L") ";
    }
    if (!pipeWeak.empty()) {
        res.weakSignal = true;
        res.weakDetail += L"W-PIP(" + pipeWeak + L") ";
    }

    // RDTSC 计时在虚拟化/省电降频/高负载下会抖动，只作弱信号
    if (CheckSingleStepTiming()) {
        res.weakSignal = true;
        res.weakDetail += L"W-STP ";
    }

    return res;
}

} // namespace antire

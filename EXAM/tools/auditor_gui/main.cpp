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
#include <windowsx.h>
#include <shellapi.h>
#include <commdlg.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <d2d1.h>
#include <dwrite.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "log_scorer.h"

namespace fs = std::filesystem;

namespace {

constexpr int kHeaderHeight = 64;
constexpr int kFilterBarHeight = 46;
constexpr int kLeftPaneWidth = 340;
constexpr UINT_PTR kTimerToast = 1;

namespace Theme {
constexpr uint32_t BgCanvas     = 0xF6F8FA;
constexpr uint32_t Surface      = 0xFFFFFF;
constexpr uint32_t SurfaceMuted = 0xF1F5F9;
constexpr uint32_t SurfaceHover = 0xF8FAFC;
constexpr uint32_t Border       = 0xE2E8F0;
constexpr uint32_t BorderStrong = 0xCBD5E1;

constexpr uint32_t TextPrimary   = 0x0F172A;
constexpr uint32_t TextSecondary = 0x475569;
constexpr uint32_t TextMuted     = 0x94A3B8;

constexpr uint32_t Accent       = 0x2563EB;
constexpr uint32_t AccentHover  = 0x1D4ED8;
constexpr uint32_t AccentSoft   = 0xEFF6FF;
constexpr uint32_t AccentBorder = 0x93C5FD;

constexpr uint32_t OkFg     = 0x15803D;
constexpr uint32_t OkBg     = 0xDCFCE7;
constexpr uint32_t OkBorder = 0x86EFAC;

constexpr uint32_t WarnFg     = 0xB45309;
constexpr uint32_t WarnBg     = 0xFEF3C7;
constexpr uint32_t WarnBorder = 0xFCD34D;

constexpr uint32_t RiskFg     = 0xB91C1C;
constexpr uint32_t RiskBg     = 0xFEE2E2;
constexpr uint32_t RiskBorder = 0xFCA5A5;
}

template <typename T>
void SafeRelease(T*& p) {
    if (p) {
        p->Release();
        p = nullptr;
    }
}

D2D1_COLOR_F Hex(uint32_t rgb, float alpha = 1.0f) {
    return D2D1::ColorF(
        static_cast<float>((rgb >> 16) & 0xFF) / 255.0f,
        static_cast<float>((rgb >> 8) & 0xFF) / 255.0f,
        static_cast<float>(rgb & 0xFF) / 255.0f,
        alpha);
}

enum class HitId {
    None = 0,
    BtnOpenFiles,
    BtnOpenFolder,
    BtnToggleSplit,
    BtnExportCsv,
    BtnClear,
    BtnLoadLocal,
    BtnLocateFile,
    BtnToggleAnomalyOnly,
    FilterAll,
    FilterHigh,
    FilterSuspicious,
    FilterNotice,
    FilterPass,
    CandidateItem,
};

struct HitZone {
    D2D1_RECT_F rect{};
    HitId id = HitId::None;
    int index = -1;
};

struct Colors {
    uint32_t fg;
    uint32_t bg;
    uint32_t border;
};

Colors RiskColors(auditor::RiskLevel lvl) {
    switch (lvl) {
        case auditor::RiskLevel::High:       return {Theme::RiskFg, Theme::RiskBg, Theme::RiskBorder};
        case auditor::RiskLevel::Suspicious: return {Theme::WarnFg, Theme::WarnBg, Theme::WarnBorder};
        case auditor::RiskLevel::Notice:     return {Theme::Accent, Theme::AccentSoft, Theme::AccentBorder};
        case auditor::RiskLevel::Pass:
        default:                             return {Theme::OkFg, Theme::OkBg, Theme::OkBorder};
    }
}

std::wstring RiskLabel(auditor::RiskLevel lvl) {
    switch (lvl) {
        case auditor::RiskLevel::High:       return L"高风险";
        case auditor::RiskLevel::Suspicious: return L"中风险";
        case auditor::RiskLevel::Notice:     return L"低风险";
        case auditor::RiskLevel::Pass:
        default:                             return L"正常";
    }
}

std::wstring FormatSeconds(double sec) {
    int total = static_cast<int>(std::round(sec));
    if (total < 60) {
        return std::to_wstring(total) + L"s";
    }
    int mins = total / 60;
    int rem = total % 60;
    return std::to_wstring(mins) + L"m " + std::to_wstring(rem) + L"s";
}

std::wstring ExeDirectory() {
    wchar_t buf[MAX_PATH] = {};
    DWORD len = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return L"";
    return fs::path(buf).parent_path().wstring();
}

std::vector<std::wstring> DetectLocalSampleLogs() {
    std::vector<std::wstring> out;
    std::wstring dir = ExeDirectory();
    if (dir.empty()) return out;
    std::error_code ec;
    fs::path p1 = fs::path(dir) / L"session_events.log";
    if (fs::is_regular_file(p1, ec)) out.push_back(p1.wstring());
    fs::path p2 = fs::path(dir) / L"dev" / L"session_events.log";
    if (fs::is_regular_file(p2, ec)) out.push_back(p2.wstring());
    return out;
}

class LogAuditorWindow {
public:
    bool Create(HINSTANCE hInst, int nCmdShow, const std::vector<std::wstring>& initialPaths) {
        hInst_ = hInst;
        if (!InitFactories()) return false;

        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = WndProcSetup;
        wc.hInstance = hInst_;
        wc.hIcon = LoadIconW(hInst_, MAKEINTRESOURCEW(101));
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = nullptr;
        wc.lpszClassName = L"ExamLogAuditorWindowClass";
        if (!RegisterClassExW(&wc)) return false;

        int sw = GetSystemMetrics(SM_CXSCREEN);
        int sh = GetSystemMetrics(SM_CYSCREEN);
        int w = std::min(1260, std::max(980, sw - 120));
        int h = std::min(820, std::max(640, sh - 100));
        int x = (sw - w) / 2;
        int y = (sh - h) / 2;

        hwnd_ = CreateWindowExW(
            WS_EX_ACCEPTFILES,
            wc.lpszClassName,
            L"监考日志智能审核器 — LogAuditor",
            WS_OVERLAPPEDWINDOW,
            x, y, w, h,
            nullptr, nullptr, hInst_, this);
        if (!hwnd_) return false;

        DragAcceptFiles(hwnd_, TRUE);
        // Allow WM_DROPFILES if launched with mismatched integrity level (best effort)
        HMODULE user32 = GetModuleHandleW(L"user32.dll");
        if (user32) {
            using FnFilterEx = BOOL(WINAPI*)(HWND, UINT, DWORD, PVOID);
            FARPROC proc = GetProcAddress(user32, "ChangeWindowMessageFilterEx");
            if (proc) {
                auto fn = reinterpret_cast<FnFilterEx>(reinterpret_cast<void*>(proc));
                fn(hwnd_, WM_DROPFILES, 1 /*MSGFLT_ALLOW*/, nullptr);
                fn(hwnd_, 0x0049 /*WM_COPYGLOBALDATA*/, 1 /*MSGFLT_ALLOW*/, nullptr);
            }
        }

        localSampleLogs_ = DetectLocalSampleLogs();
        if (!initialPaths.empty()) {
            AddPaths(initialPaths);
        }

        ShowWindow(hwnd_, nCmdShow);
        UpdateWindow(hwnd_);
        return true;
    }

    int MessageLoop() {
        MSG msg{};
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        return static_cast<int>(msg.wParam);
    }

private:
    HINSTANCE hInst_ = nullptr;
    HWND hwnd_ = nullptr;

    ID2D1Factory* d2dFactory_ = nullptr;
    IDWriteFactory* dwriteFactory_ = nullptr;
    ID2D1HwndRenderTarget* rt_ = nullptr;
    ID2D1SolidColorBrush* brush_ = nullptr;

    IDWriteTextFormat* fmtTitle_ = nullptr;
    IDWriteTextFormat* fmtH2_ = nullptr;
    IDWriteTextFormat* fmtBody_ = nullptr;
    IDWriteTextFormat* fmtBodyBold_ = nullptr;
    IDWriteTextFormat* fmtSmall_ = nullptr;
    IDWriteTextFormat* fmtSmallBold_ = nullptr;
    IDWriteTextFormat* fmtMono_ = nullptr;
    IDWriteTextFormat* fmtHero_ = nullptr;

    float dpiScale_ = 1.0f;
    float clientW_ = 1200.0f;
    float clientH_ = 760.0f;

    std::vector<std::wstring> loadedPaths_;
    std::vector<std::wstring> localSampleLogs_;
    auditor::AuditBatchResult batch_;
    std::vector<int> filteredIndices_;

    int filterMode_ = -1; // -1=all, 3=High, 2=Suspicious, 1=Notice, 0=Pass
    bool splitSessions_ = false;
    bool anomalyOnlyTimeline_ = false;
    int selectedRecordIdx_ = -1;

    float listScrollY_ = 0.0f;
    float listMaxScroll_ = 0.0f;
    float detailScrollY_ = 0.0f;
    float detailMaxScroll_ = 0.0f;

    std::vector<HitZone> hitZones_;
    HitId hoverId_ = HitId::None;
    int hoverIndex_ = -1;
    POINT lastMouse_{-1, -1};

    std::wstring toastText_;
    bool toastIsError_ = false;

    static LRESULT CALLBACK WndProcSetup(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
        if (msg == WM_NCCREATE) {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            auto* self = static_cast<LogAuditorWindow*>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
            self->hwnd_ = hwnd;
            return DefWindowProcW(hwnd, msg, wParam, lParam);
        }
        auto* self = reinterpret_cast<LogAuditorWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (self) return self->WndProc(msg, wParam, lParam);
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    bool InitFactories() {
        HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &d2dFactory_);
        if (FAILED(hr)) return false;

        hr = DWriteCreateFactory(
            DWRITE_FACTORY_TYPE_SHARED,
            __uuidof(IDWriteFactory),
            reinterpret_cast<IUnknown**>(&dwriteFactory_));
        if (FAILED(hr)) return false;

        auto makeFmt = [&](const wchar_t* face, DWRITE_FONT_WEIGHT weight, float size, IDWriteTextFormat** out,
                           DWRITE_WORD_WRAPPING wrap = DWRITE_WORD_WRAPPING_WHOLE_WORD) -> bool {
            HRESULT r = dwriteFactory_->CreateTextFormat(
                face, nullptr, weight, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                size, L"zh-CN", out);
            if (SUCCEEDED(r) && *out) {
                (*out)->SetWordWrapping(wrap);
            }
            return SUCCEEDED(r);
        };

        if (!makeFmt(L"Microsoft YaHei UI", DWRITE_FONT_WEIGHT_BOLD, 17.0f, &fmtTitle_)) return false;
        if (!makeFmt(L"Microsoft YaHei UI", DWRITE_FONT_WEIGHT_BOLD, 15.0f, &fmtH2_)) return false;
        if (!makeFmt(L"Microsoft YaHei UI", DWRITE_FONT_WEIGHT_NORMAL, 13.0f, &fmtBody_)) return false;
        if (!makeFmt(L"Microsoft YaHei UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 13.0f, &fmtBodyBold_)) return false;
        if (!makeFmt(L"Microsoft YaHei UI", DWRITE_FONT_WEIGHT_NORMAL, 11.5f, &fmtSmall_)) return false;
        if (!makeFmt(L"Microsoft YaHei UI", DWRITE_FONT_WEIGHT_SEMI_BOLD, 11.5f, &fmtSmallBold_)) return false;
        if (!makeFmt(L"Consolas", DWRITE_FONT_WEIGHT_NORMAL, 12.0f, &fmtMono_)) return false;
        if (!makeFmt(L"Microsoft YaHei UI", DWRITE_FONT_WEIGHT_BOLD, 24.0f, &fmtHero_)) return false;
        return true;
    }

    HRESULT EnsureRenderTarget() {
        if (rt_) return S_OK;
        RECT rc{};
        GetClientRect(hwnd_, &rc);
        UINT pxW = std::max(1L, rc.right - rc.left);
        UINT pxH = std::max(1L, rc.bottom - rc.top);

        UINT dpi = 96;
        if (HMODULE user32 = GetModuleHandleW(L"user32.dll")) {
            using FnGetDpi = UINT(WINAPI*)(HWND);
            if (FARPROC proc = GetProcAddress(user32, "GetDpiForWindow")) {
                auto fn = reinterpret_cast<FnGetDpi>(reinterpret_cast<void*>(proc));
                UINT d = fn(hwnd_);
                if (d > 0) dpi = d;
            }
        }
        if (dpi == 96) {
            if (HDC hdc = GetDC(hwnd_)) {
                int lx = GetDeviceCaps(hdc, LOGPIXELSX);
                if (lx > 0) dpi = static_cast<UINT>(lx);
                ReleaseDC(hwnd_, hdc);
            }
        }
        dpiScale_ = static_cast<float>(dpi) / 96.0f;
        clientW_ = static_cast<float>(pxW) / dpiScale_;
        clientH_ = static_cast<float>(pxH) / dpiScale_;

        D2D1_RENDER_TARGET_PROPERTIES props = D2D1::RenderTargetProperties(
            D2D1_RENDER_TARGET_TYPE_DEFAULT,
            D2D1::PixelFormat(),
            static_cast<float>(dpi ? dpi : 96),
            static_cast<float>(dpi ? dpi : 96));

        HRESULT hr = d2dFactory_->CreateHwndRenderTarget(
            props,
            D2D1::HwndRenderTargetProperties(hwnd_, D2D1::SizeU(pxW, pxH)),
            &rt_);
        if (SUCCEEDED(hr)) {
            rt_->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
            hr = rt_->CreateSolidColorBrush(Hex(Theme::TextPrimary), &brush_);
        }
        return hr;
    }

    void DiscardRenderTarget() {
        SafeRelease(brush_);
        SafeRelease(rt_);
    }

    void Cleanup() {
        DiscardRenderTarget();
        SafeRelease(fmtTitle_);
        SafeRelease(fmtH2_);
        SafeRelease(fmtBody_);
        SafeRelease(fmtBodyBold_);
        SafeRelease(fmtSmall_);
        SafeRelease(fmtSmallBold_);
        SafeRelease(fmtMono_);
        SafeRelease(fmtHero_);
        SafeRelease(dwriteFactory_);
        SafeRelease(d2dFactory_);
    }

    void ShowToast(const std::wstring& text, bool isError = false) {
        toastText_ = text;
        toastIsError_ = isError;
        SetTimer(hwnd_, kTimerToast, 3600, nullptr);
        InvalidateRect(hwnd_, nullptr, FALSE);
    }

    void Reanalyze(bool resetScroll) {
        if (loadedPaths_.empty()) {
            batch_ = auditor::AuditBatchResult{};
            filteredIndices_.clear();
            selectedRecordIdx_ = -1;
            listScrollY_ = 0.0f;
            detailScrollY_ = 0.0f;
            InvalidateRect(hwnd_, nullptr, FALSE);
            return;
        }

        std::wstring prevCandidate;
        if (!resetScroll && selectedRecordIdx_ >= 0 && selectedRecordIdx_ < static_cast<int>(batch_.records.size())) {
            prevCandidate = batch_.records[selectedRecordIdx_].candidate;
        }

        batch_ = auditor::AnalyzePaths(loadedPaths_, splitSessions_);
        ApplyFilter(prevCandidate);
        if (resetScroll) {
            listScrollY_ = 0.0f;
            detailScrollY_ = 0.0f;
        }
        InvalidateRect(hwnd_, nullptr, FALSE);
    }

    void ApplyFilter(const std::wstring& preferCandidate = L"") {
        filteredIndices_.clear();
        for (int i = 0; i < static_cast<int>(batch_.records.size()); ++i) {
            int lvl = static_cast<int>(batch_.records[i].riskLevel);
            if (filterMode_ == -1 || filterMode_ == lvl) {
                filteredIndices_.push_back(i);
            }
        }
        if (filteredIndices_.empty()) {
            selectedRecordIdx_ = -1;
            return;
        }
        if (!preferCandidate.empty()) {
            for (int idx : filteredIndices_) {
                if (batch_.records[idx].candidate == preferCandidate) {
                    selectedRecordIdx_ = idx;
                    return;
                }
            }
        }
        auto it = std::find(filteredIndices_.begin(), filteredIndices_.end(), selectedRecordIdx_);
        if (it == filteredIndices_.end()) {
            selectedRecordIdx_ = filteredIndices_.front();
            detailScrollY_ = 0.0f;
        }
    }

    void AddPaths(const std::vector<std::wstring>& newPaths) {
        bool changed = false;
        for (const auto& p : newPaths) {
            if (p.empty()) continue;
            if (std::find(loadedPaths_.begin(), loadedPaths_.end(), p) == loadedPaths_.end()) {
                loadedPaths_.push_back(p);
                changed = true;
            }
        }
        if (changed) {
            Reanalyze(true);
            if (batch_.filesScanned == 0) {
                ShowToast(L"未在所选路径中发现 .log / .txt 日志文件", true);
            } else {
                ShowToast(L"已分析 " + std::to_wstring(batch_.filesScanned) + L" 个日志文件 · 共 " +
                          std::to_wstring(batch_.records.size()) + L" 条记录");
            }
        }
    }

    void ActionSelectFiles() {
        std::vector<wchar_t> buffer(65536, L'\0');
        OPENFILENAMEW ofn{};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = hwnd_;
        ofn.lpstrFilter = L"监考日志文件 (*.log;*.txt)\0*.log;*.txt\0所有文件 (*.*)\0*.*\0";
        ofn.lpstrFile = buffer.data();
        ofn.nMaxFile = static_cast<DWORD>(buffer.size());
        ofn.lpstrTitle = L"选择单个或多个日志文件（支持多选）";
        ofn.Flags = OFN_ALLOWMULTISELECT | OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;

        if (!GetOpenFileNameW(&ofn)) return;

        std::vector<std::wstring> picked;
        const wchar_t* p = buffer.data();
        std::wstring first(p);
        p += first.size() + 1;
        if (*p == L'\0') {
            picked.push_back(first);
        } else {
            while (*p != L'\0') {
                std::wstring name(p);
                picked.push_back((fs::path(first) / name).wstring());
                p += name.size() + 1;
            }
        }
        AddPaths(picked);
    }

    void ActionSelectFolder() {
        std::wstring folder;
        IFileOpenDialog* dlg = nullptr;
        HRESULT hr = CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg));
        if (SUCCEEDED(hr) && dlg) {
            DWORD opts = 0;
            dlg->GetOptions(&opts);
            dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
            dlg->SetTitle(L"选择包含考生日志的文件夹（递归扫描）");
            if (SUCCEEDED(dlg->Show(hwnd_))) {
                IShellItem* item = nullptr;
                if (SUCCEEDED(dlg->GetResult(&item)) && item) {
                    PWSTR pszPath = nullptr;
                    if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &pszPath)) && pszPath) {
                        folder = pszPath;
                        CoTaskMemFree(pszPath);
                    }
                    item->Release();
                }
            }
            dlg->Release();
        } else {
            BROWSEINFOW bi{};
            bi.hwndOwner = hwnd_;
            bi.lpszTitle = L"选择包含考生日志的文件夹（递归扫描）";
            bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
            PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
            if (pidl) {
                wchar_t buf[MAX_PATH] = {};
                if (SHGetPathFromIDListW(pidl, buf)) {
                    folder = buf;
                }
                CoTaskMemFree(pidl);
            }
        }
        if (!folder.empty()) {
            AddPaths({folder});
        }
    }

    void ActionExportCsv() {
        if (batch_.records.empty()) {
            ShowToast(L"当前没有可导出的审核记录", true);
            return;
        }
        wchar_t fileBuf[MAX_PATH] = L"audit_report.csv";
        OPENFILENAMEW ofn{};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = hwnd_;
        ofn.lpstrFilter = L"CSV 表格 (*.csv)\0*.csv\0所有文件 (*.*)\0*.*\0";
        ofn.lpstrFile = fileBuf;
        ofn.nMaxFile = MAX_PATH;
        ofn.lpstrDefExt = L"csv";
        ofn.lpstrTitle = L"导出批量审核报告 CSV";
        ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
        if (!GetSaveFileNameW(&ofn)) return;

        if (auditor::ExportAuditCsv(batch_, fileBuf)) {
            ShowToast(L"CSV 报告已导出：" + fs::path(fileBuf).filename().wstring());
        } else {
            ShowToast(L"导出 CSV 失败，请检查文件是否被 Excel 占用", true);
        }
    }

    void ActionLocateSelectedFile() {
        if (selectedRecordIdx_ < 0 || selectedRecordIdx_ >= static_cast<int>(batch_.records.size())) return;
        const auto& src = batch_.records[selectedRecordIdx_].sourcePath;
        if (src.empty()) return;
        // Take first path if semicolon-separated
        std::wstring first = src;
        size_t semi = first.find(L';');
        if (semi != std::wstring::npos) {
            first = first.substr(0, semi);
        }
        std::wstring args = L"/select,\"" + first + L"\"";
        ShellExecuteW(hwnd_, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
    }

    float MeasureTextHeight(IDWriteTextFormat* fmt, const std::wstring& text, float maxWidth) {
        if (text.empty() || maxWidth <= 8.0f) return 16.0f;
        IDWriteTextLayout* layout = nullptr;
        HRESULT hr = dwriteFactory_->CreateTextLayout(
            text.c_str(), static_cast<UINT32>(text.size()), fmt, maxWidth, 4096.0f, &layout);
        if (FAILED(hr) || !layout) return 18.0f;
        DWRITE_TEXT_METRICS m{};
        layout->GetMetrics(&m);
        layout->Release();
        return std::ceil(m.height);
    }

    float MeasureTextWidth(IDWriteTextFormat* fmt, const std::wstring& text) {
        if (text.empty()) return 0.0f;
        IDWriteTextLayout* layout = nullptr;
        HRESULT hr = dwriteFactory_->CreateTextLayout(
            text.c_str(), static_cast<UINT32>(text.size()), fmt, 2000.0f, 100.0f, &layout);
        if (FAILED(hr) || !layout) return 40.0f;
        DWRITE_TEXT_METRICS m{};
        layout->GetMetrics(&m);
        layout->Release();
        return std::ceil(m.widthIncludingTrailingWhitespace);
    }

    void DrawTextLine(IDWriteTextFormat* fmt, const std::wstring& text, const D2D1_RECT_F& rect,
                      uint32_t color, DWRITE_TEXT_ALIGNMENT align = DWRITE_TEXT_ALIGNMENT_LEADING,
                      bool ellipsis = false) {
        if (text.empty()) return;
        IDWriteTextLayout* layout = nullptr;
        float w = std::max(1.0f, rect.right - rect.left);
        float h = std::max(1.0f, rect.bottom - rect.top);
        if (FAILED(dwriteFactory_->CreateTextLayout(
                text.c_str(), static_cast<UINT32>(text.size()), fmt, w, h, &layout)) || !layout) {
            return;
        }
        layout->SetTextAlignment(align);
        if (ellipsis) {
            DWRITE_TRIMMING trim{DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0};
            IDWriteInlineObject* sign = nullptr;
            if (SUCCEEDED(dwriteFactory_->CreateEllipsisTrimmingSign(layout, &sign)) && sign) {
                layout->SetTrimming(&trim, sign);
                sign->Release();
            }
            layout->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
        }
        brush_->SetColor(Hex(color));
        rt_->DrawTextLayout(D2D1::Point2F(rect.left, rect.top), layout, brush_);
        layout->Release();
    }

    void FillRounded(const D2D1_RECT_F& r, float radius, uint32_t fill, uint32_t border = 0, float borderW = 1.0f) {
        D2D1_ROUNDED_RECT rr{r, radius, radius};
        brush_->SetColor(Hex(fill));
        rt_->FillRoundedRectangle(rr, brush_);
        if (border != 0 && borderW > 0.0f) {
            brush_->SetColor(Hex(border));
            rt_->DrawRoundedRectangle(rr, brush_, borderW);
        }
    }

    void DrawButton(const D2D1_RECT_F& r, const std::wstring& label, HitId id, int index,
                    bool primary, bool active, bool enabled) {
        if (enabled) {
            hitZones_.push_back({r, id, index});
        }
        bool hovered = enabled && (hoverId_ == id && hoverIndex_ == index);
        uint32_t bg = Theme::Surface;
        uint32_t bd = Theme::BorderStrong;
        uint32_t fg = Theme::TextPrimary;

        if (!enabled) {
            bg = Theme::SurfaceMuted;
            bd = Theme::Border;
            fg = Theme::TextMuted;
        } else if (primary) {
            bg = hovered ? Theme::AccentHover : Theme::Accent;
            bd = bg;
            fg = Theme::Surface;
        } else if (active) {
            bg = Theme::AccentSoft;
            bd = Theme::AccentBorder;
            fg = Theme::Accent;
        } else if (hovered) {
            bg = Theme::SurfaceHover;
            bd = Theme::AccentBorder;
        }

        FillRounded(r, 7.0f, bg, bd, 1.0f);
        D2D1_RECT_F tr{r.left + 8.0f, r.top + 8.0f, r.right - 8.0f, r.bottom - 6.0f};
        DrawTextLine(fmtSmallBold_, label, tr, fg, DWRITE_TEXT_ALIGNMENT_CENTER, true);
    }

    void DrawPill(float x, float y, const std::wstring& text, uint32_t fg, uint32_t bg, uint32_t bd, float* outWidth = nullptr) {
        float tw = MeasureTextWidth(fmtSmallBold_, text);
        float w = tw + 18.0f;
        float h = 24.0f;
        D2D1_RECT_F r{x, y, x + w, y + h};
        FillRounded(r, 12.0f, bg, bd, 1.0f);
        DrawTextLine(fmtSmallBold_, text, {r.left + 9.0f, r.top + 4.0f, r.right - 9.0f, r.bottom}, fg,
                     DWRITE_TEXT_ALIGNMENT_LEADING, true);
        if (outWidth) *outWidth = w;
    }

    void Paint() {
        if (FAILED(EnsureRenderTarget())) return;

        hitZones_.clear();
        rt_->BeginDraw();
        rt_->Clear(Hex(Theme::BgCanvas));

        PaintHeader();

        if (loadedPaths_.empty() || batch_.records.empty()) {
            PaintEmptyState();
        } else {
            PaintFilterBar();
            PaintLeftPane();
            PaintRightPane();
        }

        if (!toastText_.empty()) {
            PaintToast();
        }

        HRESULT hr = rt_->EndDraw();
        if (hr == static_cast<HRESULT>(D2DERR_RECREATE_TARGET)) {
            DiscardRenderTarget();
        }
        UpdateCursor();
    }

    void PaintHeader() {
        D2D1_RECT_F hdr{0, 0, clientW_, static_cast<float>(kHeaderHeight)};
        brush_->SetColor(Hex(Theme::Surface));
        rt_->FillRectangle(hdr, brush_);
        brush_->SetColor(Hex(Theme::Border));
        rt_->DrawLine(D2D1::Point2F(0, hdr.bottom), D2D1::Point2F(clientW_, hdr.bottom), brush_, 1.0f);

        DrawTextLine(fmtTitle_, L"监考日志智能审核器", {20.0f, 12.0f, 360.0f, 38.0f}, Theme::TextPrimary);

        std::wstring sub = L"支持拖入单个 .log 文件或批量考生目录 · 自动计算风险分并定位作弊证据";
        if (batch_.filesScanned > 0) {
            sub = L"已加载 " + std::to_wstring(batch_.filesScanned) + L" 个日志文件 · 共 " +
                  std::to_wstring(batch_.records.size()) + L" 条记录";
            if (batch_.countHigh > 0) {
                sub += L" · " + std::to_wstring(batch_.countHigh) + L" 项高风险";
            }
        }
        DrawTextLine(fmtSmall_, sub, {20.0f, 36.0f, std::max(380.0f, clientW_ - 540.0f), 58.0f},
                     Theme::TextSecondary, DWRITE_TEXT_ALIGNMENT_LEADING, true);

        // Right-aligned toolbar buttons
        float rx = clientW_ - 20.0f;
        const float by = 16.0f;
        const float bh = 32.0f;

        auto placeRight = [&](float w, const std::wstring& label, HitId id, bool primary, bool active, bool enabled) {
            rx -= w;
            DrawButton({rx, by, rx + w, by + bh}, label, id, -1, primary, active, enabled);
            rx -= 8.0f;
        };

        bool hasData = !batch_.records.empty();
        placeRight(64.0f, L"清空", HitId::BtnClear, false, false, !loadedPaths_.empty());
        placeRight(92.0f, L"导出 CSV", HitId::BtnExportCsv, false, false, hasData);
        placeRight(106.0f, splitSessions_ ? L"模式: 拆分会话" : L"模式: 按考生合并",
                   HitId::BtnToggleSplit, false, splitSessions_, true);
        placeRight(104.0f, L"选择文件夹", HitId::BtnOpenFolder, false, false, true);
        placeRight(98.0f, L"选择文件", HitId::BtnOpenFiles, true, false, true);
    }

    void PaintEmptyState() {
        float areaTop = static_cast<float>(kHeaderHeight);
        float cardW = std::min(620.0f, clientW_ - 64.0f);
        float cardH = 310.0f;
        float cx = (clientW_ - cardW) * 0.5f;
        float cy = areaTop + std::max(32.0f, (clientH_ - areaTop - cardH) * 0.45f);

        D2D1_RECT_F card{cx, cy, cx + cardW, cy + cardH};
        FillRounded(card, 14.0f, Theme::Surface, Theme::Border, 1.0f);

        D2D1_RECT_F dropBox{cx + 24.0f, cy + 24.0f, cx + cardW - 24.0f, cy + cardH - 82.0f};
        FillRounded(dropBox, 10.0f, Theme::BgCanvas, Theme::AccentBorder, 1.5f);

        DrawPill(cx + (cardW - 120.0f) * 0.5f, cy + 54.0f, L"DRAG & DROP", Theme::Accent, Theme::AccentSoft, Theme::AccentBorder);
        DrawTextLine(fmtH2_, L"将单个 .log 文件或整个考生日志文件夹拖放到此处",
                     {dropBox.left + 20.0f, cy + 96.0f, dropBox.right - 20.0f, cy + 126.0f},
                     Theme::TextPrimary, DWRITE_TEXT_ALIGNMENT_CENTER);
        DrawTextLine(fmtBody_,
                     L"支持单个 session_events.log 深度诊断，也支持数百名考生目录批量递归扫描。\n"
                     L"系统将自动识别切屏、进程黑名单、虚拟化、截图/远程工具及硬件异常并给出 0–100 风险评分。",
                     {dropBox.left + 28.0f, cy + 134.0f, dropBox.right - 28.0f, cy + 194.0f},
                     Theme::TextSecondary, DWRITE_TEXT_ALIGNMENT_CENTER);

        float btnY = cy + cardH - 58.0f;
        float totalBtnW = 112.0f + 12.0f + 120.0f + (localSampleLogs_.empty() ? 0.0f : (12.0f + 152.0f));
        float bx = cx + (cardW - totalBtnW) * 0.5f;
        DrawButton({bx, btnY, bx + 112.0f, btnY + 34.0f}, L"选择日志文件", HitId::BtnOpenFiles, -1, true, false, true);
        bx += 124.0f;
        DrawButton({bx, btnY, bx + 120.0f, btnY + 34.0f}, L"选择日志文件夹", HitId::BtnOpenFolder, -1, false, false, true);
        if (!localSampleLogs_.empty()) {
            bx += 132.0f;
            DrawButton({bx, btnY, bx + 152.0f, btnY + 34.0f}, L"载入当前目录日志", HitId::BtnLoadLocal, -1, false, true, true);
        }
    }

    void PaintFilterBar() {
        float top = static_cast<float>(kHeaderHeight);
        D2D1_RECT_F bar{0, top, clientW_, top + kFilterBarHeight};
        brush_->SetColor(Hex(Theme::Surface));
        rt_->FillRectangle(bar, brush_);
        brush_->SetColor(Hex(Theme::Border));
        rt_->DrawLine(D2D1::Point2F(0, bar.bottom), D2D1::Point2F(clientW_, bar.bottom), brush_, 1.0f);

        struct FilterDef {
            int mode;
            HitId id;
            std::wstring label;
            int count;
            uint32_t fg;
            uint32_t bg;
            uint32_t bd;
        };
        std::vector<FilterDef> defs = {
            {-1, HitId::FilterAll,        L"全部",   static_cast<int>(batch_.records.size()), Theme::Accent, Theme::AccentSoft, Theme::AccentBorder},
            { 3, HitId::FilterHigh,       L"高风险", batch_.countHigh,                        Theme::RiskFg, Theme::RiskBg,     Theme::RiskBorder},
            { 2, HitId::FilterSuspicious, L"中风险", batch_.countSuspicious,                  Theme::WarnFg, Theme::WarnBg,     Theme::WarnBorder},
            { 1, HitId::FilterNotice,     L"低风险", batch_.countNotice,                      Theme::Accent, Theme::AccentSoft, Theme::AccentBorder},
            { 0, HitId::FilterPass,       L"正常",   batch_.countPass,                        Theme::OkFg,   Theme::OkBg,       Theme::OkBorder},
        };

        float x = 20.0f;
        float y = top + 9.0f;
        for (const auto& d : defs) {
            std::wstring txt = d.label + L"  " + std::to_wstring(d.count);
            float w = MeasureTextWidth(fmtSmallBold_, txt) + 24.0f;
            D2D1_RECT_F r{x, y, x + w, y + 28.0f};
            hitZones_.push_back({r, d.id, -1});

            bool active = (filterMode_ == d.mode);
            bool hovered = (hoverId_ == d.id);
            uint32_t bg = active ? d.bg : (hovered ? Theme::SurfaceHover : Theme::SurfaceMuted);
            uint32_t bd = active ? d.bd : (hovered ? Theme::BorderStrong : Theme::Border);
            uint32_t fg = active ? d.fg : Theme::TextSecondary;

            FillRounded(r, 14.0f, bg, bd, 1.0f);
            DrawTextLine(fmtSmallBold_, txt, {r.left, r.top + 6.0f, r.right, r.bottom}, fg, DWRITE_TEXT_ALIGNMENT_CENTER);
            x += w + 8.0f;
        }

        std::wstring hint = L"按风险分降序 · 点击左侧考生查看证据详情";
        DrawTextLine(fmtSmall_, hint, {x + 12.0f, top + 15.0f, clientW_ - 20.0f, top + 36.0f},
                     Theme::TextMuted, DWRITE_TEXT_ALIGNMENT_TRAILING, true);
    }

    void PaintLeftPane() {
        float top = static_cast<float>(kHeaderHeight + kFilterBarHeight);
        float h = std::max(0.0f, clientH_ - top);
        D2D1_RECT_F pane{0, top, static_cast<float>(kLeftPaneWidth), clientH_};

        brush_->SetColor(Hex(Theme::Surface));
        rt_->FillRectangle(pane, brush_);
        brush_->SetColor(Hex(Theme::Border));
        rt_->DrawLine(D2D1::Point2F(pane.right, top), D2D1::Point2F(pane.right, clientH_), brush_, 1.0f);

        const float itemH = 78.0f;
        const float gap = 8.0f;
        const float pad = 12.0f;
        float contentH = pad * 2.0f + static_cast<float>(filteredIndices_.size()) * (itemH + gap);
        if (!filteredIndices_.empty()) contentH -= gap;
        listMaxScroll_ = std::max(0.0f, contentH - h);
        listScrollY_ = std::clamp(listScrollY_, 0.0f, listMaxScroll_);

        rt_->PushAxisAlignedClip(pane, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

        if (filteredIndices_.empty()) {
            DrawTextLine(fmtBody_, L"当前筛选条件下暂无记录",
                         {20.0f, top + 40.0f, pane.right - 20.0f, top + 80.0f},
                         Theme::TextMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        } else {
            float y = top + pad - listScrollY_;
            for (int pos = 0; pos < static_cast<int>(filteredIndices_.size()); ++pos) {
                int recIdx = filteredIndices_[pos];
                const auto& rec = batch_.records[recIdx];
                D2D1_RECT_F card{pad, y, static_cast<float>(kLeftPaneWidth) - pad - 6.0f, y + itemH};
                if (card.bottom >= top && card.top <= clientH_) {
                    // Clip hit rect to visible pane
                    D2D1_RECT_F hitR{card.left, std::max(card.top, top), card.right, std::min(card.bottom, clientH_)};
                    hitZones_.push_back({hitR, HitId::CandidateItem, recIdx});

                    bool selected = (recIdx == selectedRecordIdx_);
                    bool hovered = (hoverId_ == HitId::CandidateItem && hoverIndex_ == recIdx);
                    Colors rc = RiskColors(rec.riskLevel);

                    uint32_t bg = selected ? Theme::AccentSoft : (hovered ? Theme::SurfaceHover : Theme::Surface);
                    uint32_t bd = selected ? Theme::AccentBorder : (hovered ? Theme::BorderStrong : Theme::Border);
                    FillRounded(card, 9.0f, bg, bd, selected ? 1.5f : 1.0f);

                    // Left severity indicator strip
                    D2D1_RECT_F strip{card.left + 1.0f, card.top + 10.0f, card.left + 4.5f, card.bottom - 10.0f};
                    FillRounded(strip, 2.0f, rc.fg);

                    // Score pill at top-right
                    std::wstring scoreTxt = std::to_wstring(rec.riskScore) + L" 分 · " + RiskLabel(rec.riskLevel);
                    float pillW = MeasureTextWidth(fmtSmallBold_, scoreTxt) + 16.0f;
                    D2D1_RECT_F pill{card.right - 10.0f - pillW, card.top + 10.0f, card.right - 10.0f, card.top + 31.0f};
                    FillRounded(pill, 10.0f, rc.bg, rc.border, 1.0f);
                    DrawTextLine(fmtSmallBold_, scoreTxt, {pill.left, pill.top + 3.0f, pill.right, pill.bottom},
                                 rc.fg, DWRITE_TEXT_ALIGNMENT_CENTER);

                    // Candidate name
                    DrawTextLine(fmtBodyBold_, rec.candidate,
                                 {card.left + 14.0f, card.top + 11.0f, pill.left - 8.0f, card.top + 31.0f},
                                 Theme::TextPrimary, DWRITE_TEXT_ALIGNMENT_LEADING, true);

                    // Summary line
                    std::wstring line2;
                    if (rec.findings.empty()) {
                        line2 = L"未检测到作弊风险";
                    } else {
                        line2 = L"问题 " + std::to_wstring(rec.findings.size()) + L" 项 · 切屏 " +
                                std::to_wstring(rec.focusLossCount) + L" 次 · 离开 " + FormatSeconds(rec.awaySeconds);
                    }
                    DrawTextLine(fmtSmall_, line2,
                                 {card.left + 14.0f, card.top + 35.0f, card.right - 12.0f, card.top + 52.0f},
                                 Theme::TextSecondary, DWRITE_TEXT_ALIGNMENT_LEADING, true);

                    // Bottom metadata
                    std::wstring status = rec.forcedSubmit ? L"强制交卷" : (rec.submitted ? L"已交卷" : L"未交卷/中断");
                    if (rec.isDevBuild) status += L" · DEV";
                    if (rec.examScore != L"-") status += L" · 成绩 " + rec.examScore;
                    if (rec.sessionCount > 1) status += L" · " + std::to_wstring(rec.sessionCount) + L"次会话";

                    DrawTextLine(fmtSmall_, status,
                                 {card.left + 14.0f, card.top + 54.0f, card.right - 12.0f, card.bottom - 6.0f},
                                 Theme::TextMuted, DWRITE_TEXT_ALIGNMENT_LEADING, true);
                }
                y += itemH + gap;
            }
        }

        // Scrollbar thumb
        if (listMaxScroll_ > 0.0f && h > 20.0f) {
            float trackH = h - 12.0f;
            float thumbH = std::max(28.0f, trackH * (h / (h + listMaxScroll_)));
            float thumbY = top + 6.0f + (trackH - thumbH) * (listScrollY_ / listMaxScroll_);
            FillRounded({pane.right - 6.0f, thumbY, pane.right - 2.0f, thumbY + thumbH}, 2.0f, Theme::BorderStrong);
        }

        rt_->PopAxisAlignedClip();
    }

    void PaintRightPane() {
        float left = static_cast<float>(kLeftPaneWidth);
        float top = static_cast<float>(kHeaderHeight + kFilterBarHeight);
        float paneW = std::max(200.0f, clientW_ - left);
        float paneH = std::max(0.0f, clientH_ - top);
        D2D1_RECT_F pane{left, top, clientW_, clientH_};

        rt_->PushAxisAlignedClip(pane, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

        if (selectedRecordIdx_ < 0 || selectedRecordIdx_ >= static_cast<int>(batch_.records.size())) {
            DrawTextLine(fmtBody_, L"请在左侧列表选择一名考生以查看详细审核诊断",
                         {left + 20.0f, top + 60.0f, clientW_ - 20.0f, top + 100.0f},
                         Theme::TextMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            rt_->PopAxisAlignedClip();
            return;
        }

        const auto& rec = batch_.records[selectedRecordIdx_];
        const float pad = 20.0f;
        const float cardW = std::max(300.0f, paneW - pad * 2.0f - 8.0f);
        const float x0 = left + pad;
        float y = top + pad - detailScrollY_;
        float contentStartY = y;

        // 1. Overview Card
        {
            Colors rc = RiskColors(rec.riskLevel);
            float cardPad = 18.0f;
            float innerW = cardW - cardPad * 2.0f;

            // Calculate tags wrapping height
            float tagX = x0 + cardPad;
            float tagHTotal = 0.0f;
            if (!rec.tags.empty()) {
                tagHTotal = 26.0f;
                for (const auto& t : rec.tags) {
                    float tw = MeasureTextWidth(fmtSmallBold_, t) + 20.0f;
                    if (tagX > x0 + cardPad && tagX + tw > x0 + cardW - cardPad) {
                        tagX = x0 + cardPad;
                        tagHTotal += 30.0f;
                    }
                    tagX += tw + 8.0f;
                }
            }

            float srcH = MeasureTextHeight(fmtSmall_, L"日志来源：" + rec.sourcePath, innerW - 110.0f);
            float ovH = 128.0f + srcH + (rec.tags.empty() ? 0.0f : (tagHTotal + 8.0f));
            D2D1_RECT_F card{x0, y, x0 + cardW, y + ovH};
            FillRounded(card, 12.0f, Theme::Surface, Theme::Border, 1.0f);

            // Big score badge top-right
            D2D1_RECT_F scoreBox{card.right - cardPad - 134.0f, y + 16.0f, card.right - cardPad, y + 76.0f};
            FillRounded(scoreBox, 10.0f, rc.bg, rc.border, 1.0f);
            DrawTextLine(fmtHero_, std::to_wstring(rec.riskScore),
                         {scoreBox.left, scoreBox.top + 6.0f, scoreBox.right, scoreBox.top + 38.0f},
                         rc.fg, DWRITE_TEXT_ALIGNMENT_CENTER);
            DrawTextLine(fmtSmallBold_, L"风险分 · " + RiskLabel(rec.riskLevel),
                         {scoreBox.left, scoreBox.top + 38.0f, scoreBox.right, scoreBox.bottom - 4.0f},
                         rc.fg, DWRITE_TEXT_ALIGNMENT_CENTER);

            // Candidate Title
            DrawTextLine(fmtTitle_, rec.candidate,
                         {x0 + cardPad, y + 16.0f, scoreBox.left - 14.0f, y + 42.0f},
                         Theme::TextPrimary, DWRITE_TEXT_ALIGNMENT_LEADING, true);

            // Key stats grid line
            std::wstring status = rec.forcedSubmit ? L"强制交卷" : (rec.submitted ? L"正常交卷" : L"未交卷/中断");
            std::wstring stats =
                L"会话: " + std::to_wstring(rec.sessionCount) + L"    " +
                L"交卷: " + status + L"    " +
                L"答卷/成绩: " + rec.answered + L" / " + rec.examScore + L"    " +
                L"切屏: " + std::to_wstring(rec.focusLossCount) + L" 次    " +
                L"离开: " + FormatSeconds(rec.awaySeconds);
            if (rec.isDevBuild) stats += L"    [DEV构建]";
            DrawTextLine(fmtBody_, stats,
                         {x0 + cardPad, y + 46.0f, scoreBox.left - 14.0f, y + 72.0f},
                         Theme::TextSecondary, DWRITE_TEXT_ALIGNMENT_LEADING, true);

            std::wstring trange = L"记录时段：" + (rec.startTime.empty() ? L"-" : rec.startTime) +
                                  L"  →  " + (rec.endTime.empty() ? L"-" : rec.endTime);
            DrawTextLine(fmtSmall_, trange,
                         {x0 + cardPad, y + 74.0f, card.right - cardPad, y + 94.0f},
                         Theme::TextMuted, DWRITE_TEXT_ALIGNMENT_LEADING, true);

            // Source path + Locate button
            D2D1_RECT_F locBtn{card.right - cardPad - 96.0f, y + 98.0f, card.right - cardPad, y + 124.0f};
            if (locBtn.bottom >= top && locBtn.top <= clientH_) {
                DrawButton(locBtn, L"定位源文件", HitId::BtnLocateFile, -1, false, false, !rec.sourcePath.empty());
            }
            DrawTextLine(fmtSmall_, L"日志来源：" + rec.sourcePath,
                         {x0 + cardPad, y + 102.0f, locBtn.left - 12.0f, y + 102.0f + srcH},
                         Theme::TextMuted);

            // Tags row
            if (!rec.tags.empty()) {
                float tx = x0 + cardPad;
                float ty = y + 114.0f + srcH;
                for (const auto& t : rec.tags) {
                    float tw = MeasureTextWidth(fmtSmallBold_, t) + 18.0f;
                    if (tx > x0 + cardPad && tx + tw > x0 + cardW - cardPad) {
                        tx = x0 + cardPad;
                        ty += 30.0f;
                    }
                    DrawPill(tx, ty, t, rc.fg, rc.bg, rc.border);
                    tx += tw + 8.0f;
                }
            }

            y += ovH + 16.0f;
        }

        // 2. Findings Section
        {
            std::wstring secTitle = L"问题定位与扣分依据 (" + std::to_wstring(rec.findings.size()) + L" 项)";
            DrawTextLine(fmtH2_, secTitle, {x0 + 2.0f, y, x0 + cardW, y + 24.0f}, Theme::TextPrimary);
            y += 30.0f;

            if (rec.findings.empty()) {
                D2D1_RECT_F okCard{x0, y, x0 + cardW, y + 54.0f};
                FillRounded(okCard, 10.0f, Theme::OkBg, Theme::OkBorder, 1.0f);
                DrawTextLine(fmtBodyBold_, L"未发现可疑作弊行为，日志中的进程、切屏与输入监控指标正常。",
                             {okCard.left + 16.0f, okCard.top + 17.0f, okCard.right - 16.0f, okCard.bottom},
                             Theme::OkFg);
                y += 54.0f + 18.0f;
            } else {
                for (const auto& f : rec.findings) {
                    uint32_t fg = f.severity >= 2 ? Theme::RiskFg : (f.severity == 1 ? Theme::WarnFg : Theme::Accent);
                    uint32_t bg = f.severity >= 2 ? Theme::RiskBg : (f.severity == 1 ? Theme::WarnBg : Theme::AccentSoft);
                    uint32_t bd = f.severity >= 2 ? Theme::RiskBorder : (f.severity == 1 ? Theme::WarnBorder : Theme::AccentBorder);

                    float innerW = cardW - 36.0f;
                    float sumH = MeasureTextHeight(fmtBodyBold_, f.summary, innerW - 92.0f);
                    std::wstring evText;
                    for (size_t i = 0; i < f.evidences.size(); ++i) {
                        if (i > 0) evText += L"\n";
                        evText += L"• " + f.evidences[i];
                    }
                    float evH = evText.empty() ? 0.0f : MeasureTextHeight(fmtSmall_, evText, innerW);
                    float fh = 16.0f + 22.0f + 6.0f + sumH + (evText.empty() ? 0.0f : (8.0f + evH)) + 14.0f;

                    D2D1_RECT_F fCard{x0, y, x0 + cardW, y + fh};
                    if (fCard.bottom >= top && fCard.top <= clientH_) {
                        FillRounded(fCard, 10.0f, Theme::Surface, Theme::Border, 1.0f);
                        FillRounded({fCard.left + 1.0f, fCard.top + 10.0f, fCard.left + 5.0f, fCard.bottom - 10.0f}, 2.0f, fg);

                        // Category pill & points pill
                        float catW = 0.0f;
                        DrawPill(fCard.left + 16.0f, fCard.top + 12.0f, f.category, fg, bg, bd, &catW);
                        if (f.points > 0) {
                            std::wstring pts = L"+" + std::to_wstring(f.points) + L" 风险分";
                            float pw = MeasureTextWidth(fmtSmallBold_, pts) + 18.0f;
                            DrawPill(fCard.right - 16.0f - pw, fCard.top + 12.0f, pts, fg, bg, bd);
                        }

                        float sumY = fCard.top + 42.0f;
                        DrawTextLine(fmtBodyBold_, f.summary,
                                     {fCard.left + 16.0f, sumY, fCard.right - 16.0f, sumY + sumH + 2.0f},
                                     Theme::TextPrimary);

                        if (!evText.empty()) {
                            float evY = sumY + sumH + 8.0f;
                            DrawTextLine(fmtSmall_, evText,
                                         {fCard.left + 18.0f, evY, fCard.right - 16.0f, evY + evH + 2.0f},
                                         Theme::TextSecondary);
                        }
                    }
                    y += fh + 10.0f;
                }
                y += 8.0f;
            }
        }

        // 3. Timeline Section
        {
            int totalTl = static_cast<int>(rec.timeline.size());
            int shownTl = 0;
            for (const auto& t : rec.timeline) {
                if (!anomalyOnlyTimeline_ || t.severity > 0) ++shownTl;
            }

            std::wstring tlTitle = L"事件时间线 (" + std::to_wstring(shownTl) + L"/" + std::to_wstring(totalTl) + L" 条)";
            DrawTextLine(fmtH2_, tlTitle, {x0 + 2.0f, y + 4.0f, x0 + cardW - 140.0f, y + 28.0f}, Theme::TextPrimary);

            D2D1_RECT_F togBtn{x0 + cardW - 122.0f, y, x0 + cardW, y + 28.0f};
            if (togBtn.bottom >= top && togBtn.top <= clientH_) {
                DrawButton(togBtn, anomalyOnlyTimeline_ ? L"显示全部事件" : L"仅看风险事件",
                           HitId::BtnToggleAnomalyOnly, -1, false, anomalyOnlyTimeline_, true);
            }
            y += 36.0f;

            // Timeline container card
            std::vector<const auditor::TimelineItem*> visibleItems;
            visibleItems.reserve(shownTl);
            for (const auto& t : rec.timeline) {
                if (!anomalyOnlyTimeline_ || t.severity > 0) visibleItems.push_back(&t);
            }

            if (visibleItems.empty()) {
                D2D1_RECT_F emptyCard{x0, y, x0 + cardW, y + 52.0f};
                FillRounded(emptyCard, 10.0f, Theme::Surface, Theme::Border, 1.0f);
                DrawTextLine(fmtBody_, L"当前过滤条件下无时间线事件。",
                             {emptyCard.left + 16.0f, emptyCard.top + 16.0f, emptyCard.right - 16.0f, emptyCard.bottom},
                             Theme::TextMuted);
                y += 52.0f;
            } else {
                const float timeColW = 74.0f;
                const float codeColW = 104.0f;
                const float descColX = 16.0f + timeColW + codeColW + 12.0f;
                const float descColW = std::max(120.0f, cardW - descColX - 16.0f);

                for (size_t i = 0; i < visibleItems.size(); ++i) {
                    const auto& item = *visibleItems[i];
                    std::wstring combined = item.desc;
                    if (!item.detail.empty()) {
                        combined += L"  —  " + item.detail;
                    }
                    float textH = MeasureTextHeight(fmtSmall_, combined, descColW);
                    float rowH = std::max(34.0f, textH + 16.0f);

                    D2D1_RECT_F row{x0, y, x0 + cardW, y + rowH};
                    if (row.bottom >= top && row.top <= clientH_) {
                        uint32_t rowBg = (item.severity >= 2) ? Theme::RiskBg
                                       : (item.severity == 1 ? Theme::WarnBg : Theme::Surface);
                        uint32_t rowBd = (item.severity >= 2) ? Theme::RiskBorder
                                       : (item.severity == 1 ? Theme::WarnBorder : Theme::Border);
                        FillRounded(row, 8.0f, rowBg, rowBd, 1.0f);

                        DrawTextLine(fmtMono_, item.time.empty() ? L"--:--:--" : item.time,
                                     {row.left + 14.0f, row.top + 9.0f, row.left + 14.0f + timeColW, row.bottom},
                                     Theme::TextSecondary);

                        uint32_t codeFg = (item.severity >= 2) ? Theme::RiskFg
                                        : (item.severity == 1 ? Theme::WarnFg : Theme::TextSecondary);
                        uint32_t codeBg = (item.severity == 0) ? Theme::SurfaceMuted : Theme::Surface;
                        D2D1_RECT_F codeR{row.left + 14.0f + timeColW, row.top + 6.0f,
                                          row.left + 14.0f + timeColW + codeColW - 8.0f, row.top + 28.0f};
                        FillRounded(codeR, 5.0f, codeBg, rowBd, 1.0f);
                        DrawTextLine(fmtSmallBold_, item.code, {codeR.left + 4.0f, codeR.top + 3.0f, codeR.right - 4.0f, codeR.bottom},
                                     codeFg, DWRITE_TEXT_ALIGNMENT_CENTER, true);

                        DrawTextLine(fmtSmall_, combined,
                                     {row.left + descColX, row.top + 8.0f, row.right - 14.0f, row.bottom - 4.0f},
                                     item.severity >= 2 ? Theme::RiskFg : Theme::TextPrimary);
                    }
                    y += rowH + 6.0f;
                }
            }
        }

        float totalContentH = (y - contentStartY) + pad * 2.0f;
        detailMaxScroll_ = std::max(0.0f, totalContentH - paneH);
        if (detailScrollY_ > detailMaxScroll_) {
            detailScrollY_ = detailMaxScroll_;
        }

        // Scrollbar thumb
        if (detailMaxScroll_ > 0.0f && paneH > 20.0f) {
            float trackH = paneH - 12.0f;
            float thumbH = std::max(32.0f, trackH * (paneH / (paneH + detailMaxScroll_)));
            float thumbY = top + 6.0f + (trackH - thumbH) * (detailScrollY_ / detailMaxScroll_);
            FillRounded({clientW_ - 7.0f, thumbY, clientW_ - 2.0f, thumbY + thumbH}, 2.5f, Theme::BorderStrong);
        }

        rt_->PopAxisAlignedClip();
    }

    void PaintToast() {
        float w = std::min(clientW_ - 40.0f, MeasureTextWidth(fmtBodyBold_, toastText_) + 44.0f);
        float h = 38.0f;
        float x = (clientW_ - w) * 0.5f;
        float y = clientH_ - h - 22.0f;
        D2D1_RECT_F r{x, y, x + w, y + h};
        uint32_t bg = toastIsError_ ? Theme::RiskFg : Theme::TextPrimary;
        FillRounded(r, 19.0f, bg);
        DrawTextLine(fmtBodyBold_, toastText_, {r.left + 16.0f, r.top + 10.0f, r.right - 16.0f, r.bottom},
                     Theme::Surface, DWRITE_TEXT_ALIGNMENT_CENTER, true);
    }

    std::pair<HitId, int> HitTest(float dipX, float dipY) const {
        for (auto it = hitZones_.rbegin(); it != hitZones_.rend(); ++it) {
            const auto& r = it->rect;
            if (dipX >= r.left && dipX <= r.right && dipY >= r.top && dipY <= r.bottom) {
                return {it->id, it->index};
            }
        }
        return {HitId::None, -1};
    }

    void UpdateCursor() {
        if (lastMouse_.x < 0) return;
        HCURSOR cur = LoadCursorW(nullptr, hoverId_ != HitId::None ? IDC_HAND : IDC_ARROW);
        SetCursor(cur);
    }

    void HandleClick(float dipX, float dipY) {
        auto [id, idx] = HitTest(dipX, dipY);
        switch (id) {
            case HitId::BtnOpenFiles:
                ActionSelectFiles();
                break;
            case HitId::BtnOpenFolder:
                ActionSelectFolder();
                break;
            case HitId::BtnLoadLocal:
                if (!localSampleLogs_.empty()) AddPaths(localSampleLogs_);
                break;
            case HitId::BtnToggleSplit:
                splitSessions_ = !splitSessions_;
                Reanalyze(false);
                ShowToast(splitSessions_ ? L"已切换为：按单次会话独立审核" : L"已切换为：按考生合并全部会话");
                break;
            case HitId::BtnExportCsv:
                ActionExportCsv();
                break;
            case HitId::BtnClear:
                loadedPaths_.clear();
                Reanalyze(true);
                ShowToast(L"已清空当前审核列表");
                break;
            case HitId::BtnLocateFile:
                ActionLocateSelectedFile();
                break;
            case HitId::BtnToggleAnomalyOnly:
                anomalyOnlyTimeline_ = !anomalyOnlyTimeline_;
                detailScrollY_ = 0.0f;
                InvalidateRect(hwnd_, nullptr, FALSE);
                break;
            case HitId::FilterAll:
                filterMode_ = -1;
                ApplyFilter();
                listScrollY_ = 0.0f;
                InvalidateRect(hwnd_, nullptr, FALSE);
                break;
            case HitId::FilterHigh:
                filterMode_ = 3;
                ApplyFilter();
                listScrollY_ = 0.0f;
                InvalidateRect(hwnd_, nullptr, FALSE);
                break;
            case HitId::FilterSuspicious:
                filterMode_ = 2;
                ApplyFilter();
                listScrollY_ = 0.0f;
                InvalidateRect(hwnd_, nullptr, FALSE);
                break;
            case HitId::FilterNotice:
                filterMode_ = 1;
                ApplyFilter();
                listScrollY_ = 0.0f;
                InvalidateRect(hwnd_, nullptr, FALSE);
                break;
            case HitId::FilterPass:
                filterMode_ = 0;
                ApplyFilter();
                listScrollY_ = 0.0f;
                InvalidateRect(hwnd_, nullptr, FALSE);
                break;
            case HitId::CandidateItem:
                if (idx >= 0 && idx < static_cast<int>(batch_.records.size()) && idx != selectedRecordIdx_) {
                    selectedRecordIdx_ = idx;
                    detailScrollY_ = 0.0f;
                    InvalidateRect(hwnd_, nullptr, FALSE);
                }
                break;
            default:
                break;
        }
    }

    LRESULT WndProc(UINT msg, WPARAM wParam, LPARAM lParam) {
        switch (msg) {
            case WM_SIZE: {
                if (rt_) {
                    UINT pxW = std::max(1, static_cast<int>(LOWORD(lParam)));
                    UINT pxH = std::max(1, static_cast<int>(HIWORD(lParam)));
                    clientW_ = static_cast<float>(pxW) / dpiScale_;
                    clientH_ = static_cast<float>(pxH) / dpiScale_;
                    rt_->Resize(D2D1::SizeU(pxW, pxH));
                }
                InvalidateRect(hwnd_, nullptr, FALSE);
                return 0;
            }
            case WM_DPICHANGED: {
                UINT dpi = HIWORD(wParam);
                dpiScale_ = dpi > 0 ? static_cast<float>(dpi) / 96.0f : 1.0f;
                auto* suggested = reinterpret_cast<RECT*>(lParam);
                SetWindowPos(hwnd_, nullptr, suggested->left, suggested->top,
                             suggested->right - suggested->left,
                             suggested->bottom - suggested->top,
                             SWP_NOZORDER | SWP_NOACTIVATE);
                DiscardRenderTarget();
                InvalidateRect(hwnd_, nullptr, FALSE);
                return 0;
            }
            case WM_ERASEBKGND:
                return 1;
            case WM_PAINT: {
                PAINTSTRUCT ps{};
                BeginPaint(hwnd_, &ps);
                Paint();
                EndPaint(hwnd_, &ps);
                return 0;
            }
            case WM_MOUSEMOVE: {
                lastMouse_.x = GET_X_LPARAM(lParam);
                lastMouse_.y = GET_Y_LPARAM(lParam);
                float dipX = static_cast<float>(lastMouse_.x) / dpiScale_;
                float dipY = static_cast<float>(lastMouse_.y) / dpiScale_;
                auto [id, idx] = HitTest(dipX, dipY);
                if (id != hoverId_ || idx != hoverIndex_) {
                    hoverId_ = id;
                    hoverIndex_ = idx;
                    InvalidateRect(hwnd_, nullptr, FALSE);
                }
                UpdateCursor();
                return 0;
            }
            case WM_LBUTTONUP: {
                float dipX = static_cast<float>(GET_X_LPARAM(lParam)) / dpiScale_;
                float dipY = static_cast<float>(GET_Y_LPARAM(lParam)) / dpiScale_;
                HandleClick(dipX, dipY);
                return 0;
            }
            case WM_MOUSEWHEEL: {
                POINT pt{GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
                ScreenToClient(hwnd_, &pt);
                float dipX = static_cast<float>(pt.x) / dpiScale_;
                float dipY = static_cast<float>(pt.y) / dpiScale_;
                short delta = GET_WHEEL_DELTA_WPARAM(wParam);
                float step = -static_cast<float>(delta) * (60.0f / static_cast<float>(WHEEL_DELTA));
                if (dipY > static_cast<float>(kHeaderHeight + kFilterBarHeight)) {
                    if (dipX < static_cast<float>(kLeftPaneWidth)) {
                        float next = std::clamp(listScrollY_ + step, 0.0f, listMaxScroll_);
                        if (next != listScrollY_) {
                            listScrollY_ = next;
                            InvalidateRect(hwnd_, nullptr, FALSE);
                        }
                    } else {
                        float next = std::clamp(detailScrollY_ + step, 0.0f, detailMaxScroll_);
                        if (next != detailScrollY_) {
                            detailScrollY_ = next;
                            InvalidateRect(hwnd_, nullptr, FALSE);
                        }
                    }
                }
                return 0;
            }
            case WM_KEYDOWN: {
                if (wParam == VK_UP || wParam == VK_DOWN) {
                    if (!filteredIndices_.empty()) {
                        auto it = std::find(filteredIndices_.begin(), filteredIndices_.end(), selectedRecordIdx_);
                        int pos = (it == filteredIndices_.end()) ? 0 : static_cast<int>(it - filteredIndices_.begin());
                        int nextPos = (wParam == VK_UP) ? std::max(0, pos - 1)
                                                        : std::min(static_cast<int>(filteredIndices_.size()) - 1, pos + 1);
                        int nextIdx = filteredIndices_[nextPos];
                        if (nextIdx != selectedRecordIdx_) {
                            selectedRecordIdx_ = nextIdx;
                            detailScrollY_ = 0.0f;
                            InvalidateRect(hwnd_, nullptr, FALSE);
                        }
                    }
                    return 0;
                }
                break;
            }
            case WM_DROPFILES: {
                HDROP hDrop = reinterpret_cast<HDROP>(wParam);
                UINT count = DragQueryFileW(hDrop, 0xFFFFFFFF, nullptr, 0);
                std::vector<std::wstring> dropped;
                dropped.reserve(count);
                for (UINT i = 0; i < count; ++i) {
                    UINT len = DragQueryFileW(hDrop, i, nullptr, 0);
                    if (len > 0) {
                        std::wstring buf(len + 1, L'\0');
                        DragQueryFileW(hDrop, i, buf.data(), len + 1);
                        buf.resize(len);
                        dropped.push_back(std::move(buf));
                    }
                }
                DragFinish(hDrop);
                AddPaths(dropped);
                SetForegroundWindow(hwnd_);
                return 0;
            }
            case WM_TIMER:
                if (wParam == kTimerToast) {
                    KillTimer(hwnd_, kTimerToast);
                    toastText_.clear();
                    InvalidateRect(hwnd_, nullptr, FALSE);
                    return 0;
                }
                break;
            case WM_DESTROY:
                Cleanup();
                PostQuitMessage(0);
                return 0;
        }
        return DefWindowProcW(hwnd_, msg, wParam, lParam);
    }
};

} // namespace

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int nCmdShow) {
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::vector<std::wstring> initialPaths;
    if (argv) {
        for (int i = 1; i < argc; ++i) {
            if (argv[i] && argv[i][0] != L'\0') {
                initialPaths.emplace_back(argv[i]);
            }
        }
        LocalFree(argv);
    }

    LogAuditorWindow win;
    int exitCode = 1;
    if (win.Create(hInst, nCmdShow, initialPaths)) {
        exitCode = win.MessageLoop();
    }

    CoUninitialize();
    return exitCode;
}

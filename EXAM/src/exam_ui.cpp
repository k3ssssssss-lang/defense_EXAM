#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00

#include "exam_ui.h"
#include "resource.h"
#include "stealth_api.h"
#include "ui_theme.h"
#include "ui_factories.h"

#include <windowsx.h>
#include <algorithm>
#include <cstdio>
#include <cwchar>

namespace ui {

namespace {

constexpr UINT_PTR kTimerGuard = 1;
constexpr UINT_PTR kTimerClock = 2;
constexpr int kEditCtrlId = 2001;

constexpr float kTopBarH = 62.0f;
constexpr float kNavRailW = 236.0f;
#ifdef EXAM_DEV_BUILD
constexpr float kDrawerW = 450.0f;
#else
constexpr float kDrawerW = 420.0f;
#endif

template <typename T>
void SafeRelease(T*& p) {
    if (p) {
        p->Release();
        p = nullptr;
    }
}

std::wstring FormatTime(int totalSec) {
    if (totalSec < 0) totalSec = 0;
    int h = totalSec / 3600;
    int m = (totalSec % 3600) / 60;
    int s = totalSec % 60;
    wchar_t buf[32];
    if (h > 0) {
        std::swprintf(buf, 32, L"%02d:%02d:%02d", h, m, s);
    } else {
        std::swprintf(buf, 32, L"%02d:%02d", m, s);
    }
    return std::wstring(buf);
}

std::wstring FormatInt(long v) {
    wchar_t buf[32];
    std::swprintf(buf, 32, L"%ld", v);
    return std::wstring(buf);
}

bool PointInRectF(const D2D1_RECT_F& r, float x, float y) {
    return x >= r.left && x <= r.right && y >= r.top && y <= r.bottom;
}

} // namespace

ExamWindow::ExamWindow(guard::AntiCheatEngine& engine, exam::ExamPaper paper)
    : engine_(engine), paper_(std::move(paper)), state_(exam::CreateInitialState(paper_)) {}

ExamWindow::~ExamWindow() {
    DiscardRenderTarget();
    SafeRelease(fmtTitle_);
    SafeRelease(fmtSubtitle_);
    SafeRelease(fmtBody_);
    SafeRelease(fmtBodyBold_);
    SafeRelease(fmtStem_);
    SafeRelease(fmtSmall_);
    SafeRelease(fmtSmallBold_);
    SafeRelease(fmtMono_);
    SafeRelease(fmtCenter_);
    SafeRelease(fmtCenterBold_);
    SafeRelease(fmtCaption_);
    SafeRelease(fmtTimer_);
    SafeRelease(fmtSmallCenter_);
    SafeRelease(fmtBodyBoldR_);
    SafeRelease(fmtStatNum_);
    SafeRelease(fmtHeadline_);
    SafeRelease(fmtBodyCenter_);
    glyphs_.Release();
    SafeRelease(dwFactory_);
    SafeRelease(d2dFactory_);
    if (editFont_) { DeleteObject(editFont_); editFont_ = nullptr; }
    if (editBgBrush_) { DeleteObject(editBgBrush_); editBgBrush_ = nullptr; }
}

int ExamWindow::DipToPx(float dip) const {
    return MulDiv(static_cast<int>(dip + 0.5f), static_cast<int>(dpi_), 96);
}

float ExamWindow::PxToDip(int px) const {
    return static_cast<float>(px) * 96.0f / static_cast<float>(dpi_);
}

bool ExamWindow::InitDeviceIndependentResources() {
    if (FAILED(CreateD2DFactorySafe(&d2dFactory_))) {
        return false;
    }
    if (FAILED(CreateDWriteFactorySafe(&dwFactory_))) {
        return false;
    }
    if (!glyphs_.Init(d2dFactory_)) {
        return false;
    }

    auto makeFmt = [&](const wchar_t* family, float size, DWRITE_FONT_WEIGHT weight,
                       DWRITE_TEXT_ALIGNMENT align, DWRITE_PARAGRAPH_ALIGNMENT valign,
                       IDWriteTextFormat** out) -> bool {
        HRESULT hr = dwFactory_->CreateTextFormat(
            family, nullptr, weight, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
            size, L"zh-CN", out);
        if (FAILED(hr) || !*out) return false;
        (*out)->SetTextAlignment(align);
        (*out)->SetParagraphAlignment(valign);
        return true;
    };

    const wchar_t* uiFont = L"Microsoft YaHei UI";
    bool ok =
        makeFmt(uiFont, 16.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtTitle_) &&
        makeFmt(uiFont, 11.5f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtSubtitle_) &&
        makeFmt(uiFont, 14.0f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtBody_) &&
        makeFmt(uiFont, 14.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtBodyBold_) &&
        makeFmt(uiFont, 17.0f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR, &fmtStem_) &&
        makeFmt(uiFont, 12.0f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtSmall_) &&
        makeFmt(uiFont, 12.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtSmallBold_) &&
        makeFmt(L"Consolas", 14.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtMono_) &&
        makeFmt(uiFont, 13.0f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtCenter_) &&
        makeFmt(uiFont, 13.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtCenterBold_) &&
        makeFmt(uiFont, 11.5f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtCaption_) &&
        makeFmt(L"Consolas", 19.0f, DWRITE_FONT_WEIGHT_BOLD, DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtTimer_) &&
        makeFmt(uiFont, 12.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtSmallCenter_) &&
        makeFmt(uiFont, 14.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtBodyBoldR_) &&
        makeFmt(uiFont, 22.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtStatNum_) &&
        makeFmt(uiFont, 19.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtHeadline_) &&
        makeFmt(uiFont, 14.0f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_NEAR, &fmtBodyCenter_);
    if (fmtCaption_) fmtCaption_->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
    if (fmtSmallCenter_) fmtSmallCenter_->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
    if (fmtTimer_) fmtTimer_->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);

    if (fmtSmall_) fmtSmall_->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
    if (fmtSmallBold_) fmtSmallBold_->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
    if (fmtTitle_) fmtTitle_->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
    if (fmtSubtitle_) fmtSubtitle_->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
    return ok;
}

bool ExamWindow::EnsureRenderTarget() {
    if (rt_) return true;
    if (!hwnd_ || !d2dFactory_) return false;

    RECT rc{};
    GetClientRect(hwnd_, &rc);
    D2D1_SIZE_U sz = D2D1::SizeU(
        static_cast<UINT32>(std::max<LONG>(1, rc.right - rc.left)),
        static_cast<UINT32>(std::max<LONG>(1, rc.bottom - rc.top)));

    D2D1_RENDER_TARGET_PROPERTIES props = D2D1::RenderTargetProperties();
    props.dpiX = static_cast<float>(dpi_);
    props.dpiY = static_cast<float>(dpi_);

    D2D1_HWND_RENDER_TARGET_PROPERTIES hwndProps = D2D1::HwndRenderTargetProperties(hwnd_, sz);
    if (FAILED(d2dFactory_->CreateHwndRenderTarget(props, hwndProps, &rt_))) {
        return false;
    }
    rt_->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
    if (FAILED(rt_->CreateSolidColorBrush(theme::TextPrimary, &brush_))) {
        DiscardRenderTarget();
        return false;
    }
    return true;
}

void ExamWindow::DiscardRenderTarget() {
    SafeRelease(brush_);
    SafeRelease(rt_);
}

void ExamWindow::UpdateDpi(UINT newDpi) {
    if (newDpi < 96) newDpi = 96;
    dpi_ = newDpi;
    if (rt_) {
        rt_->SetDpi(static_cast<float>(dpi_), static_cast<float>(dpi_));
    }
    if (editFont_) {
        DeleteObject(editFont_);
        editFont_ = nullptr;
    }
    editFont_ = CreateFontW(-MulDiv(11, static_cast<int>(dpi_), 72), 0, 0, 0, FW_NORMAL,
                            FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY,
                            0, L"Microsoft YaHei UI");
    if (editHwnd_ && editFont_) {
        SendMessageW(editHwnd_, WM_SETFONT, reinterpret_cast<WPARAM>(editFont_), TRUE);
        UpdateEditorPlacement();
    }
}

void ExamWindow::ApplyDwmStyling() {
    if (!hwnd_) return;
    const auto& api = stealth::GetApi();
    if (!api.DwmSetWindowAttribute) return;
    COLORREF captionColor = RGB(246, 248, 250);
    COLORREF textColor = RGB(15, 23, 42);
    api.DwmSetWindowAttribute(hwnd_, 35, &captionColor, sizeof(captionColor));
    api.DwmSetWindowAttribute(hwnd_, 36, &textColor, sizeof(textColor));
}

bool ExamWindow::CreateAndShow(HINSTANCE inst, int nCmdShow) {
    if (!InitDeviceIndependentResources()) return false;

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = WndProcStatic;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = static_cast<HICON>(LoadImageW(inst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
                                              GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR));
    wc.hIconSm = static_cast<HICON>(LoadImageW(inst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
                                                GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));
    if (!wc.hIcon) wc.hIcon = LoadIconW(nullptr, IDI_APPLICATION);
    wc.hbrBackground = nullptr;
    wc.lpszClassName = L"ExamGuardMinimalClient";
    RegisterClassExW(&wc);

    HDC hdc = GetDC(nullptr);
    dpi_ = static_cast<UINT>(GetDeviceCaps(hdc, LOGPIXELSY));
    ReleaseDC(nullptr, hdc);
    if (dpi_ < 96) dpi_ = 96;

    DWORD style = WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN;
#ifdef EXAM_DEV_BUILD
    RECT rc{ 0, 0, DipToPx(1340.0f), DipToPx(760.0f) };
#else
    RECT rc{ 0, 0, DipToPx(1140.0f), DipToPx(740.0f) };
#endif
    AdjustWindowRectEx(&rc, style, FALSE, 0);

    // 居中到主工作区
    RECT workArea{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0);
    int winW = rc.right - rc.left;
    int winH = rc.bottom - rc.top;
    int posX = workArea.left + std::max<int>(0, (workArea.right - workArea.left - winW) / 2);
    int posY = workArea.top + std::max<int>(0, (workArea.bottom - workArea.top - winH) / 2);

#ifdef EXAM_DEV_BUILD
    std::wstring winTitle = paper_.title + L"  [DEV 开发者调试版]";
#else
    std::wstring winTitle = paper_.title;
#endif
    hwnd_ = CreateWindowExW(0, wc.lpszClassName, winTitle.c_str(), style,
                            posX, posY, winW, winH, nullptr, nullptr, inst, this);
    if (!hwnd_) return false;

    // 尝试查询精准窗口 DPI（Win10 1607+）
    using GetDpiForWindowFn = UINT(WINAPI*)(HWND);
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (u32) {
        auto fn = reinterpret_cast<GetDpiForWindowFn>(
            reinterpret_cast<void*>(GetProcAddress(u32, "GetDpiForWindow")));
        if (fn) {
            UINT wdpi = fn(hwnd_);
            if (wdpi >= 96) dpi_ = wdpi;
        }
    }

    ApplyDwmStyling();
    CreateEditorControl();
    UpdateDpi(dpi_);

    // 先开启防截屏与钩子再显示窗口，杜绝第一帧泄露
    engine_.AttachAndProtect(hwnd_);
#ifdef EXAM_DEV_BUILD
    if (devNoProtect_) engine_.SetProtectionEnabled(false);
#endif
    const auto& api = stealth::GetApi();
    if (api.AddClipboardFormatListener) {
        api.AddClipboardFormatListener(hwnd_);
    }
#ifdef EXAM_DEV_BUILD
    seenLogSeq_ = engine_.Snapshot().totalLogSeq;
    readLogSeq_ = seenLogSeq_;
#endif
    examStartTickMs_ = GetTickCount64();

    if (startLocked_) {
        ToggleStrictLock();
    } else {
        ShowWindow(hwnd_, nCmdShow);
        UpdateWindow(hwnd_);
    }
    SyncEditorToCurrentQuestion();

    SetTimer(hwnd_, kTimerGuard, 250, nullptr);
    SetTimer(hwnd_, kTimerClock, 1000, nullptr);
    return true;
}

void ExamWindow::CreateEditorControl() {
    editBgBrush_ = CreateSolidBrush(RGB(255, 255, 255));
    editHwnd_ = CreateWindowExW(
        0, L"EDIT", L"",
        WS_CHILD | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN,
        0, 0, 100, 100, hwnd_, reinterpret_cast<HMENU>(static_cast<LONG_PTR>(kEditCtrlId)),
        GetModuleHandleW(nullptr), nullptr);

    if (editHwnd_) {
        SetWindowLongPtrW(editHwnd_, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(this));
        origEditProc_ = reinterpret_cast<WNDPROC>(
            SetWindowLongPtrW(editHwnd_, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(EditProcStatic)));
        SendMessageW(editHwnd_, EM_SETLIMITTEXT, 16000, 0);
    }
}

void ExamWindow::SyncEditorToCurrentQuestion() {
    if (!editHwnd_) return;
    const auto& q = paper_.questions[state_.currentIndex];
    bool isText = (q.type == exam::QuestionType::ShortAnswer || q.type == exam::QuestionType::CodeAnswer);
    if (isText) {
        SetWindowTextW(editHwnd_, state_.textAnswers[state_.currentIndex].c_str());
        SendMessageW(editHwnd_, EM_SETREADONLY, state_.submitted ? TRUE : FALSE, 0);
    }
    UpdateEditorPlacement();
}

void ExamWindow::SaveEditorToCurrentQuestion() {
    if (!editHwnd_) return;
    const auto& q = paper_.questions[state_.currentIndex];
    if (q.type != exam::QuestionType::ShortAnswer && q.type != exam::QuestionType::CodeAnswer) return;
    int len = GetWindowTextLengthW(editHwnd_);
    std::wstring text(len + 1, L'\0');
    GetWindowTextW(editHwnd_, text.data(), len + 1);
    text.resize(len);
    state_.textAnswers[state_.currentIndex] = std::move(text);
}

void ExamWindow::UpdateEditorPlacement() {
    if (!editHwnd_) return;
#ifdef EXAM_DEV_BUILD
    bool show = editorShouldBeVisible_ && !showSubmitModal_ && !showExitModal_ && !showStrikeModal_ && !engine_.Snapshot().shieldRequired;
#else
    bool show = editorShouldBeVisible_ && !showDrawer_ && !showSubmitModal_ && !showExitModal_ && !showStrikeModal_ && !engine_.Snapshot().shieldRequired;
#endif
    if (!show) {
        if (IsWindowVisible(editHwnd_)) ShowWindow(editHwnd_, SW_HIDE);
        return;
    }

    int x = DipToPx(editorDipRect_.left + 12.0f);
    int y = DipToPx(editorDipRect_.top + 10.0f);
    int w = std::max(40, DipToPx(editorDipRect_.right - editorDipRect_.left - 24.0f));
    int h = std::max(40, DipToPx(editorDipRect_.bottom - editorDipRect_.top - 20.0f));
    MoveWindow(editHwnd_, x, y, w, h, TRUE);
    if (!IsWindowVisible(editHwnd_)) {
        ShowWindow(editHwnd_, SW_SHOW);
        SetFocus(editHwnd_);
    }
}

int ExamWindow::RunMessageLoop() {
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}

LRESULT CALLBACK ExamWindow::WndProcStatic(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    ExamWindow* self = nullptr;
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
        self = static_cast<ExamWindow*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        self->hwnd_ = hwnd;
    } else {
        self = reinterpret_cast<ExamWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    }
    if (self) return self->HandleMessage(msg, wp, lp);
    return DefWindowProcW(hwnd, msg, wp, lp);
}

LRESULT CALLBACK ExamWindow::EditProcStatic(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto* self = reinterpret_cast<ExamWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (self) return self->HandleEditMessage(hwnd, msg, wp, lp);
    return DefWindowProcW(hwnd, msg, wp, lp);
}

LRESULT ExamWindow::HandleEditMessage(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_KEYDOWN) {
        bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
        bool alt = (GetKeyState(VK_MENU) & 0x8000) != 0;
        if (ctrl && wp == 'A') {
            SendMessageW(hwnd, EM_SETSEL, 0, -1);
            return 0;
        }
        if (alt && wp == VK_LEFT) {
            SelectQuestion(state_.currentIndex - 1);
            return 0;
        }
        if (alt && wp == VK_RIGHT) {
            SelectQuestion(state_.currentIndex + 1);
            return 0;
        }
        if (ctrl && wp == VK_RETURN && !state_.submitted) {
            SaveEditorToCurrentQuestion();
            showSubmitModal_ = true;
            UpdateEditorPlacement();
            InvalidateRect(hwnd_, nullptr, FALSE);
            return 0;
        }
    } else if (msg == WM_COPY || msg == WM_CUT) {
        LRESULT r = CallWindowProcW(origEditProc_, hwnd, msg, wp, lp);
        const auto& api = stealth::GetApi();
        if (api.GetClipboardSequenceNumber) lastInternalClipSeq_ = api.GetClipboardSequenceNumber();
        return r;
    } else if (msg == WM_PASTE) {
        const auto& api = stealth::GetApi();
        DWORD seq = api.GetClipboardSequenceNumber ? api.GetClipboardSequenceNumber() : lastInternalClipSeq_;
#ifdef EXAM_DEV_BUILD
        const bool blockExternal = engine_.IsStrictLock();
#else
        const bool blockExternal = true; // 正式版：无论是否锁定，一律只允许粘贴本答题框内复制的内容
#endif
        if (blockExternal && seq != lastInternalClipSeq_) {
            engine_.OnExternalPasteBlocked();
            ShowToast(L"考试中不能粘贴外部内容，只能粘贴本页答题框里复制的文字（E-430）", true);
            return 0;
        }
    }
    return CallWindowProcW(origEditProc_, hwnd, msg, wp, lp);
}

void ExamWindow::ToggleStrictLock() {
    bool enable = !engine_.IsStrictLock();
#ifndef EXAM_DEV_BUILD
    if (!enable) return; // 正式版锁定后不可由考生解除
#endif
    if (enable) {
        savedPlacement_.length = sizeof(WINDOWPLACEMENT);
        hasSavedPlacement_ = (GetWindowPlacement(hwnd_, &savedPlacement_) != FALSE);

        HMONITOR mon = MonitorFromWindow(hwnd_, MONITOR_DEFAULTTONEAREST);
        MONITORINFO mi{};
        mi.cbSize = sizeof(mi);
        GetMonitorInfoW(mon, &mi);

        LONG style = GetWindowLongW(hwnd_, GWL_STYLE);
        style &= ~(WS_CAPTION | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_SYSMENU);
        style |= WS_POPUP;
        SetWindowLongW(hwnd_, GWL_STYLE, style);
        SetWindowPos(hwnd_, HWND_TOPMOST,
                     mi.rcMonitor.left, mi.rcMonitor.top,
                     mi.rcMonitor.right - mi.rcMonitor.left,
                     mi.rcMonitor.bottom - mi.rcMonitor.top,
                     SWP_FRAMECHANGED | SWP_SHOWWINDOW);
        engine_.SetStrictLock(true);
        ShowToast(L"已进入考试锁定模式，祝你考试顺利", false);
    } else {
        engine_.SetStrictLock(false);
        LONG style = GetWindowLongW(hwnd_, GWL_STYLE);
        style &= ~WS_POPUP;
        style |= (WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN);
        SetWindowLongW(hwnd_, GWL_STYLE, style);
        SetWindowPos(hwnd_, HWND_NOTOPMOST, 0, 0, 0, 0,
                     SWP_NOMOVE | SWP_NOSIZE | SWP_FRAMECHANGED | SWP_SHOWWINDOW);
        if (hasSavedPlacement_) {
            SetWindowPlacement(hwnd_, &savedPlacement_);
        }
        ApplyDwmStyling();
        ShowToast(L"已退出竞赛全屏锁定模式", false);
    }
    InvalidateRect(hwnd_, nullptr, FALSE);
}

void ExamWindow::SelectQuestion(int idx) {
    if (idx < 0 || idx >= static_cast<int>(paper_.questions.size())) return;
    if (idx == state_.currentIndex) return;
    SaveEditorToCurrentQuestion();
    state_.currentIndex = idx;
    SyncEditorToCurrentQuestion();
    InvalidateRect(hwnd_, nullptr, FALSE);
}

void ExamWindow::SelectOption(int optIdx) {
    if (state_.submitted) return;
    const auto& q = paper_.questions[state_.currentIndex];
    if (q.type != exam::QuestionType::SingleChoice) return;
    if (optIdx < 0 || optIdx >= static_cast<int>(q.options.size())) return;
    state_.selectedOptions[state_.currentIndex] = optIdx;
    InvalidateRect(hwnd_, nullptr, FALSE);
}

void ExamWindow::ToggleFlagCurrent() {
    state_.flagged[state_.currentIndex] = !state_.flagged[state_.currentIndex];
    InvalidateRect(hwnd_, nullptr, FALSE);
}

void ExamWindow::PerformSubmit(bool forcedByFocusLoss) {
    if (state_.submitted) return;
    SaveEditorToCurrentQuestion();
    int score = 0;
    int answered = 0;
    for (size_t i = 0; i < paper_.questions.size(); ++i) {
        const auto& q = paper_.questions[i];
        if (q.type == exam::QuestionType::SingleChoice) {
            if (state_.selectedOptions[i] >= 0) {
                answered++;
                if (state_.selectedOptions[i] == q.correctOption) score += q.points;
            }
        } else if (!state_.textAnswers[i].empty()) {
            answered++;
        }
    }
    state_.totalScore = score;
    state_.submitted = true;
    showSubmitModal_ = false;
    showExitModal_ = false;
    if (forcedByFocusLoss) forcedSubmitted_ = true;
    if (editHwnd_) SendMessageW(editHwnd_, EM_SETREADONLY, TRUE, 0);

    const auto& snap = engine_.Snapshot();
    wchar_t buf[256];
    std::swprintf(buf, 256, L"EV-900 S=%d/%d A=%d/%zu I=%ld V=%ld F=%d",
                  score, state_.maxAutoScore, answered, paper_.questions.size(),
                  snap.injMouse + snap.injKbd, snap.virtMouse + snap.virtKbd, snap.focusLossCount);
    engine_.LogEvent(buf);
    if (forcedByFocusLoss) {
        wchar_t fbuf[64];
        std::swprintf(fbuf, 64, L"EV-901 F=%d", snap.focusLossCount);
        engine_.LogEvent(fbuf);
        ShowToast(L"切屏次数已超过 3 次，系统已自动强制交卷", true);
    } else {
        ShowToast(L"答卷已提交。可浏览作答情况，完成后点击右上角「退出考试」", false);
    }
    // 交卷后结束考中巡检：不再计切屏、不再弹安全遮罩，考生可以正常退出
    engine_.OnExamFinished();
    UpdateEditorPlacement();
    InvalidateRect(hwnd_, nullptr, FALSE);
}

void ExamWindow::CheckFocusStrikes() {
    int cnt = engine_.Snapshot().focusLossCount;
    if (cnt <= lastAlertedFocusCount_) return;
    lastAlertedFocusCount_ = cnt;
    if (state_.submitted) return;

#ifdef EXAM_DEV_BUILD
    if (cnt <= 3) {
        wchar_t tb[96];
        std::swprintf(tb, 96, L"[DEV] 第 %d / 3 次切屏提示（正式版超 3 次将强制交卷）", cnt);
        ShowToast(tb, true);
    } else {
        wchar_t eb[64];
        std::swprintf(eb, 64, L"EV-901 [DEV模拟] F=%d", cnt);
        engine_.LogEvent(eb);
        ShowToast(L"[DEV] 切屏已超过 3 次！正式版此处已触发强制交卷", true);
    }
#else
    if (cnt <= 3) {
        strikeModalCount_ = cnt;
        showStrikeModal_ = true;
        UpdateEditorPlacement();
    } else {
        PerformSubmit(true);
        strikeModalCount_ = cnt;
        showStrikeModal_ = true;
        UpdateEditorPlacement();
    }
#endif
}

void ExamWindow::ShowToast(const std::wstring& msg, bool isDanger) {
    toastMsg_ = msg;
    toastDanger_ = isDanger;
    toastExpireTick_ = GetTickCount() + 5000;
    InvalidateRect(hwnd_, nullptr, FALSE);
}

LRESULT ExamWindow::HandleMessage(UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_GETMINMAXINFO: {
        auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
        mmi->ptMinTrackSize.x = DipToPx(860.0f);
        mmi->ptMinTrackSize.y = DipToPx(600.0f);
        return 0;
    }

    case WM_DPICHANGED: {
        UINT newDpi = HIWORD(wp);
        UpdateDpi(newDpi);
        const auto* suggested = reinterpret_cast<const RECT*>(lp);
        SetWindowPos(hwnd_, nullptr, suggested->left, suggested->top,
                     suggested->right - suggested->left, suggested->bottom - suggested->top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        InvalidateRect(hwnd_, nullptr, FALSE);
        return 0;
    }

    case WM_SIZE: {
        UINT w = LOWORD(lp);
        UINT h = HIWORD(lp);
        widthDip_ = PxToDip(static_cast<int>(w));
        heightDip_ = PxToDip(static_cast<int>(h));
        if (rt_) {
            rt_->Resize(D2D1::SizeU(std::max<UINT>(1, w), std::max<UINT>(1, h)));
        }
        UpdateEditorPlacement();
        InvalidateRect(hwnd_, nullptr, FALSE);
        return 0;
    }

    case WM_PAINT: {
        PAINTSTRUCT ps{};
        BeginPaint(hwnd_, &ps);
        Render();
        EndPaint(hwnd_, &ps);
        return 0;
    }

    case WM_ERASEBKGND:
        return 1;

    case WM_CTLCOLOREDIT: {
        HDC hdc = reinterpret_cast<HDC>(wp);
        SetTextColor(hdc, RGB(15, 23, 42));
        SetBkColor(hdc, RGB(255, 255, 255));
        return reinterpret_cast<LRESULT>(editBgBrush_);
    }

    case WM_COMMAND: {
        if (LOWORD(wp) == kEditCtrlId && HIWORD(wp) == EN_CHANGE) {
            SaveEditorToCurrentQuestion();
            InvalidateRect(hwnd_, nullptr, FALSE);
        }
        return 0;
    }

    case WM_INPUT:
        engine_.OnRawInput(reinterpret_cast<HRAWINPUT>(lp));
        return DefWindowProcW(hwnd_, msg, wp, lp);

    case WM_DISPLAYCHANGE:
        engine_.OnDisplayChange(LOWORD(lp), HIWORD(lp));
        InvalidateRect(hwnd_, nullptr, FALSE);
        return 0;

    case WM_ACTIVATEAPP:
        if (wp == FALSE) {
            engine_.OnFocusLost();
            CheckFocusStrikes();
        } else {
            engine_.OnFocusRegained();
        }
        InvalidateRect(hwnd_, nullptr, FALSE);
        return 0;

    case WM_CLIPBOARDUPDATE:
        if (engine_.OnClipboardUpdate()) {
            ShowToast(L"检测到剪贴板新增截图图像（代码：E-435），已记录并清除", true);
            InvalidateRect(hwnd_, nullptr, FALSE);
        }
        return 0;

    case WM_SYSCOMMAND:
        if (engine_.IsStrictLock() && (wp & 0xFFF0) == SC_MINIMIZE) {
            ShowToast(L"竞赛锁定模式下禁止最小化窗口", true);
            return 0;
        }
        break;

    case WM_TIMER:
        if (wp == kTimerGuard) {
            engine_.Tick();
            CheckFocusStrikes();
#ifdef EXAM_DEV_BUILD
            const auto& snap = engine_.Snapshot();
            if (snap.totalLogSeq > seenLogSeq_) {
                seenLogSeq_ = snap.totalLogSeq;
                highlightNewUntilTick_ = GetTickCount() + 2500;
                if (autoPopLogs_ && !showDrawer_) {
                    showDrawer_ = true;
                    drawerLogScroll_ = 0;
                    UpdateEditorPlacement();
                }
            }
            if (showDrawer_) {
                readLogSeq_ = snap.totalLogSeq;
            }
#endif
            if (!toastMsg_.empty() && GetTickCount() > toastExpireTick_) {
                toastMsg_.clear();
            }
            InvalidateRect(hwnd_, nullptr, FALSE);
        } else if (wp == kTimerClock) {
            if (!state_.submitted && !engine_.Snapshot().screenLocked && examStartTickMs_ > 0) {
                // 扣除多屏暂停等“安全暂停”期间的时长，暂停不消耗考生作答时间
                ULONGLONG elapsedMs = GetTickCount64() - examStartTickMs_;
                ULONGLONG pausedMs = engine_.PausedMs();
                elapsedMs = (elapsedMs > pausedMs) ? (elapsedMs - pausedMs) : 0;
                ULONGLONG elapsedSec = elapsedMs / 1000ULL;
                int rem = std::max(0, paper_.durationSeconds - static_cast<int>(elapsedSec));
                if (rem != state_.remainingSeconds) {
                    state_.remainingSeconds = rem;
                    if (state_.remainingSeconds == 0) {
                        PerformSubmit();
                    } else {
                        InvalidateRect(hwnd_, nullptr, FALSE);
                    }
                }
            }
        }
        return 0;

    case WM_SETCURSOR:
        if (LOWORD(lp) == HTCLIENT) {
            SetCursor(LoadCursorW(nullptr, hovered_.kind != HitKind::None ? IDC_HAND : IDC_ARROW));
            return TRUE;
        }
        break;

    case WM_MOUSEMOVE: {
        if (!trackingMouse_) {
            TRACKMOUSEEVENT tme{ sizeof(TRACKMOUSEEVENT), TME_LEAVE, hwnd_, 0 };
            TrackMouseEvent(&tme);
            trackingMouse_ = true;
        }
        float x = PxToDip(GET_X_LPARAM(lp));
        float y = PxToDip(GET_Y_LPARAM(lp));
        HitBox h = HitTest(x, y);
        if (h.kind != hovered_.kind || h.index != hovered_.index) {
            hovered_ = h;
            InvalidateRect(hwnd_, nullptr, FALSE);
        }
        return 0;
    }

    case WM_MOUSELEAVE:
        trackingMouse_ = false;
        if (hovered_.kind != HitKind::None) {
            hovered_ = HitBox{};
            InvalidateRect(hwnd_, nullptr, FALSE);
        }
        return 0;

    case WM_MOUSEWHEEL: {
        if (showDrawer_) {
            int delta = GET_WHEEL_DELTA_WPARAM(wp);
            int step = (delta > 0) ? 2 : -2;
            int totalLogs = static_cast<int>(engine_.Snapshot().recentLogs.size());
#ifdef EXAM_DEV_BUILD
            int avail = std::max(0, totalLogs - static_cast<int>(std::min<size_t>(devLogClearIdx_, static_cast<size_t>(totalLogs))));
            int maxScroll = std::max(0, avail - 4);
#else
            int maxScroll = std::max(0, totalLogs - 6);
#endif
            drawerLogScroll_ = std::clamp(drawerLogScroll_ + step, 0, maxScroll);
            InvalidateRect(hwnd_, nullptr, FALSE);
        }
        return 0;
    }

    case WM_LBUTTONDOWN: {
        float x = PxToDip(GET_X_LPARAM(lp));
        float y = PxToDip(GET_Y_LPARAM(lp));
        HitBox h = HitTest(x, y);
        switch (h.kind) {
        case HitKind::NavQuestion:
            SelectQuestion(h.index);
            break;
        case HitKind::OptionCard:
            SelectOption(h.index);
            break;
        case HitKind::PrevBtn:
            SelectQuestion(state_.currentIndex - 1);
            break;
        case HitKind::NextBtn:
            SelectQuestion(state_.currentIndex + 1);
            break;
        case HitKind::FlagBtn:
            ToggleFlagCurrent();
            break;
        case HitKind::SubmitBtn:
            if (!state_.submitted) {
                SaveEditorToCurrentQuestion();
                showSubmitModal_ = true;
                UpdateEditorPlacement();
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            break;
        case HitKind::FinishExitBtn:
            if (state_.submitted) DestroyWindow(hwnd_);
            break;
        case HitKind::LockToggleBtn:
#ifdef EXAM_DEV_BUILD
            ToggleStrictLock();
#endif
            break;
        case HitKind::SecurityPill:
            showDrawer_ = !showDrawer_;
#ifdef EXAM_DEV_BUILD
            if (showDrawer_) {
                readLogSeq_ = engine_.Snapshot().totalLogSeq;
                drawerLogScroll_ = 0;
            }
#endif
            UpdateEditorPlacement();
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::DrawerClose:
            showDrawer_ = false;
            UpdateEditorPlacement();
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::DrawerToggleProtect:
            engine_.SetProtectionEnabled(!engine_.Snapshot().protectOk);
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::DrawerResetBtn:
            engine_.ResetCounters();
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::DrawerToggleAutoPop:
#ifdef EXAM_DEV_BUILD
            autoPopLogs_ = !autoPopLogs_;
            InvalidateRect(hwnd_, nullptr, FALSE);
#endif
            break;
        case HitKind::DrawerClearView:
#ifdef EXAM_DEV_BUILD
            devLogClearIdx_ = engine_.Snapshot().recentLogs.size();
            drawerLogScroll_ = 0;
            InvalidateRect(hwnd_, nullptr, FALSE);
#endif
            break;
        case HitKind::ModalConfirmSubmit:
            PerformSubmit();
            break;
        case HitKind::ModalCancelSubmit:
            showSubmitModal_ = false;
            UpdateEditorPlacement();
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::ModalConfirmExit:
            showExitModal_ = false;
            DestroyWindow(hwnd_);
            break;
        case HitKind::ModalCancelExit:
            showExitModal_ = false;
            UpdateEditorPlacement();
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::ModalDismissStrike:
            showStrikeModal_ = false;
            UpdateEditorPlacement();
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::ShieldResumeBtn:
            if (!engine_.RevalidateEnvironment()) {
                ShowToast(L"安全校验尚未通过，请先恢复合规环境", true);
            }
            UpdateEditorPlacement();
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::ShieldKillAndResumeBtn:
            if (engine_.CloseShieldOffendersAndRevalidate()) {
                ShowToast(L"已关闭冲突程序并恢复作答界面", false);
            } else {
                ShowToast(L"部分程序未能自动关闭，请检查或手动处理后重试", true);
            }
            UpdateEditorPlacement();
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::ToastDismiss:
            toastMsg_.clear();
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::None:
#ifndef EXAM_DEV_BUILD
            if (showDrawer_ && x < widthDip_ - kDrawerW) {
                showDrawer_ = false;
                UpdateEditorPlacement();
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
#else
            (void)x;
#endif
            break;
        }
        return 0;
    }

    case WM_RBUTTONDOWN: {
        float x = PxToDip(GET_X_LPARAM(lp));
        float y = PxToDip(GET_Y_LPARAM(lp));
        HitBox h = HitTest(x, y);
        if (h.kind == HitKind::NavQuestion && h.index >= 0 &&
            h.index < static_cast<int>(state_.flagged.size())) {
            state_.flagged[h.index] = !state_.flagged[h.index];
            InvalidateRect(hwnd_, nullptr, FALSE);
        }
        return 0;
    }

    case WM_KEYDOWN: {
        bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
        bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;

#ifdef EXAM_DEV_BUILD
        if (ctrl && shift && wp == 'L') {
            showDrawer_ = !showDrawer_;
            UpdateEditorPlacement();
            InvalidateRect(hwnd_, nullptr, FALSE);
            return 0;
        }
#else
        (void)shift;
#endif
        if (showStrikeModal_) {
            if (wp == VK_RETURN || wp == VK_ESCAPE) {
                showStrikeModal_ = false;
                UpdateEditorPlacement();
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return 0;
        }
        if (showExitModal_) {
            if (wp == VK_ESCAPE) {
                showExitModal_ = false;
                UpdateEditorPlacement();
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return 0;
        }
        if (showSubmitModal_) {
            if (wp == VK_ESCAPE) {
                showSubmitModal_ = false;
                UpdateEditorPlacement();
                InvalidateRect(hwnd_, nullptr, FALSE);
            } else if (wp == VK_RETURN) {
                PerformSubmit();
            }
            return 0;
        }
        if (wp == VK_ESCAPE && showDrawer_) {
            showDrawer_ = false;
            UpdateEditorPlacement();
            InvalidateRect(hwnd_, nullptr, FALSE);
            return 0;
        }
        if (ctrl && wp == VK_RETURN && !state_.submitted) {
            SaveEditorToCurrentQuestion();
            showSubmitModal_ = true;
            UpdateEditorPlacement();
            InvalidateRect(hwnd_, nullptr, FALSE);
            return 0;
        }

        const auto& q = paper_.questions[state_.currentIndex];
        if (q.type == exam::QuestionType::SingleChoice) {
            if (wp == VK_LEFT || wp == VK_UP) SelectQuestion(state_.currentIndex - 1);
            else if (wp == VK_RIGHT || wp == VK_DOWN) SelectQuestion(state_.currentIndex + 1);
            else if (wp == '1' || wp == 'A') SelectOption(0);
            else if (wp == '2' || wp == 'B') SelectOption(1);
            else if (wp == '3' || wp == 'C') SelectOption(2);
            else if (wp == '4' || wp == 'D') SelectOption(3);
            else if (wp == 'F') ToggleFlagCurrent();
        }
        return 0;
    }

    case WM_CLOSE:
        if (!state_.submitted) {
            SaveEditorToCurrentQuestion();
            showExitModal_ = true;
            UpdateEditorPlacement();
            InvalidateRect(hwnd_, nullptr, FALSE);
            return 0;
        }
        DestroyWindow(hwnd_);
        return 0;

    case WM_DESTROY: {
        const auto& api = stealth::GetApi();
        if (api.RemoveClipboardFormatListener) {
            api.RemoveClipboardFormatListener(hwnd_);
        }
        KillTimer(hwnd_, kTimerGuard);
        KillTimer(hwnd_, kTimerClock);
        engine_.Shutdown();
        PostQuitMessage(0);
        return 0;
    }
    }
    return DefWindowProcW(hwnd_, msg, wp, lp);
}

ExamWindow::HitBox ExamWindow::HitTest(float dipX, float dipY) const {
    for (auto it = hitBoxes_.rbegin(); it != hitBoxes_.rend(); ++it) {
        if (PointInRectF(it->rect, dipX, dipY)) return *it;
    }
    return HitBox{};
}

float ExamWindow::MeasureTextWidth(const std::wstring& s, IDWriteTextFormat* fmt, float maxW) {
    if (s.empty() || !dwFactory_ || !fmt) return 0.0f;
    IDWriteTextLayout* layout = nullptr;
    float w = 0.0f;
    if (SUCCEEDED(dwFactory_->CreateTextLayout(s.c_str(), static_cast<UINT32>(s.size()), fmt, maxW, 60.0f, &layout)) && layout) {
        DWRITE_TEXT_METRICS tm{};
        if (SUCCEEDED(layout->GetMetrics(&tm))) {
            w = tm.widthIncludingTrailingWhitespace;
        }
        layout->Release();
    }
    return w;
}

void ExamWindow::DrawElevatedCard(D2D1_RECT_F r, float radius, D2D1_COLOR_F fill, D2D1_COLOR_F border, float borderW) {
    // 三层柔和投影：贴边轮廓 + 近影 + 远影
    const float a[3] = { 0.035f, 0.045f, 0.05f };
    const float spread[3] = { 10.0f, 5.0f, 1.5f };
    const float dy[3] = { 8.0f, 3.0f, 1.0f };
    for (int i = 0; i < 3; ++i) {
        D2D1_RECT_F s{ r.left - spread[i] * 0.5f, r.top + dy[i] - spread[i] * 0.3f,
                       r.right + spread[i] * 0.5f, r.bottom + dy[i] + spread[i] * 0.5f };
        brush_->SetColor(HexColor(0x0F172A, a[i]));
        rt_->FillRoundedRectangle(D2D1::RoundedRect(s, radius + spread[i] * 0.5f, radius + spread[i] * 0.5f), brush_);
    }
    DrawRoundedCard(r, radius, fill, border, borderW);
}

void ExamWindow::DrawRoundedCard(D2D1_RECT_F r, float radius, D2D1_COLOR_F fill, D2D1_COLOR_F border, float borderW) {
    D2D1_ROUNDED_RECT rr = D2D1::RoundedRect(r, radius, radius);
    brush_->SetColor(fill);
    rt_->FillRoundedRectangle(rr, brush_);
    if (borderW > 0.0f && border.a > 0.0f) {
        // 描边向内收半个线宽，避免 1px 线落在像素缝上发虚
        float inset = borderW * 0.5f;
        D2D1_ROUNDED_RECT br = D2D1::RoundedRect(
            D2D1::RectF(r.left + inset, r.top + inset, r.right - inset, r.bottom - inset),
            std::max(0.0f, radius - inset), std::max(0.0f, radius - inset));
        brush_->SetColor(border);
        rt_->DrawRoundedRectangle(br, brush_, borderW);
    }
}

void ExamWindow::DrawPill(D2D1_RECT_F r, D2D1_COLOR_F fill, D2D1_COLOR_F border, D2D1_COLOR_F fg,
                          const std::wstring& text, IDWriteTextFormat* fmt, float radius) {
    float rad = std::min(radius, (r.bottom - r.top) * 0.5f);
    DrawRoundedCard(r, rad, fill, border, 1.0f);
    brush_->SetColor(fg);
    rt_->DrawText(text.c_str(), static_cast<UINT32>(text.size()), fmt, r, brush_);
}

void ExamWindow::DrawIconPill(D2D1_RECT_F r, D2D1_COLOR_F fill, D2D1_COLOR_F border, D2D1_COLOR_F fg,
                              Glyph g, const std::wstring& text, IDWriteTextFormat* fmt, float radius) {
    float rad = std::min(radius, (r.bottom - r.top) * 0.5f);
    DrawRoundedCard(r, rad, fill, border, border.a > 0.0f ? 1.0f : 0.0f);
    float ih = std::min(16.0f, (r.bottom - r.top) - 12.0f);
    float tw = MeasureTextWidth(text, fmt, 600.0f);
    float total = ih + 7.0f + tw;
    float x0 = r.left + std::max(10.0f, ((r.right - r.left) - total) * 0.5f);
    float cy = (r.top + r.bottom) * 0.5f;
    glyphs_.Draw(rt_, brush_, g, D2D1::RectF(x0, cy - ih * 0.5f, x0 + ih, cy + ih * 0.5f), fg, fill);
    brush_->SetColor(fg);
    rt_->DrawText(text.c_str(), static_cast<UINT32>(text.size()), fmt,
                  D2D1::RectF(x0 + ih + 7.0f, r.top, r.right - 6.0f, r.bottom), brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);
}

void ExamWindow::DrawButton(D2D1_RECT_F r, ButtonStyle style, bool hover, const std::wstring& text) {
    D2D1_COLOR_F fill = theme::Surface, border = theme::BorderStrong, fg = theme::TextPrimary;
    switch (style) {
    case ButtonStyle::Primary:
        fill = hover ? theme::AccentHover : theme::Accent;
        border = fill;
        fg = theme::Surface;
        break;
    case ButtonStyle::Secondary:
        fill = hover ? theme::SurfaceHover : theme::Surface;
        border = hover ? theme::AccentBorder : theme::BorderStrong;
        fg = theme::TextPrimary;
        break;
    case ButtonStyle::Danger:
        fill = hover ? theme::RiskFgHover : theme::RiskFg;
        border = fill;
        fg = theme::Surface;
        break;
    case ButtonStyle::DangerGhost:
        fill = hover ? theme::RiskBg : theme::Surface;
        border = hover ? theme::RiskFg : theme::RiskBorder;
        fg = theme::RiskFg;
        break;
    case ButtonStyle::Disabled:
        fill = theme::SurfaceMuted;
        border = theme::Border;
        fg = theme::TextMuted;
        break;
    }
    if (style == ButtonStyle::Primary || style == ButtonStyle::Danger) {
        // 实色按钮下方 1px 投影，增加可点击感
        D2D1_RECT_F sh{ r.left, r.top + 1.5f, r.right, r.bottom + 1.5f };
        brush_->SetColor(HexColor(0x0F172A, 0.10f));
        rt_->FillRoundedRectangle(D2D1::RoundedRect(sh, 9.0f, 9.0f), brush_);
    }
    DrawPill(r, fill, border, fg, text, fmtCenterBold_, 9.0f);
}

void ExamWindow::DrawIconBadge(D2D1_RECT_F r, D2D1_COLOR_F bg, D2D1_COLOR_F fg, Glyph g) {
    float s = std::min(r.right - r.left, r.bottom - r.top);
    D2D1_POINT_2F c{ (r.left + r.right) * 0.5f, (r.top + r.bottom) * 0.5f };
    brush_->SetColor(bg);
    rt_->FillEllipse(D2D1::Ellipse(c, s * 0.5f, s * 0.5f), brush_);
    float g2 = s * 0.5f;
    glyphs_.Draw(rt_, brush_, g, D2D1::RectF(c.x - g2 * 0.5f, c.y - g2 * 0.5f, c.x + g2 * 0.5f, c.y + g2 * 0.5f), fg, bg);
}

D2D1_RECT_F ExamWindow::DrawModalShell(float w, float h, float mw, float mh, int tone, Glyph g,
                                       const std::wstring& eyebrow, const std::wstring& title) {
    brush_->SetColor(theme::OverlayDim);
    rt_->FillRectangle(D2D1::RectF(0, 0, w, h), brush_);

    D2D1_COLOR_F fg = theme::Accent, bg = theme::AccentSoft;
    if (tone == 1) { fg = theme::WarnFg; bg = theme::WarnBg; }
    else if (tone == 2) { fg = theme::RiskFg; bg = theme::RiskBg; }
    else if (tone == 3) { fg = theme::OkFg; bg = theme::OkBg; }

    mw = std::min(mw, w - 40.0f);
    D2D1_RECT_F mr{ (w - mw) * 0.5f, (h - mh) * 0.5f, (w + mw) * 0.5f, (h + mh) * 0.5f };
    DrawElevatedCard(mr, 16.0f, theme::Surface, theme::Border, 1.0f);

    D2D1_RECT_F iconR{ mr.left + 28.0f, mr.top + 26.0f, mr.left + 72.0f, mr.top + 70.0f };
    DrawIconBadge(iconR, bg, fg, g);

    brush_->SetColor(fg);
    rt_->DrawText(eyebrow.c_str(), static_cast<UINT32>(eyebrow.size()), fmtSmallBold_,
                  D2D1::RectF(iconR.right + 16.0f, mr.top + 26.0f, mr.right - 28.0f, mr.top + 44.0f), brush_);
    brush_->SetColor(theme::TextPrimary);
    rt_->DrawText(title.c_str(), static_cast<UINT32>(title.size()), fmtTitle_,
                  D2D1::RectF(iconR.right + 16.0f, mr.top + 44.0f, mr.right - 28.0f, mr.top + 72.0f), brush_);
    return mr;
}

void ExamWindow::Render() {
    if (!EnsureRenderTarget()) return;

    std::vector<HitBox> hits;
    hits.reserve(48);

    rt_->BeginDraw();
    rt_->Clear(theme::BgCanvas);

    DrawNavRail(widthDip_, heightDip_, hits);
    DrawStage(widthDip_, heightDip_, hits);
    DrawTopBar(widthDip_, hits); // 最后绘制，使顶栏投影压在内容之上

    if (engine_.Snapshot().shieldRequired) {
        hits.clear();
#ifdef EXAM_DEV_BUILD
        float shieldW = showDrawer_ ? std::max(360.0f, widthDip_ - kDrawerW) : widthDip_;
        DrawSecurityShield(shieldW, heightDip_, hits);
        if (showDrawer_) {
            DrawDevLogSidebar(widthDip_, heightDip_, hits);
        }
#else
        DrawSecurityShield(widthDip_, heightDip_, hits);
        if (forcedSubmitted_ && showStrikeModal_) {
            DrawStrikeModal(widthDip_, heightDip_, hits);
        }
#endif
    } else {
#ifdef EXAM_DEV_BUILD
        if (showDrawer_) {
            DrawDevLogSidebar(widthDip_, heightDip_, hits);
        }
#endif
        if (showSubmitModal_) {
            DrawSubmitModal(widthDip_, heightDip_, hits);
        }
        if (showExitModal_) {
            DrawExitModal(widthDip_, heightDip_, hits);
        }
        if (showStrikeModal_) {
            DrawStrikeModal(widthDip_, heightDip_, hits);
        }
    }

    HRESULT hr = rt_->EndDraw();
    if (hr == static_cast<HRESULT>(D2DERR_RECREATE_TARGET)) {
        DiscardRenderTarget();
    }

    hitBoxes_ = std::move(hits);
    UpdateEditorPlacement();
}

void ExamWindow::DrawTopBar(float w, std::vector<HitBox>& hits) {
    // 顶栏：白底 + 底部细线 + 下方 4px 渐隐阴影
    brush_->SetColor(theme::Surface);
    rt_->FillRectangle(D2D1::RectF(0, 0, w, kTopBarH), brush_);
    for (int i = 0; i < 4; ++i) {
        brush_->SetColor(HexColor(0x0F172A, 0.028f - i * 0.006f));
        rt_->FillRectangle(D2D1::RectF(0, kTopBarH + i, w, kTopBarH + i + 1.0f), brush_);
    }
    brush_->SetColor(theme::Border);
    rt_->DrawLine(D2D1::Point2F(0, kTopBarH - 0.5f), D2D1::Point2F(w, kTopBarH - 0.5f), brush_, 1.0f);

    const auto& snap = engine_.Snapshot();
    const float btnTop = 14.0f, btnBot = kTopBarH - 14.0f;

    // 右侧控件自右向左排布，保证任意窗口宽度都不重叠
    float rx = w - 20.0f;

    // 1. 交卷按钮
    D2D1_RECT_F submitR{ rx - 104.0f, btnTop, rx, btnBot };
    if (state_.submitted) {
        DrawButton(submitR, ButtonStyle::Primary, hovered_.kind == HitKind::FinishExitBtn && hovered_.index == 0, L"退出考试");
        hits.push_back({ HitKind::FinishExitBtn, 0, submitR });
        D2D1_RECT_F doneR{ submitR.left - 10.0f - 96.0f, btnTop, submitR.left - 10.0f, btnBot };
        DrawIconPill(doneR, theme::OkBg, theme::OkBorder, theme::OkFg, Glyph::Check, L"已交卷", fmtBodyBold_, 9.0f);
        submitR.left = doneR.left;
    } else {
        DrawButton(submitR, ButtonStyle::Primary, hovered_.kind == HitKind::SubmitBtn && hovered_.index == 0, L"提交答卷");
        hits.push_back({ HitKind::SubmitBtn, 0, submitR });
    }
    rx = submitR.left - 10.0f;

    // 2. 锁定状态：开发版为可切换按钮；正式版只显示状态，考生无法解除
    bool locked = engine_.IsStrictLock();
#ifdef EXAM_DEV_BUILD
    D2D1_RECT_F lockR{ rx - 112.0f, btnTop, rx, btnBot };
    bool lockHov = (hovered_.kind == HitKind::LockToggleBtn);
    DrawIconPill(lockR,
                 locked ? theme::AccentSoft : (lockHov ? theme::SurfaceHover : theme::Surface),
                 locked ? theme::AccentBorder : theme::BorderStrong,
                 locked ? theme::Accent : theme::TextSecondary,
                 Glyph::Lock, locked ? L"退出锁定" : L"竞赛锁定", fmtBodyBold_, 9.0f);
    hits.push_back({ HitKind::LockToggleBtn, 0, lockR });
    rx = lockR.left - 10.0f;
#else
    if (locked) {
        D2D1_RECT_F lockR{ rx - 112.0f, btnTop, rx, btnBot };
        DrawIconPill(lockR, theme::AccentSoft, theme::AccentBorder, theme::Accent,
                     Glyph::Lock, L"锁定保护中", fmtSmallBold_, 9.0f);
        rx = lockR.left - 10.0f;
    }
#endif

    // 3. 倒计时卡片：时钟图标 + “剩余时间”小标签 + 等宽大数字
    D2D1_RECT_F timeR{ rx - 152.0f, btnTop - 3.0f, rx, btnBot + 3.0f };
    D2D1_COLOR_F tFg = theme::TextPrimary, tBg = theme::SurfaceMuted, tBd = theme::Border, tIcon = theme::TextSecondary;
    if (!state_.submitted) {
        if (state_.remainingSeconds <= 300) {
            tFg = theme::RiskFg; tBg = theme::RiskBg; tBd = theme::RiskBorder; tIcon = theme::RiskFg;
        } else if (state_.remainingSeconds <= 900) {
            tFg = theme::WarnFg; tBg = theme::WarnBg; tBd = theme::WarnBorder; tIcon = theme::WarnFg;
        }
    }
    DrawRoundedCard(timeR, 10.0f, tBg, tBd, 1.0f);
    float tcy = (timeR.top + timeR.bottom) * 0.5f;
    glyphs_.Draw(rt_, brush_, Glyph::Clock, D2D1::RectF(timeR.left + 12.0f, tcy - 9.0f, timeR.left + 30.0f, tcy + 9.0f), tIcon);
    brush_->SetColor(theme::TextMuted);
    const wchar_t* remLbl = snap.screenLocked ? L"已暂停" : L"剩余";
    rt_->DrawText(remLbl, static_cast<UINT32>(std::wcslen(remLbl)), fmtCaption_,
                  D2D1::RectF(timeR.left + 36.0f, timeR.top, timeR.left + 80.0f, timeR.bottom), brush_);
    std::wstring tText = FormatTime(state_.remainingSeconds);
    brush_->SetColor(tFg);
    rt_->DrawText(tText.c_str(), static_cast<UINT32>(tText.size()), fmtTimer_,
                  D2D1::RectF(timeR.left + 66.0f, timeR.top, timeR.right - 12.0f, timeR.bottom), brush_);
    rx = timeR.left - 12.0f;

    // 4. 安全状态胶囊
#ifdef EXAM_DEV_BUILD
    D2D1_COLOR_F sFg = theme::OkFg, sBg = theme::OkBg, sBd = theme::OkBorder;
    if (snap.verdictLevel == 2) {
        sFg = theme::RiskFg; sBg = theme::RiskBg; sBd = theme::RiskBorder;
    } else if (snap.verdictLevel == 1) {
        sFg = theme::WarnFg; sBg = theme::WarnBg; sBd = theme::WarnBorder;
    }
    float pillW = std::min(204.0f, std::max(150.0f, rx - 360.0f));
    if (rx - pillW > 300.0f) {
        D2D1_RECT_F secR{ rx - pillW, btnTop, rx, btnBot };
        bool secHov = (hovered_.kind == HitKind::SecurityPill);
        uint64_t unread = (!showDrawer_ && snap.totalLogSeq > readLogSeq_) ? (snap.totalLogSeq - readLogSeq_) : 0;
        std::wstring secText = L"DEV 日志";
        if (unread > 0) secText += L" +" + FormatInt(static_cast<long>(unread));
        else secText += L" · S" + FormatInt(snap.verdictLevel);
        secText += (showDrawer_ ? L" ▴" : L" ▾");
        DrawIconPill(secR, sBg, secHov ? sFg : sBd, sFg,
                     snap.verdictLevel == 0 ? Glyph::ShieldCheck : Glyph::Shield, secText, fmtSmallBold_, 999.0f);
        hits.push_back({ HitKind::SecurityPill, 0, secR });
        rx = secR.left - 16.0f;
    }
#else
    float pillW = 150.0f;
    if (rx - pillW > 300.0f) {
        D2D1_RECT_F secR{ rx - pillW, btnTop, rx, btnBot };
        D2D1_COLOR_F pFg = theme::OkFg, pBg = theme::OkBg, pBd = theme::OkBorder;
        std::wstring pTxt = L"安全监考中";
        Glyph pg = Glyph::ShieldCheck;
        if (forcedSubmitted_) {
            pFg = theme::RiskFg; pBg = theme::RiskBg; pBd = theme::RiskBorder;
            pTxt = L"已强制交卷";
            pg = Glyph::Shield;
        } else if (snap.focusLossCount > 0) {
            pFg = theme::WarnFg; pBg = theme::WarnBg; pBd = theme::WarnBorder;
            pTxt = L"切屏警示 " + FormatInt(snap.focusLossCount) + L"/3";
            pg = Glyph::Alert;
        }
        DrawIconPill(secR, pBg, pBd, pFg, pg, pTxt, fmtSmallBold_, 999.0f);
        rx = secR.left - 16.0f;
    }
#endif

    // 左侧：品牌标识块 + 考试标题 + 副标题
    D2D1_RECT_F brandR{ 20.0f, 13.0f, 56.0f, 49.0f };
    DrawRoundedCard(brandR, 10.0f, theme::Brand, theme::Brand, 0.0f);
    glyphs_.Draw(rt_, brush_, Glyph::ShieldCheck, D2D1::RectF(brandR.left + 8.0f, brandR.top + 8.0f, brandR.right - 8.0f, brandR.bottom - 8.0f),
                 theme::Surface, theme::Brand);

    float textL = brandR.right + 12.0f;
    float titleRight = std::max(textL + 120.0f, rx);
#ifdef EXAM_DEV_BUILD
    float tw = std::min(titleRight - textL - 70.0f, MeasureTextWidth(paper_.title, fmtTitle_, 600.0f));
    brush_->SetColor(theme::TextPrimary);
    rt_->DrawText(paper_.title.c_str(), static_cast<UINT32>(paper_.title.size()),
                  fmtTitle_, D2D1::RectF(textL, 10.0f, titleRight, 33.0f), brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);
    D2D1_RECT_F devR{ textL + tw + 8.0f, 13.0f, textL + tw + 8.0f + 46.0f, 31.0f };
    if (devR.right < titleRight) {
        DrawPill(devR, HexColor(0xF3E8FF), HexColor(0xD8B4FE), HexColor(0x7E22CE), L"DEV", fmtSmallCenter_, 6.0f);
    }
    const wchar_t* devSub = L"开发者测试构建 · 门禁仅记录不拦截 · Ctrl+Shift+L 日志侧栏";
    brush_->SetColor(theme::TextMuted);
    rt_->DrawText(devSub, static_cast<UINT32>(std::wcslen(devSub)),
                  fmtSubtitle_, D2D1::RectF(textL, 32.0f, titleRight, 51.0f), brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);
#else
    brush_->SetColor(theme::TextPrimary);
    rt_->DrawText(paper_.title.c_str(), static_cast<UINT32>(paper_.title.size()),
                  fmtTitle_, D2D1::RectF(textL, 10.0f, titleRight, 33.0f), brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);
    brush_->SetColor(theme::TextMuted);
    rt_->DrawText(paper_.subtitle.c_str(), static_cast<UINT32>(paper_.subtitle.size()),
                  fmtSubtitle_, D2D1::RectF(textL, 32.0f, titleRight, 51.0f), brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);
#endif
}

void ExamWindow::DrawNavRail(float /*w*/, float h, std::vector<HitBox>& hits) {
    D2D1_RECT_F railR{ 0.0f, kTopBarH, kNavRailW, h };
    brush_->SetColor(theme::Surface);
    rt_->FillRectangle(railR, brush_);
    brush_->SetColor(theme::Border);
    rt_->DrawLine(D2D1::Point2F(kNavRailW - 0.5f, kTopBarH), D2D1::Point2F(kNavRailW - 0.5f, h), brush_, 1.0f);

    // 进度统计
    int answered = 0, flaggedCnt = 0;
    const int total = static_cast<int>(paper_.questions.size());
    for (int i = 0; i < total; ++i) {
        const auto& q = paper_.questions[i];
        bool ok = (q.type == exam::QuestionType::SingleChoice)
                      ? (state_.selectedOptions[i] >= 0)
                      : (!state_.textAnswers[i].empty());
        if (ok) answered++;
        if (state_.flagged[i]) flaggedCnt++;
    }

    const float padL = 22.0f, padR = kNavRailW - 22.0f;
    float y = kTopBarH + 22.0f;

    brush_->SetColor(theme::TextPrimary);
    rt_->DrawText(L"答题卡", 3, fmtBodyBold_, D2D1::RectF(padL, y, padR, y + 22.0f), brush_);
    std::wstring cnt = FormatInt(answered) + L" / " + FormatInt(total);
    brush_->SetColor(theme::Accent);
    rt_->DrawText(cnt.c_str(), static_cast<UINT32>(cnt.size()), fmtBodyBoldR_, D2D1::RectF(padL, y, padR, y + 22.0f), brush_);
    y += 30.0f;

    // 作答进度条
    D2D1_RECT_F trackR{ padL, y, padR, y + 6.0f };
    DrawRoundedCard(trackR, 3.0f, theme::SurfaceMuted, theme::Border, 0.0f);
    if (total > 0 && answered > 0) {
        float ratio = std::clamp(static_cast<float>(answered) / static_cast<float>(total), 0.0f, 1.0f);
        D2D1_RECT_F fillR{ trackR.left, trackR.top, trackR.left + std::max(6.0f, (trackR.right - trackR.left) * ratio), trackR.bottom };
        DrawRoundedCard(fillR, 3.0f, state_.submitted ? theme::OkFg : theme::Accent, theme::Accent, 0.0f);
    }
    y += 14.0f;

    wchar_t prog[64];
    std::swprintf(prog, 64, L"未答 %d 题 · 标记 %d 题", total - answered, flaggedCnt);
    brush_->SetColor(theme::TextMuted);
    rt_->DrawText(prog, static_cast<UINT32>(std::wcslen(prog)), fmtCaption_, D2D1::RectF(padL, y, padR, y + 18.0f), brush_);
    y += 30.0f;

    // 题号网格（4 列，居中）
    const float cell = 40.0f, gap = 8.0f;
    const float gridW = 4 * cell + 3 * gap;
    const float startX = (kNavRailW - gridW) * 0.5f;
    const float startY = y;
    int rows = (total + 3) / 4;

    for (int i = 0; i < total; ++i) {
        int row = i / 4, col = i % 4;
        float cx = startX + col * (cell + gap);
        float cy = startY + row * (cell + gap);
        D2D1_RECT_F cr{ cx, cy, cx + cell, cy + cell };

        const auto& q = paper_.questions[i];
        bool isCur = (i == state_.currentIndex);
        bool isHov = (hovered_.kind == HitKind::NavQuestion && hovered_.index == i);
        bool isAns = (q.type == exam::QuestionType::SingleChoice)
                         ? (state_.selectedOptions[i] >= 0)
                         : (!state_.textAnswers[i].empty());

        D2D1_COLOR_F bg = isHov ? theme::SurfaceHover : theme::Surface;
        D2D1_COLOR_F bd = isHov ? theme::AccentBorder : theme::BorderStrong;
        D2D1_COLOR_F fg = theme::TextSecondary;
        float bw = 1.0f;

        if (state_.submitted && q.type == exam::QuestionType::SingleChoice && q.correctOption >= 0) {
            bool right = (state_.selectedOptions[i] == q.correctOption);
            bg = right ? theme::OkBg : theme::RiskBg;
            bd = right ? theme::OkBorder : theme::RiskBorder;
            fg = right ? theme::OkFg : theme::RiskFg;
        } else if (isAns) {
            bg = isHov ? theme::AccentHover : theme::Accent;
            bd = bg;
            fg = theme::Surface;
        } else if (isCur) {
            bg = theme::AccentSoft;
            bd = theme::Accent;
            fg = theme::Accent;
            bw = 1.6f;
        }

        if (isCur) {
            // 当前题外圈焦点环
            D2D1_RECT_F ring{ cr.left - 3.0f, cr.top - 3.0f, cr.right + 3.0f, cr.bottom + 3.0f };
            brush_->SetColor(theme::AccentRing);
            rt_->DrawRoundedRectangle(D2D1::RoundedRect(ring, 12.0f, 12.0f), brush_, 3.0f);
        }
        DrawRoundedCard(cr, 10.0f, bg, bd, bw);
        brush_->SetColor(fg);
        std::wstring num = FormatInt(static_cast<long>(i + 1));
        rt_->DrawText(num.c_str(), static_cast<UINT32>(num.size()), fmtCenterBold_, cr, brush_);

        // 标记复查：右上角琥珀色圆点（白描边）
        if (state_.flagged[i]) {
            D2D1_POINT_2F c = D2D1::Point2F(cr.right - 4.0f, cr.top + 4.0f);
            brush_->SetColor(theme::Surface);
            rt_->FillEllipse(D2D1::Ellipse(c, 6.0f, 6.0f), brush_);
            brush_->SetColor(theme::WarnDot);
            rt_->FillEllipse(D2D1::Ellipse(c, 4.5f, 4.5f), brush_);
        }

        hits.push_back({ HitKind::NavQuestion, i, cr });
    }

    // 图例
    float ly = startY + rows * (cell + gap) + 8.0f;
    struct LegendItem { int kind; const wchar_t* label; };
    const LegendItem legend[3] = { { 0, L"已答" }, { 1, L"未答" }, { 2, L"标记" } };
    float lx = startX;
    for (const auto& it : legend) {
        D2D1_RECT_F sw{ lx, ly + 4.0f, lx + 10.0f, ly + 14.0f };
        if (it.kind == 0) DrawRoundedCard(sw, 3.0f, theme::Accent, theme::Accent, 0.0f);
        else if (it.kind == 1) DrawRoundedCard(sw, 3.0f, theme::Surface, theme::BorderStrong, 1.0f);
        else {
            brush_->SetColor(theme::WarnDot);
            rt_->FillEllipse(D2D1::Ellipse(D2D1::Point2F(lx + 5.0f, ly + 9.0f), 4.5f, 4.5f), brush_);
        }
        brush_->SetColor(theme::TextMuted);
        rt_->DrawText(it.label, static_cast<UINT32>(std::wcslen(it.label)), fmtCaption_,
                      D2D1::RectF(lx + 15.0f, ly, lx + 60.0f, ly + 18.0f), brush_);
        lx += 62.0f;
    }

    // 底部快捷键卡片（按键帽样式）
    struct KeyRow { const wchar_t* key; const wchar_t* desc; };
#ifdef EXAM_DEV_BUILD
    const KeyRow keys[] = {
        { L"← →", L"切换题目" }, { L"1-4 / A-D", L"选择选项" },
        { L"F", L"标记复查" }, { L"Ctrl+Enter", L"提交答卷" }, { L"Ctrl+Shift+L", L"日志侧栏" } };
#else
    const KeyRow keys[] = {
        { L"← →", L"切换题目" }, { L"1-4 / A-D", L"选择选项" },
        { L"F", L"标记复查" }, { L"Ctrl+Enter", L"提交答卷" } };
#endif
    const int keyCount = static_cast<int>(sizeof(keys) / sizeof(keys[0]));
    float cardH = 38.0f + keyCount * 26.0f;
    D2D1_RECT_F hintR{ 16.0f, h - 16.0f - cardH, kNavRailW - 16.0f, h - 16.0f };
    if (hintR.top > ly + 30.0f) {
        DrawRoundedCard(hintR, 12.0f, theme::BgCanvas, theme::Border, 1.0f);
        brush_->SetColor(theme::TextSecondary);
        rt_->DrawText(L"快捷键", 3, fmtSmallBold_,
                      D2D1::RectF(hintR.left + 14.0f, hintR.top + 10.0f, hintR.right - 12.0f, hintR.top + 28.0f), brush_);
        float ky = hintR.top + 34.0f;
        for (int i = 0; i < keyCount; ++i) {
            float kw = std::max(26.0f, MeasureTextWidth(keys[i].key, fmtSmallCenter_, 160.0f) + 14.0f);
            D2D1_RECT_F capR{ hintR.left + 14.0f, ky, hintR.left + 14.0f + kw, ky + 20.0f };
            // 键帽：白底 + 底边加深
            D2D1_RECT_F capShadow{ capR.left, capR.top + 1.5f, capR.right, capR.bottom + 1.5f };
            DrawRoundedCard(capShadow, 5.0f, theme::BorderStrong, theme::BorderStrong, 0.0f);
            DrawRoundedCard(capR, 5.0f, theme::Surface, theme::BorderStrong, 1.0f);
            brush_->SetColor(theme::TextPrimary);
            rt_->DrawText(keys[i].key, static_cast<UINT32>(std::wcslen(keys[i].key)), fmtSmallCenter_, capR, brush_);
            brush_->SetColor(theme::TextSecondary);
            rt_->DrawText(keys[i].desc, static_cast<UINT32>(std::wcslen(keys[i].desc)), fmtCaption_,
                          D2D1::RectF(capR.right + 8.0f, ky, hintR.right - 10.0f, ky + 20.0f), brush_);
            ky += 26.0f;
        }
    }
}

void ExamWindow::DrawStage(float w, float h, std::vector<HitBox>& hits) {
    float areaLeft = kNavRailW;
#ifdef EXAM_DEV_BUILD
    float areaRight = showDrawer_ ? std::max(areaLeft + 320.0f, w - kDrawerW) : w;
#else
    float areaRight = w;
#endif
    float padX = std::max(32.0f, (areaRight - areaLeft - 800.0f) * 0.5f);
    float cardL = areaLeft + padX;
    float cardR = areaRight - padX;
    float curY = kTopBarH + 26.0f;

    // 交卷后成绩横幅
    if (state_.submitted) {
        D2D1_RECT_F sr{ cardL, curY, cardR, curY + 46.0f };
        wchar_t scoreText[160];
        if (forcedSubmitted_) {
            std::swprintf(scoreText, 160, L"切屏超限已强制交卷（第 %d 次） · 客观题得分 %d / %d",
                          strikeModalCount_, state_.totalScore, state_.maxAutoScore);
            DrawIconPill(sr, theme::RiskBg, theme::RiskBorder, theme::RiskFg, Glyph::Alert, scoreText, fmtBodyBold_, 12.0f);
        } else {
            std::swprintf(scoreText, 160, L"答卷已提交 · 客观题得分 %d / %d（简答 / 设计题待人工评分）",
                          state_.totalScore, state_.maxAutoScore);
            DrawIconPill(sr, theme::OkBg, theme::OkBorder, theme::OkFg, Glyph::Check, scoreText, fmtBodyBold_, 12.0f);
        }
        curY += 58.0f;
    }

    float bottomBarY = h - 70.0f;
    D2D1_RECT_F mainCard{ cardL, curY, cardR, bottomBarY - 18.0f };
    DrawElevatedCard(mainCard, 16.0f, theme::Surface, theme::Border, 1.0f);

    const auto& q = paper_.questions[state_.currentIndex];
    float innerL = mainCard.left + 32.0f;
    float innerR = mainCard.right - 32.0f;
    float y = mainCard.top + 24.0f;

    // 题号方块 + 题型/分值标签 + 标记按钮
    D2D1_RECT_F numR{ innerL, y, innerL + 34.0f, y + 34.0f };
    DrawRoundedCard(numR, 9.0f, theme::AccentSoft, theme::AccentBorder, 1.0f);
    std::wstring numText = FormatInt(state_.currentIndex + 1);
    brush_->SetColor(theme::Accent);
    rt_->DrawText(numText.c_str(), static_cast<UINT32>(numText.size()), fmtCenterBold_, numR, brush_);

    wchar_t qHeader[64];
    std::swprintf(qHeader, 64, L"第 %d 题 · 共 %zu 题", state_.currentIndex + 1, paper_.questions.size());
    brush_->SetColor(theme::TextMuted);
    rt_->DrawText(qHeader, static_cast<UINT32>(std::wcslen(qHeader)), fmtCaption_,
                  D2D1::RectF(numR.right + 12.0f, y - 1.0f, innerR - 120.0f, y + 16.0f), brush_);

    std::wstring typeLabel = (q.type == exam::QuestionType::SingleChoice) ? L"单选题"
                           : (q.type == exam::QuestionType::CodeAnswer)   ? L"简答 / 设计"
                                                                          : L"简答题";
    typeLabel += (q.points > 0) ? (L" · " + FormatInt(q.points) + L" 分") : std::wstring(L" · 不计客观分");
    brush_->SetColor(theme::TextPrimary);
    rt_->DrawText(typeLabel.c_str(), static_cast<UINT32>(typeLabel.size()), fmtSmallBold_,
                  D2D1::RectF(numR.right + 12.0f, y + 16.0f, innerR - 120.0f, y + 35.0f), brush_);

    bool isFlagged = state_.flagged[state_.currentIndex];
    bool flagHov = (hovered_.kind == HitKind::FlagBtn);
    D2D1_RECT_F flagR{ innerR - 108.0f, y + 2.0f, innerR, y + 32.0f };
    DrawIconPill(flagR,
                 isFlagged ? theme::WarnBg : (flagHov ? theme::SurfaceHover : theme::Surface),
                 isFlagged ? theme::WarnBorder : (flagHov ? theme::AccentBorder : theme::BorderStrong),
                 isFlagged ? theme::WarnFg : theme::TextSecondary,
                 Glyph::Flag, isFlagged ? L"已标记" : L"标记复查", fmtSmallBold_, 9.0f);
    hits.push_back({ HitKind::FlagBtn, 0, flagR });

    y += 50.0f;
    brush_->SetColor(theme::Border);
    rt_->DrawLine(D2D1::Point2F(innerL, y - 0.5f), D2D1::Point2F(innerR, y - 0.5f), brush_, 1.0f);
    y += 20.0f;

    // 题干（TextLayout 精确换行）
    IDWriteTextLayout* stemLayout = nullptr;
    float stemW = std::max(120.0f, innerR - innerL);
    float stemH = 44.0f;
    if (SUCCEEDED(dwFactory_->CreateTextLayout(
            q.prompt.c_str(), static_cast<UINT32>(q.prompt.size()),
            fmtStem_, stemW, 260.0f, &stemLayout)) && stemLayout) {
        DWRITE_TEXT_METRICS tm{};
        if (SUCCEEDED(stemLayout->GetMetrics(&tm))) {
            stemH = std::max(28.0f, tm.height + 6.0f);
        }
        brush_->SetColor(theme::TextPrimary);
        rt_->DrawTextLayout(D2D1::Point2F(innerL, y), stemLayout, brush_);
        stemLayout->Release();
    }
    y += stemH + 20.0f;

    if (q.type == exam::QuestionType::SingleChoice) {
        editorShouldBeVisible_ = false;
        static const wchar_t* kLetters[] = { L"A", L"B", L"C", L"D" };
        const float optH = 56.0f, optGap = 12.0f;
        int sel = state_.selectedOptions[state_.currentIndex];

        for (size_t k = 0; k < q.options.size() && k < 4; ++k) {
            D2D1_RECT_F orRect{ innerL, y, innerR, y + optH };
            if (orRect.bottom > mainCard.bottom - 16.0f) break;

            bool isSel = (sel == static_cast<int>(k));
            bool isHov = (hovered_.kind == HitKind::OptionCard && hovered_.index == static_cast<int>(k));

            D2D1_COLOR_F bg = isSel ? theme::AccentSoft : (isHov ? theme::SurfaceHover : theme::Surface);
            D2D1_COLOR_F bd = isSel ? theme::Accent : (isHov ? theme::AccentBorder : theme::Border);
            D2D1_COLOR_F badgeBg = isSel ? theme::Accent : theme::Surface;
            D2D1_COLOR_F badgeBd = isSel ? theme::Accent : (isHov ? theme::AccentBorder : theme::BorderStrong);
            D2D1_COLOR_F badgeFg = isSel ? theme::Surface : theme::TextSecondary;
            Glyph trail = Glyph::Check;
            D2D1_COLOR_F trailColor{ 0, 0, 0, 0 };
            if (isSel) trailColor = theme::Accent;

            if (state_.submitted && q.correctOption >= 0) {
                if (static_cast<int>(k) == q.correctOption) {
                    bg = theme::OkBg; bd = theme::OkBorder;
                    badgeBg = theme::OkFg; badgeBd = theme::OkFg; badgeFg = theme::Surface;
                    trail = Glyph::Check; trailColor = theme::OkFg;
                } else if (isSel) {
                    bg = theme::RiskBg; bd = theme::RiskBorder;
                    badgeBg = theme::RiskFg; badgeBd = theme::RiskFg; badgeFg = theme::Surface;
                    trail = Glyph::Cross; trailColor = theme::RiskFg;
                }
            }

            DrawRoundedCard(orRect, 12.0f, bg, bd, isSel ? 1.6f : 1.0f);

            // 选项字母圆标
            float cy = (orRect.top + orRect.bottom) * 0.5f;
            D2D1_RECT_F keyR{ orRect.left + 16.0f, cy - 15.0f, orRect.left + 46.0f, cy + 15.0f };
            DrawRoundedCard(keyR, 15.0f, badgeBg, badgeBd, 1.2f);
            brush_->SetColor(badgeFg);
            rt_->DrawText(kLetters[k], 1, fmtCenterBold_, keyR, brush_);

            brush_->SetColor(theme::TextPrimary);
            rt_->DrawText(q.options[k].c_str(), static_cast<UINT32>(q.options[k].size()), fmtBody_,
                          D2D1::RectF(keyR.right + 16.0f, orRect.top, orRect.right - 52.0f, orRect.bottom), brush_);

            if (trailColor.a > 0.0f) {
                glyphs_.Draw(rt_, brush_, trail, D2D1::RectF(orRect.right - 40.0f, cy - 11.0f, orRect.right - 18.0f, cy + 11.0f), trailColor);
            }

            hits.push_back({ HitKind::OptionCard, static_cast<int>(k), orRect });
            y += optH + optGap;
        }
    } else {
        editorShouldBeVisible_ = true;
        float edBottom = mainCard.bottom - 44.0f;
        if (edBottom < y + 80.0f) edBottom = y + 80.0f;
        editorDipRect_ = D2D1::RectF(innerL, y, innerR, edBottom);
        DrawRoundedCard(editorDipRect_, 12.0f, theme::Surface, theme::BorderStrong, 1.2f);

        wchar_t cntBuf[80];
        std::swprintf(cntBuf, 80, L"已输入 %zu 字 · 内容实时保存在本机 · 仅可粘贴本答题框内复制的文字",
                      state_.textAnswers[state_.currentIndex].size());
        brush_->SetColor(theme::TextMuted);
        rt_->DrawText(cntBuf, static_cast<UINT32>(std::wcslen(cntBuf)), fmtCaption_,
                      D2D1::RectF(innerL, edBottom + 10.0f, innerR, mainCard.bottom - 8.0f), brush_);
    }

    // 底部翻页栏
    bool hasPrev = state_.currentIndex > 0;
    bool hasNext = state_.currentIndex + 1 < static_cast<int>(paper_.questions.size());

    D2D1_RECT_F prevR{ cardL, bottomBarY, cardL + 112.0f, bottomBarY + 40.0f };
    DrawButton(prevR, hasPrev ? ButtonStyle::Secondary : ButtonStyle::Disabled,
               hasPrev && hovered_.kind == HitKind::PrevBtn, L"← 上一题");
    if (hasPrev) hits.push_back({ HitKind::PrevBtn, 0, prevR });

    D2D1_RECT_F nextR{ cardR - 112.0f, bottomBarY, cardR, bottomBarY + 40.0f };
    if (hasNext) {
        DrawButton(nextR, ButtonStyle::Primary, hovered_.kind == HitKind::NextBtn, L"下一题 →");
        hits.push_back({ HitKind::NextBtn, 0, nextR });
    } else if (!state_.submitted) {
        // 最后一题：主按钮直接变为“提交答卷”
        DrawButton(nextR, ButtonStyle::Primary, hovered_.kind == HitKind::SubmitBtn && hovered_.index == 1, L"提交答卷");
        hits.push_back({ HitKind::SubmitBtn, 1, nextR });
    } else {
        DrawButton(nextR, ButtonStyle::Primary, hovered_.kind == HitKind::FinishExitBtn && hovered_.index == 1, L"退出考试");
        hits.push_back({ HitKind::FinishExitBtn, 1, nextR });
    }

    // 底部中间：Toast 或页码进度点
    float midL = prevR.right + 16.0f;
    float midR = nextR.left - 16.0f;
    if (midR - midL >= 120.0f) {
        if (!toastMsg_.empty()) {
            std::wstring toastText = toastMsg_ + L"   ×";
            float tw = std::min(midR - midL, std::max(220.0f, MeasureTextWidth(toastText, fmtSmallBold_, midR - midL) + 56.0f));
            float cx = (midL + midR) * 0.5f;
            D2D1_RECT_F tr{ cx - tw * 0.5f, bottomBarY + 2.0f, cx + tw * 0.5f, bottomBarY + 38.0f };
            bool thov = (hovered_.kind == HitKind::ToastDismiss);
            DrawIconPill(tr,
                         toastDanger_ ? theme::RiskBg : theme::AccentSoft,
                         thov ? (toastDanger_ ? theme::RiskFg : theme::Accent)
                              : (toastDanger_ ? theme::RiskBorder : theme::AccentBorder),
                         toastDanger_ ? theme::RiskFg : theme::Accent,
                         toastDanger_ ? Glyph::Alert : Glyph::Info,
                         toastText, fmtSmallBold_, 999.0f);
            hits.push_back({ HitKind::ToastDismiss, 0, tr });
        } else {
            // 进度点：当前题为长条，已答为实心，未答为空心
            int n = static_cast<int>(paper_.questions.size());
            float dot = 8.0f, dgap = 8.0f, curW = 22.0f;
            float totalW = (n - 1) * (dot + dgap) + curW;
            if (totalW < midR - midL) {
                float x = (midL + midR - totalW) * 0.5f;
                float cy = bottomBarY + 20.0f;
                for (int i = 0; i < n; ++i) {
                    const auto& qi = paper_.questions[i];
                    bool ans = (qi.type == exam::QuestionType::SingleChoice)
                                   ? (state_.selectedOptions[i] >= 0) : !state_.textAnswers[i].empty();
                    bool cur = (i == state_.currentIndex);
                    float dw = cur ? curW : dot;
                    D2D1_RECT_F dr{ x, cy - dot * 0.5f, x + dw, cy + dot * 0.5f };
                    D2D1_COLOR_F c = cur ? theme::Accent : (ans ? theme::AccentBorder : theme::Border);
                    DrawRoundedCard(dr, dot * 0.5f, c, c, 0.0f);
                    x += dw + dgap;
                }
            }
        }
    }
}

#ifdef EXAM_DEV_BUILD
namespace {

struct DevEventDesc {
    int level = 0; // 0=常规, 1=警告, 2=高风险
    const wchar_t* label = L"安全事件记录";
};

DevEventDesc DescribeDevEvent(const std::wstring& line) {
    auto has = [&](const wchar_t* sub) { return line.find(sub) != std::wstring::npos; };
    if (has(L"EV-001")) return { 0, L"客户端启动（P=管理员, D=安全桌面）" };
    if (has(L"EV-002")) return { 0, L"监控计数已手动清零" };
    if (has(L"EV-010")) return { 0, L"键鼠低级钩子已就绪" };
    if (has(L"EV-011")) return { 2, L"键鼠低级钩子安装失败" };
    if (has(L"EV-012")) return { 0, L"Raw Input 已注册（含触控板过滤）" };
    if (has(L"EV-013")) return { 2, L"Raw Input 注册失败" };
    if (has(L"EV-020")) return { 1, L"防截屏已关闭 (WDA_NONE)" };
    if (has(L"EV-021")) return { 0, L"防截屏已开启（黑块保护）" };
    if (has(L"EV-022")) return { 0, L"防截屏已开启（完全隐藏）" };
    if (has(L"EV-029")) return { 2, L"防截屏属性设置失败" };
    if (has(L"EV-100")) return { 0, L"检测到真机 VBS/WSL2 根分区（放行）" };
    if (has(L"EV-190")) return { 2, L"命中虚拟机/沙箱门禁特征（DEV已放行）" };
    if (has(L"EV-198")) return { 1, L"存在辅助虚拟机特征信号（未超阈值）" };
    if (has(L"EV-199")) return { 0, L"启动准入基线检查记录" };
    if (has(L"EV-201")) return { 0, L"启动单屏显示拓扑核验" };
    if (has(L"EV-202")) return { 1, L"启动检测到多屏/复制模式（DEV已放行）" };
    if (has(L"EV-205")) return { 2, L"运行时检测到多屏/扩展显示" };
    if (has(L"EV-206")) return { 0, L"屏幕输出已恢复为单屏" };
    if (has(L"EV-210")) return { 1, L"收到显示拓扑变化 WM_DISPLAYCHANGE" };
    if (has(L"EV-220")) return { 1, L"显示输出适配器列表发生变化" };
    if (has(L"EV-301")) return { 1, L"启动清场发现运行软件（C-10通讯 / C-11可见应用）" };
    if (has(L"EV-305")) return { 0, L"选手触发赛前一键关闭冲突软件" };
    if (has(L"EV-309")) return { 0, L"启动清场检查完成（无冲突程序）" };
    if (has(L"EV-310")) return { 2, L"【高风险】考中新启动违规高危进程" };
    if (has(L"EV-312")) return { 1, L"考中新增非白名单第三方进程" };
    if (has(L"EV-320")) return { 2, L"【高风险】检测到本地 AI / Frida 监听端口" };
    if (has(L"EV-331")) return { 2, L"【高风险】进程行为风险分越线" };
    if (has(L"EV-330")) return { 1, L"进程行为信号（含基线进程）" };
    if (has(L"EV-341")) return { 1, L"巡检耗时超预算，已自动降频" };
    if (has(L"EV-340")) return { 0, L"巡检耗时统计" };
    if (has(L"EV-400")) return { 0, L"已退出竞赛锁定（WFP 网络锁已解除）" };
    if (has(L"EV-401")) return { 0, L"已开启竞赛锁定（WFP 网络白名单）" };
    if (has(L"EV-411")) return { 1, L"锁定拦截 Win 键" };
    if (has(L"EV-412")) return { 1, L"锁定拦截 PrintScreen 截屏键" };
    if (has(L"EV-413")) return { 1, L"锁定拦截 Alt+Tab 切窗" };
    if (has(L"EV-414")) return { 1, L"锁定拦截 Alt+Esc" };
    if (has(L"EV-415")) return { 1, L"锁定拦截 Ctrl+Esc" };
    if (has(L"EV-416")) return { 1, L"锁定拦截 Ctrl+Shift+Esc 任务管理器" };
    if (has(L"EV-417")) return { 1, L"锁定拦截 Alt+F4" };
    if (has(L"EV-420-ON")) return { 1, L"【切屏开始】作答窗口失去焦点/切换软件" };
    if (has(L"EV-420-OFF")) return { 0, L"【切屏返回】切回作答窗口（含离屏耗时）" };
    if (has(L"EV-420")) return { 1, L"【警告】作答窗口失去焦点" };
    if (has(L"EV-430")) return { 1, L"【拦截】阻止外部剪贴板粘贴" };
    if (has(L"EV-435")) return { 2, L"【高风险】检测到剪贴板新增截图图像并已清除" };
    if (has(L"EV-500")) return { 0, L"环境复检通过，安全遮罩解除" };
    if (has(L"EV-505")) return { 0, L"选手点击关闭遮罩冲突程序并恢复" };
    if (has(L"EV-502")) return { 2, L"【高风险】检测到离开当前虚拟桌面" };
    if (has(L"EV-503")) return { 2, L"【高风险】检测到可疑覆盖悬浮窗/外部WDA" };
    if (has(L"EV-600")) return { 0, L"识别到精密触控板（自动兼容）" };
    if (has(L"EV-610")) return { 1, L"远程桌面 RDP 会话状态变化" };
    if (has(L"EV-620")) return { 0, L"输入设备基线扫描完成" };
    if (has(L"EV-623")) return { 1, L"启动前存在虚拟键鼠驱动" };
    if (has(L"EV-624")) return { 1, L"运行时新增输入设备" };
    if (has(L"EV-625")) return { 0, L"运行时移除输入设备" };
    if (has(L"EV-631")) return { 1, L"检测到鼠标注入事件 (LLKHF_INJECTED)" };
    if (has(L"EV-632")) return { 1, L"检测到键盘注入事件 (LLKHF_INJECTED)" };
    if (has(L"EV-633")) return { 1, L"收到无设备来源原始输入" };
    if (has(L"EV-634")) return { 1, L"收到虚拟/远程键鼠设备输入" };
    if (has(L"EV-701")) return { 2, L"【高风险】反逆向自检告警 (DBG/CRC/MOD/PIPE)" };
    if (has(L"EV-702")) return { 2, L"【高风险】防截屏属性被外部篡改" };
    if (has(L"EV-703")) return { 2, L"【高风险】核心 Win32 API 存在 Inline Hook" };
    if (has(L"EV-900")) return { 0, L"答卷提交统计汇总" };
    if (has(L"EV-901")) return { 2, L"【强制交卷】切屏累计超过 3 次触发强制交卷" };
    if (has(L"EV-999")) return { 0, L"程序退出汇总" };
    if (has(L"EV-1"))   return { 2, L"虚拟机硬件/固件特征命中" };
    return { 0, L"运行日志记录" };
}

} // namespace

void ExamWindow::DrawDevLogSidebar(float w, float h, std::vector<HitBox>& hits) {
    D2D1_RECT_F dr{ w - kDrawerW, kTopBarH, w, h };
    brush_->SetColor(theme::Surface);
    rt_->FillRectangle(dr, brush_);
    brush_->SetColor(theme::BorderStrong);
    rt_->DrawLine(D2D1::Point2F(dr.left, dr.top), D2D1::Point2F(dr.left, dr.bottom), brush_, 1.0f);

    float l = dr.left + 18.0f;
    float r = dr.right - 18.0f;
    float y = dr.top + 14.0f;

    brush_->SetColor(theme::TextPrimary);
    rt_->DrawText(L"开发者实时日志", 7, fmtBodyBold_, D2D1::RectF(l, y, r - 140.0f, y + 28.0f), brush_);

    D2D1_RECT_F autoBtn{ r - 134.0f, y + 1.0f, r - 36.0f, y + 27.0f };
    bool autoHov = (hovered_.kind == HitKind::DrawerToggleAutoPop);
    DrawPill(autoBtn,
             autoPopLogs_ ? HexColor(0xF3E8FF) : (autoHov ? theme::SurfaceHover : theme::SurfaceMuted),
             autoPopLogs_ ? HexColor(0xD8B4FE) : theme::BorderStrong,
             autoPopLogs_ ? HexColor(0x7E22CE) : theme::TextSecondary,
             autoPopLogs_ ? L"自动弹出: 开" : L"自动弹出: 关", fmtSmallBold_, 999.0f);
    hits.push_back({ HitKind::DrawerToggleAutoPop, 0, autoBtn });

    D2D1_RECT_F closeR{ r - 28.0f, y, r, y + 28.0f };
    bool closeHov = (hovered_.kind == HitKind::DrawerClose);
    DrawPill(closeR, closeHov ? theme::RiskBg : theme::SurfaceMuted,
             closeHov ? theme::RiskBorder : theme::Border,
             closeHov ? theme::RiskFg : theme::TextSecondary,
             L"×", fmtCenterBold_, 6.0f);
    hits.push_back({ HitKind::DrawerClose, 0, closeR });
    y += 36.0f;

    const auto& s = engine_.Snapshot();
    D2D1_COLOR_F vBg = (s.verdictLevel == 2) ? theme::RiskBg : (s.verdictLevel == 1 ? theme::WarnBg : theme::OkBg);
    D2D1_COLOR_F vBd = (s.verdictLevel == 2) ? theme::RiskBorder : (s.verdictLevel == 1 ? theme::WarnBorder : theme::OkBorder);
    D2D1_COLOR_F vFg = (s.verdictLevel == 2) ? theme::RiskFg : (s.verdictLevel == 1 ? theme::WarnFg : theme::OkFg);

    D2D1_RECT_F vr{ l, y, r, y + 48.0f };
    DrawRoundedCard(vr, 9.0f, vBg, vBd, 1.0f);
    brush_->SetColor(vFg);
    rt_->DrawText(s.verdictHeadline.c_str(), static_cast<UINT32>(s.verdictHeadline.size()),
                  fmtBodyBold_, D2D1::RectF(l + 12.0f, y + 5.0f, r - 12.0f, y + 24.0f), brush_);
    std::wstring subStatus = s.verdictDetail + L" · 已记录 " + FormatInt(static_cast<long>(s.totalLogSeq)) + L" 条";
    rt_->DrawText(subStatus.c_str(), static_cast<UINT32>(subStatus.size()),
                  fmtSmall_, D2D1::RectF(l + 12.0f, y + 25.0f, r - 12.0f, y + 44.0f), brush_);
    y += 56.0f;

    // 2 列紧凑中文实时指标
    struct MiniMetric { const wchar_t* k; std::wstring v; bool warn; };
    MiniMetric cells[8] = {
        { L"权限/WFP", (s.isElevated ? L"Admin " : L"User ") + s.wfpStatus, s.strictLock && !s.wfpActive },
        { L"防截/RDP", s.protectStatus + (s.rdpActive ? L" RDP!" : L" R0"), !s.protectOk || s.rdpActive },
        { L"注入/无源", FormatInt(s.injMouse + s.injKbd) + L" / " + FormatInt(s.rawNullMouse + s.rawNullKbd),
          (s.injMouse + s.injKbd + s.rawNullMouse + s.rawNullKbd) > 0 },
        { L"虚拟键鼠/屏", FormatInt(s.virtMouse + s.virtKbd) + L" / " + FormatInt(s.virtDevices + s.virtDisplays),
          (s.virtMouse + s.virtKbd + s.virtDevices + s.virtDisplays) > 0 },
        { L"悬浮窗/屏数", FormatInt(s.overlayAlerts) + L" / " + FormatInt(s.screenCount) + L"屏",
          s.overlayAlerts > 0 || s.screenCount > 1 },
        { L"新进程/行为", FormatInt(s.newThreatProcesses + s.aiPortAlerts) + L" / " + FormatInt(s.behaviorFlagged),
          (s.newThreatProcesses + s.aiPortAlerts + s.behaviorAlerts) > 0 },
        { L"后台冲突/切屏", FormatInt(s.preExamConflicts) + L"软 / " + FormatInt(s.focusLossCount) + L"次(" + FormatInt(s.totalAwaySeconds) + L"s)",
          s.preExamConflicts > 0 || s.focusLossCount > 0 || s.totalAwaySeconds > 0 },
        { L"截图/反逆向", FormatInt(s.screenshotAlerts) + L" / " + FormatInt(s.tamperAlerts),
          s.screenshotAlerts > 0 || s.tamperAlerts > 0 }
    };
    float colW = (r - l - 8.0f) * 0.5f;
    for (int row = 0; row < 4; ++row) {
        for (int col = 0; col < 2; ++col) {
            const auto& m = cells[row * 2 + col];
            float cx = l + col * (colW + 8.0f);
            D2D1_RECT_F cr{ cx, y, cx + colW, y + 22.0f };
            DrawRoundedCard(cr, 5.0f, m.warn ? theme::RiskBg : theme::BgCanvas,
                            m.warn ? theme::RiskBorder : theme::Border, 0.8f);
            brush_->SetColor(theme::TextSecondary);
            rt_->DrawText(m.k, static_cast<UINT32>(std::wcslen(m.k)), fmtSmall_,
                          D2D1::RectF(cr.left + 7.0f, cr.top, cr.left + 84.0f, cr.bottom), brush_);
            brush_->SetColor(m.warn ? theme::RiskFg : theme::TextPrimary);
            rt_->DrawText(m.v.c_str(), static_cast<UINT32>(m.v.size()), fmtSmallBold_,
                          D2D1::RectF(cr.left + 84.0f, cr.top, cr.right - 6.0f, cr.bottom),
                          brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);
        }
        y += 26.0f;
    }
    y += 6.0f;

    // 快捷调试按钮栏
    float actW = (r - l - 16.0f) / 3.0f;
    D2D1_RECT_F protBtn{ l, y, l + actW, y + 30.0f };
    bool protHov = (hovered_.kind == HitKind::DrawerToggleProtect);
    DrawPill(protBtn, protHov ? theme::SurfaceHover : theme::SurfaceMuted,
             protHov ? theme::AccentBorder : theme::BorderStrong, theme::TextPrimary,
             s.protectOk ? L"关闭防截屏" : L"开启防截屏", fmtCenterBold_, 7.0f);
    hits.push_back({ HitKind::DrawerToggleProtect, 0, protBtn });

    D2D1_RECT_F rstBtn{ protBtn.right + 8.0f, y, protBtn.right + 8.0f + actW, y + 30.0f };
    bool rstHov = (hovered_.kind == HitKind::DrawerResetBtn);
    DrawPill(rstBtn, rstHov ? theme::SurfaceHover : theme::SurfaceMuted,
             rstHov ? theme::AccentBorder : theme::BorderStrong, theme::TextPrimary,
             L"重置计数", fmtCenterBold_, 7.0f);
    hits.push_back({ HitKind::DrawerResetBtn, 0, rstBtn });

    D2D1_RECT_F clrBtn{ rstBtn.right + 8.0f, y, r, y + 30.0f };
    bool clrHov = (hovered_.kind == HitKind::DrawerClearView);
    DrawPill(clrBtn, clrHov ? theme::SurfaceHover : theme::SurfaceMuted,
             clrHov ? theme::AccentBorder : theme::BorderStrong, theme::TextPrimary,
             L"清屏视图", fmtCenterBold_, 7.0f);
    hits.push_back({ HitKind::DrawerClearView, 0, clrBtn });
    y += 38.0f;

    brush_->SetColor(theme::TextPrimary);
    std::wstring streamHdr = L"事件记录流（滚轮翻看 · 本地保存 session_events.log）";
    rt_->DrawText(streamHdr.c_str(), static_cast<UINT32>(streamHdr.size()),
                  fmtSmallBold_, D2D1::RectF(l, y, r, y + 20.0f), brush_);
    y += 22.0f;

    D2D1_RECT_F logBox{ l, y, r, dr.bottom - 14.0f };
    DrawRoundedCard(logBox, 10.0f, theme::BgCanvas, theme::Border, 1.0f);

    if (logBox.bottom - logBox.top > 48.0f) {
        constexpr float kCardH = 44.0f;
        constexpr float kGap = 5.0f;
        int totalLogs = static_cast<int>(s.recentLogs.size());
        int baseIdx = static_cast<int>(std::min<size_t>(devLogClearIdx_, static_cast<size_t>(totalLogs)));
        int avail = std::max(0, totalLogs - baseIdx);
        int maxVisible = std::max(1, static_cast<int>((logBox.bottom - logBox.top - 12.0f) / (kCardH + kGap)));
        int startRel = std::max(0, avail - maxVisible - drawerLogScroll_);
        int endRel = std::min(avail, startRel + maxVisible);

        if (avail == 0 || startRel >= endRel) {
            brush_->SetColor(theme::TextMuted);
            rt_->DrawText(L"当前视图暂无日志，触发作弊行为或点击功能时将自动弹出显示", 28, fmtCenter_,
                          logBox, brush_);
        } else {
            bool isFlash = (GetTickCount() < highlightNewUntilTick_);
            float ly = logBox.top + 6.0f;
            for (int ri = startRel; ri < endRel; ++ri) {
                const auto& line = s.recentLogs[baseIdx + ri];
                DevEventDesc desc = DescribeDevEvent(line);
                D2D1_COLOR_F accent = (desc.level == 2) ? theme::RiskFg
                                    : (desc.level == 1) ? theme::WarnFg : theme::Accent;
                bool isNewest = isFlash && (ri == avail - 1) && (drawerLogScroll_ == 0);
                D2D1_RECT_F rowR{ logBox.left + 6.0f, ly, logBox.right - 6.0f, ly + kCardH };
                DrawRoundedCard(rowR, 7.0f,
                                isNewest ? (desc.level == 2 ? theme::RiskBg : theme::AccentSoft) : theme::Surface,
                                isNewest ? accent : theme::Border,
                                isNewest ? 1.3f : 1.0f);

                brush_->SetColor(accent);
                rt_->FillRectangle(D2D1::RectF(rowR.left + 1.0f, rowR.top + 6.0f, rowR.left + 4.0f, rowR.bottom - 6.0f), brush_);

                brush_->SetColor(desc.level == 2 ? theme::RiskFg : (desc.level == 1 ? theme::WarnFg : theme::TextPrimary));
                rt_->DrawText(desc.label, static_cast<UINT32>(std::wcslen(desc.label)), fmtSmallBold_,
                              D2D1::RectF(rowR.left + 10.0f, rowR.top + 4.0f, rowR.right - 8.0f, rowR.top + 22.0f),
                              brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);

                brush_->SetColor(theme::TextSecondary);
                rt_->DrawText(line.c_str(), static_cast<UINT32>(line.size()), fmtSmall_,
                              D2D1::RectF(rowR.left + 10.0f, rowR.top + 22.0f, rowR.right - 8.0f, rowR.bottom - 3.0f),
                              brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);
                ly += kCardH + kGap;
            }
        }
    }
}
#endif

void ExamWindow::DrawSubmitModal(float w, float h, std::vector<HitBox>& hits) {
    int answered = 0, flagged = 0;
    for (size_t i = 0; i < paper_.questions.size(); ++i) {
        const auto& q = paper_.questions[i];
        bool ok = (q.type == exam::QuestionType::SingleChoice)
                      ? (state_.selectedOptions[i] >= 0)
                      : (!state_.textAnswers[i].empty());
        if (ok) answered++;
        if (state_.flagged[i]) flagged++;
    }
    const int total = static_cast<int>(paper_.questions.size());
    const int unanswered = total - answered;

    D2D1_RECT_F mr = DrawModalShell(w, h, 480.0f, 300.0f, unanswered > 0 ? 1 : 0,
                                    unanswered > 0 ? Glyph::Alert : Glyph::Check,
                                    L"交卷确认", L"确认提交本次答卷？");

    // 三格统计
    float sy = mr.top + 92.0f;
    float sw = (mr.right - mr.left - 56.0f - 20.0f) / 3.0f;
    struct Stat { const wchar_t* label; int value; D2D1_COLOR_F fg; };
    const Stat stats[3] = {
        { L"已作答", answered, theme::Accent },
        { L"未作答", unanswered, unanswered > 0 ? theme::WarnFg : theme::TextSecondary },
        { L"标记复查", flagged, flagged > 0 ? theme::WarnFg : theme::TextSecondary } };
    for (int i = 0; i < 3; ++i) {
        float sx = mr.left + 28.0f + i * (sw + 10.0f);
        D2D1_RECT_F box{ sx, sy, sx + sw, sy + 64.0f };
        DrawRoundedCard(box, 12.0f, theme::BgCanvas, theme::Border, 1.0f);
        std::wstring v = FormatInt(stats[i].value);
        brush_->SetColor(stats[i].fg);
        rt_->DrawText(v.c_str(), static_cast<UINT32>(v.size()), fmtStatNum_,
                      D2D1::RectF(box.left, box.top + 6.0f, box.right, box.top + 38.0f), brush_);
        brush_->SetColor(theme::TextMuted);
        rt_->DrawText(stats[i].label, static_cast<UINT32>(std::wcslen(stats[i].label)), fmtSmallCenter_,
                      D2D1::RectF(box.left, box.top + 38.0f, box.right, box.bottom - 6.0f), brush_);
    }

    const wchar_t* note = unanswered > 0
        ? L"还有题目未作答。提交后答卷将锁定，无法再修改。"
        : L"提交后答卷将锁定，无法再修改。";
    brush_->SetColor(theme::TextSecondary);
    rt_->DrawText(note, static_cast<UINT32>(std::wcslen(note)), fmtBody_,
                  D2D1::RectF(mr.left + 28.0f, sy + 74.0f, mr.right - 28.0f, sy + 100.0f), brush_);

    D2D1_RECT_F okR{ mr.right - 140.0f, mr.bottom - 62.0f, mr.right - 28.0f, mr.bottom - 24.0f };
    DrawButton(okR, ButtonStyle::Primary, hovered_.kind == HitKind::ModalConfirmSubmit, L"确认交卷");
    hits.push_back({ HitKind::ModalConfirmSubmit, 0, okR });

    D2D1_RECT_F cancelR{ okR.left - 122.0f, okR.top, okR.left - 10.0f, okR.bottom };
    DrawButton(cancelR, ButtonStyle::Secondary, hovered_.kind == HitKind::ModalCancelSubmit, L"继续答题");
    hits.push_back({ HitKind::ModalCancelSubmit, 0, cancelR });
}

void ExamWindow::DrawExitModal(float w, float h, std::vector<HitBox>& hits) {
    D2D1_RECT_F mr = DrawModalShell(w, h, 460.0f, 250.0f, 1, Glyph::Alert,
                                    L"尚未交卷", L"确定要直接退出考试吗？");

    D2D1_RECT_F infoBox{ mr.left + 28.0f, mr.top + 92.0f, mr.right - 28.0f, mr.top + 160.0f };
    DrawRoundedCard(infoBox, 12.0f, theme::WarnBg, theme::WarnBorder, 1.0f);
    const wchar_t* desc = L"答卷还没有提交。直接退出将放弃本次作答进度。\n如需交卷，请点击“继续答题”后提交。";
    brush_->SetColor(theme::WarnFg);
    rt_->DrawText(desc, static_cast<UINT32>(std::wcslen(desc)), fmtBody_,
                  D2D1::RectF(infoBox.left + 16.0f, infoBox.top + 8.0f, infoBox.right - 16.0f, infoBox.bottom - 8.0f), brush_);

    D2D1_RECT_F stayR{ mr.right - 140.0f, mr.bottom - 62.0f, mr.right - 28.0f, mr.bottom - 24.0f };
    DrawButton(stayR, ButtonStyle::Primary, hovered_.kind == HitKind::ModalCancelExit, L"继续答题");
    hits.push_back({ HitKind::ModalCancelExit, 0, stayR });

    D2D1_RECT_F exitR{ stayR.left - 122.0f, stayR.top, stayR.left - 10.0f, stayR.bottom };
    DrawButton(exitR, ButtonStyle::DangerGhost, hovered_.kind == HitKind::ModalConfirmExit, L"仍要退出");
    hits.push_back({ HitKind::ModalConfirmExit, 0, exitR });
}

void ExamWindow::DrawStrikeModal(float w, float h, std::vector<HitBox>& hits) {
    bool isForced = forcedSubmitted_;
    wchar_t eyebrow[48];
    if (isForced) std::swprintf(eyebrow, 48, L"违规强制交卷");
    else std::swprintf(eyebrow, 48, L"切屏提醒 · 第 %d / 3 次", strikeModalCount_);

    D2D1_RECT_F mr = DrawModalShell(w, h, 480.0f, 268.0f, isForced || strikeModalCount_ >= 3 ? 2 : 1, Glyph::Alert,
                                    eyebrow, isForced ? L"切屏次数超限，系统已强制交卷" : L"检测到离开作答窗口");

    // 次数刻度：3 格
    float segY = mr.top + 90.0f;
    float segW = (mr.right - mr.left - 56.0f - 16.0f) / 3.0f;
    for (int i = 0; i < 3; ++i) {
        float sx = mr.left + 28.0f + i * (segW + 8.0f);
        bool on = (i < strikeModalCount_);
        D2D1_COLOR_F c = on ? ((strikeModalCount_ >= 3 || isForced) ? theme::RiskFg : theme::WarnDot) : theme::SurfaceMuted;
        DrawRoundedCard(D2D1::RectF(sx, segY, sx + segW, segY + 6.0f), 3.0f, c, c, 0.0f);
    }

    D2D1_RECT_F infoBox{ mr.left + 28.0f, segY + 18.0f, mr.right - 28.0f, segY + 92.0f };
    DrawRoundedCard(infoBox, 12.0f, isForced ? theme::RiskBg : theme::BgCanvas,
                    isForced ? theme::RiskBorder : theme::Border, 1.0f);

    wchar_t desc[220];
    if (isForced) {
        std::swprintf(desc, 220,
                      L"切屏累计 %d 次，超过允许的 3 次。\n答卷已按当前作答自动提交并锁定，客观题得分 %d / %d。",
                      strikeModalCount_, state_.totalScore, state_.maxAutoScore);
    } else if (strikeModalCount_ >= 3) {
        std::swprintf(desc, 220, L"这是最后一次提醒。\n再次切出作答窗口，系统将立即自动交卷。");
    } else {
        std::swprintf(desc, 220,
                      L"考试期间请不要切换到其他窗口。\n已记录第 %d 次，超过 3 次系统将自动交卷。",
                      strikeModalCount_);
    }
    brush_->SetColor(isForced ? theme::RiskFg : theme::TextSecondary);
    rt_->DrawText(desc, static_cast<UINT32>(std::wcslen(desc)), fmtBody_,
                  D2D1::RectF(infoBox.left + 16.0f, infoBox.top + 8.0f, infoBox.right - 16.0f, infoBox.bottom - 8.0f), brush_);

    D2D1_RECT_F okR{ mr.right - 176.0f, mr.bottom - 62.0f, mr.right - 28.0f, mr.bottom - 24.0f };
    DrawButton(okR, isForced ? ButtonStyle::Danger : ButtonStyle::Primary,
               hovered_.kind == HitKind::ModalDismissStrike,
               isForced ? L"查看答卷结果" : L"我知道了，继续作答");
    hits.push_back({ HitKind::ModalDismissStrike, 0, okR });
}

void ExamWindow::DrawSecurityShield(float w, float h, std::vector<HitBox>& hits) {
    // 完全覆盖试题区域，防止悬浮窗/抢焦瞬间泄题
    brush_->SetColor(theme::BgCanvas);
    rt_->FillRectangle(D2D1::RectF(0, 0, w, h), brush_);
    // 顶部风险色细条
    brush_->SetColor(theme::RiskFg);
    rt_->FillRectangle(D2D1::RectF(0, 0, w, 3.0f), brush_);

    const auto& snap = engine_.Snapshot();
    bool hasOffender = !snap.shieldOffenderSummary.empty();

    const auto& reason = snap.shieldReason;
    std::wstring msg = reason.empty() ? L"作答界面已暂停保护（E-501），请点击下方按钮重新校验。" : reason;

    float cw = std::min(560.0f, w - 48.0f);
    float innerW = cw - 64.0f;
    float msgH = 22.0f;
    {
        IDWriteTextLayout* lay = nullptr;
        if (SUCCEEDED(dwFactory_->CreateTextLayout(msg.c_str(), static_cast<UINT32>(msg.size()), fmtBodyCenter_,
                                                   innerW - 32.0f, 400.0f, &lay)) && lay) {
            DWRITE_TEXT_METRICS tm{};
            if (SUCCEEDED(lay->GetMetrics(&tm))) msgH = tm.height;
            lay->Release();
        }
    }
    float ch = 32.0f + 64.0f + 18.0f + 30.0f + 8.0f + 22.0f + 18.0f + (msgH + 28.0f) + (hasOffender ? 54.0f : 0.0f) + 24.0f + 42.0f + 30.0f;
    D2D1_RECT_F cr{ (w - cw) * 0.5f, (h - ch) * 0.5f, (w + cw) * 0.5f, (h + ch) * 0.5f };
    DrawElevatedCard(cr, 18.0f, theme::Surface, theme::Border, 1.0f);

    float cx = (cr.left + cr.right) * 0.5f;
    float y = cr.top + 32.0f;

    // 大号盾牌图标（双圈）
    brush_->SetColor(HexColor(0xFDECEC, 0.6f));
    rt_->FillEllipse(D2D1::Ellipse(D2D1::Point2F(cx, y + 32.0f), 42.0f, 42.0f), brush_);
    DrawIconBadge(D2D1::RectF(cx - 32.0f, y, cx + 32.0f, y + 64.0f), theme::RiskBg, theme::RiskFg, Glyph::Shield);
    glyphs_.Draw(rt_, brush_, Glyph::Alert, D2D1::RectF(cx - 8.0f, y + 21.0f, cx + 8.0f, y + 41.0f), theme::Surface);
    y += 64.0f + 18.0f;

    brush_->SetColor(theme::TextPrimary);
    rt_->DrawText(L"作答界面已暂停保护", 9, fmtHeadline_, D2D1::RectF(cr.left + 24.0f, y, cr.right - 24.0f, y + 30.0f), brush_);
    y += 38.0f;
    const wchar_t* sub2 = L"检测到环境异常，试题已临时隐藏";
    brush_->SetColor(theme::TextMuted);
    rt_->DrawText(sub2, static_cast<UINT32>(std::wcslen(sub2)), fmtSmallCenter_,
                  D2D1::RectF(cr.left + 24.0f, y, cr.right - 24.0f, y + 22.0f), brush_);
    y += 22.0f + 18.0f;

    D2D1_RECT_F reasonBox{ cr.left + 32.0f, y, cr.right - 32.0f, y + msgH + 28.0f };
    DrawRoundedCard(reasonBox, 12.0f, theme::BgCanvas, theme::Border, 1.0f);
    brush_->SetColor(theme::TextSecondary);
    rt_->DrawText(msg.c_str(), static_cast<UINT32>(msg.size()), fmtBodyCenter_,
                  D2D1::RectF(reasonBox.left + 16.0f, reasonBox.top + 14.0f, reasonBox.right - 16.0f, reasonBox.bottom - 14.0f), brush_);
    y = reasonBox.bottom + 12.0f;

    if (hasOffender) {
        D2D1_RECT_F offBox{ cr.left + 32.0f, y, cr.right - 32.0f, y + 40.0f };
        std::wstring offText = L"需要关闭：" + snap.shieldOffenderSummary;
        DrawIconPill(offBox, theme::RiskBg, theme::RiskBorder, theme::RiskFg, Glyph::Alert, offText, fmtSmallBold_, 10.0f);
        y = offBox.bottom + 14.0f;
    } else {
        y += 12.0f;
    }

    // 按钮行：居中
    float bw1 = 164.0f, bw2 = hasOffender ? 176.0f : 0.0f;
    float rowW = bw1 + (hasOffender ? bw2 + 12.0f : 0.0f);
    float bx = cx - rowW * 0.5f;
    if (hasOffender) {
        D2D1_RECT_F killR{ bx, y, bx + bw2, y + 42.0f };
        DrawButton(killR, ButtonStyle::DangerGhost, hovered_.kind == HitKind::ShieldKillAndResumeBtn, L"关闭冲突程序并恢复");
        hits.push_back({ HitKind::ShieldKillAndResumeBtn, 0, killR });
        bx = killR.right + 12.0f;
    }
    D2D1_RECT_F btnR{ bx, y, bx + bw1, y + 42.0f };
    DrawButton(btnR, ButtonStyle::Primary, hovered_.kind == HitKind::ShieldResumeBtn, L"重新校验并恢复");
    hits.push_back({ HitKind::ShieldResumeBtn, 0, btnR });
}

} // namespace ui

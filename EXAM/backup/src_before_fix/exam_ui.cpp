#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00

#include "exam_ui.h"
#include "resource.h"
#include "stealth_api.h"
#include "ui_theme.h"

#include <windowsx.h>
#include <algorithm>
#include <cstdio>
#include <cwchar>

namespace ui {

namespace {

constexpr UINT_PTR kTimerGuard = 1;
constexpr UINT_PTR kTimerClock = 2;
constexpr int kEditCtrlId = 2001;

constexpr float kTopBarH = 58.0f;
constexpr float kNavRailW = 228.0f;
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
    if (FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &d2dFactory_))) {
        return false;
    }
    if (FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory),
                                   reinterpret_cast<IUnknown**>(&dwFactory_)))) {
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
        makeFmt(uiFont, 15.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtTitle_) &&
        makeFmt(uiFont, 11.5f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtSubtitle_) &&
        makeFmt(uiFont, 14.0f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtBody_) &&
        makeFmt(uiFont, 14.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtBodyBold_) &&
        makeFmt(uiFont, 16.0f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR, &fmtStem_) &&
        makeFmt(uiFont, 12.0f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtSmall_) &&
        makeFmt(uiFont, 12.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtSmallBold_) &&
        makeFmt(L"Consolas", 14.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtMono_) &&
        makeFmt(uiFont, 13.0f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtCenter_) &&
        makeFmt(uiFont, 13.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtCenterBold_);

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
        if (engine_.IsStrictLock() && seq != lastInternalClipSeq_) {
            engine_.OnExternalPasteBlocked();
            ShowToast(L"当前锁定模式下不支持外部内容粘贴（代码：E-430）", true);
            return 0;
        }
    }
    return CallWindowProcW(origEditProc_, hwnd, msg, wp, lp);
}

void ExamWindow::ToggleStrictLock() {
    bool enable = !engine_.IsStrictLock();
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
        ShowToast(L"已开启竞赛全屏锁定模式", false);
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
        ShowToast(L"答卷已提交，现在可浏览作答情况与客观题解析", false);
    }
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
                ULONGLONG elapsedSec = (GetTickCount64() - examStartTickMs_) / 1000ULL;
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
        case HitKind::LockToggleBtn:
            ToggleStrictLock();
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
    D2D1_RECT_F s2{ r.left - 1.0f, r.top + 2.0f, r.right + 1.0f, r.bottom + 6.0f };
    D2D1_RECT_F s1{ r.left, r.top + 1.0f, r.right, r.bottom + 3.0f };
    brush_->SetColor(HexColor(0x0F172A, 0.04f));
    rt_->FillRoundedRectangle(D2D1::RoundedRect(s2, radius + 2.0f, radius + 2.0f), brush_);
    brush_->SetColor(HexColor(0x0F172A, 0.07f));
    rt_->FillRoundedRectangle(D2D1::RoundedRect(s1, radius + 1.0f, radius + 1.0f), brush_);
    DrawRoundedCard(r, radius, fill, border, borderW);
}

void ExamWindow::DrawRoundedCard(D2D1_RECT_F r, float radius, D2D1_COLOR_F fill, D2D1_COLOR_F border, float borderW) {
    D2D1_ROUNDED_RECT rr = D2D1::RoundedRect(r, radius, radius);
    brush_->SetColor(fill);
    rt_->FillRoundedRectangle(rr, brush_);
    if (borderW > 0.0f && border.a > 0.0f) {
        brush_->SetColor(border);
        rt_->DrawRoundedRectangle(rr, brush_, borderW);
    }
}

void ExamWindow::DrawPill(D2D1_RECT_F r, D2D1_COLOR_F fill, D2D1_COLOR_F border, D2D1_COLOR_F fg,
                          const std::wstring& text, IDWriteTextFormat* fmt, float radius) {
    float rad = std::min(radius, (r.bottom - r.top) * 0.5f);
    DrawRoundedCard(r, rad, fill, border, 1.0f);
    brush_->SetColor(fg);
    rt_->DrawText(text.c_str(), static_cast<UINT32>(text.size()), fmt, r, brush_);
}

void ExamWindow::Render() {
    if (!EnsureRenderTarget()) return;

    std::vector<HitBox> hits;
    hits.reserve(48);

    rt_->BeginDraw();
    rt_->Clear(theme::BgCanvas);

    DrawTopBar(widthDip_, hits);
    DrawNavRail(widthDip_, heightDip_, hits);
    DrawStage(widthDip_, heightDip_, hits);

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
    // 顶部栏底色与底部 1px 分隔线
    brush_->SetColor(theme::Surface);
    rt_->FillRectangle(D2D1::RectF(0, 0, w, kTopBarH), brush_);
    brush_->SetColor(theme::Border);
    rt_->DrawLine(D2D1::Point2F(0, kTopBarH), D2D1::Point2F(w, kTopBarH), brush_, 1.0f);

    // 右侧按钮自右向左排布，保证任意窗口宽度都不重叠
    float rx = w - 20.0f;

    // 1. 交卷按钮
    D2D1_RECT_F submitR{ rx - 88.0f, 12.0f, rx, kTopBarH - 12.0f };
    bool subHov = (hovered_.kind == HitKind::SubmitBtn);
    if (state_.submitted) {
        DrawPill(submitR, theme::OkBg, theme::OkBorder, theme::OkFg, L"已交卷", fmtCenterBold_, 8.0f);
    } else {
        DrawPill(submitR, subHov ? theme::AccentHover : theme::Accent,
                 theme::Accent, theme::Surface, L"提交答卷", fmtCenterBold_, 8.0f);
        hits.push_back({ HitKind::SubmitBtn, 0, submitR });
    }
    rx = submitR.left - 10.0f;

    // 2. 竞赛锁定按钮
    bool locked = engine_.IsStrictLock();
    D2D1_RECT_F lockR{ rx - 104.0f, 12.0f, rx, kTopBarH - 12.0f };
    bool lockHov = (hovered_.kind == HitKind::LockToggleBtn);
    DrawPill(lockR,
             locked ? theme::AccentSoft : (lockHov ? theme::SurfaceHover : theme::Surface),
             locked ? theme::AccentBorder : theme::BorderStrong,
             locked ? theme::Accent : theme::TextSecondary,
             locked ? L"退出锁定" : L"竞赛锁定", fmtCenterBold_, 8.0f);
    hits.push_back({ HitKind::LockToggleBtn, 0, lockR });
    rx = lockR.left - 12.0f;

    // 3. 倒计时（等宽数字）
    D2D1_RECT_F timeR{ rx - 94.0f, 12.0f, rx, kTopBarH - 12.0f };
    D2D1_COLOR_F tFg = theme::TextPrimary;
    D2D1_COLOR_F tBg = theme::SurfaceMuted;
    D2D1_COLOR_F tBd = theme::Border;
    if (!state_.submitted) {
        if (state_.remainingSeconds <= 180) {
            tFg = theme::RiskFg; tBg = theme::RiskBg; tBd = theme::RiskBorder;
        } else if (state_.remainingSeconds <= 600) {
            tFg = theme::WarnFg; tBg = theme::WarnBg; tBd = theme::WarnBorder;
        }
    }
    DrawPill(timeR, tBg, tBd, tFg, FormatTime(state_.remainingSeconds), fmtMono_, 8.0f);
    rx = timeR.left - 12.0f;

    // 4. 顶部安全状态胶囊
    const auto& snap = engine_.Snapshot();
#ifdef EXAM_DEV_BUILD
    D2D1_COLOR_F sFg = theme::OkFg, sBg = theme::OkBg, sBd = theme::OkBorder;
    if (snap.verdictLevel == 2) {
        sFg = theme::RiskFg; sBg = theme::RiskBg; sBd = theme::RiskBorder;
    } else if (snap.verdictLevel == 1) {
        sFg = theme::WarnFg; sBg = theme::WarnBg; sBd = theme::WarnBorder;
    }
    float pillW = std::min(238.0f, std::max(156.0f, rx - 280.0f));
    if (pillW >= 130.0f) {
        D2D1_RECT_F secR{ rx - pillW, 13.0f, rx, kTopBarH - 13.0f };
        bool secHov = (hovered_.kind == HitKind::SecurityPill);
        uint64_t unread = (!showDrawer_ && snap.totalLogSeq > readLogSeq_) ? (snap.totalLogSeq - readLogSeq_) : 0;
        std::wstring secText = L"● DEV 日志";
        if (unread > 0) secText += L" (+" + FormatInt(static_cast<long>(unread)) + L")";
        else if (snap.verdictLevel > 0) secText += L" · S" + FormatInt(snap.verdictLevel);
        secText += (showDrawer_ ? L" ▴" : L" ▾");
        DrawPill(secR, sBg, secHov ? sFg : sBd, sFg, secText, fmtCenterBold_, 999.0f);
        hits.push_back({ HitKind::SecurityPill, 0, secR });
        rx = secR.left - 16.0f;
    }
#else
    float pillW = std::min(180.0f, std::max(132.0f, rx - 280.0f));
    if (pillW >= 126.0f) {
        D2D1_RECT_F secR{ rx - pillW, 13.0f, rx, kTopBarH - 13.0f };
        D2D1_COLOR_F pFg = theme::OkFg, pBg = theme::OkBg, pBd = theme::OkBorder;
        std::wstring pTxt = L"● 安全监考中";
        if (forcedSubmitted_) {
            pFg = theme::RiskFg; pBg = theme::RiskBg; pBd = theme::RiskBorder;
            pTxt = L"● 已强制交卷";
        } else if (snap.focusLossCount > 0) {
            pFg = theme::WarnFg; pBg = theme::WarnBg; pBd = theme::WarnBorder;
            pTxt = L"● 切屏警示 " + FormatInt(snap.focusLossCount) + L"/3";
        }
        DrawPill(secR, pBg, pBd, pFg, pTxt, fmtCenterBold_, 999.0f);
        rx = secR.left - 16.0f;
    }
#endif

    // 左侧：考试标题 + 副标题
    float titleRight = std::max(240.0f, rx);
#ifdef EXAM_DEV_BUILD
    float devBadgeW = 92.0f;
    D2D1_RECT_F devR{ 22.0f, 10.0f, 22.0f + devBadgeW, 30.0f };
    DrawPill(devR, HexColor(0xF3E8FF), HexColor(0xD8B4FE), HexColor(0x7E22CE), L"DEV 测试版", fmtCenterBold_, 6.0f);
    brush_->SetColor(theme::TextPrimary);
    rt_->DrawText(paper_.title.c_str(), static_cast<UINT32>(paper_.title.size()),
                  fmtTitle_, D2D1::RectF(devR.right + 10.0f, 8.0f, titleRight, 32.0f), brush_);
    const wchar_t* devSub = L"开发者测试构建 · 启动放行不强制关软 · 右侧实时弹出事件记录";
    brush_->SetColor(theme::TextMuted);
    rt_->DrawText(devSub, static_cast<UINT32>(std::wcslen(devSub)),
                  fmtSubtitle_, D2D1::RectF(22.0f, 30.0f, titleRight, 49.0f), brush_);
#else
    brush_->SetColor(theme::TextPrimary);
    rt_->DrawText(paper_.title.c_str(), static_cast<UINT32>(paper_.title.size()),
                  fmtTitle_, D2D1::RectF(22.0f, 8.0f, titleRight, 32.0f), brush_);
    brush_->SetColor(theme::TextMuted);
    rt_->DrawText(paper_.subtitle.c_str(), static_cast<UINT32>(paper_.subtitle.size()),
                  fmtSubtitle_, D2D1::RectF(22.0f, 30.0f, titleRight, 49.0f), brush_);
#endif
}

void ExamWindow::DrawNavRail(float /*w*/, float h, std::vector<HitBox>& hits) {
    D2D1_RECT_F railR{ 0.0f, kTopBarH, kNavRailW, h };
    brush_->SetColor(theme::Surface);
    rt_->FillRectangle(railR, brush_);
    brush_->SetColor(theme::Border);
    rt_->DrawLine(D2D1::Point2F(kNavRailW, kTopBarH), D2D1::Point2F(kNavRailW, h), brush_, 1.0f);

    // 进度统计
    int answered = 0, flaggedCnt = 0;
    for (size_t i = 0; i < paper_.questions.size(); ++i) {
        const auto& q = paper_.questions[i];
        bool ok = (q.type == exam::QuestionType::SingleChoice)
                      ? (state_.selectedOptions[i] >= 0)
                      : (!state_.textAnswers[i].empty());
        if (ok) answered++;
        if (state_.flagged[i]) flaggedCnt++;
    }

    brush_->SetColor(theme::TextPrimary);
    rt_->DrawText(L"答题卡", 3, fmtBodyBold_, D2D1::RectF(20.0f, kTopBarH + 18.0f, kNavRailW - 20.0f, kTopBarH + 40.0f), brush_);

    wchar_t prog[64];
    std::swprintf(prog, 64, L"已答 %d / %zu · 标记 %d", answered, paper_.questions.size(), flaggedCnt);
    brush_->SetColor(theme::TextSecondary);
    rt_->DrawText(prog, static_cast<UINT32>(std::wcslen(prog)), fmtSmall_,
                  D2D1::RectF(20.0f, kTopBarH + 40.0f, kNavRailW - 20.0f, kTopBarH + 58.0f), brush_);

    // 作答进度条
    D2D1_RECT_F trackR{ 20.0f, kTopBarH + 62.0f, kNavRailW - 20.0f, kTopBarH + 68.0f };
    DrawRoundedCard(trackR, 3.0f, theme::SurfaceMuted, theme::Border, 0.5f);
    if (!paper_.questions.empty() && answered > 0) {
        float ratio = std::clamp(static_cast<float>(answered) / static_cast<float>(paper_.questions.size()), 0.0f, 1.0f);
        D2D1_RECT_F fillR{ trackR.left, trackR.top, trackR.left + (trackR.right - trackR.left) * ratio, trackR.bottom };
        DrawRoundedCard(fillR, 3.0f, state_.submitted ? theme::OkFg : theme::Accent, theme::Accent, 0.0f);
    }

    // 题号网格（4 列）
    float startX = 20.0f;
    float startY = kTopBarH + 82.0f;
    float cell = 42.0f;
    float gap = 7.0f;

    for (size_t i = 0; i < paper_.questions.size(); ++i) {
        int row = static_cast<int>(i) / 4;
        int col = static_cast<int>(i) % 4;
        float cx = startX + col * (cell + gap);
        float cy = startY + row * (cell + gap);
        D2D1_RECT_F cr{ cx, cy, cx + cell, cy + cell };

        const auto& q = paper_.questions[i];
        bool isCur = (static_cast<int>(i) == state_.currentIndex);
        bool isHov = (hovered_.kind == HitKind::NavQuestion && hovered_.index == static_cast<int>(i));
        bool isAns = (q.type == exam::QuestionType::SingleChoice)
                         ? (state_.selectedOptions[i] >= 0)
                         : (!state_.textAnswers[i].empty());

        D2D1_COLOR_F bg = theme::Surface;
        D2D1_COLOR_F bd = theme::BorderStrong;
        D2D1_COLOR_F fg = theme::TextSecondary;

        if (state_.submitted && q.type == exam::QuestionType::SingleChoice && q.correctOption >= 0) {
            bool right = (state_.selectedOptions[i] == q.correctOption);
            bg = right ? theme::OkBg : theme::RiskBg;
            bd = right ? theme::OkBorder : theme::RiskBorder;
            fg = right ? theme::OkFg : theme::RiskFg;
        } else if (isCur) {
            bg = theme::Accent;
            bd = theme::Accent;
            fg = theme::Surface;
        } else if (isAns) {
            bg = theme::AccentSoft;
            bd = theme::AccentBorder;
            fg = theme::Accent;
        } else if (isHov) {
            bg = theme::SurfaceHover;
            bd = theme::AccentBorder;
        }

        DrawRoundedCard(cr, 10.0f, bg, bd, isCur ? 2.0f : 1.0f);
        brush_->SetColor(fg);
        std::wstring num = FormatInt(static_cast<long>(i + 1));
        rt_->DrawText(num.c_str(), static_cast<UINT32>(num.size()), fmtCenterBold_, cr, brush_);

        // 标记复查橙色角标
        if (state_.flagged[i]) {
            D2D1_ELLIPSE dot = D2D1::Ellipse(D2D1::Point2F(cr.right - 7.0f, cr.top + 7.0f), 4.0f, 4.0f);
            brush_->SetColor(HexColor(0xF59E0B));
            rt_->FillEllipse(dot, brush_);
        }

        hits.push_back({ HitKind::NavQuestion, static_cast<int>(i), cr });
    }

    // 底部快捷键提示卡片
    D2D1_RECT_F hintR{ 16.0f, h - 122.0f, kNavRailW - 16.0f, h - 16.0f };
    DrawRoundedCard(hintR, 10.0f, theme::BgCanvas, theme::Border, 1.0f);
#ifdef EXAM_DEV_BUILD
    const wchar_t* hintText =
        L"快捷键\n"
        L"←/→ 或 Alt+←/→  切换题目\n"
        L"1-4 / A-D  选择选项\n"
        L"F / 右键题号  标记复查\n"
        L"Ctrl+Shift+L  日志侧栏";
#else
    const wchar_t* hintText =
        L"快捷键\n"
        L"←/→ 或 Alt+←/→  切换题目\n"
        L"1-4 / A-D  选择选项\n"
        L"F / 右键题号  标记复查\n"
        L"Ctrl+Enter  提交答卷";
#endif
    brush_->SetColor(theme::TextSecondary);
    rt_->DrawText(hintText, static_cast<UINT32>(std::wcslen(hintText)), fmtSmall_,
                  D2D1::RectF(hintR.left + 12.0f, hintR.top + 10.0f, hintR.right - 10.0f, hintR.bottom - 10.0f),
                  brush_);
}

void ExamWindow::DrawStage(float w, float h, std::vector<HitBox>& hits) {
    float areaLeft = kNavRailW;
#ifdef EXAM_DEV_BUILD
    float areaRight = showDrawer_ ? std::max(areaLeft + 320.0f, w - kDrawerW) : w;
#else
    float areaRight = w;
#endif
    float padX = std::max(28.0f, (areaRight - areaLeft - 760.0f) * 0.5f);
    float cardL = areaLeft + padX;
    float cardR = areaRight - padX;
    float curY = kTopBarH + 24.0f;

    // 交卷后显示成绩横幅
    if (state_.submitted) {
        D2D1_RECT_F sr{ cardL, curY, cardR, curY + 44.0f };
        wchar_t scoreText[160];
        if (forcedSubmitted_) {
            std::swprintf(scoreText, 160, L"已触发切屏超限强制交卷（第 %d 次） · 客观题得分：%d / %d 分",
                          strikeModalCount_, state_.totalScore, state_.maxAutoScore);
            DrawPill(sr, theme::RiskBg, theme::RiskBorder, theme::RiskFg, scoreText, fmtCenterBold_, 10.0f);
        } else {
            std::swprintf(scoreText, 160, L"已提交答卷 · 客观题得分：%d / %d 分（简答/代码题待人工或评测机评分）",
                          state_.totalScore, state_.maxAutoScore);
            DrawPill(sr, theme::OkBg, theme::OkBorder, theme::OkFg, scoreText, fmtCenterBold_, 10.0f);
        }
        curY += 54.0f;
    }

    float bottomBarY = h - 66.0f;
    D2D1_RECT_F mainCard{ cardL, curY, cardR, bottomBarY - 16.0f };
    DrawElevatedCard(mainCard, 14.0f, theme::Surface, theme::Border, 1.0f);

    const auto& q = paper_.questions[state_.currentIndex];
    float innerL = mainCard.left + 28.0f;
    float innerR = mainCard.right - 28.0f;
    float y = mainCard.top + 22.0f;

    // 题目头部元信息
    wchar_t qHeader[64];
    std::swprintf(qHeader, 64, L"第 %d 题 / 共 %zu 题", state_.currentIndex + 1, paper_.questions.size());
    float qHdrW = MeasureTextWidth(qHeader, fmtSmallBold_, 180.0f);
    brush_->SetColor(theme::TextMuted);
    rt_->DrawText(qHeader, static_cast<UINT32>(std::wcslen(qHeader)), fmtSmallBold_,
                  D2D1::RectF(innerL, y, innerL + qHdrW + 6.0f, y + 26.0f), brush_);

    std::wstring typeLabel = (q.type == exam::QuestionType::SingleChoice) ? L"单选题"
                           : (q.type == exam::QuestionType::CodeAnswer)   ? L"简答 / 设计"
                                                                          : L"简答题";
    if (q.points > 0) {
        typeLabel += L" · " + FormatInt(q.points) + L" 分";
    } else {
        typeLabel += L" · 不计客观分";
    }
    float badgeLeft = innerL + qHdrW + 14.0f;
    float badgeW = std::clamp(MeasureTextWidth(typeLabel, fmtCenter_, 240.0f) + 24.0f, 92.0f, 220.0f);
    D2D1_RECT_F badgeR{ badgeLeft, y + 1.0f, badgeLeft + badgeW, y + 25.0f };
    DrawPill(badgeR, theme::SurfaceMuted, theme::Border, theme::TextSecondary, typeLabel, fmtCenter_, 999.0f);

    // 标记复查按钮
    bool isFlagged = state_.flagged[state_.currentIndex];
    bool flagHov = (hovered_.kind == HitKind::FlagBtn);
    D2D1_RECT_F flagR{ innerR - 98.0f, y, innerR, y + 28.0f };
    DrawPill(flagR,
             isFlagged ? theme::WarnBg : (flagHov ? theme::SurfaceHover : theme::Surface),
             isFlagged ? theme::WarnBorder : (flagHov ? theme::AccentBorder : theme::BorderStrong),
             isFlagged ? theme::WarnFg : theme::TextSecondary,
             isFlagged ? L"★ 已标记" : L"☆ 标记复查", fmtCenterBold_, 8.0f);
    hits.push_back({ HitKind::FlagBtn, 0, flagR });

    y += 42.0f;

    // 题干（用 DirectWrite TextLayout 精确计算换行高度）
    IDWriteTextLayout* stemLayout = nullptr;
    float stemW = std::max(120.0f, innerR - innerL);
    float stemH = 44.0f;
    if (SUCCEEDED(dwFactory_->CreateTextLayout(
            q.prompt.c_str(), static_cast<UINT32>(q.prompt.size()),
            fmtStem_, stemW, 240.0f, &stemLayout)) && stemLayout) {
        DWRITE_TEXT_METRICS tm{};
        if (SUCCEEDED(stemLayout->GetMetrics(&tm))) {
            stemH = std::max(28.0f, tm.height + 6.0f);
        }
        brush_->SetColor(theme::TextPrimary);
        rt_->DrawTextLayout(D2D1::Point2F(innerL, y), stemLayout, brush_);
        stemLayout->Release();
    }
    y += stemH + 18.0f;

    // 内容区：单选题卡片 vs 文本编辑框
    if (q.type == exam::QuestionType::SingleChoice) {
        editorShouldBeVisible_ = false;
        static const wchar_t* kLetters[] = { L"A", L"B", L"C", L"D" };
        float optH = 52.0f;
        float optGap = 12.0f;
        int sel = state_.selectedOptions[state_.currentIndex];

        for (size_t k = 0; k < q.options.size() && k < 4; ++k) {
            D2D1_RECT_F orRect{ innerL, y, innerR, y + optH };
            if (orRect.bottom > mainCard.bottom - 16.0f) break;

            bool isSel = (sel == static_cast<int>(k));
            bool isHov = (hovered_.kind == HitKind::OptionCard && hovered_.index == static_cast<int>(k));

            D2D1_COLOR_F bg = isSel ? theme::AccentSoft : (isHov ? theme::SurfaceHover : theme::Surface);
            D2D1_COLOR_F bd = isSel ? theme::Accent : (isHov ? theme::BorderStrong : theme::Border);
            D2D1_COLOR_F badgeBg = isSel ? theme::Accent : theme::SurfaceMuted;
            D2D1_COLOR_F badgeFg = isSel ? theme::Surface : theme::TextSecondary;

            if (state_.submitted && q.correctOption >= 0) {
                if (static_cast<int>(k) == q.correctOption) {
                    bg = theme::OkBg; bd = theme::OkBorder;
                    badgeBg = theme::OkFg; badgeFg = theme::Surface;
                } else if (isSel && static_cast<int>(k) != q.correctOption) {
                    bg = theme::RiskBg; bd = theme::RiskBorder;
                    badgeBg = theme::RiskFg; badgeFg = theme::Surface;
                }
            }

            DrawRoundedCard(orRect, 10.0f, bg, bd, isSel ? 1.8f : 1.0f);

            // 选项字母圆标
            D2D1_RECT_F keyR{ orRect.left + 14.0f, orRect.top + 12.0f, orRect.left + 42.0f, orRect.bottom - 12.0f };
            DrawRoundedCard(keyR, 8.0f, badgeBg, badgeBg, 0.0f);
            brush_->SetColor(badgeFg);
            rt_->DrawText(kLetters[k], 1, fmtCenterBold_, keyR, brush_);

            // 选项文本
            brush_->SetColor(theme::TextPrimary);
            rt_->DrawText(q.options[k].c_str(), static_cast<UINT32>(q.options[k].size()), fmtBody_,
                          D2D1::RectF(keyR.right + 14.0f, orRect.top, orRect.right - 16.0f, orRect.bottom), brush_);

            hits.push_back({ HitKind::OptionCard, static_cast<int>(k), orRect });
            y += optH + optGap;
        }
    } else {
        editorShouldBeVisible_ = true;
        float edBottom = mainCard.bottom - 42.0f;
        if (edBottom < y + 80.0f) edBottom = y + 80.0f;
        editorDipRect_ = D2D1::RectF(innerL, y, innerR, edBottom);
        DrawRoundedCard(editorDipRect_, 10.0f, theme::Surface, theme::BorderStrong, 1.2f);

        wchar_t cntBuf[64];
        std::swprintf(cntBuf, 64, L"已输入 %zu 字 · %s",
                      state_.textAnswers[state_.currentIndex].size(),
                      engine_.IsStrictLock() ? L"锁定保护中" : L"已自动暂存");
        brush_->SetColor(theme::TextMuted);
        rt_->DrawText(cntBuf, static_cast<UINT32>(std::wcslen(cntBuf)), fmtSmall_,
                      D2D1::RectF(innerL, edBottom + 8.0f, innerR, mainCard.bottom - 8.0f), brush_);
    }

    // 底部翻页栏
    bool hasPrev = state_.currentIndex > 0;
    bool hasNext = state_.currentIndex + 1 < static_cast<int>(paper_.questions.size());

    D2D1_RECT_F prevR{ cardL, bottomBarY, cardL + 104.0f, bottomBarY + 38.0f };
    DrawPill(prevR,
             hasPrev ? (hovered_.kind == HitKind::PrevBtn ? theme::SurfaceHover : theme::Surface) : theme::SurfaceMuted,
             hasPrev && hovered_.kind == HitKind::PrevBtn ? theme::AccentBorder : theme::BorderStrong,
             hasPrev ? theme::TextPrimary : theme::TextMuted,
             L"← 上一题", fmtCenterBold_, 8.0f);
    if (hasPrev) hits.push_back({ HitKind::PrevBtn, 0, prevR });

    D2D1_RECT_F nextR{ cardR - 104.0f, bottomBarY, cardR, bottomBarY + 38.0f };
    DrawPill(nextR,
             hasNext ? (hovered_.kind == HitKind::NextBtn ? theme::AccentHover : theme::Accent) : theme::SurfaceMuted,
             hasNext ? theme::Accent : theme::Border,
             hasNext ? theme::Surface : theme::TextMuted,
             L"下一题 →", fmtCenterBold_, 8.0f);
    if (hasNext) hits.push_back({ HitKind::NextBtn, 0, nextR });

    // 底部中间区：无跳动浮动 Toast 通知 或 快捷页码提示
    float midL = prevR.right + 16.0f;
    float midR = nextR.left - 16.0f;
    if (midR - midL >= 180.0f) {
        if (!toastMsg_.empty()) {
            std::wstring toastText = (toastDanger_ ? L"● " : L"✓ ") + toastMsg_ + L"  ×";
            float tw = std::min(midR - midL, std::max(220.0f, MeasureTextWidth(toastText, fmtCenterBold_, midR - midL) + 32.0f));
            float cx = (midL + midR) * 0.5f;
            D2D1_RECT_F tr{ cx - tw * 0.5f, bottomBarY + 2.0f, cx + tw * 0.5f, bottomBarY + 36.0f };
            bool thov = (hovered_.kind == HitKind::ToastDismiss);
            DrawPill(tr,
                     toastDanger_ ? theme::RiskBg : theme::AccentSoft,
                     thov ? (toastDanger_ ? theme::RiskFg : theme::Accent)
                          : (toastDanger_ ? theme::RiskBorder : theme::AccentBorder),
                     toastDanger_ ? theme::RiskFg : theme::Accent,
                     toastText, fmtCenterBold_, 999.0f);
            hits.push_back({ HitKind::ToastDismiss, 0, tr });
        } else {
            wchar_t midBuf[64];
            if (!hasNext && !state_.submitted) {
                std::swprintf(midBuf, 64, L"第 %d / %zu 题 · Ctrl+Enter 可直接交卷", state_.currentIndex + 1, paper_.questions.size());
            } else {
                std::swprintf(midBuf, 64, L"第 %d / %zu 题", state_.currentIndex + 1, paper_.questions.size());
            }
            brush_->SetColor(theme::TextMuted);
            rt_->DrawText(midBuf, static_cast<UINT32>(std::wcslen(midBuf)), fmtCenter_,
                          D2D1::RectF(midL, bottomBarY, midR, bottomBarY + 38.0f), brush_);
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
        { L"新进程/AI端口", FormatInt(s.newThreatProcesses) + L" / " + FormatInt(s.aiPortAlerts),
          (s.newThreatProcesses + s.aiPortAlerts) > 0 },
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
    brush_->SetColor(theme::OverlayDim);
    rt_->FillRectangle(D2D1::RectF(0, 0, w, h), brush_);

    float mw = 440.0f, mh = 256.0f;
    D2D1_RECT_F mr{ (w - mw) * 0.5f, (h - mh) * 0.5f, (w + mw) * 0.5f, (h + mh) * 0.5f };
    DrawElevatedCard(mr, 14.0f, theme::Surface, theme::BorderStrong, 1.0f);

    int answered = 0, flagged = 0;
    for (size_t i = 0; i < paper_.questions.size(); ++i) {
        const auto& q = paper_.questions[i];
        bool ok = (q.type == exam::QuestionType::SingleChoice)
                      ? (state_.selectedOptions[i] >= 0)
                      : (!state_.textAnswers[i].empty());
        if (ok) answered++;
        if (state_.flagged[i]) flagged++;
    }

    D2D1_RECT_F badgeR{ mr.left + 26.0f, mr.top + 22.0f, mr.left + 124.0f, mr.top + 48.0f };
    DrawPill(badgeR, theme::AccentSoft, theme::AccentBorder, theme::Accent, L"● 交卷确认", fmtCenterBold_, 999.0f);

    brush_->SetColor(theme::TextPrimary);
    rt_->DrawText(L"确认提交本次竞赛答卷？", 11, fmtTitle_,
                  D2D1::RectF(mr.left + 26.0f, mr.top + 58.0f, mr.right - 26.0f, mr.top + 86.0f), brush_);

    D2D1_RECT_F infoBox{ mr.left + 26.0f, mr.top + 96.0f, mr.right - 26.0f, mr.top + 174.0f };
    DrawRoundedCard(infoBox, 10.0f, theme::BgCanvas, theme::Border, 1.0f);

    wchar_t summary[160];
    std::swprintf(summary, 160,
                  L"试卷共 %zu 题：已作答 %d 题 · 未作答 %zu 题 · 标记复查 %d 题\n提交后作答内容将锁定，无法再次修改。",
                  paper_.questions.size(), answered, paper_.questions.size() - answered, flagged);
    brush_->SetColor(theme::TextSecondary);
    rt_->DrawText(summary, static_cast<UINT32>(std::wcslen(summary)), fmtBody_,
                  D2D1::RectF(infoBox.left + 14.0f, infoBox.top + 8.0f, infoBox.right - 14.0f, infoBox.bottom - 8.0f), brush_);

    bool cancelHov = (hovered_.kind == HitKind::ModalCancelSubmit);
    D2D1_RECT_F cancelR{ mr.right - 228.0f, mr.bottom - 58.0f, mr.right - 130.0f, mr.bottom - 22.0f };
    DrawPill(cancelR, cancelHov ? theme::SurfaceHover : theme::Surface,
             cancelHov ? theme::TextSecondary : theme::BorderStrong, theme::TextPrimary, L"继续答题", fmtCenterBold_, 8.0f);
    hits.push_back({ HitKind::ModalCancelSubmit, 0, cancelR });

    bool okHov = (hovered_.kind == HitKind::ModalConfirmSubmit);
    D2D1_RECT_F okR{ mr.right - 120.0f, mr.bottom - 58.0f, mr.right - 26.0f, mr.bottom - 22.0f };
    DrawPill(okR, okHov ? theme::AccentHover : theme::Accent, theme::Accent, theme::Surface, L"确认交卷", fmtCenterBold_, 8.0f);
    hits.push_back({ HitKind::ModalConfirmSubmit, 0, okR });
}

void ExamWindow::DrawExitModal(float w, float h, std::vector<HitBox>& hits) {
    brush_->SetColor(theme::OverlayDim);
    rt_->FillRectangle(D2D1::RectF(0, 0, w, h), brush_);

    float mw = 440.0f, mh = 248.0f;
    D2D1_RECT_F mr{ (w - mw) * 0.5f, (h - mh) * 0.5f, (w + mw) * 0.5f, (h + mh) * 0.5f };
    DrawElevatedCard(mr, 14.0f, theme::Surface, theme::WarnBorder, 1.2f);

    D2D1_RECT_F badgeR{ mr.left + 26.0f, mr.top + 22.0f, mr.left + 124.0f, mr.top + 48.0f };
    DrawPill(badgeR, theme::WarnBg, theme::WarnBorder, theme::WarnFg, L"● 尚未交卷", fmtCenterBold_, 999.0f);

    brush_->SetColor(theme::TextPrimary);
    rt_->DrawText(L"确定要直接退出竞赛程序吗？", 12, fmtTitle_,
                  D2D1::RectF(mr.left + 26.0f, mr.top + 58.0f, mr.right - 26.0f, mr.top + 86.0f), brush_);

    D2D1_RECT_F infoBox{ mr.left + 26.0f, mr.top + 96.0f, mr.right - 26.0f, mr.top + 168.0f };
    DrawRoundedCard(infoBox, 10.0f, theme::BgCanvas, theme::Border, 1.0f);

    const wchar_t* desc = L"当前答卷尚未提交，直接退出将放弃本地作答进度并关闭安全锁。\n如需交卷，请点击“继续答题”后在右上角提交。";
    brush_->SetColor(theme::TextSecondary);
    rt_->DrawText(desc, static_cast<UINT32>(std::wcslen(desc)), fmtBody_,
                  D2D1::RectF(infoBox.left + 14.0f, infoBox.top + 8.0f, infoBox.right - 14.0f, infoBox.bottom - 8.0f), brush_);

    bool exitHov = (hovered_.kind == HitKind::ModalConfirmExit);
    D2D1_RECT_F exitR{ mr.right - 228.0f, mr.bottom - 58.0f, mr.right - 130.0f, mr.bottom - 22.0f };
    DrawPill(exitR, exitHov ? theme::RiskBg : theme::Surface,
             exitHov ? theme::RiskFg : theme::RiskBorder, theme::RiskFg, L"仍要退出", fmtCenterBold_, 8.0f);
    hits.push_back({ HitKind::ModalConfirmExit, 0, exitR });

    bool stayHov = (hovered_.kind == HitKind::ModalCancelExit);
    D2D1_RECT_F stayR{ mr.right - 120.0f, mr.bottom - 58.0f, mr.right - 26.0f, mr.bottom - 22.0f };
    DrawPill(stayR, stayHov ? theme::AccentHover : theme::Accent, theme::Accent, theme::Surface, L"继续答题", fmtCenterBold_, 8.0f);
    hits.push_back({ HitKind::ModalCancelExit, 0, stayR });
}

void ExamWindow::DrawStrikeModal(float w, float h, std::vector<HitBox>& hits) {
    brush_->SetColor(theme::OverlayDim);
    rt_->FillRectangle(D2D1::RectF(0, 0, w, h), brush_);

    float mw = 460.0f, mh = 252.0f;
    D2D1_RECT_F mr{ (w - mw) * 0.5f, (h - mh) * 0.5f, (w + mw) * 0.5f, (h + mh) * 0.5f };
    bool isForced = forcedSubmitted_;
    DrawElevatedCard(mr, 14.0f, theme::Surface, isForced ? theme::RiskBorder : theme::WarnBorder, 1.4f);

    D2D1_RECT_F badgeR{ mr.left + 26.0f, mr.top + 22.0f, mr.left + 158.0f, mr.top + 48.0f };
    if (isForced) {
        DrawPill(badgeR, theme::RiskBg, theme::RiskBorder, theme::RiskFg, L"● 违规强制交卷", fmtCenterBold_, 999.0f);
    } else {
        wchar_t btxt[48];
        std::swprintf(btxt, 48, L"● 切屏提醒 %d / 3", strikeModalCount_);
        DrawPill(badgeR, theme::WarnBg, theme::WarnBorder, theme::WarnFg, btxt, fmtCenterBold_, 999.0f);
    }

    brush_->SetColor(theme::TextPrimary);
    const wchar_t* title = isForced ? L"切屏次数超限，系统已强制交卷" : L"检测到离开作答窗口";
    rt_->DrawText(title, static_cast<UINT32>(std::wcslen(title)), fmtTitle_,
                  D2D1::RectF(mr.left + 26.0f, mr.top + 58.0f, mr.right - 26.0f, mr.top + 86.0f), brush_);

    D2D1_RECT_F infoBox{ mr.left + 26.0f, mr.top + 96.0f, mr.right - 26.0f, mr.top + 172.0f };
    DrawRoundedCard(infoBox, 10.0f, isForced ? theme::RiskBg : theme::BgCanvas,
                    isForced ? theme::RiskBorder : theme::Border, 1.0f);

    wchar_t desc[220];
    if (isForced) {
        std::swprintf(desc, 220,
                      L"系统记录切屏累计已达 %d 次（超过允许上限 3 次）。\n答卷已按当前作答状态自动强制提交并锁定，客观题得分：%d / %d 分。",
                      strikeModalCount_, state_.totalScore, state_.maxAutoScore);
    } else if (strikeModalCount_ >= 3) {
        std::swprintf(desc, 220,
                      L"【最后警告】当前已切屏第 3 次（共允许 3 次提醒）。\n若再次出现切屏或离开作答界面，系统将立刻自动强制交卷！");
    } else {
        std::swprintf(desc, 220,
                      L"考试期间请勿切换至其他窗口或离开作答界面。\n当前已触发第 %d / 3 次切屏提示，累计超过 3 次将强制交卷。",
                      strikeModalCount_);
    }
    brush_->SetColor(isForced ? theme::RiskFg : theme::TextSecondary);
    rt_->DrawText(desc, static_cast<UINT32>(std::wcslen(desc)), fmtBody_,
                  D2D1::RectF(infoBox.left + 14.0f, infoBox.top + 8.0f, infoBox.right - 14.0f, infoBox.bottom - 8.0f), brush_);

    bool okHov = (hovered_.kind == HitKind::ModalDismissStrike);
    D2D1_RECT_F okR{ mr.right - 174.0f, mr.bottom - 58.0f, mr.right - 26.0f, mr.bottom - 22.0f };
    DrawPill(okR,
             isForced ? (okHov ? HexColor(0x991B1B) : theme::RiskFg) : (okHov ? theme::AccentHover : theme::Accent),
             isForced ? theme::RiskFg : theme::Accent,
             theme::Surface,
             isForced ? L"查看答卷结果" : L"我知道了，继续作答",
             fmtCenterBold_, 8.0f);
    hits.push_back({ HitKind::ModalDismissStrike, 0, okR });
}

void ExamWindow::DrawSecurityShield(float w, float h, std::vector<HitBox>& hits) {
    // 彻底覆盖试题区域，防止悬浮窗覆盖/切屏抢焦瞬间泄题
    brush_->SetColor(theme::BgCanvas);
    rt_->FillRectangle(D2D1::RectF(0, 0, w, h), brush_);

    const auto& snap = engine_.Snapshot();
    bool hasOffender = !snap.shieldOffenderSummary.empty();

    float cw = std::min(580.0f, w - 48.0f);
    float ch = hasOffender ? 296.0f : 264.0f;
    D2D1_RECT_F cr{ (w - cw) * 0.5f, (h - ch) * 0.5f, (w + cw) * 0.5f, (h + ch) * 0.5f };
    DrawElevatedCard(cr, 16.0f, theme::Surface, theme::RiskBorder, 1.5f);

    D2D1_RECT_F badgeR{ cr.left + 28.0f, cr.top + 26.0f, cr.left + 156.0f, cr.top + 52.0f };
    DrawPill(badgeR, theme::RiskBg, theme::RiskBorder, theme::RiskFg, L"● 安全暂停保护", fmtCenterBold_, 999.0f);

    brush_->SetColor(theme::TextPrimary);
    rt_->DrawText(L"考试界面已临时隐藏", 9, fmtTitle_,
                  D2D1::RectF(cr.left + 28.0f, cr.top + 64.0f, cr.right - 28.0f, cr.top + 96.0f), brush_);

    const auto& reason = snap.shieldReason;
    std::wstring msg = reason.empty() ? L"当前界面已暂停保护（代码：E-501），请点击下方按钮恢复。" : reason;
    brush_->SetColor(theme::TextSecondary);
    rt_->DrawText(msg.c_str(), static_cast<UINT32>(msg.size()), fmtBody_,
                  D2D1::RectF(cr.left + 28.0f, cr.top + 102.0f, cr.right - 28.0f, cr.top + 170.0f), brush_);

    if (hasOffender) {
        D2D1_RECT_F offBox{ cr.left + 28.0f, cr.top + 174.0f, cr.right - 28.0f, cr.top + 216.0f };
        DrawRoundedCard(offBox, 8.0f, theme::RiskBg, theme::RiskBorder, 1.0f);
        std::wstring offText = L"当前阻断程序：" + snap.shieldOffenderSummary + L"（锁定状态下可直接点击下方按钮一键关闭）";
        brush_->SetColor(theme::RiskFg);
        rt_->DrawText(offText.c_str(), static_cast<UINT32>(offText.size()), fmtSmallBold_,
                      D2D1::RectF(offBox.left + 12.0f, offBox.top, offBox.right - 12.0f, offBox.bottom),
                      brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);
    }

    D2D1_RECT_F btnR{ cr.right - 184.0f, cr.bottom - 58.0f, cr.right - 28.0f, cr.bottom - 22.0f };
    bool hov = (hovered_.kind == HitKind::ShieldResumeBtn);
    DrawPill(btnR, hov ? theme::AccentHover : theme::Accent, theme::Accent, theme::Surface,
             L"重新校验并恢复", fmtCenterBold_, 8.0f);
    hits.push_back({ HitKind::ShieldResumeBtn, 0, btnR });

    if (hasOffender) {
        D2D1_RECT_F killR{ cr.left + 28.0f, cr.bottom - 58.0f, btnR.left - 12.0f, cr.bottom - 22.0f };
        if (killR.right - killR.left > 190.0f) {
            killR.left = killR.right - 188.0f;
        }
        bool khov = (hovered_.kind == HitKind::ShieldKillAndResumeBtn);
        DrawPill(killR, khov ? theme::RiskBg : theme::Surface,
                 khov ? theme::RiskFg : theme::RiskBorder, theme::RiskFg,
                 L"关闭冲突程序并恢复", fmtCenterBold_, 8.0f);
        hits.push_back({ HitKind::ShieldKillAndResumeBtn, 0, killR });
    }
}

} // namespace ui

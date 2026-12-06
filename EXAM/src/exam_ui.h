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
#include <d2d1.h>
#include <dwrite.h>
#include <string>
#include <vector>

#include "exam_data.h"
#include "guard_core.h"
#include "ui_glyphs.h"

namespace ui {

class ExamWindow {
public:
    ExamWindow(guard::AntiCheatEngine& engine, exam::ExamPaper paper);
    ~ExamWindow();

    bool CreateAndShow(HINSTANCE inst, int nCmdShow);
    int RunMessageLoop();

private:
    enum class HitKind {
        None,
        NavQuestion,
        OptionCard,
        PrevBtn,
        NextBtn,
        FlagBtn,
        SubmitBtn,
        FinishExitBtn,
        LockToggleBtn,
        SecurityPill,
        DrawerClose,
        DrawerToggleProtect,
        DrawerResetBtn,
        DrawerToggleAutoPop,
        DrawerClearView,
        ModalConfirmSubmit,
        ModalCancelSubmit,
        ModalConfirmExit,
        ModalCancelExit,
        ModalDismissStrike,
        ShieldResumeBtn,
        ShieldKillAndResumeBtn,
        ToastDismiss
    };

    enum class ButtonStyle { Primary, Secondary, Danger, DangerGhost, Disabled };

    struct HitBox {
        HitKind kind = HitKind::None;
        int index = 0;
        D2D1_RECT_F rect{};
    };

    static LRESULT CALLBACK WndProcStatic(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);
    static LRESULT CALLBACK EditProcStatic(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);
    LRESULT HandleMessage(UINT msg, WPARAM wp, LPARAM lp);
    LRESULT HandleEditMessage(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);

    bool InitDeviceIndependentResources();
    bool EnsureRenderTarget();
    void DiscardRenderTarget();
    void UpdateDpi(UINT newDpi);
    void CreateEditorControl();
    void SyncEditorToCurrentQuestion();
    void SaveEditorToCurrentQuestion();
    void UpdateEditorPlacement();
    void ApplyDwmStyling();

    void ToggleStrictLock();
    void SelectQuestion(int idx);
    void SelectOption(int optIdx);
    void ToggleFlagCurrent();
    void PerformSubmit(bool forcedByFocusLoss = false);
    void CheckFocusStrikes();
    void ShowToast(const std::wstring& msg, bool isDanger);

    void Render();
    void DrawTopBar(float w, std::vector<HitBox>& hits);
    void DrawNavRail(float w, float h, std::vector<HitBox>& hits);
    void DrawStage(float w, float h, std::vector<HitBox>& hits);
#ifdef EXAM_DEV_BUILD
    void DrawDevLogSidebar(float w, float h, std::vector<HitBox>& hits);
#endif
    void DrawSubmitModal(float w, float h, std::vector<HitBox>& hits);
    void DrawExitModal(float w, float h, std::vector<HitBox>& hits);
    void DrawStrikeModal(float w, float h, std::vector<HitBox>& hits);
    void DrawSecurityShield(float w, float h, std::vector<HitBox>& hits);

    float MeasureTextWidth(const std::wstring& s, IDWriteTextFormat* fmt, float maxW = 480.0f);
    void DrawElevatedCard(D2D1_RECT_F r, float radius, D2D1_COLOR_F fill, D2D1_COLOR_F border, float borderW = 1.0f);
    void DrawRoundedCard(D2D1_RECT_F r, float radius, D2D1_COLOR_F fill, D2D1_COLOR_F border, float borderW = 1.0f);
    void DrawPill(D2D1_RECT_F r, D2D1_COLOR_F fill, D2D1_COLOR_F border, D2D1_COLOR_F fg,
                  const std::wstring& text, IDWriteTextFormat* fmt, float radius = 999.0f);
    void DrawIconPill(D2D1_RECT_F r, D2D1_COLOR_F fill, D2D1_COLOR_F border, D2D1_COLOR_F fg,
                      Glyph g, const std::wstring& text, IDWriteTextFormat* fmt, float radius = 999.0f);
    void DrawButton(D2D1_RECT_F r, ButtonStyle style, bool hover, const std::wstring& text);
    void DrawIconBadge(D2D1_RECT_F r, D2D1_COLOR_F bg, D2D1_COLOR_F fg, Glyph g);
    // 通用模态框外壳：遮罩 + 卡片 + 图标 + 眉标 + 标题；返回卡片矩形（tone: 0信息 1警告 2危险 3成功）
    D2D1_RECT_F DrawModalShell(float w, float h, float mw, float mh, int tone, Glyph g,
                               const std::wstring& eyebrow, const std::wstring& title);

    HitBox HitTest(float dipX, float dipY) const;
    int DipToPx(float dip) const;
    float PxToDip(int px) const;

    guard::AntiCheatEngine& engine_;
    exam::ExamPaper paper_;
    exam::ExamState state_;

    HWND hwnd_ = nullptr;
    HWND editHwnd_ = nullptr;
    WNDPROC origEditProc_ = nullptr;
    HFONT editFont_ = nullptr;
    HBRUSH editBgBrush_ = nullptr;

    UINT dpi_ = 96;
    float widthDip_ = 1120.0f;
    float heightDip_ = 720.0f;

    // Direct2D / DirectWrite 资源
    ID2D1Factory* d2dFactory_ = nullptr;
    IDWriteFactory* dwFactory_ = nullptr;
    ID2D1HwndRenderTarget* rt_ = nullptr;
    ID2D1SolidColorBrush* brush_ = nullptr;

    IDWriteTextFormat* fmtTitle_ = nullptr;
    IDWriteTextFormat* fmtSubtitle_ = nullptr;
    IDWriteTextFormat* fmtBody_ = nullptr;
    IDWriteTextFormat* fmtBodyBold_ = nullptr;
    IDWriteTextFormat* fmtStem_ = nullptr;
    IDWriteTextFormat* fmtSmall_ = nullptr;
    IDWriteTextFormat* fmtSmallBold_ = nullptr;
    IDWriteTextFormat* fmtMono_ = nullptr;
    IDWriteTextFormat* fmtCenter_ = nullptr;
    IDWriteTextFormat* fmtCenterBold_ = nullptr;
    IDWriteTextFormat* fmtCaption_ = nullptr;
    IDWriteTextFormat* fmtTimer_ = nullptr;
    IDWriteTextFormat* fmtSmallCenter_ = nullptr;
    IDWriteTextFormat* fmtBodyBoldR_ = nullptr;
    IDWriteTextFormat* fmtStatNum_ = nullptr;
    IDWriteTextFormat* fmtHeadline_ = nullptr;
    IDWriteTextFormat* fmtBodyCenter_ = nullptr;
    GlyphPainter glyphs_;

    // 交互状态
    std::vector<HitBox> hitBoxes_;
    HitBox hovered_{};
    bool trackingMouse_ = false;
#ifdef EXAM_DEV_BUILD
    bool showDrawer_ = true;
    bool autoPopLogs_ = true;
    uint64_t seenLogSeq_ = 0;
    uint64_t readLogSeq_ = 0;
    DWORD highlightNewUntilTick_ = 0;
    size_t devLogClearIdx_ = 0;
#else
    bool showDrawer_ = false;
#endif
    bool showSubmitModal_ = false;
    bool showExitModal_ = false;
    bool showStrikeModal_ = false;
    int strikeModalCount_ = 0;
    int lastAlertedFocusCount_ = 0;
    bool forcedSubmitted_ = false;
    int drawerLogScroll_ = 0;

    // 编辑框矩形（DIP）与剪贴板序列号
    D2D1_RECT_F editorDipRect_{};
    bool editorShouldBeVisible_ = false;
    DWORD lastInternalClipSeq_ = 0;
    bool internalCopyInProgress_ = false;

    // 提示横幅与单调计时器
    std::wstring toastMsg_;
    bool toastDanger_ = false;
    DWORD toastExpireTick_ = 0;
    ULONGLONG examStartTickMs_ = 0;
    bool startLocked_ = false;

public:
    void SetStartLocked(bool locked) { startLocked_ = locked; }
#ifdef EXAM_DEV_BUILD
    // 仅开发版：关闭防截屏，便于截图核对界面
    void SetDevNoProtect(bool v) { devNoProtect_ = v; }
    bool devNoProtect_ = false;
#endif

    // 全屏锁定前窗口位置
    WINDOWPLACEMENT savedPlacement_{};
    bool hasSavedPlacement_ = false;
};

} // namespace ui

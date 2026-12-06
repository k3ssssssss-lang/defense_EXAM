#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00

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

#include "ui_dialog.h"
#include "resource.h"
#include "stealth_api.h"
#include "ui_theme.h"
#include "ui_factories.h"
#include "ui_glyphs.h"

#include <windows.h>
#include <windowsx.h>
#include <d2d1.h>
#include <dwrite.h>
#include <algorithm>
#include <cmath>
#include <cwchar>

namespace ui {

namespace {

template <typename T>
void SafeRelease(T*& p) {
    if (p) {
        p->Release();
        p = nullptr;
    }
}

bool PointInRectF(const D2D1_RECT_F& r, float x, float y) {
    return x >= r.left && x <= r.right && y >= r.top && y <= r.bottom;
}

class ModernDialogWindow {
public:
    explicit ModernDialogWindow(const ModernDialogSpec& spec) : spec_(spec) {}
    ~ModernDialogWindow() {
        DiscardRenderTarget();
        SafeRelease(fmtBadge_);
        SafeRelease(fmtTitle_);
        SafeRelease(fmtBody_);
        SafeRelease(fmtSmall_);
        SafeRelease(fmtBtn_);
        SafeRelease(fmtItemTag_);
        SafeRelease(fmtItemLabel_);
        SafeRelease(fmtEyebrow_);
        glyphs_.Release();
        SafeRelease(dwFactory_);
        SafeRelease(d2dFactory_);
    }

    bool Run(DialogResult& outResult) {
        if (!InitResources()) return false;

        HDC screenDc = GetDC(nullptr);
        dpi_ = static_cast<UINT>(GetDeviceCaps(screenDc, LOGPIXELSY));
        ReleaseDC(nullptr, screenDc);
        if (dpi_ < 96) dpi_ = 96;

        ComputeLayout();

        HINSTANCE inst = GetModuleHandleW(nullptr);
        const wchar_t* clsName = L"ExamGuardModernDialog";
        WNDCLASSEXW wc{};
        if (!GetClassInfoExW(inst, clsName, &wc)) {
            wc.cbSize = sizeof(wc);
            wc.style = CS_HREDRAW | CS_VREDRAW;
            wc.lpfnWndProc = WndProcStatic;
            wc.hInstance = inst;
            wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
            wc.hIcon = static_cast<HICON>(LoadImageW(
                inst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
                GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR));
            wc.hIconSm = static_cast<HICON>(LoadImageW(
                inst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
                GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));
            wc.hbrBackground = nullptr;
            wc.lpszClassName = clsName;
            RegisterClassExW(&wc);
        }

        int pxW = DipToPx(widthDip_);
        int pxH = DipToPx(heightDip_);
        RECT wa{};
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
        int posX = wa.left + std::max<int>(0, (wa.right - wa.left - pxW) / 2);
        int posY = wa.top + std::max<int>(0, (wa.bottom - wa.top - pxH) / 2);

        DWORD exStyle = spec_.topmost ? WS_EX_TOPMOST : 0;
        const wchar_t* wTitle = spec_.windowTitle.empty()
                                    ? (spec_.title.empty() ? L"安全提示" : spec_.title.c_str())
                                    : spec_.windowTitle.c_str();

        hwnd_ = CreateWindowExW(exStyle, clsName, wTitle, WS_POPUP | WS_CLIPCHILDREN,
                                posX, posY, pxW, pxH, nullptr, nullptr, inst, this);
        if (!hwnd_) return false;

        // 精准窗口 DPI
        using GetDpiForWindowFn = UINT(WINAPI*)(HWND);
        HMODULE u32 = GetModuleHandleW(L"user32.dll");
        if (u32) {
            auto fn = reinterpret_cast<GetDpiForWindowFn>(
                reinterpret_cast<void*>(GetProcAddress(u32, "GetDpiForWindow")));
            if (fn) {
                UINT wd = fn(hwnd_);
                if (wd >= 96 && wd != dpi_) {
                    dpi_ = wd;
                    pxW = DipToPx(widthDip_);
                    pxH = DipToPx(heightDip_);
                    posX = wa.left + std::max<int>(0, (wa.right - wa.left - pxW) / 2);
                    posY = wa.top + std::max<int>(0, (wa.bottom - wa.top - pxH) / 2);
                    SetWindowPos(hwnd_, nullptr, posX, posY, pxW, pxH, SWP_NOZORDER | SWP_NOACTIVATE);
                }
            }
        }

        // Win11 圆角与描边
        const auto& api = stealth::GetApi();
        if (api.DwmSetWindowAttribute) {
            DWORD cornerPref = 2; // DWMWCP_ROUND
            api.DwmSetWindowAttribute(hwnd_, 33, &cornerPref, sizeof(cornerPref));
            COLORREF borderCol = RGB(203, 213, 225);
            api.DwmSetWindowAttribute(hwnd_, 34, &borderCol, sizeof(borderCol));
        }

        ShowWindow(hwnd_, SW_SHOW);
        SetForegroundWindow(hwnd_);
        UpdateWindow(hwnd_);

        MSG msg{};
        bool sawQuit = false;
        int quitCode = 0;
        while (!done_) {
            BOOL gm = GetMessageW(&msg, nullptr, 0, 0);
            if (gm == 0) {
                // 收到 WM_QUIT：本对话框作为“临时模态循环”不能吞掉它，退出后重新投递给外层消息循环
                sawQuit = true;
                quitCode = static_cast<int>(msg.wParam);
                break;
            }
            if (gm == -1) break;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (!done_ && hwnd_ && IsWindow(hwnd_)) {
            done_ = true;
            DestroyWindow(hwnd_);
        }
        if (sawQuit) PostQuitMessage(quitCode);
        outResult = result_;
        return true;
    }

private:
    enum class HitKind {
        None,
        CloseBtn,
        PrimaryBtn,
        SecondaryBtn,
        ActionBtn,
        ListArea
    };

    struct HitBox {
        HitKind kind = HitKind::None;
        D2D1_RECT_F rect{};
    };

    int DipToPx(float dip) const {
        return MulDiv(static_cast<int>(dip + 0.5f), static_cast<int>(dpi_), 96);
    }

    float PxToDip(int px) const {
        return static_cast<float>(px) * 96.0f / static_cast<float>(dpi_);
    }

    float MeasureTextWidth(const std::wstring& s, IDWriteTextFormat* fmt, float maxW = 600.0f) {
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

    float MeasureTextHeight(const std::wstring& s, IDWriteTextFormat* fmt, float maxW) {
        if (s.empty() || !dwFactory_ || !fmt) return 0.0f;
        IDWriteTextLayout* layout = nullptr;
        float h = 0.0f;
        if (SUCCEEDED(dwFactory_->CreateTextLayout(s.c_str(), static_cast<UINT32>(s.size()), fmt, maxW, 1000.0f, &layout)) && layout) {
            DWRITE_TEXT_METRICS tm{};
            if (SUCCEEDED(layout->GetMetrics(&tm))) {
                h = tm.height;
            }
            layout->Release();
        }
        return h;
    }

    bool InitResources() {
        if (FAILED(CreateD2DFactorySafe(&d2dFactory_))) return false;
        if (FAILED(CreateDWriteFactorySafe(&dwFactory_))) return false;
        if (!glyphs_.Init(d2dFactory_)) return false;

        auto makeFmt = [&](const wchar_t* fam, float sz, DWRITE_FONT_WEIGHT wt,
                           DWRITE_TEXT_ALIGNMENT al, DWRITE_PARAGRAPH_ALIGNMENT val,
                           IDWriteTextFormat** out) -> bool {
            HRESULT hr = dwFactory_->CreateTextFormat(
                fam, nullptr, wt, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                sz, L"zh-CN", out);
            if (FAILED(hr) || !*out) return false;
            (*out)->SetTextAlignment(al);
            (*out)->SetParagraphAlignment(val);
            return true;
        };

        const wchar_t* f = L"Microsoft YaHei UI";
        bool ok =
            makeFmt(f, 12.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtBadge_) &&
            makeFmt(f, 18.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR, &fmtTitle_) &&
            makeFmt(f, 13.5f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_NEAR, &fmtBody_) &&
            makeFmt(f, 12.0f, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtSmall_) &&
            makeFmt(f, 13.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtBtn_) &&
            makeFmt(f, 11.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtItemTag_) &&
            makeFmt(f, 13.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtItemLabel_) &&
            makeFmt(f, 12.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_PARAGRAPH_ALIGNMENT_CENTER, &fmtEyebrow_);
        if (fmtEyebrow_) fmtEyebrow_->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);

        if (fmtItemLabel_) fmtItemLabel_->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
        if (fmtSmall_) fmtSmall_->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
        return ok;
    }

    // 布局常量：左侧 48px 图标 + 右侧眉标/标题；正文、列表、脚注全宽
    static constexpr float kPad = 28.0f;
    static constexpr float kIcon = 48.0f;
    static constexpr float kHeadGap = 16.0f;
    static constexpr float kFooterH = 68.0f;

    float TitleWidth() const { return widthDip_ - kPad * 2 - kIcon - kHeadGap - 36.0f; }

    void ComputeLayout() {
        widthDip_ = spec_.items.empty() ? 500.0f : 560.0f;
        float contentW = widthDip_ - kPad * 2;

        float y = 26.0f;
        titleH_ = std::max(26.0f, MeasureTextHeight(spec_.title, fmtTitle_, TitleWidth()));
        float headH = std::max(kIcon, 22.0f + titleH_);
        y += headH + 18.0f;

        msgH_ = spec_.message.empty() ? 0.0f : MeasureTextHeight(spec_.message, fmtBody_, contentW);
        if (msgH_ > 0.0f) y += msgH_ + 16.0f;

        listH_ = 0.0f;
        if (!spec_.items.empty()) {
            int visRows = std::min<int>(6, static_cast<int>(spec_.items.size()));
            listH_ = visRows * 38.0f + 12.0f;
            if (spec_.items.size() > 6) listH_ += 24.0f;
            y += listH_ + 14.0f;
        }

        footnoteH_ = spec_.footnote.empty() ? 0.0f : std::max(20.0f, MeasureTextHeight(spec_.footnote, fmtBody_, contentW - 8.0f) * 0.9f);
        if (footnoteH_ > 0.0f) y += footnoteH_ + 12.0f;

        y += kFooterH;
        heightDip_ = std::clamp(y, 220.0f, 640.0f);
    }

    bool EnsureRenderTarget() {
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
        if (FAILED(d2dFactory_->CreateHwndRenderTarget(props, D2D1::HwndRenderTargetProperties(hwnd_, sz), &rt_))) {
            return false;
        }
        rt_->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
        if (FAILED(rt_->CreateSolidColorBrush(theme::TextPrimary, &brush_))) {
            DiscardRenderTarget();
            return false;
        }
        return true;
    }

    void DiscardRenderTarget() {
        SafeRelease(brush_);
        SafeRelease(rt_);
    }

    void DrawRoundedCard(D2D1_RECT_F r, float rad, D2D1_COLOR_F fill, D2D1_COLOR_F border, float bw = 1.0f) {
        D2D1_ROUNDED_RECT rr = D2D1::RoundedRect(r, rad, rad);
        brush_->SetColor(fill);
        rt_->FillRoundedRectangle(rr, brush_);
        if (bw > 0.0f && border.a > 0.0f) {
            brush_->SetColor(border);
            rt_->DrawRoundedRectangle(rr, brush_, bw);
        }
    }

    void DrawPill(D2D1_RECT_F r, D2D1_COLOR_F fill, D2D1_COLOR_F border, D2D1_COLOR_F fg,
                  const std::wstring& txt, IDWriteTextFormat* fmt, float rad = 999.0f) {
        float cr = std::min(rad, (r.bottom - r.top) * 0.5f);
        DrawRoundedCard(r, cr, fill, border, 1.0f);
        brush_->SetColor(fg);
        rt_->DrawText(txt.c_str(), static_cast<UINT32>(txt.size()), fmt, r, brush_);
    }

    void Render() {
        if (!EnsureRenderTarget()) return;

        D2D1_COLOR_F toneFg = theme::Accent;
        D2D1_COLOR_F toneBg = theme::AccentSoft;
        D2D1_COLOR_F toneBd = theme::AccentBorder;
        Glyph toneGlyph = Glyph::Info;
        if (spec_.tone == DialogTone::Warning) {
            toneFg = theme::WarnFg;
            toneBg = theme::WarnBg;
            toneBd = theme::WarnBorder;
            toneGlyph = Glyph::Alert;
        } else if (spec_.tone == DialogTone::Danger) {
            toneFg = theme::RiskFg;
            toneBg = theme::RiskBg;
            toneBd = theme::RiskBorder;
            toneGlyph = Glyph::Shield;
        }

        std::vector<HitBox> hits;
        rt_->BeginDraw();
        rt_->Clear(theme::Surface);

        // 顶部色调细条
        brush_->SetColor(toneFg);
        rt_->FillRectangle(D2D1::RectF(0.0f, 0.0f, widthDip_, 3.0f), brush_);

        const float l = kPad;
        const float r = widthDip_ - kPad;
        float y = 26.0f;

        // 左侧图标圆
        D2D1_RECT_F iconR{ l, y, l + kIcon, y + kIcon };
        brush_->SetColor(toneBg);
        rt_->FillEllipse(D2D1::Ellipse(D2D1::Point2F(iconR.left + kIcon * 0.5f, iconR.top + kIcon * 0.5f),
                                       kIcon * 0.5f, kIcon * 0.5f), brush_);
        float gs = kIcon * 0.5f;
        D2D1_RECT_F gR{ iconR.left + (kIcon - gs) * 0.5f, iconR.top + (kIcon - gs) * 0.5f,
                        iconR.left + (kIcon + gs) * 0.5f, iconR.top + (kIcon + gs) * 0.5f };
        glyphs_.Draw(rt_, brush_, toneGlyph, gR, toneFg, toneBg);
        if (toneGlyph == Glyph::Shield) {
            glyphs_.Draw(rt_, brush_, Glyph::Alert,
                         D2D1::RectF(gR.left + gs * 0.3f, gR.top + gs * 0.28f, gR.right - gs * 0.3f, gR.bottom - gs * 0.22f),
                         theme::Surface);
        }

        // 眉标：徽标文字 · 错误代码
        float tx = iconR.right + kHeadGap;
        std::wstring eyebrow = spec_.badge;
        brush_->SetColor(toneFg);
        rt_->DrawText(eyebrow.c_str(), static_cast<UINT32>(eyebrow.size()), fmtEyebrow_,
                      D2D1::RectF(tx, y, r - 36.0f, y + 20.0f), brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);
        if (!spec_.code.empty()) {
            float ew = MeasureTextWidth(eyebrow, fmtEyebrow_);
            float cw = std::max(54.0f, MeasureTextWidth(spec_.code, fmtBadge_) + 16.0f);
            D2D1_RECT_F cr{ tx + ew + 10.0f, y, tx + ew + 10.0f + cw, y + 20.0f };
            if (cr.right < r - 36.0f) {
                DrawPill(cr, theme::SurfaceMuted, theme::Border, theme::TextSecondary, spec_.code, fmtBadge_, 6.0f);
            }
        }

        // 右上角关闭按钮
        D2D1_RECT_F closeR{ r - 28.0f, y - 6.0f, r, y + 22.0f };
        bool closeHov = (hovered_ == HitKind::CloseBtn);
        DrawRoundedCard(closeR, 8.0f, closeHov ? theme::SurfaceMuted : theme::Surface,
                        closeHov ? theme::Border : D2D1_COLOR_F{ 0, 0, 0, 0 }, 1.0f);
        glyphs_.Draw(rt_, brush_, Glyph::Cross,
                     D2D1::RectF(closeR.left + 7.0f, closeR.top + 7.0f, closeR.right - 7.0f, closeR.bottom - 7.0f),
                     closeHov ? theme::TextPrimary : theme::TextMuted);
        hits.push_back({ HitKind::CloseBtn, closeR });

        // 标题
        brush_->SetColor(theme::TextPrimary);
        rt_->DrawText(spec_.title.c_str(), static_cast<UINT32>(spec_.title.size()),
                      fmtTitle_, D2D1::RectF(tx, y + 22.0f, tx + TitleWidth(), y + 22.0f + titleH_ + 4.0f), brush_);
        y += std::max(kIcon, 22.0f + titleH_) + 18.0f;

        // 正文
        if (!spec_.message.empty()) {
            brush_->SetColor(theme::TextSecondary);
            rt_->DrawText(spec_.message.c_str(), static_cast<UINT32>(spec_.message.size()),
                          fmtBody_, D2D1::RectF(l, y, r, y + msgH_ + 4.0f), brush_);
            y += msgH_ + 16.0f;
        }

        // 结构化列表区
        if (!spec_.items.empty() && listH_ > 0.0f) {
            D2D1_RECT_F listBox{ l, y, r, y + listH_ };
            DrawRoundedCard(listBox, 12.0f, theme::BgCanvas, theme::Border, 1.0f);
            hits.push_back({ HitKind::ListArea, listBox });

            int total = static_cast<int>(spec_.items.size());
            int visRows = std::min(6, total);
            int maxScroll = std::max(0, total - visRows);
            listScroll_ = std::clamp(listScroll_, 0, maxScroll);

            float iy = listBox.top + 6.0f;
            for (int i = 0; i < visRows; ++i) {
                const auto& item = spec_.items[listScroll_ + i];
                D2D1_RECT_F rowR{ listBox.left + 8.0f, iy + 2.0f, listBox.right - 8.0f, iy + 36.0f };
                DrawRoundedCard(rowR, 8.0f, theme::Surface, theme::Border, 1.0f);

                float tagW = std::clamp(MeasureTextWidth(item.tag, fmtItemTag_) + 18.0f, 60.0f, 140.0f);
                D2D1_RECT_F tagR{ rowR.left + 8.0f, rowR.top + 6.0f, rowR.left + 8.0f + tagW, rowR.bottom - 6.0f };
                DrawPill(tagR, toneBg, toneBd, toneFg, item.tag, fmtItemTag_, 6.0f);

                brush_->SetColor(theme::TextPrimary);
                rt_->DrawText(item.label.c_str(), static_cast<UINT32>(item.label.size()),
                              fmtItemLabel_,
                              D2D1::RectF(tagR.right + 12.0f, rowR.top, rowR.right - 10.0f, rowR.bottom),
                              brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);
                iy += 38.0f;
            }
            if (total > 6) {
                wchar_t hint[64];
                std::swprintf(hint, 64, L"共 %d 项（滚动鼠标滚轮查看全部）", total);
                brush_->SetColor(theme::TextMuted);
                rt_->DrawText(hint, static_cast<UINT32>(std::wcslen(hint)), fmtSmall_,
                              D2D1::RectF(listBox.left + 12.0f, listBox.bottom - 24.0f, listBox.right - 12.0f, listBox.bottom - 4.0f),
                              brush_);
            }
            y += listH_ + 14.0f;
        }

        // 脚注（事件编号、操作说明等）
        if (!spec_.footnote.empty()) {
            brush_->SetColor(theme::TextMuted);
            rt_->DrawText(spec_.footnote.c_str(), static_cast<UINT32>(spec_.footnote.size()),
                          fmtBody_, D2D1::RectF(l, y, r, y + footnoteH_ + 6.0f), brush_);
        }

        // 底部操作区
        float footTop = heightDip_ - kFooterH;
        brush_->SetColor(theme::BgCanvas);
        rt_->FillRectangle(D2D1::RectF(0.0f, footTop, widthDip_, heightDip_), brush_);
        brush_->SetColor(theme::Border);
        rt_->DrawLine(D2D1::Point2F(0.0f, footTop + 0.5f), D2D1::Point2F(widthDip_, footTop + 0.5f), brush_, 1.0f);

        float btnTop = footTop + 15.0f;
        float btnBot = heightDip_ - 15.0f;
        float primW = std::max(112.0f, MeasureTextWidth(spec_.primaryText, fmtBtn_) + 40.0f);
        D2D1_RECT_F primR{ r - primW, btnTop, r, btnBot };
        bool primHov = (hovered_ == HitKind::PrimaryBtn);
        D2D1_COLOR_F primFill = (spec_.tone == DialogTone::Danger && spec_.secondaryText.empty())
                                    ? (primHov ? theme::RiskFgHover : theme::RiskFg)
                                    : (primHov ? theme::AccentHover : theme::Accent);
        brush_->SetColor(HexColor(0x0F172A, 0.10f));
        rt_->FillRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(primR.left, primR.top + 1.5f, primR.right, primR.bottom + 1.5f), 9.0f, 9.0f), brush_);
        DrawPill(primR, primFill, primFill, theme::Surface, spec_.primaryText, fmtBtn_, 9.0f);
        hits.push_back({ HitKind::PrimaryBtn, primR });

        if (!spec_.secondaryText.empty()) {
            float secW = std::max(100.0f, MeasureTextWidth(spec_.secondaryText, fmtBtn_) + 34.0f);
            D2D1_RECT_F secR{ primR.left - 10.0f - secW, btnTop, primR.left - 10.0f, btnBot };
            bool secHov = (hovered_ == HitKind::SecondaryBtn);
            DrawPill(secR, secHov ? theme::SurfaceHover : theme::Surface,
                     secHov ? theme::AccentBorder : theme::BorderStrong,
                     theme::TextPrimary, spec_.secondaryText, fmtBtn_, 9.0f);
            hits.push_back({ HitKind::SecondaryBtn, secR });
        }

        if (!spec_.actionText.empty()) {
            float actW = std::max(112.0f, MeasureTextWidth(spec_.actionText, fmtBtn_) + 34.0f);
            D2D1_RECT_F actR{ l, btnTop, l + actW, btnBot };
            bool actHov = (hovered_ == HitKind::ActionBtn);
            DrawPill(actR,
                     actHov ? theme::RiskBg : theme::Surface,
                     actHov ? theme::RiskFg : theme::RiskBorder,
                     theme::RiskFg, spec_.actionText, fmtBtn_, 9.0f);
            hits.push_back({ HitKind::ActionBtn, actR });
        }

        // 外框 1px 描边（Win10 / 非圆角下更清晰）
        brush_->SetColor(theme::BorderStrong);
        rt_->DrawRectangle(D2D1::RectF(0.5f, 0.5f, widthDip_ - 0.5f, heightDip_ - 0.5f), brush_, 1.0f);

        HRESULT hr = rt_->EndDraw();
        if (hr == static_cast<HRESULT>(D2DERR_RECREATE_TARGET)) {
            DiscardRenderTarget();
        }
        hitBoxes_ = std::move(hits);
    }

    HitKind HitTest(float x, float y) const {
        for (auto it = hitBoxes_.rbegin(); it != hitBoxes_.rend(); ++it) {
            if (PointInRectF(it->rect, x, y)) return it->kind;
        }
        return HitKind::None;
    }

    void Finish(DialogResult res) {
        result_ = res;
        done_ = true;
        DestroyWindow(hwnd_);
    }

    static LRESULT CALLBACK WndProcStatic(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
        ModernDialogWindow* self = nullptr;
        if (msg == WM_NCCREATE) {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
            self = static_cast<ModernDialogWindow*>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
            self->hwnd_ = hwnd;
        } else {
            self = reinterpret_cast<ModernDialogWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        }
        if (self) return self->HandleMessage(msg, wp, lp);
        return DefWindowProcW(hwnd, msg, wp, lp);
    }

    LRESULT HandleMessage(UINT msg, WPARAM wp, LPARAM lp) {
        switch (msg) {
        case WM_ERASEBKGND:
            return 1;

        case WM_PAINT: {
            PAINTSTRUCT ps{};
            BeginPaint(hwnd_, &ps);
            Render();
            EndPaint(hwnd_, &ps);
            return 0;
        }

        case WM_SIZE:
            if (rt_) {
                rt_->Resize(D2D1::SizeU(
                    std::max<UINT>(1, LOWORD(lp)),
                    std::max<UINT>(1, HIWORD(lp))));
            }
            InvalidateRect(hwnd_, nullptr, FALSE);
            return 0;

        case WM_DPICHANGED: {
            dpi_ = std::max<UINT>(96, HIWORD(wp));
            const auto* sug = reinterpret_cast<const RECT*>(lp);
            SetWindowPos(hwnd_, nullptr, sug->left, sug->top,
                         sug->right - sug->left, sug->bottom - sug->top,
                         SWP_NOZORDER | SWP_NOACTIVATE);
            InvalidateRect(hwnd_, nullptr, FALSE);
            return 0;
        }

        case WM_NCHITTEST: {
            POINT pt{ GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
            ScreenToClient(hwnd_, &pt);
            float x = PxToDip(pt.x);
            float y = PxToDip(pt.y);
            HitKind hk = HitTest(x, y);
            if (hk == HitKind::None && y < 70.0f) {
                return HTCAPTION;
            }
            return HTCLIENT;
        }

        case WM_SETCURSOR:
            if (LOWORD(lp) == HTCLIENT) {
                bool onBtn = (hovered_ == HitKind::CloseBtn ||
                              hovered_ == HitKind::PrimaryBtn ||
                              hovered_ == HitKind::SecondaryBtn ||
                              hovered_ == HitKind::ActionBtn);
                SetCursor(LoadCursorW(nullptr, onBtn ? IDC_HAND : IDC_ARROW));
                return TRUE;
            }
            break;

        case WM_MOUSEMOVE: {
            if (!trackingMouse_) {
                TRACKMOUSEEVENT tme{ sizeof(TRACKMOUSEEVENT), TME_LEAVE, hwnd_, 0 };
                TrackMouseEvent(&tme);
                trackingMouse_ = true;
            }
            HitKind hk = HitTest(PxToDip(GET_X_LPARAM(lp)), PxToDip(GET_Y_LPARAM(lp)));
            if (hk != hovered_) {
                hovered_ = hk;
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return 0;
        }

        case WM_MOUSELEAVE:
            trackingMouse_ = false;
            if (hovered_ != HitKind::None) {
                hovered_ = HitKind::None;
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return 0;

        case WM_MOUSEWHEEL:
            if (spec_.items.size() > 6) {
                int delta = GET_WHEEL_DELTA_WPARAM(wp);
                int maxScroll = static_cast<int>(spec_.items.size()) - 6;
                listScroll_ = std::clamp(listScroll_ + (delta > 0 ? -1 : 1), 0, maxScroll);
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return 0;

        case WM_LBUTTONDOWN: {
            HitKind hk = HitTest(PxToDip(GET_X_LPARAM(lp)), PxToDip(GET_Y_LPARAM(lp)));
            if (hk == HitKind::PrimaryBtn) {
                Finish(DialogResult::Primary);
            } else if (hk == HitKind::ActionBtn) {
                Finish(DialogResult::Action);
            } else if (hk == HitKind::SecondaryBtn || hk == HitKind::CloseBtn) {
                Finish(spec_.secondaryText.empty() ? DialogResult::Primary : DialogResult::Secondary);
            }
            return 0;
        }

        case WM_KEYDOWN:
            if (wp == VK_RETURN) {
                Finish(DialogResult::Primary);
                return 0;
            }
            if (wp == VK_ESCAPE) {
                Finish(spec_.secondaryText.empty() ? DialogResult::Primary : DialogResult::Secondary);
                return 0;
            }
            return 0;

        case WM_CLOSE:
            Finish(spec_.secondaryText.empty() ? DialogResult::Primary : DialogResult::Secondary);
            return 0;
        }
        return DefWindowProcW(hwnd_, msg, wp, lp);
    }

    ModernDialogSpec spec_;
    HWND hwnd_ = nullptr;
    UINT dpi_ = 96;
    float widthDip_ = 490.0f;
    float heightDip_ = 260.0f;
    float titleH_ = 28.0f;
    float msgH_ = 24.0f;
    float listH_ = 0.0f;
    float footnoteH_ = 0.0f;

    ID2D1Factory* d2dFactory_ = nullptr;
    IDWriteFactory* dwFactory_ = nullptr;
    ID2D1HwndRenderTarget* rt_ = nullptr;
    ID2D1SolidColorBrush* brush_ = nullptr;

    IDWriteTextFormat* fmtBadge_ = nullptr;
    IDWriteTextFormat* fmtTitle_ = nullptr;
    IDWriteTextFormat* fmtBody_ = nullptr;
    IDWriteTextFormat* fmtSmall_ = nullptr;
    IDWriteTextFormat* fmtBtn_ = nullptr;
    IDWriteTextFormat* fmtItemTag_ = nullptr;
    IDWriteTextFormat* fmtItemLabel_ = nullptr;
    IDWriteTextFormat* fmtEyebrow_ = nullptr;
    GlyphPainter glyphs_;

    std::vector<HitBox> hitBoxes_;
    HitKind hovered_ = HitKind::None;
    bool trackingMouse_ = false;
    int listScroll_ = 0;
    bool done_ = false;
    DialogResult result_ = DialogResult::Secondary;
};

} // namespace

DialogResult ShowModernDialog(const ModernDialogSpec& spec) {
    ModernDialogWindow dlg(spec);
    DialogResult res = DialogResult::Secondary;
    if (dlg.Run(res)) {
        return res;
    }

    // D2D 创建极端失败时的兜底
    std::wstring text = spec.title;
    if (!spec.message.empty()) text += L"\r\n\r\n" + spec.message;
    for (const auto& it : spec.items) {
        text += L"\r\n  · [" + it.tag + L"] " + it.label;
    }
    if (!spec.footnote.empty()) text += L"\r\n\r\n" + spec.footnote;

    UINT flags = (spec.tone == DialogTone::Danger ? MB_ICONERROR :
                  spec.tone == DialogTone::Warning ? MB_ICONWARNING : MB_ICONINFORMATION);
    if (spec.topmost) flags |= MB_TOPMOST | MB_SETFOREGROUND;
    if (!spec.secondaryText.empty()) {
        flags |= MB_RETRYCANCEL;
        int r = MessageBoxW(nullptr, text.c_str(),
                            spec.windowTitle.empty() ? L"安全提示" : spec.windowTitle.c_str(),
                            flags);
        return (r == IDRETRY) ? DialogResult::Primary : DialogResult::Secondary;
    }
    MessageBoxW(nullptr, text.c_str(),
                spec.windowTitle.empty() ? L"安全提示" : spec.windowTitle.c_str(),
                flags | MB_OK);
    return DialogResult::Primary;
}

} // namespace ui

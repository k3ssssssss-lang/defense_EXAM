#pragma once

#include <d2d1.h>

namespace ui {

constexpr D2D1_COLOR_F HexColor(unsigned int rgb, float alpha = 1.0f) {
    return D2D1_COLOR_F{
        static_cast<float>((rgb >> 16) & 0xFF) / 255.0f,
        static_cast<float>((rgb >> 8) & 0xFF) / 255.0f,
        static_cast<float>(rgb & 0xFF) / 255.0f,
        alpha
    };
}

namespace theme {
    // 简约学术浅色系：低视觉疲劳、高对比度
    constexpr D2D1_COLOR_F BgCanvas       = HexColor(0xF6F8FA);
    constexpr D2D1_COLOR_F Surface        = HexColor(0xFFFFFF);
    constexpr D2D1_COLOR_F SurfaceMuted   = HexColor(0xF1F5F9);
    constexpr D2D1_COLOR_F SurfaceHover   = HexColor(0xF8FAFC);

    constexpr D2D1_COLOR_F Border         = HexColor(0xE2E8F0);
    constexpr D2D1_COLOR_F BorderStrong   = HexColor(0xCBD5E1);

    constexpr D2D1_COLOR_F TextPrimary    = HexColor(0x0F172A);
    constexpr D2D1_COLOR_F TextSecondary  = HexColor(0x475569);
    constexpr D2D1_COLOR_F TextMuted      = HexColor(0x94A3B8);

    constexpr D2D1_COLOR_F Accent         = HexColor(0x2563EB);
    constexpr D2D1_COLOR_F AccentHover    = HexColor(0x1D4ED8);
    constexpr D2D1_COLOR_F AccentSoft     = HexColor(0xEFF6FF);
    constexpr D2D1_COLOR_F AccentBorder   = HexColor(0x93C5FD);

    constexpr D2D1_COLOR_F OkFg           = HexColor(0x15803D);
    constexpr D2D1_COLOR_F OkBg           = HexColor(0xDCFCE7);
    constexpr D2D1_COLOR_F OkBorder       = HexColor(0x86EFAC);

    constexpr D2D1_COLOR_F WarnFg         = HexColor(0xB45309);
    constexpr D2D1_COLOR_F WarnBg         = HexColor(0xFEF3C7);
    constexpr D2D1_COLOR_F WarnBorder     = HexColor(0xFCD34D);

    constexpr D2D1_COLOR_F RiskFg         = HexColor(0xB91C1C);
    constexpr D2D1_COLOR_F RiskBg         = HexColor(0xFEE2E2);
    constexpr D2D1_COLOR_F RiskBorder     = HexColor(0xFCA5A5);

    constexpr D2D1_COLOR_F OverlayDim     = HexColor(0x0F172A, 0.36f);
} // namespace theme

} // namespace ui

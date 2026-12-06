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
    // 学术考试浅色系：冷灰画布 + 深蓝强调，低视觉疲劳、高对比度、正式稳重
    constexpr D2D1_COLOR_F BgCanvas       = HexColor(0xF3F5F9);
    constexpr D2D1_COLOR_F Surface        = HexColor(0xFFFFFF);
    constexpr D2D1_COLOR_F SurfaceMuted   = HexColor(0xF1F4F8);
    constexpr D2D1_COLOR_F SurfaceHover   = HexColor(0xF7F9FC);

    constexpr D2D1_COLOR_F Border         = HexColor(0xE3E8EF);
    constexpr D2D1_COLOR_F BorderStrong   = HexColor(0xCBD3DF);

    constexpr D2D1_COLOR_F TextPrimary    = HexColor(0x0F172A);
    constexpr D2D1_COLOR_F TextSecondary  = HexColor(0x475569);
    constexpr D2D1_COLOR_F TextMuted      = HexColor(0x8A97AB);

    constexpr D2D1_COLOR_F Brand          = HexColor(0x1E3A8A); // 品牌深蓝（标识块）
    constexpr D2D1_COLOR_F Accent         = HexColor(0x2563EB);
    constexpr D2D1_COLOR_F AccentHover    = HexColor(0x1D4ED8);
    constexpr D2D1_COLOR_F AccentSoft     = HexColor(0xEEF4FF);
    constexpr D2D1_COLOR_F AccentBorder   = HexColor(0xA9C4FB);
    constexpr D2D1_COLOR_F AccentRing     = HexColor(0x2563EB, 0.18f);

    constexpr D2D1_COLOR_F OkFg           = HexColor(0x15803D);
    constexpr D2D1_COLOR_F OkBg           = HexColor(0xE8F7EE);
    constexpr D2D1_COLOR_F OkBorder       = HexColor(0x9EDDB6);

    constexpr D2D1_COLOR_F WarnFg         = HexColor(0xB45309);
    constexpr D2D1_COLOR_F WarnBg         = HexColor(0xFFF6E0);
    constexpr D2D1_COLOR_F WarnBorder     = HexColor(0xF5CF7A);
    constexpr D2D1_COLOR_F WarnDot        = HexColor(0xF59E0B);

    constexpr D2D1_COLOR_F RiskFg         = HexColor(0xB91C1C);
    constexpr D2D1_COLOR_F RiskFgHover    = HexColor(0x991B1B);
    constexpr D2D1_COLOR_F RiskBg         = HexColor(0xFDECEC);
    constexpr D2D1_COLOR_F RiskBorder     = HexColor(0xF4B4B4);

    constexpr D2D1_COLOR_F OverlayDim     = HexColor(0x0B1220, 0.42f);
    constexpr D2D1_COLOR_F Shadow         = HexColor(0x0F172A, 1.0f);
} // namespace theme

} // namespace ui

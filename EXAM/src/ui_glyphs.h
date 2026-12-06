#pragma once

// 矢量图标绘制（D2D 几何，单位坐标 0..1，按目标框缩放）：
// 不依赖 emoji / 符号字体，任何系统字体环境下显示一致。

#include <d2d1.h>
#include <algorithm>

namespace ui {

enum class Glyph {
    Shield,      // 盾牌（实心）
    ShieldCheck, // 盾牌 + 对勾（对勾用 inner 色）
    Check,
    Cross,
    Alert,       // 感叹号
    Info,        // i
    Lock,
    Clock,
    Flag
};

class GlyphPainter {
public:
    GlyphPainter() = default;
    ~GlyphPainter() { Release(); }
    GlyphPainter(const GlyphPainter&) = delete;
    GlyphPainter& operator=(const GlyphPainter&) = delete;

    bool Init(ID2D1Factory* f) {
        Release();
        factory_ = f;
        if (!f) return false;
        D2D1_STROKE_STYLE_PROPERTIES sp{};
        sp.startCap = D2D1_CAP_STYLE_ROUND;
        sp.endCap = D2D1_CAP_STYLE_ROUND;
        sp.dashCap = D2D1_CAP_STYLE_ROUND;
        sp.lineJoin = D2D1_LINE_JOIN_ROUND;
        sp.miterLimit = 4.0f;
        sp.dashStyle = D2D1_DASH_STYLE_SOLID;
        if (FAILED(f->CreateStrokeStyle(sp, nullptr, 0, &round_))) return false;
        shield_ = BuildShield();
        shackle_ = BuildShackle();
        flag_ = BuildFlag();
        return shield_ && shackle_ && flag_;
    }

    void Release() {
        if (round_) { round_->Release(); round_ = nullptr; }
        if (shield_) { shield_->Release(); shield_ = nullptr; }
        if (shackle_) { shackle_->Release(); shackle_ = nullptr; }
        if (flag_) { flag_->Release(); flag_ = nullptr; }
        factory_ = nullptr;
    }

    // 在 box（DIP）内居中绘制正方形图标
    void Draw(ID2D1RenderTarget* rt, ID2D1SolidColorBrush* br, Glyph g, D2D1_RECT_F box,
              D2D1_COLOR_F color, D2D1_COLOR_F inner = D2D1_COLOR_F{ 1, 1, 1, 1 }) {
        if (!rt || !br) return;
        float s = std::min(box.right - box.left, box.bottom - box.top);
        float ox = box.left + ((box.right - box.left) - s) * 0.5f;
        float oy = box.top + ((box.bottom - box.top) - s) * 0.5f;

        D2D1_MATRIX_3X2_F old;
        rt->GetTransform(&old);
        D2D1_MATRIX_3X2_F m = D2D1::Matrix3x2F(s, 0, 0, s, ox, oy) * old;
        rt->SetTransform(m);
        br->SetColor(color);

        auto P = [](float x, float y) { return D2D1::Point2F(x, y); };
        switch (g) {
        case Glyph::Shield:
            if (shield_) rt->FillGeometry(shield_, br);
            break;
        case Glyph::ShieldCheck:
            if (shield_) rt->FillGeometry(shield_, br);
            br->SetColor(inner);
            rt->DrawLine(P(0.32f, 0.50f), P(0.45f, 0.63f), br, 0.085f, round_);
            rt->DrawLine(P(0.45f, 0.63f), P(0.69f, 0.37f), br, 0.085f, round_);
            break;
        case Glyph::Check:
            rt->DrawLine(P(0.20f, 0.53f), P(0.42f, 0.74f), br, 0.12f, round_);
            rt->DrawLine(P(0.42f, 0.74f), P(0.81f, 0.30f), br, 0.12f, round_);
            break;
        case Glyph::Cross:
            rt->DrawLine(P(0.27f, 0.27f), P(0.73f, 0.73f), br, 0.12f, round_);
            rt->DrawLine(P(0.73f, 0.27f), P(0.27f, 0.73f), br, 0.12f, round_);
            break;
        case Glyph::Alert:
            rt->DrawLine(P(0.50f, 0.20f), P(0.50f, 0.58f), br, 0.13f, round_);
            rt->FillEllipse(D2D1::Ellipse(P(0.50f, 0.80f), 0.075f, 0.075f), br);
            break;
        case Glyph::Info:
            rt->FillEllipse(D2D1::Ellipse(P(0.50f, 0.22f), 0.075f, 0.075f), br);
            rt->DrawLine(P(0.50f, 0.42f), P(0.50f, 0.80f), br, 0.13f, round_);
            break;
        case Glyph::Lock:
            if (shackle_) rt->DrawGeometry(shackle_, br, 0.10f, round_);
            rt->FillRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(0.18f, 0.44f, 0.82f, 0.92f), 0.10f, 0.10f), br);
            br->SetColor(inner);
            rt->FillEllipse(D2D1::Ellipse(P(0.50f, 0.64f), 0.065f, 0.065f), br);
            rt->DrawLine(P(0.50f, 0.66f), P(0.50f, 0.78f), br, 0.07f, round_);
            break;
        case Glyph::Clock:
            rt->DrawEllipse(D2D1::Ellipse(P(0.50f, 0.52f), 0.38f, 0.38f), br, 0.09f, round_);
            rt->DrawLine(P(0.50f, 0.30f), P(0.50f, 0.53f), br, 0.09f, round_);
            rt->DrawLine(P(0.50f, 0.53f), P(0.66f, 0.63f), br, 0.09f, round_);
            break;
        case Glyph::Flag:
            rt->DrawLine(P(0.26f, 0.14f), P(0.26f, 0.88f), br, 0.09f, round_);
            if (flag_) rt->FillGeometry(flag_, br);
            break;
        }
        rt->SetTransform(old);
    }

private:
    ID2D1PathGeometry* BuildShield() {
        ID2D1PathGeometry* g = nullptr;
        if (FAILED(factory_->CreatePathGeometry(&g))) return nullptr;
        ID2D1GeometrySink* sk = nullptr;
        if (FAILED(g->Open(&sk))) { g->Release(); return nullptr; }
        sk->BeginFigure(D2D1::Point2F(0.50f, 0.05f), D2D1_FIGURE_BEGIN_FILLED);
        sk->AddLine(D2D1::Point2F(0.88f, 0.19f));
        sk->AddLine(D2D1::Point2F(0.88f, 0.47f));
        sk->AddBezier(D2D1::BezierSegment(D2D1::Point2F(0.88f, 0.73f), D2D1::Point2F(0.71f, 0.88f), D2D1::Point2F(0.50f, 0.97f)));
        sk->AddBezier(D2D1::BezierSegment(D2D1::Point2F(0.29f, 0.88f), D2D1::Point2F(0.12f, 0.73f), D2D1::Point2F(0.12f, 0.47f)));
        sk->AddLine(D2D1::Point2F(0.12f, 0.19f));
        sk->EndFigure(D2D1_FIGURE_END_CLOSED);
        sk->Close();
        sk->Release();
        return g;
    }

    ID2D1PathGeometry* BuildShackle() {
        ID2D1PathGeometry* g = nullptr;
        if (FAILED(factory_->CreatePathGeometry(&g))) return nullptr;
        ID2D1GeometrySink* sk = nullptr;
        if (FAILED(g->Open(&sk))) { g->Release(); return nullptr; }
        sk->BeginFigure(D2D1::Point2F(0.32f, 0.46f), D2D1_FIGURE_BEGIN_HOLLOW);
        sk->AddLine(D2D1::Point2F(0.32f, 0.31f));
        sk->AddArc(D2D1::ArcSegment(D2D1::Point2F(0.68f, 0.31f), D2D1::SizeF(0.18f, 0.18f), 0.0f,
                                    D2D1_SWEEP_DIRECTION_CLOCKWISE, D2D1_ARC_SIZE_SMALL));
        sk->AddLine(D2D1::Point2F(0.68f, 0.46f));
        sk->EndFigure(D2D1_FIGURE_END_OPEN);
        sk->Close();
        sk->Release();
        return g;
    }

    ID2D1PathGeometry* BuildFlag() {
        ID2D1PathGeometry* g = nullptr;
        if (FAILED(factory_->CreatePathGeometry(&g))) return nullptr;
        ID2D1GeometrySink* sk = nullptr;
        if (FAILED(g->Open(&sk))) { g->Release(); return nullptr; }
        sk->BeginFigure(D2D1::Point2F(0.30f, 0.16f), D2D1_FIGURE_BEGIN_FILLED);
        sk->AddBezier(D2D1::BezierSegment(D2D1::Point2F(0.50f, 0.08f), D2D1::Point2F(0.62f, 0.26f), D2D1::Point2F(0.82f, 0.18f)));
        sk->AddLine(D2D1::Point2F(0.82f, 0.56f));
        sk->AddBezier(D2D1::BezierSegment(D2D1::Point2F(0.62f, 0.64f), D2D1::Point2F(0.50f, 0.46f), D2D1::Point2F(0.30f, 0.54f)));
        sk->EndFigure(D2D1_FIGURE_END_CLOSED);
        sk->Close();
        sk->Release();
        return g;
    }

    ID2D1Factory* factory_ = nullptr;
    ID2D1StrokeStyle* round_ = nullptr;
    ID2D1PathGeometry* shield_ = nullptr;
    ID2D1PathGeometry* shackle_ = nullptr;
    ID2D1PathGeometry* flag_ = nullptr;
};

} // namespace ui

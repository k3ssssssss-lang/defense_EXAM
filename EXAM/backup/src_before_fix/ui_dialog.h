#pragma once

#include <string>
#include <vector>

namespace ui {

enum class DialogTone {
    Info,
    Warning,
    Danger
};

enum class DialogResult {
    Primary,
    Secondary,
    Action
};

struct DialogListItem {
    std::wstring tag;
    std::wstring label;
};

struct ModernDialogSpec {
    DialogTone tone = DialogTone::Info;
    std::wstring windowTitle;
    std::wstring badge;
    std::wstring code;
    std::wstring title;
    std::wstring message;
    std::vector<DialogListItem> items;
    std::wstring footnote;
    std::wstring primaryText = L"确定";
    std::wstring secondaryText;
    std::wstring actionText;
    bool topmost = true;
};

DialogResult ShowModernDialog(const ModernDialogSpec& spec);

} // namespace ui

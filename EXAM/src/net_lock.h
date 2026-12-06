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
#include <string>

namespace guard {

class NetworkLock {
public:
    NetworkLock() = default;
    ~NetworkLock();

    NetworkLock(const NetworkLock&) = delete;
    NetworkLock& operator=(const NetworkLock&) = delete;

    // 启用基于 WFP 动态会话的默认拒绝出网策略（仅管理员权限可生效，退出/崩溃由内核自动撤销）
    bool Enable(const std::wstring& selfExePath, std::wstring& outStatus);
    void Disable();

    bool IsActive() const { return engine_ != nullptr; }
    const std::wstring& LastStatus() const { return status_; }

private:
    HANDLE engine_ = nullptr;
    std::wstring status_ = L"未启用";
};

} // namespace guard

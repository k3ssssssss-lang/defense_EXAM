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
#include <cstdint>
#include <string>

namespace antire {

struct ReAuditResult {
    // 强信号：直接触发遮罩
    bool debuggerDetected = false;
    bool codeIntegrityBroken = false;
    bool injectedModuleDetected = false;
    bool tracingPipeOrSteppingDetected = false;
    std::wstring detail;

    // 弱信号：只记日志、不遮罩（输入法/杀软/安全软件的合法 hook 库、临时目录 DLL、计时抖动等）
    bool weakSignal = false;
    std::wstring weakDetail;

    bool HasStrong() const {
        return debuggerDetected || codeIntegrityBroken || injectedModuleDetected || tracingPipeOrSteppingDetected;
    }
};

// 启动最早期调用：记录内存 .text 基线，并与磁盘映像（按 .reloc 重定位后）比对，
// 发现“加载前/基线前已被打补丁”的情况。
void CaptureCodeIntegrityBaseline();

// 启动时内存与磁盘 .text 是否一致（-1 未能比对，0 一致，1 不一致）
int StartupDiskCompareResult();

ReAuditResult RunFullAntiReAudit();

} // namespace antire

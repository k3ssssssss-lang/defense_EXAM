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
    bool debuggerDetected = false;
    bool codeIntegrityBroken = false;
    bool injectedModuleDetected = false;
    bool tracingPipeOrSteppingDetected = false;
    std::wstring detail;
};

void CaptureCodeIntegrityBaseline();
ReAuditResult RunFullAntiReAudit();

} // namespace antire

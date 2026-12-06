#pragma once

#include <string>
#include <vector>

namespace auditor {

enum class RiskLevel {
    Pass = 0,       // < 20
    Notice = 1,     // 20-49
    Suspicious = 2, // 50-79
    High = 3        // >= 80
};

struct Finding {
    std::string key;
    std::wstring category;
    int severity = 0; // 0=info, 1=medium, 2=high
    int points = 0;
    std::wstring summary;
    std::vector<std::wstring> evidences;
};

struct TimelineItem {
    std::wstring time;
    std::wstring code;
    std::wstring desc;
    std::wstring detail;
    int severity = 0; // 0=info, 1=warn, 2=high
};

struct AuditRecord {
    std::wstring candidate;
    std::wstring sourcePath;
    std::wstring startTime;
    std::wstring endTime;
    int sessionCount = 1;
    bool isDevBuild = false;
    bool submitted = false;
    bool forcedSubmit = false;
    bool cleanExit = false;
    std::wstring examScore = L"-";
    std::wstring answered = L"-";
    int focusLossCount = 0;
    double awaySeconds = 0.0;
    int riskScore = 0;
    RiskLevel riskLevel = RiskLevel::Pass;
    std::vector<std::wstring> tags;
    std::vector<Finding> findings;
    std::vector<TimelineItem> timeline;
};

struct AuditBatchResult {
    std::vector<AuditRecord> records;
    int filesScanned = 0;
    int countHigh = 0;
    int countSuspicious = 0;
    int countNotice = 0;
    int countPass = 0;
};

// 从拖入/选中的文件或目录列表批量解析并打分；splitSessions=true 时每个 EV-001 会话独立一行
AuditBatchResult AnalyzePaths(const std::vector<std::wstring>& paths, bool splitSessions);

// 导出 UTF-8 BOM CSV 汇总表，供 Excel 直接打开
bool ExportAuditCsv(const AuditBatchResult& batch, const std::wstring& outPath);

} // namespace auditor

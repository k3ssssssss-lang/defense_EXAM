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

#include "log_scorer.h"

#include <windows.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cwchar>
#include <cwctype>
#include <unordered_map>
#include <unordered_set>

namespace auditor {

namespace {

struct RawEvent {
    std::wstring timestamp;
    std::wstring code;
    std::wstring detail;
};

std::wstring ToLower(std::wstring s) {
    for (wchar_t& c : s) c = static_cast<wchar_t>(std::towlower(c));
    return s;
}

std::wstring Trim(const std::wstring& s) {
    size_t a = 0;
    while (a < s.size() && (s[a] == L' ' || s[a] == L'\t' || s[a] == L'\r' || s[a] == L'\n')) ++a;
    size_t b = s.size();
    while (b > a && (s[b - 1] == L' ' || s[b - 1] == L'\t' || s[b - 1] == L'\r' || s[b - 1] == L'\n')) --b;
    return s.substr(a, b - a);
}

std::wstring FmtW(const wchar_t* fmt, ...) {
    wchar_t buf[1024];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf(buf, 1023, fmt, ap);
    va_end(ap);
    buf[1023] = L'\0';
    return std::wstring(buf);
}

std::wstring Utf8ToWide(const std::string& bytes) {
    if (bytes.empty()) return L"";
    const char* p = bytes.data();
    int len = static_cast<int>(bytes.size());
    if (len >= 3 && static_cast<unsigned char>(p[0]) == 0xEF &&
        static_cast<unsigned char>(p[1]) == 0xBB &&
        static_cast<unsigned char>(p[2]) == 0xBF) {
        p += 3;
        len -= 3;
    }
    if (len <= 0) return L"";
    int need = MultiByteToWideChar(CP_UTF8, 0, p, len, nullptr, 0);
    if (need <= 0) return L"";
    std::wstring out(need, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, p, len, out.data(), need);
    return out;
}

std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return "";
    int need = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (need <= 0) return "";
    std::string out(need, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), need, nullptr, nullptr);
    return out;
}

std::wstring ShortTime(const std::wstring& ts) {
    size_t sp = ts.find(L' ');
    std::wstring t = (sp == std::wstring::npos) ? ts : ts.substr(sp + 1);
    if (t.size() > 8) t = t.substr(0, 8);
    return t;
}

bool ParseLogLine(const std::wstring& line, RawEvent& out) {
    std::wstring s = Trim(line);
    if (s.size() < 24) return false;
    // YYYY-MM-DD HH:MM:SS(.mmm)  EV-...
    if (!std::iswdigit(s[0]) || s[4] != L'-' || s[7] != L'-' || s[10] != L' ') return false;
    size_t evPos = s.find(L"EV-", 19);
    if (evPos == std::wstring::npos) return false;
    out.timestamp = Trim(s.substr(0, evPos));
    size_t sp = s.find_first_of(L" \t", evPos);
    if (sp == std::wstring::npos) {
        out.code = s.substr(evPos);
        out.detail.clear();
    } else {
        out.code = s.substr(evPos, sp - evPos);
        out.detail = Trim(s.substr(sp + 1));
    }
    return !out.code.empty();
}

const wchar_t* LookupEventDesc(const std::wstring& c) {
    static const std::unordered_map<std::wstring, const wchar_t*> kMap = {
        {L"EV-001", L"客户端启动"}, {L"EV-002", L"手动重置计数"},
        {L"EV-010", L"键鼠低级钩子就绪"}, {L"EV-011", L"键鼠低级钩子失败"},
        {L"EV-012", L"Raw Input 注册成功"}, {L"EV-013", L"Raw Input 注册失败"},
        {L"EV-020", L"防截屏已关闭 (WDA_NONE)"}, {L"EV-021", L"防截屏开启 (黑块)"},
        {L"EV-022", L"防截屏开启 (完全隐藏)"}, {L"EV-029", L"防截屏设置失败"},
        {L"EV-100", L"Hyper-V 根分区（WSL2/VBS 放行）"}, {L"EV-190", L"虚拟机/沙箱拦截"},
        {L"EV-198", L"辅助虚拟机信号"}, {L"EV-199", L"虚拟机检测汇总"},
        {L"EV-202", L"启动多屏检测"}, {L"EV-205", L"考中检测到多屏/扩展屏"},
        {L"EV-206", L"考中多屏恢复单屏"}, {L"EV-208", L"多屏门禁退出"},
        {L"EV-209", L"启动前多屏恢复"}, {L"EV-210", L"显示拓扑变化"},
        {L"EV-220", L"显示适配器变化"}, {L"EV-301", L"启动清场命中运行软件"},
        {L"EV-305", L"赛前点击一键关闭软件"}, {L"EV-306", L"清场一键关闭结果"},
        {L"EV-308", L"清场门禁退出"}, {L"EV-309", L"启动清场无冲突"},
        {L"EV-310", L"考中新增高危进程"}, {L"EV-312", L"考中新增第三方进程"},
        {L"EV-320", L"本地 AI/Frida 端口监听"}, {L"EV-330", L"进程行为信号上升"},
        {L"EV-331", L"进程行为风险分越线 (>=80)"}, {L"EV-341", L"巡检超时自动降频"},
        {L"EV-400", L"退出竞赛锁定"}, {L"EV-401", L"开启竞赛锁定 (WFP)"},
        {L"EV-411", L"拦截 Win 键"}, {L"EV-412", L"拦截 PrintScreen 键"},
        {L"EV-413", L"拦截 Alt+Tab"}, {L"EV-414", L"拦截 Alt+Esc"},
        {L"EV-415", L"拦截 Ctrl+Esc"}, {L"EV-416", L"拦截 Ctrl+Shift+Esc"},
        {L"EV-417", L"拦截 Alt+F4"}, {L"EV-420", L"失焦切屏"},
        {L"EV-420-ON", L"切屏离开作答窗"}, {L"EV-420-OFF", L"切回作答窗"},
        {L"EV-421", L"系统提示切换（不计违规）"}, {L"EV-430", L"阻止外部粘贴"},
        {L"EV-435", L"剪贴板截图拦截"}, {L"EV-450", L"启动安全桌面"},
        {L"EV-451", L"安全桌面采集基线"}, {L"EV-452", L"离开安全桌面"},
        {L"EV-455", L"安全桌面看门狗退出"}, {L"EV-459", L"子进程握手失败"},
        {L"EV-500", L"遮罩复检通过恢复"}, {L"EV-502", L"切换虚拟桌面"},
        {L"EV-503", L"可疑悬浮窗/遮挡"}, {L"EV-505", L"遮罩一键关闭程序"},
        {L"EV-506", L"遮罩关闭结果"}, {L"EV-610", L"远程桌面状态变化"},
        {L"EV-611", L"会话门禁检查"}, {L"EV-612", L"非管理员运行"},
        {L"EV-620", L"输入设备基线扫描"}, {L"EV-623", L"存在虚拟键鼠驱动"},
        {L"EV-624", L"考中新增输入设备"}, {L"EV-625", L"移除输入设备"},
        {L"EV-631-ON", L"鼠标注入事件开始"}, {L"EV-631-OFF", L"鼠标注入结束"},
        {L"EV-632-ON", L"键盘注入事件开始"}, {L"EV-632-OFF", L"键盘注入结束"},
        {L"EV-633-ON", L"无设备来源输入开始"}, {L"EV-633-OFF", L"无设备来源输入结束"},
        {L"EV-634-ON", L"虚拟/远程键鼠实际输入"}, {L"EV-634-OFF", L"虚拟输入结束"},
        {L"EV-701", L"反逆向自检告警"}, {L"EV-702", L"防截屏被外部篡改"},
        {L"EV-703", L"核心 API Hook 劫持"}, {L"EV-704", L"弱反逆向信号"},
        {L"EV-900", L"提交答卷汇总"}, {L"EV-901", L"切屏超限强制交卷"},
        {L"EV-910", L"停止巡检统计"}, {L"EV-999", L"程序退出汇总"},
    };
    auto it = kMap.find(c);
    if (it != kMap.end()) return it->second;
    if (c.compare(0, 4, L"EV-1") == 0) return L"虚拟机特征命中";
    return L"运行事件";
}

std::wstring TranslateBehaviorFlags(const std::wstring& csvFlags) {
    static const std::unordered_map<std::wstring, const wchar_t*> kDesc = {
        {L"NL", L"锁网下外连"}, {L"NO", L"外连"}, {L"LS", L"监听端口"},
        {L"RH", L"高危名单"}, {L"RM", L"关注名单"}, {L"RN", L"改名伪装"},
        {L"NM", L"名称不符"}, {L"NV", L"无版本信息"}, {L"UP", L"用户目录"},
        {L"VW", L"可见窗口"}, {L"TW", L"置顶窗口"}, {L"WD", L"防截屏窗"},
        {L"HR", L"读内存句柄"}, {L"HW", L"写内存句柄"}, {L"US", L"无数字签名"},
        {L"NP", L"考中新开"}, {L"RL", L"录屏/AI常驻"}
    };
    std::wstring out;
    size_t i = 0;
    while (i < csvFlags.size()) {
        size_t j = csvFlags.find(L',', i);
        if (j == std::wstring::npos) j = csvFlags.size();
        std::wstring tok = Trim(csvFlags.substr(i, j - i));
        if (!tok.empty()) {
            if (!out.empty()) out += L"、";
            auto it = kDesc.find(tok);
            out += it != kDesc.end() ? (tok + L"(" + it->second + L")") : tok;
        }
        i = j + 1;
    }
    return out;
}

std::wstring TranslateOverlayTags(const std::wstring& detail) {
    static const std::unordered_map<std::wstring, const wchar_t*> kDesc = {
        {L"O-W", L"外部防截屏"}, {L"O-T", L"置顶窗"}, {L"O-P", L"鼠标穿透"},
        {L"O-N", L"免焦点悬浮"}, {L"O-L", L"分层/半透明"},
        {L"C-01", L"浏览器"}, {L"C-02", L"AI助手"}, {L"C-03", L"录屏截图"},
        {L"C-04", L"远程控制"}, {L"C-05", L"逆向脚本"}, {L"C-06", L"终端/任务管"},
        {L"C-10", L"即时通讯"}, {L"C-11", L"桌面应用"}
    };
    std::wstring out;
    size_t pos = 0;
    while ((pos = detail.find(L'[', pos)) != std::wstring::npos) {
        size_t end = detail.find(L']', pos + 1);
        if (end == std::wstring::npos) break;
        std::wstring tok = detail.substr(pos + 1, end - pos - 1);
        if (!out.empty()) out += L"、";
        auto it = kDesc.find(tok);
        out += it != kDesc.end() ? (tok + L"(" + it->second + L")") : tok;
        pos = end + 1;
    }
    return out.empty() ? detail : out;
}

RiskLevel ClassifyScore(int score) {
    if (score >= 80) return RiskLevel::High;
    if (score >= 50) return RiskLevel::Suspicious;
    if (score >= 20) return RiskLevel::Notice;
    return RiskLevel::Pass;
}

bool ExtractParam(const std::wstring& detail, const std::wstring& prefix, std::wstring& outVal) {
    size_t pos = detail.find(prefix);
    if (pos == std::wstring::npos) return false;
    size_t start = pos + prefix.size();
    size_t end = detail.find_first_of(L" \t)", start);
    outVal = (end == std::wstring::npos) ? detail.substr(start) : detail.substr(start, end - start);
    return !outVal.empty();
}

AuditRecord AnalyzeSession(const std::wstring& candidate, const std::wstring& sourcePath,
                           const std::vector<RawEvent>& events) {
    AuditRecord rec;
    rec.candidate = candidate;
    rec.sourcePath = sourcePath;
    if (!events.empty()) {
        rec.startTime = events.front().timestamp;
        rec.endTime = events.back().timestamp;
    }

    std::unordered_map<std::string, Finding> fmap;
    std::vector<std::string> forder;
    auto addFinding = [&](const std::string& key, const std::wstring& cat, int sev, int pts, int cap,
                          const std::wstring& summary, const std::wstring& evText) {
        auto it = fmap.find(key);
        if (it == fmap.end()) {
            Finding f;
            f.key = key;
            f.category = cat;
            f.severity = sev;
            f.points = std::min(cap, pts);
            f.summary = summary;
            if (!evText.empty()) f.evidences.push_back(evText);
            fmap.emplace(key, std::move(f));
            forder.push_back(key);
        } else {
            if (pts > 0) it->second.points = std::min(cap, it->second.points + pts);
            if (sev > it->second.severity) it->second.severity = sev;
            if (!summary.empty()) it->second.summary = summary;
            if (!evText.empty() && it->second.evidences.size() < 12) {
                it->second.evidences.push_back(evText);
            }
        }
    };

    bool hasHypervRoot = false;
    bool wdaClosed = false;
    int hotkeyHits = 0;
    int focusSwitches = 0;
    double awayTotalS = 0.0;
    std::vector<std::wstring> idleVirtDrivers;

    for (const auto& ev : events) {
        const std::wstring& c = ev.code;
        const std::wstring& d = ev.detail;
        std::wstring ts = ShortTime(ev.timestamp);

        if (d.find(L"[DEV") != std::wstring::npos) rec.isDevBuild = true;

        if (c != L"EV-621" && c != L"EV-622" && c != L"EV-221" && c != L"EV-201" &&
            c != L"EV-311" && c != L"EV-340") {
            int tsev = 0;
            if (c == L"EV-190" || c == L"EV-205" || c == L"EV-310" || c == L"EV-320" ||
                c == L"EV-331" || c == L"EV-435" || c == L"EV-452" || c == L"EV-455" ||
                c == L"EV-459" || c == L"EV-502" || c == L"EV-503" || c == L"EV-634-ON" ||
                c == L"EV-701" || c == L"EV-702" || c == L"EV-703" || c == L"EV-901") {
                tsev = 2;
            } else if (c == L"EV-198" || c == L"EV-202" || c == L"EV-301" || c == L"EV-312" ||
                       c == L"EV-330" || c == L"EV-420" || c == L"EV-420-ON" || c == L"EV-430" ||
                       c == L"EV-610" || c == L"EV-623" || c == L"EV-624" || c == L"EV-631-ON" ||
                       c == L"EV-632-ON" || c == L"EV-633-ON" || c == L"EV-020" || c == L"EV-704" ||
                       c.compare(0, 5, L"EV-41") == 0) {
                tsev = 1;
            }
            rec.timeline.push_back({ ev.timestamp, c, LookupEventDesc(c), d, tsev });
        }

        if (c == L"EV-100") {
            hasHypervRoot = true;
        } else if (c == L"EV-190" || (c == L"EV-199" && d.find(L"BLK=1") != std::wstring::npos)) {
            addFinding("vm_block", L"虚拟机/云电脑", 2, 65, 65,
                       L"触发虚拟机/沙箱高危特征拦截", FmtW(L"[%s] %s", ts.c_str(), d.c_str()));
        } else if (c == L"EV-198" && !hasHypervRoot) {
            addFinding("vm_weak", L"虚拟机辅助信号", 0, 15, 15,
                       FmtW(L"存在辅助虚拟机特征信号 (%s)", d.c_str()), FmtW(L"[%s] %s", ts.c_str(), d.c_str()));
        } else if ((c == L"EV-610" && d.rfind(L"1", 0) == 0) ||
                   (c == L"EV-611" && d.find(L"R=1") != std::wstring::npos)) {
            addFinding("rdp", L"远程桌面/控制", 2, 80, 80,
                       L"检测到远程桌面 (RDP) 会话接入", FmtW(L"[%s] %s %s", ts.c_str(), c.c_str(), d.c_str()));
        } else if (c == L"EV-612") {
            addFinding("non_admin", L"未启用网络锁", 0, 10, 10,
                       L"非管理员运行，WFP 网络隔离未生效", FmtW(L"[%s] %s", ts.c_str(), d.c_str()));
        } else if (c == L"EV-401" && d.find(L"N-DENY") != std::wstring::npos) {
            addFinding("wfp_fail", L"网络隔离失败", 1, 20, 20,
                       FmtW(L"WFP 防火墙隔离开启失败 (%s)", d.c_str()), FmtW(L"[%s] %s", ts.c_str(), d.c_str()));
        } else if (c == L"EV-020") {
            wdaClosed = true;
        } else if (c == L"EV-021" || c == L"EV-022") {
            wdaClosed = false;
        } else if (c == L"EV-205") {
            addFinding("multi_screen", L"考中多屏/投屏", 2, 35, 70,
                       L"考试期间接入或切换为多屏/扩展显示", FmtW(L"[%s] %s", ts.c_str(), d.c_str()));
        } else if (c == L"EV-202") {
            addFinding("startup_screen", L"启动前多屏", 0, 5, 5,
                       FmtW(L"启动前检测到多屏输出 (%s)", d.c_str()), FmtW(L"[%s] %s", ts.c_str(), d.c_str()));
        } else if (c == L"EV-502" || c == L"EV-452") {
            addFinding("desktop_escape", L"虚拟桌面/桌面逃逸", 2, 50, 90,
                       L"检测到切换出当前虚拟桌面或安全桌面", FmtW(L"[%s] %s %s", ts.c_str(), c.c_str(), d.c_str()));
        } else if (c == L"EV-455" || c == L"EV-459") {
            addFinding("sec_desk", L"安全桌面异常", 2, 75, 75,
                       FmtW(L"安全桌面守护异常 (%s %s)", c.c_str(), d.c_str()), FmtW(L"[%s] %s", ts.c_str(), d.c_str()));
        } else if (c == L"EV-901") {
            rec.forcedSubmit = true;
            addFinding("forced_submit", L"切屏超限强制交卷", 2, 85, 85,
                       L"切屏累计超过 3 次触发系统强制交卷", FmtW(L"[%s] %s", ts.c_str(), d.c_str()));
        } else if (c == L"EV-420-ON" || c == L"EV-420") {
            focusSwitches++;
            int pts = (focusSwitches == 1) ? 10 : 12;
            addFinding("focus_loss", L"考中切屏失焦", focusSwitches >= 3 ? 2 : 1, pts, 60,
                       FmtW(L"考中切屏离开作答窗共 %d 次", focusSwitches),
                       FmtW(L"[%s] 切出 -> %s", ts.c_str(), d.c_str()));
        } else if (c == L"EV-420-OFF") {
            double sec = wcstod(d.c_str(), nullptr);
            awayTotalS += sec;
            int extra = (static_cast<int>(sec) / 15) * 5;
            addFinding("focus_loss", L"考中切屏失焦", (focusSwitches >= 3 || awayTotalS >= 30.0) ? 2 : 1, extra, 60,
                       FmtW(L"考中切屏 %d 次，累计离屏 %.1fs", focusSwitches, awayTotalS),
                       FmtW(L"[%s] 返回，离开 %s", ts.c_str(), d.c_str()));
        } else if (c == L"EV-310") {
            addFinding("new_threat_proc", L"考中新开高危程序", 2, 45, 90,
                       L"考中新启动高危软件（浏览器/AI/通讯/截图/调试等）",
                       FmtW(L"[%s] %s", ts.c_str(), d.c_str()));
        } else if (c == L"EV-312") {
            addFinding("new_3p_proc", L"考中新开第三方软件", 0, 10, 25,
                       L"考中新启动非白名单第三方进程", FmtW(L"[%s] %s", ts.c_str(), d.c_str()));
        } else if (c == L"EV-320") {
            addFinding("ai_port", L"本地AI/Frida端口", 2, 65, 85,
                       L"检测到本地 AI 推理或 Frida 调试端口监听", FmtW(L"[%s] %s", ts.c_str(), d.c_str()));
        } else if (c == L"EV-331") {
            // format: exe (pid) FLAG,FLAG =score
            size_t lp = d.find(L" (");
            size_t rp = (lp != std::wstring::npos) ? d.find(L") ", lp) : std::wstring::npos;
            size_t eq = d.rfind(L" =");
            if (lp != std::wstring::npos && rp != std::wstring::npos && eq != std::wstring::npos && eq > rp) {
                std::wstring exe = d.substr(0, lp);
                std::wstring flg = Trim(d.substr(rp + 2, eq - (rp + 2)));
                std::wstring sc = Trim(d.substr(eq + 2));
                std::wstring cn = TranslateBehaviorFlags(flg);
                addFinding("behavior_alert", L"高危进程行为越线", 2, 65, 90,
                           FmtW(L"进程行为分越线 (%s 达 %s 分：%s)", exe.c_str(), sc.c_str(), cn.c_str()),
                           FmtW(L"[%s] %s -> %s (=%s)", ts.c_str(), exe.c_str(), cn.c_str(), sc.c_str()));
            } else {
                addFinding("behavior_alert", L"高危进程行为越线", 2, 65, 90,
                           FmtW(L"进程行为监控分越线 (%s)", d.c_str()), FmtW(L"[%s] %s", ts.c_str(), d.c_str()));
            }
        } else if (c == L"EV-330") {
            size_t lp = d.find(L" (");
            size_t rp = (lp != std::wstring::npos) ? d.find(L") +", lp) : std::wstring::npos;
            size_t eq = d.rfind(L" =");
            if (lp != std::wstring::npos && rp != std::wstring::npos && eq != std::wstring::npos && eq > rp) {
                std::wstring exe = d.substr(0, lp);
                std::wstring exeLow = ToLower(exe);
                std::wstring flg = Trim(d.substr(rp + 3, eq - (rp + 3)));
                std::wstring sc = Trim(d.substr(eq + 2));
                bool isGpuShare = (exeLow == L"nvidia share.exe" || exeLow == L"nvcontainer.exe" || exeLow == L"nvidia overlay.exe");
                int pts = 0, sev = 0;
                if (flg.find(L"HR") != std::wstring::npos || flg.find(L"HW") != std::wstring::npos) {
                    pts = 40; sev = 2;
                } else if (flg.find(L"WD") != std::wstring::npos || flg.find(L"RL") != std::wstring::npos ||
                           flg.find(L"TW") != std::wstring::npos) {
                    pts = 20; sev = 1;
                } else if (flg.find(L"NL") != std::wstring::npos && !isGpuShare) {
                    pts = 15; sev = 1;
                }
                if (pts > 0) {
                    std::wstring cn = TranslateBehaviorFlags(flg);
                    addFinding("behavior_sig", L"可疑进程行为信号", sev, pts, 50,
                               FmtW(L"可疑进程行为 (%s：%s)", exe.c_str(), cn.c_str()),
                               FmtW(L"[%s] %s +%s (=%s)", ts.c_str(), exe.c_str(), cn.c_str(), sc.c_str()));
                }
            }
        } else if (c == L"EV-503") {
            int pts = (d.find(L"[O-W]") != std::wstring::npos) ? 55 : 35;
            size_t sp = d.find(L' ');
            std::wstring exe = (sp == std::wstring::npos) ? d : d.substr(0, sp);
            std::wstring cn = TranslateOverlayTags(d);
            addFinding("overlay", L"可疑悬浮窗/遮挡", 2, pts, 80,
                       L"检测到悬浮窗、外部防截屏窗或高危窗口重叠作答区",
                       FmtW(L"[%s] %s (%s)", ts.c_str(), exe.c_str(), cn.c_str()));
        } else if (c == L"EV-435") {
            addFinding("clip_img", L"剪贴板截图拦截", 2, 45, 80,
                       L"检测到剪贴板写入截图图像数据", FmtW(L"[%s] %s", ts.c_str(), d.c_str()));
        } else if (c == L"EV-430") {
            addFinding("paste_blk", L"外部粘贴拦截", 1, 25, 60,
                       L"检测到尝试从外部粘贴内容到作答区", FmtW(L"[%s] %s", ts.c_str(), d.c_str()));
        } else if (c.size() == 6 && c.compare(0, 5, L"EV-41") == 0) {
            hotkeyHits++;
            addFinding("hotkey", L"禁用快捷键触发", 0, 8, 30,
                       FmtW(L"锁定期间尝试触发禁用快捷键（共 %d 次）", hotkeyHits),
                       FmtW(L"[%s] %s", ts.c_str(), LookupEventDesc(c)));
        } else if (c == L"EV-631-ON" || c == L"EV-632-ON") {
            addFinding("input_inj", L"软件注入键鼠", 2, 45, 85,
                       L"检测到软件模拟注入鼠标/键盘事件 (LLKHF_INJECTED)",
                       FmtW(L"[%s] %s", ts.c_str(), LookupEventDesc(c)));
        } else if (c == L"EV-631-OFF" || c == L"EV-632-OFF") {
            long cnt = wcstol(d.c_str(), nullptr, 10);
            if (cnt >= 5) {
                addFinding("input_inj", L"软件注入键鼠", 2, 25, 85,
                           FmtW(L"连续出现大量注入输入（本段 %ld 次）", cnt),
                           FmtW(L"[%s] %s 计数=%ld", ts.c_str(), c.c_str(), cnt));
            }
        } else if (c == L"EV-633-ON") {
            addFinding("raw_null", L"无设备来源输入", 1, 30, 50,
                       L"收到无物理硬件设备句柄的原始输入", FmtW(L"[%s] %s", ts.c_str(), c.c_str()));
        } else if (c == L"EV-634-ON") {
            addFinding("virt_active", L"虚拟/远程键鼠输入", 2, 65, 85,
                       L"考试期间实际收到虚拟或远程键鼠设备输入",
                       FmtW(L"[%s] %s", ts.c_str(), d.c_str()));
        } else if (c == L"EV-623" || c == L"EV-624") {
            size_t lp = d.rfind(L'(');
            size_t rp = d.rfind(L')');
            std::wstring drv = (lp != std::wstring::npos && rp != std::wstring::npos && rp > lp)
                                   ? d.substr(lp + 1, rp - lp - 1)
                                   : d;
            if (std::find(idleVirtDrivers.begin(), idleVirtDrivers.end(), drv) == idleVirtDrivers.end()) {
                idleVirtDrivers.push_back(drv);
            }
            if (c == L"EV-624") {
                addFinding("new_input_dev", L"考中热插拔设备", 1, 25, 45,
                           FmtW(L"考中新增输入设备 (%s)", d.c_str()), FmtW(L"[%s] %s", ts.c_str(), d.c_str()));
            }
        } else if (c == L"EV-701") {
            addFinding("anti_re", L"调试/逆向/内存篡改", 2, 95, 100,
                       FmtW(L"反逆向自检触发高危告警 (%s)", d.c_str()), FmtW(L"[%s] %s", ts.c_str(), d.c_str()));
        } else if (c == L"EV-702") {
            addFinding("wda_tamper", L"防截屏属性被篡改", 2, 85, 95,
                       L"主窗口防截屏属性在外部被清除", FmtW(L"[%s] 防截屏篡改", ts.c_str()));
        } else if (c == L"EV-703") {
            addFinding("api_hook", L"核心 API Hook 劫持", 2, 80, 90,
                       L"检测到系统关键防护 API 存在非系统 Hook", FmtW(L"[%s] %s", ts.c_str(), d.c_str()));
        } else if (c == L"EV-704") {
            addFinding("anti_re_weak", L"弱反逆向特征", 0, 15, 30,
                       FmtW(L"记录到弱反逆向/临时目录模块信号 (%s)", d.c_str()),
                       FmtW(L"[%s] %s", ts.c_str(), d.c_str()));
        } else if (c == L"EV-900") {
            rec.submitted = true;
            std::wstring sv, av, fv;
            if (ExtractParam(d, L"S=", sv)) rec.examScore = sv;
            if (ExtractParam(d, L"A=", av)) rec.answered = av;
            if (ExtractParam(d, L"F=", fv)) rec.focusLossCount = std::max(rec.focusLossCount, static_cast<int>(wcstol(fv.c_str(), nullptr, 10)));
        } else if (c == L"EV-910") {
            std::wstring fv, awv;
            if (ExtractParam(d, L"F=", fv)) rec.focusLossCount = std::max(rec.focusLossCount, static_cast<int>(wcstol(fv.c_str(), nullptr, 10)));
            if (ExtractParam(d, L"AW=", awv)) awayTotalS = std::max(awayTotalS, wcstod(awv.c_str(), nullptr));
        } else if (c == L"EV-999") {
            rec.cleanExit = true;
            std::wstring fv;
            if (ExtractParam(d, L"FL=", fv)) rec.focusLossCount = std::max(rec.focusLossCount, static_cast<int>(wcstol(fv.c_str(), nullptr, 10)));
        }
    }

    if (wdaClosed) {
        addFinding("wda_off", L"防截屏处于关闭状态", 1, 30, 30,
                   L"会话期间防截屏保护处于关闭状态 (WDA_NONE)", L"");
    }
    if (!idleVirtDrivers.empty() && fmap.find("virt_active") == fmap.end()) {
        std::wstring drvs;
        for (size_t i = 0; i < idleVirtDrivers.size(); ++i) {
            if (i > 0) drvs += L"、";
            drvs += idleVirtDrivers[i];
        }
        addFinding("virt_idle", L"虚拟键鼠驱动(未启用)", 0, 5, 5,
                   FmtW(L"系统含虚拟键鼠驱动 (%s)，但考中未实际触发输入", drvs.c_str()), L"");
    }
    if (!rec.submitted && !rec.cleanExit && events.size() >= 5) {
        addFinding("abrupt", L"异常中断/无交卷记录", 0, 20, 20,
                   L"日志无 EV-900 交卷或 EV-999 正常退出记录", L"");
    }

    rec.focusLossCount = std::max(rec.focusLossCount, focusSwitches);
    rec.awaySeconds = awayTotalS;

    for (const auto& k : forder) {
        rec.findings.push_back(fmap[k]);
    }
    std::sort(rec.findings.begin(), rec.findings.end(), [](const Finding& a, const Finding& b) {
        if (a.points != b.points) return a.points > b.points;
        return a.severity > b.severity;
    });

    int raw = 0;
    for (const auto& f : rec.findings) {
        raw += f.points;
        if (f.points >= 8 || f.severity >= 1) {
            rec.tags.push_back(f.category);
        }
    }
    if (rec.tags.empty() && !rec.findings.empty()) {
        rec.tags.push_back(rec.findings.front().category);
    }
    rec.riskScore = std::min(100, raw);
    rec.riskLevel = ClassifyScore(rec.riskScore);
    return rec;
}

AuditRecord MergeRecords(const std::wstring& baseName, const std::wstring& srcPath,
                         const std::vector<AuditRecord>& sessions) {
    if (sessions.size() == 1) return sessions.front();

    const AuditRecord* best = &sessions.front();
    for (const auto& s : sessions) {
        if ((s.submitted && !best->submitted) ||
            (s.submitted == best->submitted && s.riskScore > best->riskScore)) {
            best = &s;
        }
    }

    AuditRecord m;
    m.candidate = FmtW(L"%s (共%zu次启动)", baseName.c_str(), sessions.size());
    m.sourcePath = srcPath;
    m.startTime = sessions.front().startTime;
    m.endTime = sessions.back().endTime;
    m.sessionCount = static_cast<int>(sessions.size());
    m.examScore = best->examScore;
    m.answered = best->answered;
    m.cleanExit = sessions.back().cleanExit;

    std::unordered_map<std::wstring, Finding> fmap;
    std::vector<std::wstring> order;
    std::unordered_set<std::wstring> seenTags;

    for (size_t idx = 0; idx < sessions.size(); ++idx) {
        const auto& s = sessions[idx];
        if (s.isDevBuild) m.isDevBuild = true;
        if (s.submitted) m.submitted = true;
        if (s.forcedSubmit) m.forcedSubmit = true;
        m.focusLossCount += s.focusLossCount;
        m.awaySeconds += s.awaySeconds;

        for (const auto& f : s.findings) {
            auto it = fmap.find(f.category);
            if (it == fmap.end()) {
                Finding copy = f;
                for (auto& e : copy.evidences) e = FmtW(L"[会话#%zu] %s", idx + 1, e.c_str());
                fmap.emplace(f.category, std::move(copy));
                order.push_back(f.category);
            } else {
                it->second.points = std::max(it->second.points, f.points);
                it->second.severity = std::max(it->second.severity, f.severity);
                for (const auto& e : f.evidences) {
                    if (it->second.evidences.size() < 14) {
                        it->second.evidences.push_back(FmtW(L"[会话#%zu] %s", idx + 1, e.c_str()));
                    }
                }
            }
        }
        for (const auto& t : s.tags) {
            if (seenTags.insert(t).second) m.tags.push_back(t);
        }
        for (const auto& tl : s.timeline) {
            TimelineItem item = tl;
            item.desc = FmtW(L"[会话#%zu] %s", idx + 1, tl.desc.c_str());
            m.timeline.push_back(std::move(item));
        }
    }

    for (const auto& k : order) m.findings.push_back(fmap[k]);
    std::sort(m.findings.begin(), m.findings.end(), [](const Finding& a, const Finding& b) {
        if (a.points != b.points) return a.points > b.points;
        return a.severity > b.severity;
    });

    int maxSess = 0;
    int highSum = 0;
    for (const auto& s : sessions) maxSess = std::max(maxSess, s.riskScore);
    for (const auto& f : m.findings) if (f.severity >= 2) highSum += f.points;
    m.riskScore = std::min(100, std::max(maxSess, highSum));
    m.riskLevel = ClassifyScore(m.riskScore);
    return m;
}

std::wstring FileStem(const std::wstring& path) {
    size_t slash = path.find_last_of(L"\\/");
    std::wstring name = (slash == std::wstring::npos) ? path : path.substr(slash + 1);
    size_t dot = name.rfind(L'.');
    return (dot == std::wstring::npos) ? name : name.substr(0, dot);
}

std::wstring ParentFolderName(const std::wstring& path) {
    size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos || slash == 0) return L"";
    size_t prev = path.find_last_of(L"\\/", slash - 1);
    return (prev == std::wstring::npos) ? path.substr(0, slash) : path.substr(prev + 1, slash - prev - 1);
}

bool HasLogExt(const std::wstring& name) {
    std::wstring low = ToLower(name);
    if (low.find(L"audit_") != std::wstring::npos) return false;
    return (low.size() >= 4 && low.compare(low.size() - 4, 4, L".log") == 0) ||
           (low.size() >= 4 && low.compare(low.size() - 4, 4, L".txt") == 0);
}

void CollectFilesRecursive(const std::wstring& dir, std::vector<std::wstring>& out) {
    std::wstring pattern = dir;
    if (!pattern.empty() && pattern.back() != L'\\' && pattern.back() != L'/') pattern += L'\\';
    std::wstring search = pattern + L'*';
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(search.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (std::wcscmp(fd.cFileName, L".") == 0 || std::wcscmp(fd.cFileName, L"..") == 0) continue;
        std::wstring full = pattern + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            CollectFilesRecursive(full, out);
        } else if (HasLogExt(fd.cFileName)) {
            out.push_back(full);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

bool ReadFileToEvents(const std::wstring& path, std::vector<RawEvent>& outEvents) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 64 * 1024 * 1024) {
        CloseHandle(h);
        return false;
    }
    std::string bytes(static_cast<size_t>(sz.QuadPart), '\0');
    DWORD readBytes = 0;
    BOOL ok = ReadFile(h, bytes.data(), static_cast<DWORD>(bytes.size()), &readBytes, nullptr);
    CloseHandle(h);
    if (!ok || readBytes == 0) return false;
    bytes.resize(readBytes);

    std::wstring text = Utf8ToWide(bytes);
    size_t i = 0;
    while (i < text.size()) {
        size_t j = text.find(L'\n', i);
        if (j == std::wstring::npos) j = text.size();
        RawEvent ev;
        if (ParseLogLine(text.substr(i, j - i), ev)) {
            outEvents.push_back(std::move(ev));
        }
        i = j + 1;
    }
    return !outEvents.empty();
}

std::wstring CsvEscape(const std::wstring& s) {
    std::wstring out = L"\"";
    for (wchar_t c : s) {
        if (c == L'"') out += L"\"\"";
        else if (c == L'\r' || c == L'\n') out += L' ';
        else out += c;
    }
    out += L"\"";
    return out;
}

} // namespace

AuditBatchResult AnalyzePaths(const std::vector<std::wstring>& paths, bool splitSessions) {
    AuditBatchResult batch;
    std::vector<std::wstring> files;
    std::unordered_set<std::wstring> seenFiles;
    bool hasDirectory = false;

    for (const auto& p : paths) {
        DWORD attr = GetFileAttributesW(p.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES) continue;
        if (attr & FILE_ATTRIBUTE_DIRECTORY) {
            hasDirectory = true;
            std::vector<std::wstring> sub;
            CollectFilesRecursive(p, sub);
            for (auto& f : sub) {
                if (seenFiles.insert(ToLower(f)).second) files.push_back(std::move(f));
            }
        } else {
            if (seenFiles.insert(ToLower(p)).second) files.push_back(p);
        }
    }

    // 单文件默认按会话拆分查看，批量文件/目录默认按每位考生合并（也可手动切换 splitSessions）
    bool effectiveSplit = splitSessions || (!hasDirectory && files.size() == 1);

    for (const auto& fpath : files) {
        std::vector<RawEvent> events;
        if (!ReadFileToEvents(fpath, events)) continue;
        batch.filesScanned++;

        std::vector<std::vector<RawEvent>> sessions;
        std::vector<RawEvent> cur;
        for (auto& ev : events) {
            if (ev.code == L"EV-001" && !cur.empty()) {
                sessions.push_back(std::move(cur));
                cur.clear();
            }
            cur.push_back(std::move(ev));
        }
        if (!cur.empty()) sessions.push_back(std::move(cur));

        std::wstring stem = FileStem(fpath);
        std::wstring parent = ParentFolderName(fpath);
        std::wstring candName = stem;
        if (hasDirectory && ToLower(stem) == L"session_events" && !parent.empty()) {
            candName = parent;
        } else if (hasDirectory && !parent.empty() && files.size() > 1) {
            candName = parent + L"/" + stem;
        }

        std::vector<AuditRecord> sessAudits;
        for (size_t i = 0; i < sessions.size(); ++i) {
            std::wstring label = (effectiveSplit && sessions.size() > 1)
                                     ? FmtW(L"%s · 会话#%zu", candName.c_str(), i + 1)
                                     : candName;
            sessAudits.push_back(AnalyzeSession(label, fpath, sessions[i]));
        }

        if (effectiveSplit) {
            for (auto& sa : sessAudits) batch.records.push_back(std::move(sa));
        } else {
            batch.records.push_back(MergeRecords(candName, fpath, sessAudits));
        }
    }

    std::sort(batch.records.begin(), batch.records.end(), [](const AuditRecord& a, const AuditRecord& b) {
        if (a.riskScore != b.riskScore) return a.riskScore > b.riskScore;
        if (a.focusLossCount != b.focusLossCount) return a.focusLossCount > b.focusLossCount;
        return a.candidate < b.candidate;
    });

    for (const auto& r : batch.records) {
        switch (r.riskLevel) {
        case RiskLevel::High:       batch.countHigh++; break;
        case RiskLevel::Suspicious: batch.countSuspicious++; break;
        case RiskLevel::Notice:     batch.countNotice++; break;
        case RiskLevel::Pass:       batch.countPass++; break;
        }
    }
    return batch;
}

bool ExportAuditCsv(const AuditBatchResult& batch, const std::wstring& outPath) {
    HANDLE h = CreateFileW(outPath.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    static const char kBom[3] = { '\xEF', '\xBB', '\xBF' };
    DWORD w = 0;
    WriteFile(h, kBom, 3, &w, nullptr);

    auto writeLine = [&](const std::wstring& line) {
        std::string utf8 = WideToUtf8(line + L"\r\n");
        DWORD nw = 0;
        WriteFile(h, utf8.data(), static_cast<DWORD>(utf8.size()), &nw, nullptr);
    };

    writeLine(L"考生/会话,风险分(0-100),风险定级,问题标签,问题定位明细,切屏次数,累计离屏(秒),客观题得分,交卷状态,强制交卷,开始时间,结束时间,来源文件");
    for (const auto& r : batch.records) {
        const wchar_t* lvl = (r.riskLevel == RiskLevel::High) ? L"高风险"
                           : (r.riskLevel == RiskLevel::Suspicious) ? L"中风险"
                           : (r.riskLevel == RiskLevel::Notice) ? L"低风险" : L"正常";
        std::wstring tags;
        for (size_t i = 0; i < r.tags.size(); ++i) {
            if (i > 0) tags += L"、";
            tags += r.tags[i];
        }
        std::wstring issues;
        for (size_t i = 0; i < r.findings.size(); ++i) {
            if (i > 0) issues += L" | ";
            issues += FmtW(L"[%s +%d分] %s", r.findings[i].category.c_str(),
                           r.findings[i].points, r.findings[i].summary.c_str());
        }
        if (issues.empty()) issues = L"未见异常";

        std::wstring row =
            CsvEscape(r.candidate) + L"," +
            FmtW(L"%d", r.riskScore) + L"," +
            CsvEscape(lvl) + L"," +
            CsvEscape(tags.empty() ? L"无" : tags) + L"," +
            CsvEscape(issues) + L"," +
            FmtW(L"%d", r.focusLossCount) + L"," +
            FmtW(L"%.1f", r.awaySeconds) + L"," +
            CsvEscape(r.examScore) + L"," +
            CsvEscape(r.submitted ? L"已交卷" : L"未交卷") + L"," +
            CsvEscape(r.forcedSubmit ? L"是" : L"否") + L"," +
            CsvEscape(r.startTime) + L"," +
            CsvEscape(r.endTime) + L"," +
            CsvEscape(r.sourcePath);
        writeLine(row);
    }

    CloseHandle(h);
    return true;
}

} // namespace auditor

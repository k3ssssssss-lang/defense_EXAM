#!/usr/bin/env python3
"""
ExamClient 考务日志批量验证与作弊风险打分插件（独立离线分析工具，不修改客户端本体）

用法：
  1. 分析整个考生日志目录（每个日志文件对应一名考生，自动汇总并生成 HTML + CSV）：
       python tools/audit_logs.py <日志目录>
  2. 分析单个日志文件（自动按 EV-001 拆分为每次运行会话逐一打分）：
       python tools/audit_logs.py session_events.log
  3. 可选参数：
       --out-dir <输出目录>     指定报告输出目录（默认当前目录下的 audit_output）
       --split-sessions         即使输入目录也按每次 EV-001 会话单独列行
       --min-score <N>          控制台仅打印风险分 >= N 的会话/考生
       --open                   生成后自动在默认浏览器打开 audit_report.html
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import html
import json
import os
import re
import sys
import webbrowser
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple


LINE_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(EV-\d+(?:-(?:ON|OFF))?)\s*(.*)$"
)

BEHAVIOR_FLAG_DESC: Dict[str, str] = {
    "NL": "网络锁生效期间仍外连",
    "NO": "存在外连行为",
    "LS": "监听本地端口",
    "RH": "命中高危进程名单",
    "RM": "命中关注进程名单",
    "RN": "疑似改名伪装",
    "NM": "进程名与原始文件名不符",
    "NV": "缺失版本信息",
    "UP": "位于用户可写目录",
    "VW": "存在可见窗口",
    "TW": "置顶窗口",
    "WD": "含防截屏属性窗口",
    "HR": "持有外部读内存句柄",
    "HW": "持有外部写内存句柄",
    "US": "无有效数字签名",
    "NP": "考中新启动进程",
    "RL": "录屏/AI后台常驻",
}

OVERLAY_FLAG_DESC: Dict[str, str] = {
    "O-W": "外部防截屏窗",
    "O-T": "置顶窗口",
    "O-P": "鼠标穿透",
    "O-N": "免激活悬浮窗",
    "O-L": "半透明/分层窗",
    "C-01": "浏览器",
    "C-02": "AI助手",
    "C-03": "录屏/截图",
    "C-04": "远程控制",
    "C-05": "逆向/脚本",
    "C-06": "终端/任务管理器",
    "C-07": "AI/Frida端口",
    "C-10": "即时通讯",
    "C-11": "桌面可见应用",
}

EVENT_DESC: Dict[str, str] = {
    "EV-001": "客户端启动",
    "EV-002": "手动重置计数",
    "EV-010": "键鼠低级钩子就绪",
    "EV-011": "键鼠低级钩子失败",
    "EV-012": "Raw Input 注册成功",
    "EV-013": "Raw Input 注册失败",
    "EV-020": "防截屏已关闭 (WDA_NONE)",
    "EV-021": "防截屏开启 (WDA_MONITOR)",
    "EV-022": "防截屏开启 (完全隐藏)",
    "EV-029": "防截屏开启失败",
    "EV-100": "Hyper-V 根分区（WSL2/VBS 放行）",
    "EV-190": "虚拟机/沙箱门禁拦截",
    "EV-198": "辅助虚拟机特征命中",
    "EV-199": "虚拟机检测汇总",
    "EV-201": "屏幕拓扑采样",
    "EV-202": "启动多屏检测",
    "EV-205": "考中检测到多屏/扩展显示",
    "EV-206": "考中多屏恢复单屏",
    "EV-208": "多屏门禁选择退出",
    "EV-209": "启动前多屏恢复",
    "EV-210": "显示分辨率/拓扑变化",
    "EV-220": "显示适配器发生变化",
    "EV-301": "启动清场命中运行软件",
    "EV-305": "赛前点击一键关闭软件",
    "EV-306": "清场一键关闭结果",
    "EV-308": "清场门禁选择退出",
    "EV-309": "启动清场无冲突",
    "EV-310": "考中新增高危进程",
    "EV-312": "考中新增第三方进程",
    "EV-320": "本地 AI / Frida 监听端口",
    "EV-330": "进程行为评分上升",
    "EV-331": "进程行为风险分越线 (>=80)",
    "EV-341": "巡检超时自动降频",
    "EV-400": "退出竞赛锁定 (WFP解除)",
    "EV-401": "开启竞赛锁定 (WFP策略)",
    "EV-411": "拦截 Win 键",
    "EV-412": "拦截 PrintScreen 键",
    "EV-413": "拦截 Alt+Tab",
    "EV-414": "拦截 Alt+Esc",
    "EV-415": "拦截 Ctrl+Esc",
    "EV-416": "拦截 Ctrl+Shift+Esc",
    "EV-417": "拦截 Alt+F4",
    "EV-420": "失焦切屏",
    "EV-420-ON": "切屏离开作答窗",
    "EV-420-OFF": "切回作答窗",
    "EV-421": "系统安全提示切换（不计违规）",
    "EV-430": "阻止外部剪贴板粘贴",
    "EV-435": "剪贴板写入截图图像",
    "EV-450": "启动独立安全桌面",
    "EV-452": "离开安全桌面",
    "EV-455": "安全桌面守护进程退出",
    "EV-459": "非法子进程握手失败",
    "EV-500": "遮罩复检通过恢复",
    "EV-502": "切换出当前虚拟桌面",
    "EV-503": "可疑悬浮窗/外部防截屏遮挡",
    "EV-505": "遮罩页点击关闭冲突程序",
    "EV-506": "遮罩页关闭结果",
    "EV-610": "远程桌面状态变化",
    "EV-611": "会话门禁检查",
    "EV-612": "非管理员运行提示",
    "EV-620": "输入设备基线扫描",
    "EV-623": "存在虚拟键鼠驱动",
    "EV-624": "考中新增输入设备",
    "EV-631-ON": "鼠标注入事件开始",
    "EV-631-OFF": "鼠标注入事件结束",
    "EV-632-ON": "键盘注入事件开始",
    "EV-632-OFF": "键盘注入事件结束",
    "EV-633-ON": "无设备来源原始输入开始",
    "EV-633-OFF": "无设备来源原始输入结束",
    "EV-634-ON": "虚拟/远程设备实际输入开始",
    "EV-634-OFF": "虚拟/远程设备实际输入结束",
    "EV-701": "反逆向自检告警 (DBG/CRC/MOD/PIPE)",
    "EV-702": "防截屏属性被外部篡改",
    "EV-703": "核心 API Inline Hook 告警",
    "EV-704": "反逆向弱信号记录",
    "EV-900": "提交答卷汇总",
    "EV-901": "切屏超 3 次强制交卷",
    "EV-910": "停止巡检统计",
    "EV-999": "程序退出汇总",
}


@dataclass
class LogEvent:
    line_no: int
    timestamp: str
    code: str
    detail: str
    raw: str


@dataclass
class Finding:
    category: str       # 问题大类标签
    severity: str       # high | medium | low | info
    points: int         # 该问题贡献的风险分
    summary: str        # 一句话定位问题
    evidences: List[str] = field(default_factory=list)


@dataclass
class SessionAudit:
    candidate: str
    source_file: str
    session_index: int
    start_time: str
    end_time: str
    is_dev_build: bool = False
    submitted: bool = False
    forced_submit: bool = False
    clean_exit: bool = False
    exam_score: str = "-"
    answered: str = "-"
    focus_loss_count: int = 0
    away_seconds: float = 0.0
    risk_score: int = 0
    risk_level: str = "正常"   # 正常 / 低风险 / 中风险 / 高风险
    risk_key: str = "pass"     # pass / notice / suspicious / high
    tags: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    timeline: List[Dict[str, str]] = field(default_factory=list)
    raw_lines: List[str] = field(default_factory=list)


def translate_behavior_flags(flag_csv: str) -> str:
    parts = [p.strip() for p in flag_csv.split(",") if p.strip()]
    out = []
    for p in parts:
        desc = BEHAVIOR_FLAG_DESC.get(p)
        out.append(f"{p}({desc})" if desc else p)
    return "、".join(out)


def translate_overlay_tags(detail: str) -> str:
    found = re.findall(r"\[([A-Z0-9-]+)\]", detail)
    if not found:
        return detail
    labels = [f"{t}({OVERLAY_FLAG_DESC.get(t, t)})" for t in found]
    return "、".join(labels)


def classify_risk(score: int) -> Tuple[str, str]:
    if score >= 80:
        return "高风险", "high"
    if score >= 50:
        return "中风险", "suspicious"
    if score >= 20:
        return "低风险", "notice"
    return "正常", "pass"


def parse_events_from_file(path: Path) -> List[LogEvent]:
    events: List[LogEvent] = []
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    for idx, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s:
            continue
        m = LINE_RE.match(s)
        if not m:
            continue
        events.append(LogEvent(idx, m.group(1), m.group(2), m.group(3).strip(), s))
    return events


def split_into_sessions(events: List[LogEvent]) -> List[List[LogEvent]]:
    sessions: List[List[LogEvent]] = []
    cur: List[LogEvent] = []
    for ev in events:
        if ev.code == "EV-001" and cur:
            sessions.append(cur)
            cur = [ev]
        else:
            cur.append(ev)
    if cur:
        sessions.append(cur)
    return sessions


def analyze_session(candidate: str, source_file: str, sess_idx: int, events: List[LogEvent]) -> SessionAudit:
    audit = SessionAudit(
        candidate=candidate,
        source_file=source_file,
        session_index=sess_idx,
        start_time=events[0].timestamp if events else "-",
        end_time=events[-1].timestamp if events else "-",
    )

    # 跟踪各类累加状态，避免重复刷屏导致分值失真
    findings_map: Dict[str, Finding] = {}

    def add_finding(key: str, category: str, severity: str, points: int, cap: int, summary: str, evidence: str = "") -> None:
        f = findings_map.get(key)
        if not f:
            f = Finding(category=category, severity=severity, points=0, summary=summary)
            findings_map[key] = f
        if points > 0:
            f.points = min(cap, f.points + points)
        if severity == "high":
            f.severity = "high"
        elif severity == "medium" and f.severity not in ("high",):
            f.severity = "medium"
        if summary:
            f.summary = summary
        if evidence and len(f.evidences) < 12:
            f.evidences.append(evidence)

    dev_bypass_wda_off = False
    has_hyperv_root = False
    hotkey_hits = 0
    focus_switches = 0
    away_total_s = 0.0
    virtual_drv_names: List[str] = []
    last_proc_path: Dict[str, str] = {}
    recent_proc_hint: Optional[str] = None
    nvidia_noise_exes = {"nvidia share.exe", "nvcontainer.exe", "nvidia overlay.exe"}

    for ev in events:
        c = ev.code
        d = ev.detail
        t_short = ev.timestamp.split()[-1][:8]

        if "[DEV" in d:
            audit.is_dev_build = True

        if c in ("EV-310", "EV-312", "EV-330"):
            m_proc = re.match(r"^(?:C-\d+\s+)?(.+?)\s+\((\d+)\)", d)
            if m_proc:
                recent_proc_hint = m_proc.group(1).lower()
        elif c == "EV-311" and recent_proc_hint:
            last_proc_path[recent_proc_hint] = d
            recent_proc_hint = None

        # 记录关键时间线事件（剔除纯硬件枚举明细 EV-621/622/221/201/311/340）
        if c not in ("EV-621", "EV-622", "EV-221", "EV-201", "EV-311", "EV-340"):
            desc = EVENT_DESC.get(c, "虚拟/环境检测" if c.startswith("EV-1") else "其他事件")
            sev = "info"
            if c in ("EV-190", "EV-205", "EV-310", "EV-320", "EV-331", "EV-435", "EV-452", "EV-455",
                     "EV-459", "EV-502", "EV-503", "EV-634-ON", "EV-701", "EV-702", "EV-703", "EV-901"):
                sev = "high"
            elif c in ("EV-198", "EV-202", "EV-301", "EV-312", "EV-330", "EV-420", "EV-420-ON", "EV-430",
                       "EV-610", "EV-623", "EV-624", "EV-631-ON", "EV-632-ON", "EV-633-ON", "EV-020", "EV-704") or c.startswith("EV-41"):
                sev = "warn"
            audit.timeline.append({
                "time": ev.timestamp,
                "code": c,
                "desc": desc,
                "detail": d,
                "severity": sev,
            })

        # ---------- 规则打分引擎 ----------
        if c == "EV-100":
            has_hyperv_root = True
        elif c == "EV-190":
            add_finding("vm_block", "虚拟机/云电脑", "high", 65, 65,
                        "触发虚拟机/云电脑高危特征拦截", f"[{t_short}] {d}")
        elif c == "EV-198" and not has_hyperv_root:
            add_finding("vm_weak", "虚拟机辅助信号", "low", 15, 15,
                        f"存在辅助虚拟机特征信号 ({d})", f"[{t_short}] {d}")
        elif c == "EV-199" and "BLK=1" in d:
            add_finding("vm_block", "虚拟机/云电脑", "high", 65, 65,
                        f"虚拟机检测判定拦截 ({d})", f"[{t_short}] {d}")

        elif c == "EV-610" and d.startswith("1"):
            add_finding("rdp", "远程桌面/控制", "high", 80, 80,
                        "考试期间检测到远程桌面 (RDP) 会话接入", f"[{t_short}] {ev.raw}")
        elif c == "EV-611" and "R=1" in d:
            add_finding("rdp", "远程桌面/控制", "high", 80, 80,
                        "处于远程桌面会话环境中运行", f"[{t_short}] {d}")
        elif c == "EV-612":
            add_finding("non_admin", "权限/网络隔离缺失", "low", 10, 10,
                        "非管理员运行，WFP 网络隔离未生效", f"[{t_short}] {d}")
        elif c == "EV-401" and "N-DENY" in d:
            add_finding("wfp_fail", "网络隔离失败", "medium", 20, 20,
                        f"WFP 防火墙网络隔离开启失败 ({d})", f"[{t_short}] {d}")

        elif c == "EV-020":
            dev_bypass_wda_off = True
        elif c == "EV-022" or c == "EV-021":
            dev_bypass_wda_off = False

        elif c == "EV-205":
            add_finding("multi_screen", "考中多屏/投屏", "high", 35, 70,
                        "考试期间接入或切换为多屏/扩展显示输出", f"[{t_short}] {d}")
        elif c == "EV-202":
            add_finding("startup_screen", "启动前多屏", "info", 5, 5,
                        f"启动时检测到多屏输出 ({d})", f"[{t_short}] {d}")

        elif c in ("EV-502", "EV-452"):
            add_finding("desktop_escape", "虚拟桌面/桌面逃逸", "high", 50, 90,
                        "检测到切换出当前虚拟桌面或安全桌面", f"[{t_short}] {c} {d}")
        elif c == "EV-455":
            add_finding("watchdog_lost", "安全桌面守护异常", "high", 75, 75,
                        "安全桌面守护父进程异常退出", f"[{t_short}] {d}")
        elif c == "EV-459":
            add_finding("bad_child", "非法启动校验", "high", 75, 75,
                        f"非法安全桌面子进程启动 ({d})", f"[{t_short}] {d}")

        elif c == "EV-901":
            audit.forced_submit = True
            add_finding("forced_submit", "切屏超限强制交卷", "high", 85, 85,
                        "切屏累计超过 3 次触发系统强制交卷", f"[{t_short}] {d}")
        elif c == "EV-420-ON":
            focus_switches += 1
            pts = 10 if focus_switches == 1 else 12
            add_finding("focus_loss", "考中切屏失焦",
                        "high" if focus_switches >= 3 else "medium",
                        pts, 60,
                        f"考中切屏离开作答窗共 {focus_switches} 次",
                        f"[{t_short}] 切出 -> {d}")
        elif c == "EV-420":
            focus_switches += 1
            add_finding("focus_loss", "考中切屏失焦",
                        "high" if focus_switches >= 3 else "medium",
                        12, 60,
                        f"考中失焦切屏共 {focus_switches} 次",
                        f"[{t_short}] {d}")
        elif c == "EV-420-OFF":
            m_dur = re.match(r"^([0-9.]+)s\s*\((.*)\)$", d)
            if m_dur:
                sec = float(m_dur.group(1))
                away_total_s += sec
                extra = int(sec // 15) * 5
                add_finding("focus_loss", "考中切屏失焦",
                            "high" if (focus_switches >= 3 or away_total_s >= 30.0) else "medium",
                            extra, 60,
                            f"考中切屏 {focus_switches} 次，累计离屏 {away_total_s:.1f}s",
                            f"[{t_short}] 返回，离开 {sec:.1f}s ({m_dur.group(2)})")

        elif c == "EV-310":
            add_finding("new_threat_proc", "考中新开高危程序", "high", 45, 90,
                        "考中新启动高危软件（浏览器/AI/通讯/截图/调试等）",
                        f"[{t_short}] {d}")
        elif c == "EV-312":
            add_finding("new_3p_proc", "考中新开第三方软件", "low", 10, 25,
                        "考中新启动非白名单第三方进程", f"[{t_short}] {d}")
        elif c == "EV-320":
            add_finding("ai_port", "本地 AI / Frida 端口", "high", 65, 85,
                        "检测到本地 AI 推理或 Frida 调试端口监听", f"[{t_short}] {d}")
        elif c == "EV-331":
            m31 = re.match(r"^(.+?)\s+\((\d+)\)\s+([A-Z,]+)\s+=(\d+)", d)
            if m31:
                exe, pid, flgs, sc = m31.groups()
                desc_flags = translate_behavior_flags(flgs)
                add_finding("behavior_alert", "高危进程行为越线", "high", 65, 90,
                            f"进程行为分越线（{exe} 达 {sc} 分：{desc_flags}）",
                            f"[{t_short}] {exe} (PID {pid}) {desc_flags} ={sc}")
            else:
                add_finding("behavior_alert", "高危进程行为越线", "high", 65, 90,
                            f"进程行为监控分越线 ({d})", f"[{t_short}] {d}")
        elif c == "EV-330":
            m30 = re.match(r"^(.+?)\s+\((\d+)\)\s+\+([A-Z,]+)\s+=(\d+)", d)
            if m30:
                exe, pid, flgs, sc = m30.groups()
                exe_low = exe.lower()
                fl_set = {x.strip() for x in flgs.split(",") if x.strip()}
                desc_flags = translate_behavior_flags(flgs)
                # 校准误报：Nvidia Share 默认常驻不扣高分；内存读写/AI常驻/防截屏窗才实质加分
                pts = 0
                sev = "info"
                if "HR" in fl_set or "HW" in fl_set:
                    pts = 40
                    sev = "high"
                elif "WD" in fl_set or "RL" in fl_set or "TW" in fl_set:
                    pts = 20
                    sev = "medium"
                elif "NL" in fl_set and exe_low not in nvidia_noise_exes:
                    pts = 15
                    sev = "medium"
                if pts > 0:
                    add_finding("behavior_signal", "可疑进程行为信号", sev, pts, 50,
                                f"检测到可疑进程行为信号（如 {exe}: {desc_flags}）",
                                f"[{t_short}] {exe} ({pid}) +{desc_flags} ={sc}")

        elif c == "EV-503":
            has_foreign_wda = "[O-W]" in d
            pts = 55 if has_foreign_wda else 35
            tags_cn = translate_overlay_tags(d)
            add_finding("overlay", "可疑悬浮窗/遮挡", "high", pts, 80,
                        "检测到悬浮窗、外部防截屏窗或高危窗口重叠作答区",
                        f"[{t_short}] {d.split()[0]} ({tags_cn})")

        elif c == "EV-435":
            add_finding("screenshot_clip", "剪贴板截图拦截", "high", 45, 80,
                        "检测到剪贴板写入截图图像数据", f"[{t_short}] {d}")
        elif c == "EV-430":
            add_finding("paste_block", "外部粘贴拦截", "medium", 25, 60,
                        "检测到尝试从外部粘贴内容到作答区", f"[{t_short}] {d}")
        elif c.startswith("EV-41") and len(c) == 6 and c[-1].isdigit():
            hotkey_hits += 1
            hk_name = EVENT_DESC.get(c, c)
            add_finding("hotkey_block", "禁用快捷键触发", "low", 8, 30,
                        f"锁定期间尝试触发禁用快捷键（共 {hotkey_hits} 次）",
                        f"[{t_short}] {hk_name}")

        elif c == "EV-631-ON":
            add_finding("input_inj", "软件注入鼠标/键盘", "high", 45, 85,
                        "检测到软件模拟注入鼠标事件 (LLMHF_INJECTED)", f"[{t_short}] {c}")
        elif c == "EV-632-ON":
            add_finding("input_inj", "软件注入鼠标/键盘", "high", 45, 85,
                        "检测到软件模拟注入键盘按键 (LLKHF_INJECTED)", f"[{t_short}] {c}")
        elif c in ("EV-631-OFF", "EV-632-OFF"):
            try:
                cnt = int(d.strip())
                if cnt >= 5:
                    add_finding("input_inj", "软件注入鼠标/键盘", "high", 25, 85,
                                f"连续检测到大量键鼠注入事件（本段 {cnt} 次）",
                                f"[{t_short}] {c} 计数={cnt}")
            except ValueError:
                pass
        elif c == "EV-633-ON":
            add_finding("raw_null", "无设备来源输入", "medium", 30, 50,
                        "收到无物理硬件设备句柄的原始输入", f"[{t_short}] {c}")
        elif c == "EV-634-ON":
            add_finding("virt_input_active", "虚拟/远程键鼠实际操作", "high", 65, 85,
                        "考试期间实际收到了虚拟或远程键鼠设备的输入信号", f"[{t_short}] {d}")
        elif c in ("EV-623", "EV-624"):
            m_drv = re.search(r"\(([^)]+)\)", d)
            drv_tag = m_drv.group(1) if m_drv else d
            if drv_tag not in virtual_drv_names:
                virtual_drv_names.append(drv_tag)
            if c == "EV-624":
                add_finding("new_input_dev", "考中热插拔输入设备", "medium", 25, 45,
                            f"考试期间新接入输入设备 ({d})", f"[{t_short}] {d}")

        elif c == "EV-701":
            add_finding("anti_re", "调试/逆向/内存篡改攻击", "high", 95, 100,
                        f"反逆向自检触发高危告警 ({d})", f"[{t_short}] {d}")
        elif c == "EV-702":
            add_finding("wda_tamper", "防截屏保护被篡改", "high", 85, 95,
                        "主窗口防截屏属性在外部被清除", f"[{t_short}] 防截屏篡改")
        elif c == "EV-703":
            add_finding("api_hook", "核心 API Hook 劫持", "high", 80, 90,
                        "检测到系统关键防护 API 入口存在非系统 Inline Hook", f"[{t_short}] {d}")
        elif c == "EV-704":
            add_finding("anti_re_weak", "可疑加载模块/弱逆向特征", "low", 15, 30,
                        f"记录到弱反逆向/临时目录模块信号 ({d})", f"[{t_short}] {d}")

        elif c == "EV-900":
            audit.submitted = True
            ms = re.search(r"S=([^\s]+)", d)
            ma = re.search(r"A=([^\s]+)", d)
            mf = re.search(r"F=(\d+)", d)
            if ms:
                audit.exam_score = ms.group(1)
            if ma:
                audit.answered = ma.group(1)
            if mf:
                audit.focus_loss_count = max(audit.focus_loss_count, int(mf.group(1)))
        elif c == "EV-910":
            mf = re.search(r"F=(\d+)", d)
            maw = re.search(r"AW=(\d+)s", d)
            if mf:
                audit.focus_loss_count = max(audit.focus_loss_count, int(mf.group(1)))
            if maw:
                away_total_s = max(away_total_s, float(maw.group(1)))
        elif c == "EV-999":
            audit.clean_exit = True
            mf = re.search(r"FL=(\d+)", d)
            if mf:
                audit.focus_loss_count = max(audit.focus_loss_count, int(mf.group(1)))

        audit.raw_lines.append(ev.raw)

    # 补充汇总型判定
    if dev_bypass_wda_off:
        add_finding("wda_off", "防截屏处于关闭状态", "medium", 30, 30,
                    "会话期间防截屏保护处于关闭状态 (WDA_NONE)")
    if virtual_drv_names and "virt_input_active" not in findings_map:
        add_finding("virt_drv_idle", "系统含虚拟键鼠驱动(未启用)", "info", 5, 5,
                    f"基线检测到虚拟键鼠驱动 ({'、'.join(virtual_drv_names)})，但考中未实际触发输入")
    if not audit.submitted and not audit.clean_exit and len(events) >= 5:
        add_finding("abrupt_exit", "异常中断/无交卷与退出记录", "low", 20, 20,
                    "日志无 EV-900 交卷或 EV-999 正常退出记录（疑似强杀进程或日志未写完）")

    audit.focus_loss_count = max(audit.focus_loss_count, focus_switches)
    audit.away_seconds = round(away_total_s, 1)

    ordered = sorted(findings_map.values(), key=lambda x: (-x.points, x.category))
    audit.findings = ordered
    raw_total = sum(f.points for f in ordered)
    audit.risk_score = min(100, raw_total)
    audit.risk_level, audit.risk_key = classify_risk(audit.risk_score)
    audit.tags = [f.category for f in ordered if f.points >= 8 or f.severity in ("high", "medium")]
    if not audit.tags and ordered:
        audit.tags = [f.category for f in ordered[:2]]
    return audit


def merge_candidate_sessions(candidate: str, source_file: str, audits: List[SessionAudit]) -> SessionAudit:
    """将同一考生日志文件中的多次重启会话合并为一份考生总评（取最高风险会话并保留全部问题线索）。"""
    if len(audits) == 1:
        return audits[0]

    best = max(audits, key=lambda a: (1 if a.submitted else 0, a.risk_score, len(a.timeline)))
    merged_findings: Dict[str, Finding] = {}
    all_tags: List[str] = []
    timeline_all: List[Dict[str, str]] = []
    raw_all: List[str] = []

    for idx, a in enumerate(audits, 1):
        for f in a.findings:
            key = f.category
            cur = merged_findings.get(key)
            if not cur:
                merged_findings[key] = Finding(
                    category=f.category,
                    severity=f.severity,
                    points=f.points,
                    summary=f.summary,
                    evidences=[f"[会话#{idx}] {e}" for e in f.evidences],
                )
            else:
                cur.points = max(cur.points, f.points)
                if f.severity == "high":
                    cur.severity = "high"
                for e in f.evidences:
                    if len(cur.evidences) < 15:
                        cur.evidences.append(f"[会话#{idx}] {e}")
        for tag in a.tags:
            if tag not in all_tags:
                all_tags.append(tag)
        for tl in a.timeline:
            tl_copy = dict(tl)
            tl_copy["desc"] = f"[会话#{idx}] {tl['desc']}"
            timeline_all.append(tl_copy)
        raw_all.extend(a.raw_lines)

    ordered = sorted(merged_findings.values(), key=lambda x: (-x.points, x.category))
    score = min(100, max([a.risk_score for a in audits] + [sum(f.points for f in ordered if f.severity == "high")]))
    lvl, key = classify_risk(score)

    return SessionAudit(
        candidate=f"{candidate} (共{len(audits)}次启动)",
        source_file=source_file,
        session_index=len(audits),
        start_time=audits[0].start_time,
        end_time=audits[-1].end_time,
        is_dev_build=any(a.is_dev_build for a in audits),
        submitted=any(a.submitted for a in audits),
        forced_submit=any(a.forced_submit for a in audits),
        clean_exit=audits[-1].clean_exit,
        exam_score=best.exam_score,
        answered=best.answered,
        focus_loss_count=sum(a.focus_loss_count for a in audits),
        away_seconds=round(sum(a.away_seconds for a in audits), 1),
        risk_score=score,
        risk_level=lvl,
        risk_key=key,
        tags=all_tags,
        findings=ordered,
        timeline=timeline_all,
        raw_lines=raw_all,
    )


def collect_targets(target: Path, split_sessions: bool) -> List[SessionAudit]:
    files: List[Path] = []
    if target.is_file():
        files = [target]
        split_mode = True if not split_sessions else True
    elif target.is_dir():
        for p in sorted(target.rglob("*")):
            if p.is_file() and p.suffix.lower() in (".log", ".txt"):
                if "audit_" in p.name.lower():
                    continue
                files.append(p)
        split_mode = split_sessions
    else:
        raise FileNotFoundError(f"未找到目标路径: {target}")

    results: List[SessionAudit] = []
    for fpath in files:
        events = parse_events_from_file(fpath)
        if not events:
            continue
        sessions = split_into_sessions(events)
        if target.is_dir():
            rel = fpath.relative_to(target)
            cand_base = str(rel.parent) if str(rel.parent) != "." else fpath.stem
            if rel.parent.name and fpath.stem.lower() == "session_events":
                cand_base = rel.parent.name
            elif str(rel.parent) != ".":
                cand_base = f"{rel.parent.name}/{fpath.stem}"
        else:
            cand_base = fpath.stem

        audits = [
            analyze_session(
                candidate=f"{cand_base} · 会话#{i}" if (split_mode and len(sessions) > 1) else cand_base,
                source_file=str(fpath),
                sess_idx=i,
                events=sev,
            )
            for i, sev in enumerate(sessions, 1)
        ]

        if split_mode:
            results.extend(audits)
        else:
            results.append(merge_candidate_sessions(cand_base, str(fpath), audits))

    results.sort(key=lambda a: (-a.risk_score, -a.focus_loss_count, a.candidate))
    return results


def write_csv_report(results: List[SessionAudit], out_csv: Path) -> None:
    with out_csv.open("w", encoding="utf-8-sig", newline="") as fp:
        w = csv.writer(fp)
        w.writerow([
            "考生/会话", "风险分(0-100)", "风险定级", "问题标签",
            "核心问题定位", "切屏次数", "累计离屏(秒)", "客观题得分",
            "交卷状态", "是否强制交卷", "开始时间", "结束时间", "来源文件"
        ])
        for a in results:
            issues = " | ".join(f"[{f.category}+{f.points}分] {f.summary}" for f in a.findings) or "未见异常"
            w.writerow([
                a.candidate,
                a.risk_score,
                a.risk_level,
                "、".join(a.tags) if a.tags else "无",
                issues,
                a.focus_loss_count,
                a.away_seconds,
                a.exam_score,
                "已交卷" if a.submitted else "未交卷",
                "是" if a.forced_submit else "否",
                a.start_time,
                a.end_time,
                a.source_file,
            ])


def write_html_report(results: List[SessionAudit], out_html: Path, source_label: str) -> None:
    total = len(results)
    cnt_high = sum(1 for a in results if a.risk_key == "high")
    cnt_susp = sum(1 for a in results if a.risk_key == "suspicious")
    cnt_notice = sum(1 for a in results if a.risk_key == "notice")
    cnt_pass = sum(1 for a in results if a.risk_key == "pass")

    all_tags = sorted({t for a in results for t in a.tags})

    payload = []
    for idx, a in enumerate(results):
        payload.append({
            "id": idx,
            "candidate": a.candidate,
            "source_file": a.source_file,
            "start_time": a.start_time,
            "end_time": a.end_time,
            "is_dev": a.is_dev_build,
            "submitted": a.submitted,
            "forced_submit": a.forced_submit,
            "exam_score": a.exam_score,
            "answered": a.answered,
            "focus_loss": a.focus_loss_count,
            "away_sec": a.away_seconds,
            "risk_score": a.risk_score,
            "risk_level": a.risk_level,
            "risk_key": a.risk_key,
            "tags": a.tags,
            "findings": [
                {
                    "category": f.category,
                    "severity": f.severity,
                    "points": f.points,
                    "summary": f.summary,
                    "evidences": f.evidences,
                }
                for f in a.findings
            ],
            "timeline": a.timeline[-300:],
        })

    data_json = json.dumps(payload, ensure_ascii=False).replace("</", "<\\/")
    tag_options = "".join(f'<option value="{html.escape(t)}">{html.escape(t)}</option>' for t in all_tags)
    gen_time = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    doc = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>ExamClient 监考日志自动审核与风险打分报告</title>
<style>
  :root {{
    --bg: #f6f8fa; --surface: #ffffff; --muted: #f1f5f9; --border: #e2e8f0;
    --text: #0f172a; --sub: #475569; --dim: #94a3b8;
    --accent: #2563eb; --accent-bg: #eff6ff;
    --high: #b91c1c; --high-bg: #fee2e2; --high-bd: #fca5a5;
    --susp: #b45309; --susp-bg: #fef3c7; --susp-bd: #fcd34d;
    --notice: #0369a1; --notice-bg: #e0f2fe; --notice-bd: #7dd3fc;
    --pass: #15803d; --pass-bg: #dcfce7; --pass-bd: #86efac;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: "Microsoft YaHei UI", "Segoe UI", system-ui, sans-serif; background: var(--bg); color: var(--text); }}
  .topbar {{ background: var(--surface); border-bottom: 1px solid var(--border); padding: 14px 24px; display: flex; justify-content: space-between; align-items: center; gap: 16px; position: sticky; top: 0; z-index: 20; }}
  .topbar h1 {{ margin: 0; font-size: 18px; }}
  .topbar .meta {{ font-size: 12px; color: var(--sub); }}
  .wrap {{ max-width: 1460px; margin: 18px auto; padding: 0 20px 30px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(5, minmax(140px, 1fr)); gap: 12px; margin-bottom: 16px; }}
  .kpi {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; cursor: pointer; transition: .15s; }}
  .kpi:hover {{ border-color: #94a3b8; transform: translateY(-1px); }}
  .kpi .lbl {{ font-size: 12px; color: var(--sub); }}
  .kpi .val {{ font-size: 26px; font-weight: 700; margin-top: 4px; }}
  .toolbar {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 12px 16px; display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-bottom: 16px; }}
  .toolbar input, .toolbar select {{ height: 34px; border: 1px solid #cbd5e1; border-radius: 8px; padding: 0 10px; font-size: 13px; background: #fff; color: var(--text); }}
  .toolbar input {{ flex: 1; min-width: 220px; }}
  .grid {{ display: grid; grid-template-columns: 1.15fr 1fr; gap: 16px; align-items: start; }}
  @media (max-width: 1080px) {{ .grid {{ grid-template-columns: 1fr; }} }}
  .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{ text-align: left; background: var(--muted); color: var(--sub); font-weight: 600; padding: 10px 12px; border-bottom: 1px solid var(--border); }}
  td {{ padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: middle; }}
  tr.row {{ cursor: pointer; }}
  tr.row:hover {{ background: #f8fafc; }}
  tr.row.active {{ background: var(--accent-bg); }}
  .pill {{ display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 600; border: 1px solid transparent; white-space: nowrap; }}
  .pill.high {{ color: var(--high); background: var(--high-bg); border-color: var(--high-bd); }}
  .pill.suspicious {{ color: var(--susp); background: var(--susp-bg); border-color: var(--susp-bd); }}
  .pill.notice {{ color: var(--notice); background: var(--notice-bg); border-color: var(--notice-bd); }}
  .pill.pass {{ color: var(--pass); background: var(--pass-bg); border-color: var(--pass-bd); }}
  .tag {{ display: inline-block; padding: 2px 7px; border-radius: 6px; font-size: 11px; background: var(--muted); color: var(--sub); border: 1px solid var(--border); margin: 2px 4px 2px 0; }}
  .detail {{ padding: 18px; position: sticky; top: 72px; max-height: calc(100vh - 92px); overflow-y: auto; }}
  .detail h2 {{ margin: 0 0 6px; font-size: 17px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
  .submeta {{ font-size: 12px; color: var(--sub); margin-bottom: 14px; line-height: 1.6; }}
  .finding {{ border: 1px solid var(--border); border-radius: 10px; padding: 10px 12px; margin-bottom: 10px; border-left: 4px solid var(--accent); background: #fff; }}
  .finding.high {{ border-left-color: var(--high); background: #fff8f8; }}
  .finding.medium {{ border-left-color: var(--susp); background: #fffcf3; }}
  .finding .fhdr {{ display: flex; justify-content: space-between; font-weight: 600; font-size: 13px; margin-bottom: 4px; }}
  .finding .fsum {{ font-size: 13px; color: var(--text); margin-bottom: 6px; }}
  .finding .fev {{ font-family: Consolas, monospace; font-size: 11.5px; color: var(--sub); background: var(--muted); padding: 6px 8px; border-radius: 6px; white-space: pre-wrap; word-break: break-all; }}
  .tl-item {{ font-size: 12px; padding: 6px 8px; border-bottom: 1px solid var(--border); display: grid; grid-template-columns: 142px 86px 1fr; gap: 8px; align-items: baseline; }}
  .tl-item.high {{ background: #fff5f5; color: var(--high); }}
  .tl-item.warn {{ background: #fffbeb; color: #92400e; }}
  .mono {{ font-family: Consolas, monospace; }}
</style>
</head>
<body>
<div class="topbar">
  <div>
    <h1>ExamClient 考务日志自动打分与作弊定位报告</h1>
    <div class="meta">数据源：{html.escape(source_label)} · 生成时间：{gen_time}</div>
  </div>
  <div class="meta">共审核 <b>{total}</b> 份记录 · 点击任意行查看作弊问题与精确时间线</div>
</div>

<div class="wrap">
  <div class="kpis">
    <div class="kpi" onclick="setLevel('all')"><div class="lbl">全部考生/会话</div><div class="val">{total}</div></div>
    <div class="kpi" onclick="setLevel('high')"><div class="lbl">高风险 (≥80分)</div><div class="val" style="color:var(--high)">{cnt_high}</div></div>
    <div class="kpi" onclick="setLevel('suspicious')"><div class="lbl">中风险 (50–79分)</div><div class="val" style="color:var(--susp)">{cnt_susp}</div></div>
    <div class="kpi" onclick="setLevel('notice')"><div class="lbl">低风险 (20–49分)</div><div class="val" style="color:var(--notice)">{cnt_notice}</div></div>
    <div class="kpi" onclick="setLevel('pass')"><div class="lbl">正常 (&lt;20分)</div><div class="val" style="color:var(--pass)">{cnt_pass}</div></div>
  </div>

  <div class="toolbar">
    <input id="q" type="text" placeholder="搜索考生名、问题标签、进程名（如 wechat、claude、snippingtool）..." oninput="renderTable()" />
    <select id="lvl" onchange="renderTable()">
      <option value="all">全部风险等级</option>
      <option value="high">仅看高风险</option>
      <option value="suspicious">仅看中风险</option>
      <option value="notice">仅看低风险</option>
      <option value="pass">仅看正常</option>
    </select>
    <select id="tag" onchange="renderTable()">
      <option value="all">全部问题类型</option>
      {tag_options}
    </select>
  </div>

  <div class="grid">
    <div class="card">
      <table>
        <thead>
          <tr>
            <th>考生 / 会话</th>
            <th>风险分</th>
            <th>定级</th>
            <th>定位问题标签</th>
            <th>切屏/离屏</th>
            <th>交卷</th>
          </tr>
        </thead>
        <tbody id="tbody"></tbody>
      </table>
    </div>
    <div class="card detail" id="detail">
      <div class="submeta">请在左侧选择一名考生或一次会话查看详细扣分依据与时间线。</div>
    </div>
  </div>
</div>

<script>
const DATA = {data_json};
let selectedId = DATA.length ? DATA[0].id : null;

function esc(s) {{
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}}

function setLevel(v) {{
  document.getElementById('lvl').value = v;
  renderTable();
}}

function renderTable() {{
  const q = document.getElementById('q').value.trim().toLowerCase();
  const lvl = document.getElementById('lvl').value;
  const tag = document.getElementById('tag').value;
  const tbody = document.getElementById('tbody');

  const rows = DATA.filter(r => {{
    if (lvl !== 'all' && r.risk_key !== lvl) return false;
    if (tag !== 'all' && !r.tags.includes(tag)) return false;
    if (q) {{
      const blob = (r.candidate + ' ' + r.tags.join(' ') + ' ' + JSON.stringify(r.findings)).toLowerCase();
      if (!blob.includes(q)) return false;
    }}
    return true;
  }});

  if (rows.length && !rows.some(r => r.id === selectedId)) {{
    selectedId = rows[0].id;
  }}

  tbody.innerHTML = rows.map(r => `
    <tr class="row ${{r.id === selectedId ? 'active' : ''}}" onclick="selectRow(${{r.id}})">
      <td>
        <b>${{esc(r.candidate)}}</b>
        ${{r.is_dev ? '<span class="tag">DEV</span>' : ''}}
        ${{r.forced_submit ? '<span class="tag" style="color:var(--high);border-color:var(--high-bd)">强交</span>' : ''}}
        <div style="font-size:11px;color:var(--dim)">${{esc(r.start_time)}}</div>
      </td>
      <td><b style="font-size:15px">${{r.risk_score}}</b></td>
      <td><span class="pill ${{r.risk_key}}">${{esc(r.risk_level)}}</span></td>
      <td>${{r.tags.length ? r.tags.map(t => `<span class="tag">${{esc(t)}}</span>`).join('') : '<span style="color:var(--dim)">无异常</span>'}}</td>
      <td>${{r.focus_loss}}次 / ${{r.away_sec}}s</td>
      <td>${{r.submitted ? esc(r.exam_score) : '<span style="color:var(--dim)">未交卷</span>'}}</td>
    </tr>
  `).join('') || '<tr><td colspan="6" style="text-align:center;color:var(--dim);padding:28px">无匹配记录</td></tr>';

  renderDetail();
}}

function selectRow(id) {{
  selectedId = id;
  renderTable();
}}

function renderDetail() {{
  const box = document.getElementById('detail');
  const r = DATA.find(x => x.id === selectedId);
  if (!r) {{
    box.innerHTML = '<div class="submeta">无选中记录</div>';
    return;
  }}

  const findingsHtml = r.findings.length
    ? r.findings.map(f => `
        <div class="finding ${{f.severity}}">
          <div class="fhdr">
            <span>${{esc(f.category)}}</span>
            <span>+${{f.points}} 分</span>
          </div>
          <div class="fsum">${{esc(f.summary)}}</div>
          ${{f.evidences.length ? `<div class="fev">${{f.evidences.map(esc).join('\\n')}}</div>` : ''}}
        </div>
      `).join('')
    : '<div class="finding"><b>未检测到异常作弊行为</b></div>';

  const tlHtml = r.timeline.map(tl => `
    <div class="tl-item ${{tl.severity}}">
      <span class="mono">${{esc(tl.time)}}</span>
      <span class="mono"><b>${{esc(tl.code)}}</b></span>
      <span>${{esc(tl.desc)}}${{tl.detail ? ' — <span class="mono" style="opacity:.85">' + esc(tl.detail) + '</span>' : ''}}</span>
    </div>
  `).join('');

  box.innerHTML = `
    <h2>
      <span>${{esc(r.candidate)}}</span>
      <span class="pill ${{r.risk_key}}">${{esc(r.risk_level)}} · ${{r.risk_score}} 分</span>
    </h2>
    <div class="submeta">
      时段：${{esc(r.start_time)}} ～ ${{esc(r.end_time)}}<br/>
      切屏统计：${{r.focus_loss}} 次（累计离屏 ${{r.away_sec}} 秒） · 交卷情况：${{r.submitted ? '已交卷 (客观分 ' + esc(r.exam_score) + ', 作答 ' + esc(r.answered) + ')' : '未交卷'}}${{r.forced_submit ? ' · <b style="color:var(--high)">切屏超限强制交卷</b>' : ''}}<br/>
      文件：<span class="mono">${{esc(r.source_file)}}</span>
    </div>
    <h3 style="font-size:14px;margin:10px 0 8px">问题定位与打分拆解</h3>
    ${{findingsHtml}}
    <h3 style="font-size:14px;margin:16px 0 8px">关键异常/运行时间线（共 ${{r.timeline.length}} 条）</h3>
    <div style="border:1px solid var(--border);border-radius:8px;overflow:hidden">${{tlHtml || '<div style="padding:12px;color:var(--dim)">无事件</div>'}}</div>
  `;
}}

renderTable();
</script>
</body>
</html>
"""
    out_html.write_text(doc, encoding="utf-8")


def print_console_summary(results: List[SessionAudit], min_score: int) -> None:
    print(f"\n=== ExamClient 日志审核打分结果（共 {len(results)} 条记录）===")
    shown = 0
    for a in results:
        if a.risk_score < min_score:
            continue
        shown += 1
        tags_str = "、".join(a.tags) if a.tags else "无异常"
        dev_tag = " [DEV]" if a.is_dev_build else ""
        print(f"\n[{a.risk_level} | {a.risk_score:3d}分] {a.candidate}{dev_tag}")
        print(f"  时间: {a.start_time} ~ {a.end_time} | 切屏: {a.focus_loss_count}次/{a.away_seconds}s | 交卷: {'是(' + a.exam_score + ')' if a.submitted else '否'}")
        print(f"  标注问题: {tags_str}")
        for f in a.findings[:6]:
            ev_preview = f"  -> {f.evidences[0]}" if f.evidences else ""
            print(f"    - (+{f.points:2d}分) [{f.category}] {f.summary}{ev_preview}")
    if shown == 0:
        print(f"（无风险分 >= {min_score} 的记录）")


def main() -> int:
    parser = argparse.ArgumentParser(description="ExamClient 考务日志批量打分与作弊问题定位插件")
    parser.add_argument("target", nargs="?", default="session_events.log", help="单个 .log 文件或包含多名考生日志的目录")
    parser.add_argument("--out-dir", default="audit_output", help="HTML 和 CSV 报告输出目录")
    parser.add_argument("--split-sessions", action="store_true", help="目录模式下也按 EV-001 会话单独拆分评分")
    parser.add_argument("--min-score", type=int, default=0, help="控制台仅展示风险分 >= N 的记录")
    parser.add_argument("--open", action="store_true", help="生成报告后自动用浏览器打开 HTML")
    args = parser.parse_args()

    target = Path(args.target).resolve()
    results = collect_targets(target, args.split_sessions)
    if not results:
        print(f"未在 {target} 中解析到有效 EV-xxx 日志记录。")
        return 1

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    out_csv = out_dir / "audit_summary.csv"
    out_html = out_dir / "audit_report.html"

    write_csv_report(results, out_csv)
    write_html_report(results, out_html, str(target))
    print_console_summary(results, args.min_score)

    print(f"\n已生成汇总表格: {out_csv}")
    print(f"已生成交互报告: {out_html}")
    if args.open:
        webbrowser.open(out_html.as_uri())
    return 0


if __name__ == "__main__":
    sys.exit(main())

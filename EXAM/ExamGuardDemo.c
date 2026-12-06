/*
 * ExamGuardDemo - 考试反作弊演示程序（远程协助检测测试用）
 *
 * 功能：
 *   1. 防截屏：SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)，旧系统退回 WDA_MONITOR
 *   2. 输入注入检测：低级键鼠钩子读取 LLMHF_INJECTED / LLKHF_INJECTED 标记
 *   3. Raw Input 交叉验证：hDevice == NULL 的原始输入视为无物理设备来源
 *   4. 设备来源判定：沿设备树检查每个键鼠 / 显示适配器是否挂在真实硬件总线（PCI/ACPI）下，
 *      来自虚拟设备的输入（驱动级远程控制，不带 INJECTED 标记）同样报警，
 *      与远程软件和考试程序谁先启动无关
 *   5. 辅助信号：RDP 会话、显示输出变化、考试期间新增的输入设备
 *   6. 所有事件写入程序同目录的 anticheat_log.txt（UTF-8）
 *   7. 单屏强制：按“物理显示目标”计数（QueryDisplayConfig 活动路径），复制/镜像模式下
 *      SM_CMONITORS / EnumDisplayMonitors 只返回 1，不能作为依据。
 *      启动时多屏 → 提示并拒绝进入；考试中出现多屏 → 立即隐藏试卷、暂停考试，恢复单屏后继续。
 *      多个信号源取最大值，任何一项查询失败或结果异常都按“不安全”处理（fail-closed）。
 *   8. 虚拟机门禁（第一期：CPU 层 + 固件 / 设备树层），启动时执行，命中即拒绝进入：
 *      - CPUID：hypervisor 标志位、0x40000000 / 0x40000100 厂商叶子、CPU 品牌字符串；
 *        对 "Microsoft Hv" 读 0x40000003 权限位区分“宿主（根分区，开了 VBS/WSL2/Hyper-V
 *        的真机）”与“客户机”，避免误伤 Win11 真机
 *      - SMBIOS / ACPI 固件表中的虚拟机厂商标识
 *      - 设备树中挂在 PCI / ACPI / SCSI / USB 等硬件总线上的虚拟硬件（只看客户机硬件，
 *        宿主机装了 VMware / VirtualBox 产生的 ROOT\ 虚拟网卡不算）
 *      - 虚拟机增强工具服务（VMware Tools / VirtualBox Guest Additions / virtio 等）
 *      分级：A 级任一命中即拦截；B 级命中 2 项拦截、1 项仅提示
 *
 * 不依赖 CRT / Windows SDK，纯 Win32 API，可用 clang + lld-link 交叉编译。
 */

/* ------------------------------------------------------------------ */
/* 基本类型                                                            */
/* ------------------------------------------------------------------ */
typedef __WCHAR_TYPE__ WCHAR;
typedef unsigned char BYTE;
typedef unsigned short WORD, USHORT;
typedef unsigned int UINT;
typedef unsigned long DWORD;
typedef long LONG;
typedef int BOOL;
typedef unsigned long long ULONG_PTR, WPARAM, UINT_PTR, SIZE_T;
typedef long long LPARAM, LRESULT, LONG_PTR;
typedef void *HANDLE, *HWND, *HINSTANCE, *HMODULE, *HICON, *HCURSOR, *HBRUSH,
             *HMENU, *HHOOK, *HFONT, *HDC, *HGDIOBJ, *HRAWINPUT;
typedef const WCHAR *LPCWSTR;
typedef WCHAR *LPWSTR;
typedef DWORD COLORREF;
typedef __builtin_va_list va_list;
#define va_start(ap, x) __builtin_va_start(ap, x)
#define va_end(ap) __builtin_va_end(ap)

typedef LRESULT (*WNDPROC)(HWND, UINT, WPARAM, LPARAM);
typedef LRESULT (*HOOKPROC)(int, WPARAM, LPARAM);
typedef void (*TIMERPROC)(HWND, UINT, UINT_PTR, DWORD);

typedef struct { LONG x, y; } POINT;
typedef struct { LONG left, top, right, bottom; } RECT;
typedef struct {
    UINT cbSize, style; WNDPROC lpfnWndProc; int cbClsExtra, cbWndExtra;
    HINSTANCE hInstance; HICON hIcon; HCURSOR hCursor; HBRUSH hbrBackground;
    LPCWSTR lpszMenuName, lpszClassName; HICON hIconSm;
} WNDCLASSEXW;
typedef struct { HWND hwnd; UINT message; WPARAM wParam; LPARAM lParam; DWORD time; POINT pt; DWORD lPrivate; } MSG;
typedef struct { POINT pt; DWORD mouseData, flags, time; ULONG_PTR dwExtraInfo; } MSLLHOOKSTRUCT;
typedef struct { DWORD vkCode, scanCode, flags, time; ULONG_PTR dwExtraInfo; } KBDLLHOOKSTRUCT;
typedef struct { USHORT usUsagePage, usUsage; DWORD dwFlags; HWND hwndTarget; } RAWINPUTDEVICE;
typedef struct { DWORD dwType, dwSize; HANDLE hDevice; WPARAM wParam; } RAWINPUTHEADER;
typedef struct { HANDLE hDevice; DWORD dwType; } RAWINPUTDEVICELIST;
typedef struct { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; } SYSTEMTIME;
typedef struct {
    DWORD cb; WCHAR DeviceName[32]; WCHAR DeviceString[128]; DWORD StateFlags;
    WCHAR DeviceID[128]; WCHAR DeviceKey[128];
} DISPLAY_DEVICEW;

/* 显示拓扑（QueryDisplayConfig），布局与 wingdi.h 一致 */
typedef struct { DWORD LowPart; LONG HighPart; } LUID;
typedef struct { UINT Numerator, Denominator; } DISPLAYCONFIG_RATIONAL;
typedef struct {
    LUID adapterId; UINT id; UINT modeInfoIdx; UINT statusFlags;
} DISPLAYCONFIG_PATH_SOURCE_INFO;                                   /* 20 字节 */
typedef struct {
    LUID adapterId; UINT id; UINT modeInfoIdx; UINT outputTechnology;
    UINT rotation; UINT scaling; DISPLAYCONFIG_RATIONAL refreshRate;
    UINT scanLineOrdering; BOOL targetAvailable; UINT statusFlags;
} DISPLAYCONFIG_PATH_TARGET_INFO;                                   /* 48 字节 */
typedef struct {
    DISPLAYCONFIG_PATH_SOURCE_INFO sourceInfo;
    DISPLAYCONFIG_PATH_TARGET_INFO targetInfo;
    UINT flags;
} DISPLAYCONFIG_PATH_INFO;                                          /* 72 字节 */
typedef struct {
    UINT infoType, id; LUID adapterId;
    unsigned long long u[6];                                        /* 联合体，48 字节 */
} DISPLAYCONFIG_MODE_INFO;                                          /* 64 字节 */
typedef struct { UINT type, size; LUID adapterId; UINT id; } DISPLAYCONFIG_DEVICE_INFO_HEADER;
typedef struct {
    DISPLAYCONFIG_DEVICE_INFO_HEADER header;
    UINT flags; UINT outputTechnology;
    USHORT edidManufactureId, edidProductCodeId; UINT connectorInstance;
    WCHAR monitorFriendlyDeviceName[64];
    WCHAR monitorDevicePath[128];
} DISPLAYCONFIG_TARGET_DEVICE_NAME;                                 /* 420 字节 */

typedef char check_path_size[sizeof(DISPLAYCONFIG_PATH_INFO) == 72 ? 1 : -1];
typedef char check_mode_size[sizeof(DISPLAYCONFIG_MODE_INFO) == 64 ? 1 : -1];
typedef char check_name_size[sizeof(DISPLAYCONFIG_TARGET_DEVICE_NAME) == 420 ? 1 : -1];

#define IMP __declspec(dllimport)

/* kernel32 */
IMP HMODULE GetModuleHandleW(LPCWSTR);
IMP void    ExitProcess(UINT);
IMP void    GetLocalTime(SYSTEMTIME *);
IMP HANDLE  CreateFileW(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
IMP BOOL    WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
IMP BOOL    CloseHandle(HANDLE);
IMP DWORD   GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
IMP int     MulDiv(int, int, int);
IMP DWORD   GetTickCount(void);
IMP int     lstrlenW(LPCWSTR);
IMP LPWSTR  lstrcpyW(LPWSTR, LPCWSTR);
IMP LPWSTR  lstrcpynW(LPWSTR, LPCWSTR, int);
IMP LPWSTR  lstrcatW(LPWSTR, LPCWSTR);
IMP int     lstrcmpW(LPCWSTR, LPCWSTR);
IMP int     WideCharToMultiByte(UINT, DWORD, LPCWSTR, int, char *, int, const char *, BOOL *);
IMP DWORD   GetLastError(void);
IMP UINT    GetSystemFirmwareTable(DWORD, DWORD, void *, DWORD);
IMP UINT    EnumSystemFirmwareTables(DWORD, void *, DWORD);
IMP HANDLE  GetProcessHeap(void);
IMP void   *HeapAlloc(HANDLE, DWORD, SIZE_T);
IMP BOOL    HeapFree(HANDLE, DWORD, void *);

/* advapi32：只用于查询虚拟机增强工具服务是否存在 */
IMP HANDLE  OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
IMP HANDLE  OpenServiceW(HANDLE, LPCWSTR, DWORD);
IMP BOOL    CloseServiceHandle(HANDLE);

/* user32 */
IMP WORD    RegisterClassExW(const WNDCLASSEXW *);
IMP HWND    CreateWindowExW(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *);
IMP LRESULT DefWindowProcW(HWND, UINT, WPARAM, LPARAM);
IMP BOOL    GetMessageW(MSG *, HWND, UINT, UINT);
IMP BOOL    TranslateMessage(const MSG *);
IMP LRESULT DispatchMessageW(const MSG *);
IMP BOOL    IsDialogMessageW(HWND, MSG *);
IMP void    PostQuitMessage(int);
IMP BOOL    ShowWindow(HWND, int);
IMP BOOL    UpdateWindow(HWND);
IMP LRESULT SendMessageW(HWND, UINT, WPARAM, LPARAM);
IMP BOOL    SetWindowTextW(HWND, LPCWSTR);
IMP int     GetWindowTextW(HWND, LPWSTR, int);
IMP HHOOK   SetWindowsHookExW(int, HOOKPROC, HINSTANCE, DWORD);
IMP BOOL    UnhookWindowsHookEx(HHOOK);
IMP LRESULT CallNextHookEx(HHOOK, int, WPARAM, LPARAM);
IMP UINT_PTR SetTimer(HWND, UINT_PTR, UINT, TIMERPROC);
IMP HCURSOR LoadCursorW(HINSTANCE, LPCWSTR);
IMP HICON   LoadIconW(HINSTANCE, LPCWSTR);
IMP int     GetSystemMetrics(int);
IMP BOOL    SetWindowDisplayAffinity(HWND, DWORD);
IMP BOOL    GetWindowDisplayAffinity(HWND, DWORD *);
IMP BOOL    RegisterRawInputDevices(const RAWINPUTDEVICE *, UINT, UINT);
IMP UINT    GetRawInputData(HRAWINPUT, UINT, void *, UINT *, UINT);
IMP UINT    GetRawInputDeviceList(RAWINPUTDEVICELIST *, UINT *, UINT);
IMP UINT    GetRawInputDeviceInfoW(HANDLE, UINT, void *, UINT *);
IMP int     wsprintfW(LPWSTR, LPCWSTR, ...);
IMP int     wvsprintfW(LPWSTR, LPCWSTR, va_list);
IMP BOOL    EnumDisplayDevicesW(LPCWSTR, DWORD, DISPLAY_DEVICEW *, DWORD);
IMP HDC     GetDC(HWND);
IMP int     ReleaseDC(HWND, HDC);
IMP HBRUSH  GetSysColorBrush(int);
IMP HWND    GetDlgItem(HWND, int);
IMP int     GetDlgCtrlID(HWND);
IMP BOOL    AdjustWindowRectEx(RECT *, DWORD, BOOL, DWORD);
IMP int     MessageBoxW(HWND, LPCWSTR, LPCWSTR, UINT);
IMP BOOL    DestroyWindow(HWND);
IMP BOOL    SetForegroundWindow(HWND);
IMP LONG    GetDisplayConfigBufferSizes(UINT, UINT *, UINT *);
IMP LONG    QueryDisplayConfig(UINT, UINT *, DISPLAYCONFIG_PATH_INFO *, UINT *, DISPLAYCONFIG_MODE_INFO *, UINT *);
IMP LONG    DisplayConfigGetDeviceInfo(DISPLAYCONFIG_DEVICE_INFO_HEADER *);

/* gdi32 */
IMP HFONT    CreateFontW(int, int, int, int, int, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, LPCWSTR);
IMP int      GetDeviceCaps(HDC, int);
IMP COLORREF SetTextColor(HDC, COLORREF);
IMP COLORREF SetBkColor(HDC, COLORREF);

/* comctl32 */
IMP void InitCommonControls(void);

/* cfgmgr32：设备树查询 */
typedef DWORD DEVINST, CONFIGRET;
IMP CONFIGRET CM_Locate_DevNodeW(DEVINST *, LPWSTR, DWORD);
IMP CONFIGRET CM_Get_Parent(DEVINST *, DEVINST, DWORD);
IMP CONFIGRET CM_Get_Device_IDW(DEVINST, LPWSTR, DWORD, DWORD);
IMP CONFIGRET CM_Get_Device_ID_List_SizeW(DWORD *, LPCWSTR, DWORD);
IMP CONFIGRET CM_Get_Device_ID_ListW(LPCWSTR, LPWSTR, DWORD, DWORD);

/* ------------------------------------------------------------------ */
/* 常量                                                                */
/* ------------------------------------------------------------------ */
#define WM_CREATE           0x0001
#define WM_DESTROY          0x0002
#define WM_SETFONT          0x0030
#define WM_INPUT            0x00FF
#define WM_KEYDOWN          0x0100
#define WM_SYSKEYDOWN       0x0104
#define WM_COMMAND          0x0111
#define WM_TIMER            0x0113
#define WM_CTLCOLORSTATIC   0x0138
#define WH_KEYBOARD_LL      13
#define WH_MOUSE_LL         14
#define LLKHF_LOWER_IL_INJECTED 0x02
#define LLKHF_INJECTED      0x10
#define LLMHF_INJECTED      0x01
#define LLMHF_LOWER_IL_INJECTED 0x02
#define WDA_NONE            0x00
#define WDA_MONITOR         0x01
#define WDA_EXCLUDEFROMCAPTURE 0x11
#define RIDEV_INPUTSINK     0x00000100
#define RID_HEADER          0x10000005
#define RIDI_DEVICENAME     0x20000007
#define RIM_TYPEMOUSE       0
#define RIM_TYPEKEYBOARD    1
#define SM_REMOTESESSION    0x1000
#define WS_OVERLAPPED       0x00000000L
#define WS_CAPTION          0x00C00000L
#define WS_SYSMENU          0x00080000L
#define WS_MINIMIZEBOX      0x00020000L
#define WS_CLIPCHILDREN     0x02000000L
#define WS_CHILD            0x40000000L
#define WS_VISIBLE          0x10000000L
#define WS_TABSTOP          0x00010000L
#define WS_GROUP            0x00020000L
#define WS_VSCROLL          0x00200000L
#define WS_EX_CLIENTEDGE    0x00000200L
#define BS_PUSHBUTTON       0x0
#define BS_AUTOCHECKBOX     0x3
#define BS_AUTORADIOBUTTON  0x9
#define ES_MULTILINE        0x0004
#define ES_AUTOVSCROLL      0x0040
#define ES_WANTRETURN       0x1000
#define SS_ETCHEDVERT       0x0011
#define LBS_NOINTEGRALHEIGHT 0x0100
#define LB_ADDSTRING        0x0180
#define LB_DELETESTRING     0x0182
#define LB_GETCOUNT         0x018B
#define LB_SETTOPINDEX      0x0197
#define BM_GETCHECK         0x00F0
#define BM_SETCHECK         0x00F1
#define BST_CHECKED         1
#define BN_CLICKED          0
#define CW_USEDEFAULT       ((int)0x80000000)
#define SW_SHOW             5
#define COLOR_WINDOW        5
#define LOGPIXELSY          90
#define GENERIC_WRITE       0x40000000L
#define FILE_APPEND_DATA    0x0004
#define FILE_SHARE_READ     0x00000001
#define OPEN_ALWAYS         4
#define FILE_ATTRIBUTE_NORMAL 0x80
#define ERROR_ALREADY_EXISTS 183
#define INVALID_HANDLE_VALUE ((HANDLE)(LONG_PTR)-1)
#define CP_UTF8             65001
#define DISPLAY_DEVICE_ATTACHED_TO_DESKTOP 0x00000001
#define DISPLAY_DEVICE_MIRRORING_DRIVER    0x00000008
#define FW_NORMAL           400
#define FW_BOLD             700
#define DEFAULT_CHARSET     1
#define CLEARTYPE_QUALITY   5
#define MB_ICONERROR        0x10
#define MB_RETRYCANCEL      0x05
#define MB_SETFOREGROUND    0x00010000L
#define MB_TOPMOST          0x00040000L
#define IDCANCEL            2
#define IDRETRY             4
#define SW_HIDE             0
#define WM_DISPLAYCHANGE    0x007E
#define SM_CMONITORS        80
#define DISPLAY_DEVICE_ACTIVE 0x00000001
#define QDC_ONLY_ACTIVE_PATHS 0x00000002
#define DISPLAYCONFIG_PATH_ACTIVE 0x00000001
#define DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME 2
#define ERROR_INSUFFICIENT_BUFFER 122
#define FW_PROVIDER_RSMB    0x52534D42u   /* 'RSMB' SMBIOS */
#define FW_PROVIDER_ACPI    0x41435049u   /* 'ACPI' */
#define CM_GETIDLIST_FILTER_PRESENT 0x00000100
#define SC_MANAGER_CONNECT  0x0001
#define SERVICE_QUERY_STATUS 0x0004
#define MB_OK               0x00000000L
#define MAX_DC_PATHS        64
#define MAX_DC_MODES        128
#define RGB(r, g, b) ((COLORREF)((r) | ((g) << 8) | ((b) << 16)))
#define MAKEINTRESOURCEW(i) ((LPCWSTR)(ULONG_PTR)(WORD)(i))

/* 控件 ID */
#define ID_RADIO_BASE   1000   /* 1000 + q*10 + k */
#define ID_ANSWER       1100
#define ID_SUBMIT       1101
#define ID_SCORE        1102
#define ID_NOTE         1103
#define ID_CHK_PROTECT  1200
#define ID_RESET        1201
#define ID_VAL_BASE     1300   /* 1300..1307 状态值 */
#define ID_VERDICT      1350
#define ID_LOGPATH      1351
#define ID_LIST         1400
#define TIMER_ID        1

enum { V_PROTECT, V_RDP, V_INJ_MOUSE, V_INJ_KBD, V_RAWNULL, V_REAL, V_DISPLAY, V_DEVICES,
       V_VIRT_INPUT, V_VIRT_PRESENT, V_SCREENS, V_VM, V_COUNT };

/* 设备分类 */
enum { DC_UNKNOWN, DC_PHYSICAL, DC_VIRTUAL, DC_RDP, DC_VM };

/* ------------------------------------------------------------------ */
/* 无 CRT 时编译器可能用到的函数                                        */
/* ------------------------------------------------------------------ */
void *memset(void *d, int c, SIZE_T n) {
    volatile unsigned char *p = (volatile unsigned char *)d;
    while (n--) *p++ = (unsigned char)c;
    return d;
}
void *memcpy(void *d, const void *s, SIZE_T n) {
    volatile unsigned char *p = (volatile unsigned char *)d;
    const unsigned char *q = (const unsigned char *)s;
    while (n--) *p++ = *q++;
    return d;
}

/* ------------------------------------------------------------------ */
/* 全局状态                                                            */
/* ------------------------------------------------------------------ */
static HINSTANCE g_inst;
static HWND  g_hwnd, g_list;
static HFONT g_font, g_fontBold, g_fontTitle, g_fontSmall;
static int   g_dpi = 96;
static HHOOK g_hkMouse, g_hkKbd;
static HANDLE g_log = INVALID_HANDLE_VALUE;
static WCHAR g_logPath[600];

/* 计数（钩子与 WM_INPUT 都在主线程执行，无需加锁） */
static LONG  g_injMouse, g_injKbd, g_realMouse, g_realKbd;
static LONG  g_rawNullMouse, g_rawNullKbd, g_rawDevMouse, g_rawDevKbd;
static DWORD g_lastInjMouse, g_lastInjKbd, g_lastRawNull;

typedef struct { LONG seen, start; int active; } Burst;
static Burst g_bMouse, g_bKbd, g_bRaw, g_bVirt;

/* 来自虚拟 / 远程设备的输入（驱动级注入不带 INJECTED 标记，靠设备来源识别） */
static LONG  g_virtMouse, g_virtKbd;
static DWORD g_lastVirt;
static HANDLE g_lastVirtDev;
static int   g_virtDevices, g_virtDisplays;

typedef struct { HANDLE h; int cls; } DevCls;
static DevCls g_devCls[512];
static int    g_devClsN;
static WCHAR  g_instId[600], g_nodeId[600], g_chain[2400], g_virtMsg[1100];

static int   g_rdp = -1;
static int   g_newDevices;
static int   g_protectOk;
static int   g_verdictLevel;
static int   g_tick;

/* 大缓冲区放全局，避免大栈帧 */
static WCHAR g_fmtBuf[1100], g_lineBuf[1200], g_fileBuf[1300], g_tmp[1100];
static char  g_u8[4096];
static WCHAR g_dispSig[2048], g_dispSigNew[2048];
static RAWINPUTDEVICELIST g_devPrev[256], g_devCur[256];
static UINT  g_devPrevN;
static WCHAR g_devName[600];

/* 单屏强制 */
typedef struct {
    int qdcOk;        /* QueryDisplayConfig 是否成功 */
    int qdcTargets;   /* 活动路径中不同的显示目标（物理接口/显示器）数，复制模式下 >1 */
    int qdcSources;   /* 活动路径中不同的桌面源数，复制模式下 < 目标数 */
    int smMonitors;   /* GetSystemMetrics(SM_CMONITORS)，复制模式下只有 1 */
    int enumMonitors; /* EnumDisplayDevices 二级枚举出的活动显示器数 */
    int total;        /* 取以上最大值；异常时置为 99（fail-closed） */
    int clone;        /* 是否识别为复制/镜像模式 */
} ScreenInfo;
static DISPLAYCONFIG_PATH_INFO g_dcPaths[MAX_DC_PATHS];
static DISPLAYCONFIG_MODE_INFO g_dcModes[MAX_DC_MODES];
static WCHAR g_screenDetail[1600], g_screenMsg[2600], g_screenSig[1600];
static int   g_screenLocked;     /* 正在因多屏暂停 */
static int   g_screenViolations; /* 考试期间出现多屏的次数 */
static int   g_exiting;

/* 题目 */
static const WCHAR *g_q[5] = {
    L"1. 二进制数 1010 等于十进制的？",
    L"2. 以下哪一个是操作系统？",
    L"3. 1 字节（Byte）等于多少位（bit）？",
    L"4. HTTP 协议的默认端口是？",
    L"5. 下列哪种存储在断电后数据会丢失？",
};
static const WCHAR *g_opt[5][4] = {
    { L"A. 8",       L"B. 10",       L"C. 12",    L"D. 16" },
    { L"A. Excel",   L"B. Chrome",   L"C. Linux", L"D. MySQL" },
    { L"A. 4",       L"B. 8",        L"C. 16",    L"D. 32" },
    { L"A. 21",      L"B. 22",       L"C. 80",    L"D. 443" },
    { L"A. 内存 RAM", L"B. 固态硬盘", L"C. U 盘",  L"D. 光盘" },
};
static const int g_ans[5] = { 1, 2, 1, 2, 0 };

#define S(x) MulDiv((x), g_dpi, 96)

/* ------------------------------------------------------------------ */
/* 日志                                                                */
/* ------------------------------------------------------------------ */
static void WriteFileLine(const WCHAR *text) {
    if (g_log == INVALID_HANDLE_VALUE) return;
    SYSTEMTIME st; GetLocalTime(&st);
    wsprintfW(g_fileBuf, L"%04d-%02d-%02d %02d:%02d:%02d.%03d  %s\r\n",
              st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, text);
    int n = WideCharToMultiByte(CP_UTF8, 0, g_fileBuf, -1, g_u8, sizeof(g_u8), 0, 0);
    if (n > 1) { DWORD w; WriteFile(g_log, g_u8, (DWORD)(n - 1), &w, 0); }
}

static void AddLog(const WCHAR *text) {
    WriteFileLine(text);
    if (!g_list) return;
    SYSTEMTIME st; GetLocalTime(&st);
    wsprintfW(g_lineBuf, L"[%02d:%02d:%02d] %s", st.wHour, st.wMinute, st.wSecond, text);
    SendMessageW(g_list, LB_ADDSTRING, 0, (LPARAM)g_lineBuf);
    LRESULT cnt = SendMessageW(g_list, LB_GETCOUNT, 0, 0);
    while (cnt > 500) { SendMessageW(g_list, LB_DELETESTRING, 0, 0); cnt--; }
    SendMessageW(g_list, LB_SETTOPINDEX, (WPARAM)(cnt - 1), 0);
}

static void AddLogF(const WCHAR *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    wvsprintfW(g_fmtBuf, fmt, ap);
    va_end(ap);
    AddLog(g_fmtBuf);
}

static void FileLogF(const WCHAR *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    wvsprintfW(g_fmtBuf, fmt, ap);
    va_end(ap);
    WriteFileLine(g_fmtBuf);
}

static void OpenLog(void) {
    DWORD n = GetModuleFileNameW(0, g_logPath, 500);
    while (n > 0 && g_logPath[n - 1] != L'\\') n--;
    g_logPath[n] = 0;
    lstrcatW(g_logPath, L"anticheat_log.txt");
    g_log = CreateFileW(g_logPath, FILE_APPEND_DATA, FILE_SHARE_READ, 0, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (g_log != INVALID_HANDLE_VALUE && GetLastError() != ERROR_ALREADY_EXISTS) {
        DWORD w; static const char bom[3] = { (char)0xEF, (char)0xBB, (char)0xBF };
        WriteFile(g_log, bom, 3, &w, 0);
    }
}

/* ------------------------------------------------------------------ */
/* 低级钩子：读取注入标记                                               */
/* ------------------------------------------------------------------ */
static LRESULT MouseLL(int code, WPARAM wp, LPARAM lp) {
    if (code == 0) {
        MSLLHOOKSTRUCT *m = (MSLLHOOKSTRUCT *)lp;
        if (m->flags & (LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED)) {
            g_injMouse++; g_lastInjMouse = GetTickCount();
        } else {
            g_realMouse++;
        }
    }
    return CallNextHookEx(0, code, wp, lp);
}

static LRESULT KeyboardLL(int code, WPARAM wp, LPARAM lp) {
    if (code == 0 && (wp == WM_KEYDOWN || wp == WM_SYSKEYDOWN)) {
        KBDLLHOOKSTRUCT *k = (KBDLLHOOKSTRUCT *)lp;
        if (k->flags & (LLKHF_INJECTED | LLKHF_LOWER_IL_INJECTED)) {
            g_injKbd++; g_lastInjKbd = GetTickCount();
        } else {
            g_realKbd++;
        }
    }
    return CallNextHookEx(0, code, wp, lp);
}

/* ------------------------------------------------------------------ */
/* 防截屏                                                              */
/* ------------------------------------------------------------------ */
static void SetVal(int idx, const WCHAR *text) {
    HWND h = GetDlgItem(g_hwnd, ID_VAL_BASE + idx);
    if (!h) return;
    /* 注意：调用方常把 g_tmp 作为 text 传入，这里必须用独立缓冲区 */
    static WCHAR cur[1000];
    GetWindowTextW(h, cur, 1000);
    if (lstrcmpW(cur, text) != 0) SetWindowTextW(h, text);
}

static int ApplyProtection(int on) {
    DWORD cur = 0;
    if (!on) {
        SetWindowDisplayAffinity(g_hwnd, WDA_NONE);
        SetVal(V_PROTECT, L"已关闭");
        AddLog(L"防截屏已关闭：截图/远程端现在能看到考试窗口");
        g_protectOk = 0;
        return 1;
    }
    if (SetWindowDisplayAffinity(g_hwnd, WDA_EXCLUDEFROMCAPTURE)) {
        SetVal(V_PROTECT, L"已开启 · 完全隐藏");
        AddLog(L"防截屏已开启（WDA_EXCLUDEFROMCAPTURE）：截图/远程端看不到本窗口");
        g_protectOk = 1;
    } else if (SetWindowDisplayAffinity(g_hwnd, WDA_MONITOR)) {
        SetVal(V_PROTECT, L"已开启 · 黑块模式");
        AddLog(L"系统不支持完全隐藏（需 Win10 2004+），已改用 WDA_MONITOR：远程端看到黑块");
        g_protectOk = 1;
    } else {
        DWORD e = GetLastError();
        AddLogF(L"【警告】防截屏开启失败，错误码 %lu", e);
        SetVal(V_PROTECT, L"开启失败");
        g_protectOk = 0;
        return 0;
    }
    if (GetWindowDisplayAffinity(g_hwnd, &cur))
        FileLogF(L"GetWindowDisplayAffinity = 0x%02X", (UINT)cur);
    return 1;
}

/* ------------------------------------------------------------------ */
/* 显示输出与输入设备检查                                               */
/* ------------------------------------------------------------------ */
/* ------------------------------------------------------------------ */
/* 设备真伪判定：沿设备树向上，看是否挂在真实硬件总线（PCI / ACPI）下    */
/* 不依赖任何软件名单，也不依赖设备出现的先后顺序                        */
/* ------------------------------------------------------------------ */
static WCHAR UpC(WCHAR c) { return (c >= L'a' && c <= L'z') ? (WCHAR)(c - 32) : c; }
static int StartsWithI(const WCHAR *s, const WCHAR *p) {
    while (*p) { if (UpC(*s) != UpC(*p)) return 0; s++; p++; }
    return 1;
}
static int ContainsI(const WCHAR *s, const WCHAR *p) {
    for (; *s; s++) if (StartsWithI(s, p)) return 1;
    return 0;
}

static const WCHAR *DcName(int c) {
    switch (c) {
    case DC_PHYSICAL: return L"物理";
    case DC_VIRTUAL:  return L"虚拟";
    case DC_RDP:      return L"远程桌面";
    case DC_VM:       return L"虚拟机";
    default:          return L"未知";
    }
}

/* 输入设备：接口路径 \\?\HID#VID_xxx&PID_xxx#7&abc&0&0000#{guid}
   → 实例 ID HID\VID_xxx&PID_xxx\7&abc&0&0000 → 设备树逐级向上 */
static int ClassifyInputPath(const WCHAR *path) {
    const WCHAR *p = path;
    if (p[0] == L'\\' && (p[1] == L'\\' || p[1] == L'?') && p[2] == L'?' && p[3] == L'\\') p += 4;
    int last = -1;
    for (int i = 0; p[i]; i++) if (p[i] == L'#') last = i;
    int n = last > 0 ? last : lstrlenW(p);
    if (n > 590) n = 590;
    for (int i = 0; i < n; i++) g_instId[i] = (p[i] == L'#') ? L'\\' : p[i];
    g_instId[n] = 0;

    g_chain[0] = 0;
    DEVINST dn;
    if (CM_Locate_DevNodeW(&dn, g_instId, 0) != 0) {
        lstrcpyW(g_chain, L"(设备树定位失败) ");
        lstrcatW(g_chain, g_instId);
        return DC_UNKNOWN;
    }
    int phys = 0, rdp = 0, vm = 0;
    for (int depth = 0; depth < 20; depth++) {
        if (CM_Get_Device_IDW(dn, g_nodeId, 590, 0) != 0) break;
        if (lstrlenW(g_chain) + lstrlenW(g_nodeId) + 8 < 2300) {
            if (depth) lstrcatW(g_chain, L"  ←  ");
            lstrcatW(g_chain, g_nodeId);
        }
        if (StartsWithI(g_nodeId, L"PCI\\") || StartsWithI(g_nodeId, L"ACPI\\")) phys = 1;
        if (ContainsI(g_nodeId, L"RDP_") || ContainsI(g_nodeId, L"TS_INPT") || ContainsI(g_nodeId, L"TERMINPUT")) rdp = 1;
        if (StartsWithI(g_nodeId, L"VMBUS\\")) vm = 1;
        DEVINST parent;
        if (CM_Get_Parent(&parent, dn, 0) != 0) break;
        dn = parent;
    }
    if (rdp) return DC_RDP;
    if (vm) return DC_VM;
    return phys ? DC_PHYSICAL : DC_VIRTUAL;
}

/* 显示适配器：真实 GPU 的硬件 ID 以 PCI\ 开头（USB 扩展坞显卡以 USB\ 开头），
   IddCx 虚拟显示器、无线投屏等是 ROOT\ / SWD\ 等软件枚举设备 */
static int ClassifyDisplay(const DISPLAY_DEVICEW *dd) {
    if (ContainsI(dd->DeviceID, L"RDP")) return DC_RDP;
    if (StartsWithI(dd->DeviceID, L"VMBUS\\")) return DC_VM;
    if (StartsWithI(dd->DeviceID, L"PCI\\") || StartsWithI(dd->DeviceID, L"USB\\")) return DC_PHYSICAL;
    if (dd->DeviceID[0] == 0) return DC_UNKNOWN;
    return DC_VIRTUAL;
}

static const WCHAR *DevName(HANDLE h);

/* 带缓存的设备分类，WM_INPUT 里每个事件都会查 */
static int GetDevClass(HANDLE h) {
    for (int i = 0; i < g_devClsN; i++) if (g_devCls[i].h == h) return g_devCls[i].cls;
    int cls = ClassifyInputPath(DevName(h));
    if (g_devClsN < 512) { g_devCls[g_devClsN].h = h; g_devCls[g_devClsN].cls = cls; g_devClsN++; }
    return cls;
}

static void CheckDisplays(int initial) {
    DISPLAY_DEVICEW dd;
    int attached = 0, virt = 0;
    g_dispSigNew[0] = 0;
    for (DWORD i = 0; i < 32; i++) {
        memset(&dd, 0, sizeof(dd)); dd.cb = sizeof(dd);
        if (!EnumDisplayDevicesW(0, i, &dd, 0)) break;
        if (!(dd.StateFlags & (DISPLAY_DEVICE_ATTACHED_TO_DESKTOP | DISPLAY_DEVICE_MIRRORING_DRIVER))) continue;
        if (dd.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) {
            attached++;
            int c = ClassifyDisplay(&dd);
            if (c == DC_VIRTUAL || c == DC_RDP) virt++;
        }
        if (lstrlenW(g_dispSigNew) + lstrlenW(dd.DeviceString) + 40 < 2000) {
            lstrcatW(g_dispSigNew, dd.DeviceName);
            lstrcatW(g_dispSigNew, L"|");
            lstrcatW(g_dispSigNew, dd.DeviceString);
            lstrcatW(g_dispSigNew, (dd.StateFlags & DISPLAY_DEVICE_MIRRORING_DRIVER) ? L"|M;" : L";");
        }
    }
    g_virtDisplays = virt;
    wsprintfW(g_tmp, L"%d 个（其中虚拟 %d）", attached, virt);
    SetVal(V_DISPLAY, g_tmp);

    if (lstrcmpW(g_dispSigNew, g_dispSig) == 0) return;
    if (!initial) AddLog(L"【警告】显示输出发生变化（可能新增了虚拟显示器或镜像驱动）");
    lstrcpyW(g_dispSig, g_dispSigNew);
    for (DWORD i = 0; i < 32; i++) {
        memset(&dd, 0, sizeof(dd)); dd.cb = sizeof(dd);
        if (!EnumDisplayDevicesW(0, i, &dd, 0)) break;
        if (!(dd.StateFlags & (DISPLAY_DEVICE_ATTACHED_TO_DESKTOP | DISPLAY_DEVICE_MIRRORING_DRIVER))) continue;
        int c = ClassifyDisplay(&dd);
        AddLogF(L"%s显示输出 %s：%s（%s）%s",
                (c == DC_VIRTUAL || c == DC_RDP) ? L"【可疑】" : L"",
                dd.DeviceName, dd.DeviceString, DcName(c),
                (dd.StateFlags & DISPLAY_DEVICE_MIRRORING_DRIVER) ? L"（镜像驱动）" : L"");
        FileLogF(L"  显示适配器硬件 ID：%s", dd.DeviceID);
    }
}

static const WCHAR *DevType(DWORD t) {
    return t == RIM_TYPEMOUSE ? L"鼠标" : (t == RIM_TYPEKEYBOARD ? L"键盘" : L"HID");
}

static const WCHAR *DevName(HANDLE h) {
    UINT cch = 590;
    g_devName[0] = 0;
    if (GetRawInputDeviceInfoW(h, RIDI_DEVICENAME, g_devName, &cch) == (UINT)-1 || g_devName[0] == 0)
        lstrcpyW(g_devName, L"(无法读取名称)");
    return g_devName;
}

static void CheckInputDevices(int initial) {
    UINT cap = 256;
    UINT n = GetRawInputDeviceList(g_devCur, &cap, sizeof(RAWINPUTDEVICELIST));
    if (n == (UINT)-1) return;
    /* 只统计键鼠；其他 HID（手柄、传感器等）不计入虚拟设备数 */
    int virt = 0;
    for (UINT i = 0; i < n; i++) {
        if (g_devCur[i].dwType != RIM_TYPEMOUSE && g_devCur[i].dwType != RIM_TYPEKEYBOARD) continue;
        /* 系统常驻的 RDP 键鼠驱动（Root\RDP_KBD / RDP_MOU）不算，只有输入真的从它们来才报警 */
        if (GetDevClass(g_devCur[i].hDevice) == DC_VIRTUAL) virt++;
    }
    g_virtDevices = virt;
    wsprintfW(g_tmp, L"%u 个", n);
    SetVal(V_DEVICES, g_tmp);
    wsprintfW(g_tmp, L"键鼠 %d / 显示 %d", g_virtDevices, g_virtDisplays);
    SetVal(V_VIRT_PRESENT, g_tmp);

    if (initial) {
        AddLogF(L"输入设备基线：%u 个，其中虚拟键鼠 %d 个（明细与设备树见日志文件）", n, virt);
        for (UINT i = 0; i < n; i++) {
            HANDLE h = g_devCur[i].hDevice;
            DWORD t = g_devCur[i].dwType;
            const WCHAR *name = DevName(h);
            int c = ClassifyInputPath(name);       /* 重新跑一遍以拿到 g_chain */
            FileLogF(L"  基线设备 [%s][%s] %s", DevType(t), DcName(c), name);
            FileLogF(L"      设备树：%s", g_chain);
            if ((t == RIM_TYPEMOUSE || t == RIM_TYPEKEYBOARD) && c == DC_VIRTUAL)
                AddLogF(L"【可疑】启动前已存在%s%s：%s", DcName(c), DevType(t), DevName(h));
        }
    } else {
        for (UINT i = 0; i < n; i++) {
            int found = 0;
            for (UINT j = 0; j < g_devPrevN; j++)
                if (g_devPrev[j].hDevice == g_devCur[i].hDevice) { found = 1; break; }
            if (!found) {
                HANDLE h = g_devCur[i].hDevice;
                const WCHAR *name = DevName(h);
                int c = ClassifyInputPath(name);
                if (c != DC_RDP) g_newDevices++;
                AddLogF(L"【警告】考试期间新增输入设备 [%s][%s] %s", DevType(g_devCur[i].dwType), DcName(c), name);
                FileLogF(L"      设备树：%s", g_chain);
            }
        }
        for (UINT j = 0; j < g_devPrevN; j++) {
            int found = 0;
            for (UINT i = 0; i < n; i++)
                if (g_devPrev[j].hDevice == g_devCur[i].hDevice) { found = 1; break; }
            if (!found) AddLogF(L"有一个输入设备被移除 [%s]", DevType(g_devPrev[j].dwType));
        }
    }
    for (UINT i = 0; i < n; i++) g_devPrev[i] = g_devCur[i];
    g_devPrevN = n;
}

static void CheckRdp(void) {
    int r = GetSystemMetrics(SM_REMOTESESSION) ? 1 : 0;
    SetVal(V_RDP, r ? L"是（远程桌面中）" : L"否");
    if (r != g_rdp) {
        if (r) AddLog(L"【警告】当前处于远程桌面（RDP）会话中");
        else if (g_rdp == 1) AddLog(L"已退出远程桌面会话");
        g_rdp = r;
    }
}

/* ------------------------------------------------------------------ */
/* 单屏强制                                                            */
/*                                                                    */
/* 复制模式（Win+P → 复制）下，Windows 只建立一个桌面源，两块屏幕挂在同一  */
/* 个源上，所以 SM_CMONITORS、EnumDisplayMonitors 都只返回 1。           */
/* 真正可靠的是数“显示目标”：QueryDisplayConfig 的每条活动路径对应一个    */
/* 源 → 目标，复制模式是 1 个源对多个目标。                              */
/* ------------------------------------------------------------------ */
static const WCHAR *OutputTechName(UINT t) {
    switch (t) {
    case 0x80000000u: return L"内置屏";
    case 0:  return L"VGA";
    case 4:  return L"DVI";
    case 5:  return L"HDMI";
    case 6:  return L"LVDS";
    case 10: return L"DisplayPort";
    case 11: return L"内置DP";
    case 12: return L"UDI";
    case 13: return L"内置UDI";
    case 14: return L"SDTV";
    case 15: return L"无线投屏";
    case 16: return L"间接显示(有线)";
    case 17: return L"间接显示(虚拟)";
    case 18: return L"USB4/雷电";
    default: return L"其他接口";
    }
}

static void DetectScreens(ScreenInfo *si) {
    memset(si, 0, sizeof(*si));
    g_screenDetail[0] = 0;

    /* 信号 1：SM_CMONITORS（复制模式下会低报，只做下限） */
    si->smMonitors = GetSystemMetrics(SM_CMONITORS);

    /* 信号 2：EnumDisplayDevices 二级枚举 —— 每个挂在桌面上的源下面有几个活动显示器 */
    DISPLAY_DEVICEW ad, mon;
    for (DWORD i = 0; i < 32; i++) {
        memset(&ad, 0, sizeof(ad)); ad.cb = sizeof(ad);
        if (!EnumDisplayDevicesW(0, i, &ad, 0)) break;
        if (!(ad.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP)) continue;
        for (DWORD j = 0; j < 16; j++) {
            memset(&mon, 0, sizeof(mon)); mon.cb = sizeof(mon);
            if (!EnumDisplayDevicesW(ad.DeviceName, j, &mon, 0)) break;
            if (mon.StateFlags & DISPLAY_DEVICE_ACTIVE) si->enumMonitors++;
        }
    }

    /* 信号 3（主依据）：QueryDisplayConfig 活动路径，按 (适配器, 目标 ID) 去重 */
    UINT np = 0, nm = 0;
    LONG r = -1;
    for (int tries = 0; tries < 4; tries++) {
        r = GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &np, &nm);
        if (r != 0) break;
        if (np > MAX_DC_PATHS || nm > MAX_DC_MODES) { r = -2; break; }
        r = QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, g_dcPaths, &nm, g_dcModes, 0);
        if (r != ERROR_INSUFFICIENT_BUFFER) break;   /* 拓扑在两次调用间变化，重试 */
    }
    if (r == 0) {
        si->qdcOk = 1;
        for (UINT i = 0; i < np; i++) {
            DISPLAYCONFIG_PATH_INFO *p = &g_dcPaths[i];
            if (!(p->flags & DISPLAYCONFIG_PATH_ACTIVE)) continue;
            int dupT = 0, dupS = 0;
            for (UINT k = 0; k < i; k++) {
                DISPLAYCONFIG_PATH_INFO *q = &g_dcPaths[k];
                if (!(q->flags & DISPLAYCONFIG_PATH_ACTIVE)) continue;
                if (q->targetInfo.adapterId.LowPart == p->targetInfo.adapterId.LowPart &&
                    q->targetInfo.adapterId.HighPart == p->targetInfo.adapterId.HighPart &&
                    q->targetInfo.id == p->targetInfo.id) dupT = 1;
                if (q->sourceInfo.adapterId.LowPart == p->sourceInfo.adapterId.LowPart &&
                    q->sourceInfo.adapterId.HighPart == p->sourceInfo.adapterId.HighPart &&
                    q->sourceInfo.id == p->sourceInfo.id) dupS = 1;
            }
            if (!dupS) si->qdcSources++;
            if (dupT) continue;
            si->qdcTargets++;

            /* 取显示器名称，用于提示与日志 */
            DISPLAYCONFIG_TARGET_DEVICE_NAME tn;
            memset(&tn, 0, sizeof(tn));
            tn.header.type = DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME;
            tn.header.size = sizeof(tn);
            tn.header.adapterId = p->targetInfo.adapterId;
            tn.header.id = p->targetInfo.id;
            const WCHAR *name = L"未知显示器";
            if (DisplayConfigGetDeviceInfo(&tn.header) == 0 && tn.monitorFriendlyDeviceName[0])
                name = tn.monitorFriendlyDeviceName;
            else if (p->targetInfo.outputTechnology == 0x80000000u || p->targetInfo.outputTechnology == 11)
                name = L"笔记本内置屏幕";
            if (lstrlenW(g_screenDetail) + lstrlenW(name) + 40 < 1500) {
                wsprintfW(g_screenDetail + lstrlenW(g_screenDetail), L"  · 屏幕 %d：%s（%s）\r\n",
                          si->qdcTargets, name, OutputTechName(p->targetInfo.outputTechnology));
            }
        }
    }

    int t = si->qdcTargets;
    if (si->smMonitors > t) t = si->smMonitors;
    if (si->enumMonitors > t) t = si->enumMonitors;
    si->clone = si->qdcOk && si->qdcTargets > si->qdcSources;
    /* fail-closed：拓扑查询失败 / 路径数超出缓冲 / 一个屏幕都没查到，均视为不可信 */
    if (!si->qdcOk || si->qdcTargets == 0) {
        if (lstrlenW(g_screenDetail) < 1400)
            wsprintfW(g_screenDetail + lstrlenW(g_screenDetail),
                      L"  · 显示拓扑查询失败（返回 %ld），无法确认屏幕数量\r\n", r);
        t = 99;
    }
    si->total = t;
}

/* 把检测结果写进面板与日志；结果变化时才写日志，避免刷屏 */
static void ReportScreens(const ScreenInfo *si, int force) {
    if (si->total == 99) lstrcpyW(g_tmp, L"无法确认（按多屏处理）");
    else wsprintfW(g_tmp, L"%d 块%s", si->total, si->clone ? L"（复制模式）" : L"");
    SetVal(V_SCREENS, g_tmp);

    wsprintfW(g_screenMsg, L"%d|%d|%d|%d|%d|%s", si->qdcTargets, si->qdcSources,
              si->smMonitors, si->enumMonitors, si->qdcOk, g_screenDetail);
    if (!force && lstrcmpW(g_screenMsg, g_screenSig) == 0) return;
    lstrcpynW(g_screenSig, g_screenMsg, 1600);
    FileLogF(L"屏幕检测：显示目标 %d、桌面源 %d、SM_CMONITORS %d、二级枚举 %d、拓扑查询%s → 判定 %d 块%s",
             si->qdcTargets, si->qdcSources, si->smMonitors, si->enumMonitors,
             si->qdcOk ? L"成功" : L"失败", si->total, si->clone ? L"（复制模式）" : L"");
    if (g_screenDetail[0]) FileLogF(L"屏幕明细：\r\n%s", g_screenDetail);
}

static void BuildScreenMsg(const ScreenInfo *si, int duringExam) {
    WCHAR *m = g_screenMsg;
    if (si->total == 99)
        lstrcpyW(m, L"无法确认当前连接的屏幕数量，为保证考试安全，暂不允许进入。\r\n\r\n");
    else if (si->clone)
        wsprintfW(m, L"检测到当前有 %d 块屏幕处于“复制”模式（同一画面输出到多块屏幕）。\r\n\r\n", si->total);
    else
        wsprintfW(m, L"检测到当前连接并启用了 %d 块屏幕。\r\n\r\n", si->total);
    lstrcatW(m, L"考试期间只允许使用一块屏幕（包括扩展、复制、投影、无线投屏）。\r\n\r\n");
    if (g_screenDetail[0]) { lstrcatW(m, L"当前屏幕：\r\n"); lstrcatW(m, g_screenDetail); lstrcatW(m, L"\r\n"); }
    lstrcatW(m, L"请按以下任一方式处理后点击“重试”：\r\n"
                L"  1. 拔掉多余的显示器 / 投影仪 / HDMI 线 / 扩展坞\r\n"
                L"  2. 按 Win + P，选择“仅电脑屏幕”\r\n"
                L"  3. 断开无线投屏\r\n\r\n");
    lstrcatW(m, duringExam ? L"本次中断已记录。点击“取消”将退出考试。"
                           : L"点击“取消”退出。");
}

/* 启动门禁：多屏时不允许进入。返回 1 = 放行，0 = 考生放弃 */
static int ScreenGateAtStartup(void) {
    ScreenInfo si;
    for (int round = 0; ; round++) {
        DetectScreens(&si);
        ReportScreens(&si, round == 0);
        if (si.total <= 1) {
            if (round) AddLog(L"已恢复为单屏，允许进入考试");
            return 1;
        }
        if (round == 0)
            AddLogF(L"【拦截】启动时检测到 %d 块屏幕%s，拒绝进入考试",
                    si.total, si.clone ? L"（复制模式）" : L"");
        BuildScreenMsg(&si, 0);
        if (MessageBoxW(0, g_screenMsg, L"无法进入考试 · 检测到多块屏幕",
                        MB_RETRYCANCEL | MB_ICONERROR | MB_TOPMOST | MB_SETFOREGROUND) != IDRETRY) {
            AddLog(L"考生在多屏提示中选择退出，程序未进入考试");
            return 0;
        }
    }
}

/* 考试中巡检：发现多屏立即隐藏试卷并暂停，直到恢复单屏。返回 0 表示考生选择退出 */
static int CheckScreensDuringExam(void) {
    if (g_screenLocked || g_exiting) return !g_exiting;
    ScreenInfo si;
    DetectScreens(&si);
    ReportScreens(&si, 0);
    if (si.total <= 1) return 1;

    g_screenLocked = 1;
    g_screenViolations++;
    DWORD t0 = GetTickCount();
    /* 先藏窗口：复制模式下第二块屏幕会原样显示试卷，防截屏对物理输出无效 */
    ShowWindow(g_hwnd, SW_HIDE);
    AddLogF(L"【高风险】考试中检测到 %d 块屏幕%s，已隐藏试卷并暂停考试（第 %d 次）",
            si.total, si.clone ? L"（复制模式）" : L"", g_screenViolations);
    for (;;) {
        BuildScreenMsg(&si, 1);
        int r = MessageBoxW(0, g_screenMsg, L"考试已暂停 · 检测到多块屏幕",
                            MB_RETRYCANCEL | MB_ICONERROR | MB_TOPMOST | MB_SETFOREGROUND);
        if (r != IDRETRY) {
            AddLog(L"考生在多屏暂停提示中选择退出考试");
            g_exiting = 1;
            DestroyWindow(g_hwnd);
            return 0;
        }
        DetectScreens(&si);
        ReportScreens(&si, 0);
        if (si.total <= 1) break;
    }
    AddLogF(L"已恢复为单屏，考试继续（本次暂停 %lu 秒）", (GetTickCount() - t0) / 1000);
    ShowWindow(g_hwnd, SW_SHOW);
    SetForegroundWindow(g_hwnd);
    g_screenLocked = 0;
    return 1;
}

/* ------------------------------------------------------------------ */
/* 虚拟机门禁（第一期：CPU 层 + 固件 / 设备树层）                        */
/*                                                                    */
/* 威胁：考试程序放在虚拟机里，考生在宿主机上查资料 / 用 AI。             */
/* 原则：                                                              */
/*   1. 不靠单一字符串；多层信号分 A / B 级                              */
/*   2. Win11 真机开了 VBS / WSL2 / Hyper-V 时自身就跑在 Hyper-V 根分区， */
/*      CPUID 也会报 "Microsoft Hv"，必须用权限位区分根分区与客户机       */
/*   3. 只看客户机才会有的硬件；宿主机装了 VMware / VirtualBox 时产生的    */
/*      ROOT\ 虚拟网卡、宿主端服务都不算，否则会误伤正常考生              */
/* ------------------------------------------------------------------ */
typedef struct {
    int  hvBit;              /* CPUID.1:ECX[31] */
    char hvVendor[13];       /* CPUID.40000000 */
    char subVendor[13];      /* CPUID.40000100（KVM 开 Hyper-V 兼容时真身藏在这里） */
    UINT hvPriv;             /* CPUID.40000003:EBX */
    int  hvRoot;             /* 是 Hyper-V 根分区（真机开了 VBS 等） */
    char brand[49];
    int  scoreA, scoreB;
    int  blocked;
} VmInfo;
static VmInfo g_vm;
static WCHAR  g_vmEvidence[2400], g_vmLine[1100], g_vmEventId[48], g_vmMsg[3600];
static WCHAR  g_vmW[300];
static int    g_vmHitN;

static void Cpuid(UINT leaf, UINT sub, UINT r[4]) {
    __asm__ __volatile__("cpuid"
                         : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3])
                         : "a"(leaf), "c"(sub));
}

static char UpA(char c) { return (c >= 'a' && c <= 'z') ? (char)(c - 32) : c; }
static int ContainsIA(const char *s, const char *p) {
    for (; *s; s++) {
        const char *a = s, *b = p;
        while (*b && UpA(*a) == UpA(*b)) { a++; b++; }
        if (!*b) return 1;
    }
    return 0;
}
static int EqA(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
/* ASCII / 原始字节 → WCHAR，仅用于日志与提示 */
static const WCHAR *AtoW(const char *s) {
    int i = 0;
    for (; s[i] && i < 299; i++) g_vmW[i] = (WCHAR)(unsigned char)s[i];
    g_vmW[i] = 0;
    return g_vmW;
}

/* level：2 = A 级（直接拦截），1 = B 级（辅助） */
static void VmHit(int level, const WCHAR *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    wvsprintfW(g_vmLine, fmt, ap);
    va_end(ap);
    if (level == 2) g_vm.scoreA++; else g_vm.scoreB++;
    g_vmHitN++;
    FileLogF(L"虚拟机检测命中 [%s级] %s", level == 2 ? L"A" : L"B", g_vmLine);
    if (g_vmHitN <= 8 && lstrlenW(g_vmEvidence) + lstrlenW(g_vmLine) + 16 < 2300) {
        lstrcatW(g_vmEvidence, level == 2 ? L"  · [A] " : L"  · [B] ");
        lstrcatW(g_vmEvidence, g_vmLine);
        lstrcatW(g_vmEvidence, L"\r\n");
    } else if (g_vmHitN == 9) {
        lstrcatW(g_vmEvidence, L"  · ……（其余命中项见日志文件）\r\n");
    }
}

/* ---------- 第 1 层：CPU ---------- */
static const char *g_hvVendors[] = {
    "VMwareVMware", "VBoxVBoxVBox", "KVMKVMKVM", "TCGTCGTCGTCG", "Microsoft Hv",
    " lrpepyh  vr", "prl hyperv  ", "XenVMMXenVMM", "bhyve bhyve ", "ACRNACRNACRN",
    "QNXQVMBSQG", "Linux KVM Hv", "Jailhouse", "VirtualApple", "UnisysSpar64",
    "SRESRESRESRE", "EVMMEVMMEVMM", 0
};
static int KnownHvVendor(const char *v) {
    for (int i = 0; g_hvVendors[i]; i++) {
        const char *a = v, *b = g_hvVendors[i];
        while (*b && *a == *b) { a++; b++; }
        if (!*b) return 1;          /* 前缀匹配（KVMKVMKVM 后面是 \0） */
    }
    return 0;
}
static void ReadVendor(UINT leaf, char out[13]) {
    UINT r[4]; Cpuid(leaf, 0, r);
    memcpy(out, &r[1], 4); memcpy(out + 4, &r[2], 4); memcpy(out + 8, &r[3], 4);
    out[12] = 0;
    for (int i = 0; i < 12; i++) if (out[i] && (out[i] < 0x20 || out[i] > 0x7E)) out[i] = '?';
}

static void VmCheckCpu(void) {
    UINT r[4];
    Cpuid(1, 0, r);
    g_vm.hvBit = (r[2] >> 31) & 1;
    ReadVendor(0x40000000, g_vm.hvVendor);
    ReadVendor(0x40000100, g_vm.subVendor);

    Cpuid(0x80000000, 0, r);
    if (r[0] >= 0x80000004) {
        for (int i = 0; i < 3; i++) { Cpuid(0x80000002 + i, 0, r); memcpy(g_vm.brand + 16 * i, r, 16); }
        g_vm.brand[48] = 0;
    }

    int known = KnownHvVendor(g_vm.hvVendor);
    int isMsHv = EqA(g_vm.hvVendor, "Microsoft Hv");
    if (isMsHv) {
        Cpuid(0x40000003, 0, r);
        g_vm.hvPriv = r[1];
        /* CreatePartitions(bit0) 与 CpuManagement(bit12) 只授予根分区 */
        g_vm.hvRoot = g_vm.hvBit && (r[1] & 0x1) && (r[1] & 0x1000);
    }
    FileLogF(L"CPU：%s", AtoW(g_vm.brand));
    FileLogF(L"CPUID：hypervisor 位=%d，厂商=\"%s\"", g_vm.hvBit, AtoW(g_vm.hvVendor));
    FileLogF(L"CPUID：0x40000100 厂商=\"%s\"，0x40000003.EBX=0x%08X，根分区=%d",
             AtoW(g_vm.subVendor), (UINT)g_vm.hvPriv, g_vm.hvRoot);

    if (g_vm.hvBit) {
        if (isMsHv && g_vm.hvRoot) {
            /* 真机开了 VBS / 内存完整性 / WSL2 / Hyper-V：正常，不算命中 */
            FileLogF(L"判定：本机是 Hyper-V 根分区（真机启用了 VBS/WSL2/Hyper-V），不视为虚拟机");
        } else if (isMsHv) {
            VmHit(2, L"运行在 Hyper-V 客户机中（含 Windows 沙盒、云电脑、Hyper-V 兼容模式的 KVM）");
        } else if (known) {
            VmHit(2, L"CPU 报告运行在虚拟机中，hypervisor 厂商：%s", AtoW(g_vm.hvVendor));
        } else {
            VmHit(2, L"CPU 报告存在未知 hypervisor（厂商标识：\"%s\"）", AtoW(g_vm.hvVendor));
        }
    } else if (known) {
        /* hypervisor 位被刻意清掉，但厂商叶子仍在应答：典型的“隐藏虚拟机”配置 */
        VmHit(2, L"hypervisor 标志被隐藏，但 CPU 仍应答虚拟机厂商标识：%s", AtoW(g_vm.hvVendor));
    }
    /* KVM 等以 "Microsoft Hv" 伪装时，真实身份在 0x40000100 */
    if (KnownHvVendor(g_vm.subVendor) && !EqA(g_vm.subVendor, "Microsoft Hv"))
        VmHit(2, L"在第二组 hypervisor 叶子中发现虚拟机厂商：%s", AtoW(g_vm.subVendor));

    if (ContainsIA(g_vm.brand, "QEMU") || ContainsIA(g_vm.brand, "KVM") ||
        ContainsIA(g_vm.brand, "VIRTUAL CPU") || ContainsIA(g_vm.brand, "BOCHS"))
        VmHit(2, L"CPU 型号为虚拟 CPU：%s", AtoW(g_vm.brand));
}

/* ---------- 第 3 层：固件（SMBIOS / ACPI） ---------- */
static const char *g_fwVmPatterns[] = {
    "VMWARE", "VIRTUALBOX", "INNOTEK", "QEMU", "BOCHS", "SEABIOS", "PARALLELS",
    "XEN", "KVM", "BHYVE", "VIRTUAL MACHINE", "HVM DOMU", "AMAZON EC2",
    "GOOGLE COMPUTE ENGINE", "OPENSTACK", "NUTANIX AHV", "CLOUD PC", 0
};
static const char *MatchFwVm(const char *s) {
    if (!s || !*s) return 0;
    for (int i = 0; g_fwVmPatterns[i]; i++) if (ContainsIA(s, g_fwVmPatterns[i])) return g_fwVmPatterns[i];
    return 0;
}

static const char *SmbStr(const BYTE *st, const BYTE *end, int idx) {
    if (idx <= 0) return "";
    const char *s = (const char *)st + st[1];
    for (int i = 1; (const BYTE *)s < end && *s; i++) {
        if (i == idx) return s;
        while ((const BYTE *)s < end && *s) s++;
        s++;
    }
    return "";
}

static void CheckSmbField(const WCHAR *what, const char *val) {
    const char *m = MatchFwVm(val);
    if (m) {
        static WCHAR v[300];
        lstrcpynW(v, AtoW(val), 300);
        VmHit(2, L"固件信息（SMBIOS %s）为虚拟机：%s", what, v);
    }
}

static void VmCheckSmbios(void) {
    UINT need = GetSystemFirmwareTable(FW_PROVIDER_RSMB, 0, 0, 0);
    if (need < 8 || need > 4 * 1024 * 1024) {
        VmHit(1, L"无法读取 SMBIOS 固件信息（大小 %u）", need);
        return;
    }
    BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, need);
    if (!buf) return;
    if (GetSystemFirmwareTable(FW_PROVIDER_RSMB, 0, buf, need) != need) {
        VmHit(1, L"读取 SMBIOS 固件信息失败");
        HeapFree(GetProcessHeap(), 0, buf);
        return;
    }
    DWORD len = *(DWORD *)(buf + 4);
    const BYTE *p = buf + 8, *end = buf + 8 + len;
    if (end > buf + need) end = buf + need;
    int memDevices = 0, structs = 0;
    while (p + 4 <= end) {
        BYTE type = p[0], slen = p[1];
        if (slen < 4 || p + slen > end) break;
        structs++;
        switch (type) {
        case 0:
            FileLogF(L"SMBIOS BIOS 厂商：%s", AtoW(SmbStr(p, end, p[4])));
            CheckSmbField(L"BIOS 厂商", SmbStr(p, end, p[4]));
            if (slen > 5) CheckSmbField(L"BIOS 版本", SmbStr(p, end, p[5]));
            break;
        case 1:
            FileLogF(L"SMBIOS 系统厂商：%s", AtoW(SmbStr(p, end, p[4])));
            FileLogF(L"SMBIOS 系统型号：%s", AtoW(SmbStr(p, end, slen > 5 ? p[5] : 0)));
            CheckSmbField(L"系统厂商", SmbStr(p, end, p[4]));
            if (slen > 5) CheckSmbField(L"系统型号", SmbStr(p, end, p[5]));
            if (slen > 6) CheckSmbField(L"系统版本", SmbStr(p, end, p[6]));
            if (slen > 0x1A) CheckSmbField(L"产品族", SmbStr(p, end, p[0x1A]));
            break;
        case 2:
            CheckSmbField(L"主板厂商", SmbStr(p, end, p[4]));
            if (slen > 5) CheckSmbField(L"主板型号", SmbStr(p, end, p[5]));
            break;
        case 3:
            CheckSmbField(L"机箱厂商", SmbStr(p, end, p[4]));
            break;
        case 17:
            if (slen > 0x0D && (p[0x0C] | (p[0x0D] << 8)) != 0) memDevices++;
            if (slen > 0x17) CheckSmbField(L"内存厂商", SmbStr(p, end, p[0x17]));
            if (slen > 0x1A) CheckSmbField(L"内存型号", SmbStr(p, end, p[0x1A]));
            break;
        }
        if (type == 127) break;
        /* 跳过字符串区（以两个 0 结尾） */
        const BYTE *q = p + slen;
        while (q + 1 < end && !(q[0] == 0 && q[1] == 0)) q++;
        p = q + 2;
    }
    FileLogF(L"SMBIOS：共 %d 个结构，已安装内存条 %d 条", structs, memDevices);
    if (memDevices == 0) VmHit(1, L"固件中没有任何内存条信息（真机通常都有）");
    HeapFree(GetProcessHeap(), 0, buf);
}

static void VmCheckAcpi(void) {
    static DWORD ids[512];
    UINT n = EnumSystemFirmwareTables(FW_PROVIDER_ACPI, ids, sizeof(ids));
    if (n == 0 || n > sizeof(ids)) { VmHit(1, L"无法枚举 ACPI 固件表"); return; }
    n /= 4;
    static const char *pats[] = { "VBOX", "BOCHS", "BXPC", "VMWARE", "VRTUAL", "QEMU",
                                  "PRLS", "PARALLEL", "XEN", "ACRN", 0 };
    BYTE *buf = 0; UINT cap = 0;
    int reported = 0;
    for (UINT i = 0; i < n && !reported; i++) {
        UINT need = GetSystemFirmwareTable(FW_PROVIDER_ACPI, ids[i], 0, 0);
        if (need < 36 || need > 2 * 1024 * 1024) continue;
        if (need > cap) {
            if (buf) HeapFree(GetProcessHeap(), 0, buf);
            buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, need);
            cap = buf ? need : 0;
            if (!buf) break;
        }
        if (GetSystemFirmwareTable(FW_PROVIDER_ACPI, ids[i], buf, cap) < 36) continue;
        char f[24];
        memcpy(f, buf + 10, 6); f[6] = ' ';         /* OEM ID */
        memcpy(f + 7, buf + 16, 8); f[15] = ' ';    /* OEM Table ID */
        memcpy(f + 16, buf + 28, 4); f[20] = 0;     /* Creator ID */
        for (int k = 0; k < 20; k++) if (f[k] == 0) f[k] = ' ';
        if (i == 0) FileLogF(L"ACPI 表 %d 张，首张 OEM 信息：%s", (int)n, AtoW(f));
        for (int k = 0; pats[k]; k++) {
            if (ContainsIA(f, pats[k])) {
                char sig[5]; memcpy(sig, buf, 4); sig[4] = 0;
                static WCHAR wsig[8]; lstrcpynW(wsig, AtoW(sig), 8);
                VmHit(2, L"ACPI 固件表 %s 的 OEM 标识为虚拟机：%s", wsig, AtoW(f));
                reported = 1;
                break;
            }
        }
    }
    if (buf) HeapFree(GetProcessHeap(), 0, buf);
}

/* ---------- 第 3 层：设备树 ---------- */
typedef struct { const WCHAR *prefix; const WCHAR *needle; const WCHAR *desc; int needGuest; } DevPat;
static const DevPat g_devPats[] = {
    { L"PCI\\",  L"VEN_15AD",          L"VMware 虚拟硬件",             0 },
    { L"PCI\\",  L"VEN_80EE",          L"VirtualBox 虚拟硬件",          0 },
    { L"PCI\\",  L"VEN_1AF4",          L"virtio 虚拟硬件（KVM/QEMU）",  0 },
    { L"PCI\\",  L"VEN_1B36",          L"QEMU 虚拟硬件",                0 },
    { L"PCI\\",  L"VEN_1234&DEV_1111", L"QEMU 标准虚拟显卡",            0 },
    { L"PCI\\",  L"VEN_1AB8",          L"Parallels 虚拟硬件",           0 },
    { L"PCI\\",  L"VEN_5853",          L"Xen 虚拟硬件",                 0 },
    { L"PCI\\",  L"VEN_1414",          L"Hyper-V 虚拟硬件",             1 },
    { L"VMBUS\\", L"",                 L"Hyper-V VMBus 合成设备",       1 },
    { L"ACPI\\", L"VBOX",              L"VirtualBox ACPI 设备",         0 },
    { L"ACPI\\", L"QEMU",              L"QEMU ACPI 设备",               0 },
    { L"ACPI\\", L"VMW0",              L"VMware ACPI 设备",             0 },
    { L"ACPI\\", L"PRL",               L"Parallels ACPI 设备",          0 },
    { L"USB\\",  L"VID_0E0F",          L"VMware 虚拟 USB 设备",         0 },
    { L"HID\\",  L"VID_0E0F",          L"VMware 虚拟 HID 设备",         0 },
    { L"USB\\",  L"VID_80EE",          L"VirtualBox 虚拟 USB 设备",     0 },
    { L"USB\\",  L"VID_0627",          L"QEMU 虚拟 USB 设备",           0 },
    { L"SCSI\\", L"VMWARE",            L"VMware 虚拟磁盘",              0 },
    { L"SCSI\\", L"VBOX",              L"VirtualBox 虚拟磁盘",          0 },
    { L"SCSI\\", L"QEMU",              L"QEMU 虚拟磁盘",                0 },
    { L"SCSI\\", L"RED_HAT",           L"virtio 虚拟磁盘",              0 },
    { L"IDE\\",  L"VMWARE",            L"VMware 虚拟磁盘",              0 },
    { L"IDE\\",  L"VBOX",              L"VirtualBox 虚拟磁盘",          0 },
    { L"IDE\\",  L"QEMU",              L"QEMU 虚拟磁盘",                0 },
    { 0, 0, 0, 0 }
};

static void VmCheckDevices(void) {
    DWORD len = 0;
    if (CM_Get_Device_ID_List_SizeW(&len, 0, CM_GETIDLIST_FILTER_PRESENT) != 0 || len == 0 || len > 8 * 1024 * 1024) {
        VmHit(1, L"无法枚举系统设备列表");
        return;
    }
    WCHAR *list = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)len * sizeof(WCHAR));
    if (!list) return;
    if (CM_Get_Device_ID_ListW(0, list, len, CM_GETIDLIST_FILTER_PRESENT) != 0) {
        VmHit(1, L"读取系统设备列表失败");
        HeapFree(GetProcessHeap(), 0, list);
        return;
    }
    static unsigned char seen[64];
    memset(seen, 0, sizeof(seen));
    int total = 0;
    for (WCHAR *id = list; *id && id < list + len; id += lstrlenW(id) + 1) {
        total++;
        for (int k = 0; g_devPats[k].prefix; k++) {
            if (seen[k]) continue;
            if (g_devPats[k].needGuest && g_vm.hvRoot) continue;   /* 根分区上的 Hyper-V 设备是正常的 */
            if (!StartsWithI(id, g_devPats[k].prefix)) continue;
            if (g_devPats[k].needle[0] && !ContainsI(id, g_devPats[k].needle)) continue;
            seen[k] = 1;
            VmHit(2, L"发现%s：%s", g_devPats[k].desc, id);
        }
    }
    FileLogF(L"设备树：共扫描 %d 个在线设备", total);
    HeapFree(GetProcessHeap(), 0, list);
}

/* 显卡：虚拟显卡名，或系统里只有“基本显示适配器”（没有真实 GPU 驱动） */
static void VmCheckDisplayAdapters(void) {
    DISPLAY_DEVICEW dd;
    int attached = 0, basic = 0;
    for (DWORD i = 0; i < 32; i++) {
        memset(&dd, 0, sizeof(dd)); dd.cb = sizeof(dd);
        if (!EnumDisplayDevicesW(0, i, &dd, 0)) break;
        if (!(dd.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP)) continue;
        attached++;
        if (ContainsI(dd.DeviceString, L"VMware SVGA") || ContainsI(dd.DeviceString, L"VirtualBox") ||
            ContainsI(dd.DeviceString, L"QXL") || ContainsI(dd.DeviceString, L"Hyper-V Video") ||
            ContainsI(dd.DeviceString, L"Parallels") || ContainsI(dd.DeviceString, L"Virtio GPU"))
            VmHit(2, L"显卡为虚拟显卡：%s", dd.DeviceString);
        if (ContainsI(dd.DeviceString, L"Basic Display") || ContainsI(dd.DeviceString, L"Basic Render"))
            basic++;
    }
    if (attached > 0 && basic == attached)
        VmHit(1, L"系统只有“基本显示适配器”，没有真实显卡驱动");
}

/* 虚拟机增强工具：只列客户机里才有的服务名，宿主端服务（VMAuthdService、VBoxSDS 等）不在列 */
static void VmCheckGuestTools(void) {
    static const WCHAR *svcs[] = {
        L"VMTools", L"vm3dservice", L"vmvss",
        L"VBoxService", L"VBoxGuest", L"VBoxMouse", L"VBoxSF", L"VBoxWddm",
        L"QEMU-GA", L"vioscsi", L"viostor", L"netkvm", L"vioser", L"VirtIO-FS Service",
        L"prl_tools", L"prl_fs", L"prl_tg",
        L"xenbus", L"xenfilt", L"xenvbd", 0
    };
    HANDLE scm = OpenSCManagerW(0, 0, SC_MANAGER_CONNECT);
    if (!scm) { VmHit(1, L"无法打开服务管理器检查虚拟机工具"); return; }
    for (int i = 0; svcs[i]; i++) {
        HANDLE s = OpenServiceW(scm, svcs[i], SERVICE_QUERY_STATUS);
        if (s) {
            VmHit(2, L"安装了虚拟机增强工具 / 驱动：%s", svcs[i]);
            CloseServiceHandle(s);
        }
    }
    CloseServiceHandle(scm);
}

static void DetectVm(void) {
    memset(&g_vm, 0, sizeof(g_vm));
    g_vmEvidence[0] = 0;
    g_vmHitN = 0;
    FileLogF(L"—— 虚拟机检测开始 ——");
    VmCheckCpu();
    VmCheckSmbios();
    VmCheckAcpi();
    VmCheckDevices();
    VmCheckDisplayAdapters();
    VmCheckGuestTools();
    g_vm.blocked = g_vm.scoreA > 0 || g_vm.scoreB >= 2;
    FileLogF(L"—— 虚拟机检测结束：A 级 %d 项，B 级 %d 项 → %s ——",
             g_vm.scoreA, g_vm.scoreB, g_vm.blocked ? L"拦截" : L"放行");
}

static void VmPanelText(void) {
    if (g_vm.blocked)          lstrcpyW(g_tmp, L"虚拟机（已拦截）");
    else if (g_vm.scoreB)      wsprintfW(g_tmp, L"可疑 %d 项（未达拦截线）", g_vm.scoreB);
    else if (g_vm.hvRoot)      lstrcpyW(g_tmp, L"未发现 · 真机已启用 VBS");
    else                       lstrcpyW(g_tmp, L"未发现");
    SetVal(V_VM, g_tmp);
}

/* 启动门禁：返回 1 = 放行 */
static int VmGateAtStartup(void) {
    DetectVm();
    if (!g_vm.blocked) {
        if (g_vm.scoreB) AddLogF(L"【可疑】虚拟机检测有 %d 项辅助信号，未达拦截线，已记录", g_vm.scoreB);
        return 1;
    }
    SYSTEMTIME st; GetLocalTime(&st);
    wsprintfW(g_vmEventId, L"VM-%04d%02d%02d-%02d%02d%02d-%04X",
              st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
              (UINT)(GetTickCount() ^ (g_vm.scoreA << 8) ^ g_vm.scoreB) & 0xFFFF);
    AddLogF(L"【拦截】检测到虚拟机环境（A 级 %d 项，B 级 %d 项），拒绝进入考试，事件编号 %s",
            g_vm.scoreA, g_vm.scoreB, g_vmEventId);

    lstrcpyW(g_vmMsg, L"检测到当前程序运行在虚拟机中，无法进入考试。\r\n\r\n"
                      L"考试程序必须直接运行在真实电脑上，不允许使用 VMware、VirtualBox、"
                      L"Hyper-V、Parallels、QEMU/KVM、Windows 沙盒或云电脑。\r\n\r\n检测依据：\r\n");
    lstrcatW(g_vmMsg, g_vmEvidence);
    lstrcatW(g_vmMsg, L"\r\n事件编号：");
    lstrcatW(g_vmMsg, g_vmEventId);
    lstrcatW(g_vmMsg, L"\r\n\r\n如果你确实是在真实电脑上运行，请把事件编号发给监考老师申诉。\r\n"
                      L"使用 Mac（Parallels / UTM）的考生，请联系考务安排替代设备。");
    MessageBoxW(0, g_vmMsg, L"无法进入考试 · 检测到虚拟机", MB_OK | MB_ICONERROR | MB_TOPMOST | MB_SETFOREGROUND);
    return 0;
}

/* ------------------------------------------------------------------ */
/* 注入事件分段记录与判定                                               */
/* ------------------------------------------------------------------ */
static void CheckBurst(Burst *b, LONG cur, DWORD last, DWORD now,
                       const WCHAR *startMsg, const WCHAR *stopFmt) {
    if (cur != b->seen) {
        if (!b->active) { b->active = 1; b->start = b->seen; AddLog(startMsg); }
        b->seen = cur;
    } else if (b->active && now - last > 3000) {
        b->active = 0;
        AddLogF(stopFmt, cur - b->start);
    }
}

static void UpdatePanel(void) {
    DWORD now = GetTickCount();
    CheckBurst(&g_bMouse, g_injMouse, g_lastInjMouse, now,
               L"【警告】检测到注入的鼠标事件（带 INJECTED 标记），疑似远程控制或脚本",
               L"注入鼠标事件停止，本段共 %ld 次");
    CheckBurst(&g_bKbd, g_injKbd, g_lastInjKbd, now,
               L"【警告】检测到注入的键盘按键（带 INJECTED 标记），疑似远程控制或脚本",
               L"注入键盘按键停止，本段共 %ld 次");
    CheckBurst(&g_bRaw, g_rawNullMouse + g_rawNullKbd, g_lastRawNull, now,
               L"【警告】收到无设备来源的原始输入（RawInput hDevice=NULL）",
               L"无设备来源原始输入停止，本段共 %ld 次");

    /* 虚拟设备来源输入：开始时把设备名写进告警 */
    LONG virtTotal = g_virtMouse + g_virtKbd;
    if (virtTotal != g_bVirt.seen && !g_bVirt.active) {
        int c = GetDevClass(g_lastVirtDev);
        wsprintfW(g_virtMsg, L"【警告】收到来自%s输入设备的操作（无注入标记，疑似驱动级远程控制）：%s",
                  DcName(c), DevName(g_lastVirtDev));
    }
    CheckBurst(&g_bVirt, virtTotal, g_lastVirt, now, g_virtMsg,
               L"虚拟设备输入停止，本段共 %ld 次");

    wsprintfW(g_tmp, L"%ld 次", g_injMouse);                         SetVal(V_INJ_MOUSE, g_tmp);
    wsprintfW(g_tmp, L"鼠标 %ld / 键盘 %ld", g_virtMouse, g_virtKbd); SetVal(V_VIRT_INPUT, g_tmp);
    wsprintfW(g_tmp, L"%ld 次", g_injKbd);                           SetVal(V_INJ_KBD, g_tmp);
    wsprintfW(g_tmp, L"鼠标 %ld / 键盘 %ld", g_rawNullMouse, g_rawNullKbd); SetVal(V_RAWNULL, g_tmp);
    wsprintfW(g_tmp, L"鼠标 %ld / 键盘 %ld", g_realMouse, g_realKbd);  SetVal(V_REAL, g_tmp);

    if (++g_tick % 8 == 0) {
        CheckRdp(); CheckDisplays(0); CheckInputDevices(0);
        if (!CheckScreensDuringExam()) return;   /* 考生选择退出，窗口已销毁 */
    }

    LONG total = g_injMouse + g_injKbd + g_rawNullMouse + g_rawNullKbd + virtTotal;
    int level;
    if (g_screenLocked) {
        level = 2; lstrcpyW(g_tmp, L"【高风险】检测到多块屏幕，考试已暂停");
    } else if (g_rdp == 1) {
        level = 2; lstrcpyW(g_tmp, L"【高风险】当前处于远程桌面（RDP）会话");
    } else if (g_bVirt.active) {
        level = 2; lstrcpyW(g_tmp, L"【高风险】正在收到虚拟设备的输入 —— 疑似驱动级远程控制");
    } else if (g_bMouse.active || g_bKbd.active || g_bRaw.active) {
        level = 2; lstrcpyW(g_tmp, L"【高风险】正在检测到注入输入 —— 疑似被远程控制");
    } else if (total > 0) {
        level = 1; wsprintfW(g_tmp, L"【可疑】曾检测到注入/虚拟设备输入（累计 %ld 次），当前已停止", total);
    } else {
        level = 0; lstrcpyW(g_tmp, L"【正常】未发现注入或虚拟设备输入");
    }
    if (g_virtDevices > 0 || g_virtDisplays > 0) {
        if (level == 0) level = 1;
        wsprintfW(g_tmp + lstrlenW(g_tmp), L"\r\n另：存在虚拟键鼠 %d 个、虚拟显示输出 %d 个",
                  g_virtDevices, g_virtDisplays);
    }
    if (g_newDevices > 0) {
        if (level == 0) level = 1;
        wsprintfW(g_tmp + lstrlenW(g_tmp), L"\r\n另：考试期间新增 %d 个输入设备", g_newDevices);
    }
    if (g_screenViolations > 0 && !g_screenLocked) {
        if (level == 0) level = 1;
        wsprintfW(g_tmp + lstrlenW(g_tmp), L"\r\n另：考试期间出现多屏 %d 次", g_screenViolations);
    }
    if (g_vm.scoreB > 0) {
        if (level == 0) level = 1;
        wsprintfW(g_tmp + lstrlenW(g_tmp), L"\r\n另：虚拟机检测有 %d 项可疑信号", g_vm.scoreB);
    }
    if (!g_protectOk) {
        if (level == 0) level = 1;
        lstrcatW(g_tmp, L"\r\n注意：防截屏未开启");
    }
    HWND hv = GetDlgItem(g_hwnd, ID_VERDICT);
    GetWindowTextW(hv, g_fmtBuf, 1000);
    if (lstrcmpW(g_fmtBuf, g_tmp) != 0 || level != g_verdictLevel) {
        g_verdictLevel = level;
        SetWindowTextW(hv, g_tmp);
    }
}

static void ResetCounters(void) {
    g_injMouse = g_injKbd = g_realMouse = g_realKbd = 0;
    g_rawNullMouse = g_rawNullKbd = g_rawDevMouse = g_rawDevKbd = 0;
    g_bMouse.seen = g_bMouse.start = 0; g_bMouse.active = 0;
    g_bKbd.seen = g_bKbd.start = 0;     g_bKbd.active = 0;
    g_bRaw.seen = g_bRaw.start = 0;     g_bRaw.active = 0;
    g_bVirt.seen = g_bVirt.start = 0;   g_bVirt.active = 0;
    g_virtMouse = g_virtKbd = 0;
    g_newDevices = 0;
    AddLog(L"—— 计数已清零，开始新一轮测试 ——");
}

/* ------------------------------------------------------------------ */
/* 界面                                                                */
/* ------------------------------------------------------------------ */
static HWND Ctl(LPCWSTR cls, LPCWSTR text, DWORD style, DWORD ex,
                int x, int y, int w, int h, int id, HFONT f) {
    HWND c = CreateWindowExW(ex, cls, text, WS_CHILD | WS_VISIBLE | style,
                             S(x), S(y), S(w), S(h), g_hwnd, (HMENU)(LONG_PTR)id, g_inst, 0);
    SendMessageW(c, WM_SETFONT, (WPARAM)f, 1);
    return c;
}

static void BuildUi(void) {
    /* 左侧：试卷 */
    Ctl(L"STATIC", L"期末模拟考试 · 计算机基础", 0, 0, 24, 14, 620, 34, 0, g_fontTitle);
    Ctl(L"STATIC", L"共 6 题，选择题每题 20 分。本窗口已开启防截屏与远程输入检测。",
        0, 0, 24, 52, 620, 22, 0, g_font);

    for (int q = 0; q < 5; q++) {
        int y = 88 + q * 64;
        Ctl(L"STATIC", g_q[q], 0, 0, 24, y, 620, 24, 0, g_fontBold);
        for (int k = 0; k < 4; k++) {
            DWORD st = BS_AUTORADIOBUTTON | WS_TABSTOP | (k == 0 ? WS_GROUP : 0);
            Ctl(L"BUTTON", g_opt[q][k], st, 0, 44 + k * 150, y + 28, 140, 24,
                ID_RADIO_BASE + q * 10 + k, g_font);
        }
    }
    Ctl(L"STATIC", L"6. 简答题：简述 TCP 与 UDP 的主要区别（不计分）。",
        WS_GROUP, 0, 24, 412, 620, 24, 0, g_fontBold);
    Ctl(L"EDIT", L"", ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN | WS_VSCROLL | WS_TABSTOP,
        WS_EX_CLIENTEDGE, 24, 440, 620, 120, ID_ANSWER, g_font);
    Ctl(L"BUTTON", L"提交答卷", BS_PUSHBUTTON | WS_TABSTOP, 0, 24, 576, 120, 34, ID_SUBMIT, g_font);
    Ctl(L"STATIC", L"", 0, 0, 160, 583, 480, 24, ID_SCORE, g_fontBold);
    Ctl(L"STATIC", L"说明：右侧面板和试卷在同一个窗口里，同样受防截屏保护，只有坐在本机前的人能看到。"
                   L"测试时请在被控端看面板，在控制端看画面。",
        0, 0, 24, 622, 620, 44, ID_NOTE, g_fontSmall);

    /* 分隔线 */
    Ctl(L"STATIC", L"", SS_ETCHEDVERT, 0, 662, 16, 2, 650, 0, g_font);

    /* 右侧：监考面板 */
    Ctl(L"STATIC", L"监考检测面板", 0, 0, 684, 14, 402, 28, 0, g_fontTitle);
    static const WCHAR *labels[V_COUNT] = {
        L"防截屏状态", L"远程桌面会话 (RDP)", L"注入鼠标事件", L"注入键盘按键",
        L"无设备来源原始输入", L"真实硬件输入", L"活动显示输出", L"输入设备数",
        L"虚拟设备来源输入", L"现存虚拟设备", L"屏幕数量（含复制）", L"虚拟机检测",
    };
    static const int ys[V_COUNT] = { 52, 112, 140, 168, 196, 224, 252, 280, 308, 336, 364, 392 };
    for (int i = 0; i < V_COUNT; i++) {
        Ctl(L"STATIC", labels[i], 0, 0, 684, ys[i], 170, 24, 0, g_font);
        Ctl(L"STATIC", L"—", 0, 0, 858, ys[i], 228, 24, ID_VAL_BASE + i, g_fontBold);
    }
    HWND chk = Ctl(L"BUTTON", L"启用防截屏（取消勾选可对比效果）", BS_AUTOCHECKBOX | WS_TABSTOP | WS_GROUP,
                   0, 684, 80, 402, 24, ID_CHK_PROTECT, g_font);
    SendMessageW(chk, BM_SETCHECK, BST_CHECKED, 0);

    Ctl(L"STATIC", L"", 0, 0, 684, 420, 402, 64, ID_VERDICT, g_fontBold);
    Ctl(L"STATIC", L"事件日志", 0, 0, 684, 488, 200, 22, 0, g_fontBold);
    g_list = Ctl(L"LISTBOX", L"", WS_VSCROLL | LBS_NOINTEGRALHEIGHT, WS_EX_CLIENTEDGE,
                 684, 510, 402, 120, ID_LIST, g_fontSmall);
    Ctl(L"BUTTON", L"清零计数", BS_PUSHBUTTON | WS_TABSTOP, 0, 684, 638, 110, 30, ID_RESET, g_font);
    Ctl(L"STATIC", L"日志：anticheat_log.txt（与程序同目录）", 0, 0, 806, 645, 280, 22, ID_LOGPATH, g_fontSmall);
}

static void Submit(void) {
    int correct = 0, answered = 0;
    for (int q = 0; q < 5; q++) {
        for (int k = 0; k < 4; k++) {
            HWND r = GetDlgItem(g_hwnd, ID_RADIO_BASE + q * 10 + k);
            if (SendMessageW(r, BM_GETCHECK, 0, 0) == BST_CHECKED) {
                answered++;
                if (k == g_ans[q]) correct++;
            }
        }
    }
    wsprintfW(g_tmp, L"得分：%d / 100（已答 %d/5，简答题不计分）", correct * 20, answered);
    SetWindowTextW(GetDlgItem(g_hwnd, ID_SCORE), g_tmp);
    AddLogF(L"提交答卷：选择题正确 %d/5；累计注入鼠标 %ld、注入键盘 %ld、无设备原始输入 %ld、虚拟设备输入 %ld",
            correct, g_injMouse, g_injKbd, g_rawNullMouse + g_rawNullKbd, g_virtMouse + g_virtKbd);
}

static LRESULT WndProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE:
        g_hwnd = h;
        BuildUi();
        return 0;

    case WM_INPUT: {
        RAWINPUTHEADER hdr; UINT sz = sizeof(hdr);
        if (GetRawInputData((HRAWINPUT)lp, RID_HEADER, &hdr, &sz, sizeof(RAWINPUTHEADER)) != (UINT)-1) {
            if (hdr.dwType == RIM_TYPEMOUSE || hdr.dwType == RIM_TYPEKEYBOARD) {
                int isMouse = hdr.dwType == RIM_TYPEMOUSE;
                if (!hdr.hDevice) {
                    if (isMouse) g_rawNullMouse++; else g_rawNullKbd++;
                    g_lastRawNull = GetTickCount();
                } else {
                    if (isMouse) g_rawDevMouse++; else g_rawDevKbd++;
                    int c = GetDevClass(hdr.hDevice);
                    if (c == DC_VIRTUAL || c == DC_RDP) {
                        if (isMouse) g_virtMouse++; else g_virtKbd++;
                        g_lastVirt = GetTickCount();
                        g_lastVirtDev = hdr.hDevice;
                    }
                }
            }
        }
        return DefWindowProcW(h, msg, wp, lp);
    }

    case WM_TIMER:
        if (wp == TIMER_ID) UpdatePanel();
        return 0;

    case WM_DISPLAYCHANGE:
        /* 切换复制/扩展、插拔显示器都会触发；不等定时器，立即复查 */
        FileLogF(L"收到 WM_DISPLAYCHANGE（%u x %u）", (UINT)(lp & 0xFFFF), (UINT)((lp >> 16) & 0xFFFF));
        CheckScreensDuringExam();
        return 0;

    case WM_COMMAND: {
        int id = (int)(wp & 0xFFFF), code = (int)((wp >> 16) & 0xFFFF);
        if (code == BN_CLICKED) {
            if (id == ID_SUBMIT) Submit();
            else if (id == ID_RESET) ResetCounters();
            else if (id == ID_CHK_PROTECT) {
                int on = SendMessageW((HWND)lp, BM_GETCHECK, 0, 0) == BST_CHECKED;
                ApplyProtection(on);
            }
        }
        return 0;
    }

    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)wp;
        int id = GetDlgCtrlID((HWND)lp);
        SetBkColor(dc, RGB(255, 255, 255));
        if (id == ID_VERDICT) {
            SetTextColor(dc, g_verdictLevel == 2 ? RGB(200, 0, 0)
                           : g_verdictLevel == 1 ? RGB(205, 110, 0) : RGB(0, 135, 60));
        } else if (id == ID_NOTE || id == ID_LOGPATH) {
            SetTextColor(dc, RGB(110, 110, 110));
        }
        return (LRESULT)GetSysColorBrush(COLOR_WINDOW);
    }

    case WM_DESTROY:
        if (g_hkMouse) UnhookWindowsHookEx(g_hkMouse);
        if (g_hkKbd) UnhookWindowsHookEx(g_hkKbd);
        AddLogF(L"程序退出。本次累计：注入鼠标 %ld，注入键盘 %ld，无设备原始输入 %ld",
                g_injMouse, g_injKbd, g_rawNullMouse + g_rawNullKbd);
        if (g_log != INVALID_HANDLE_VALUE) CloseHandle(g_log);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static HFONT MakeFont(int pt, int weight) {
    return CreateFontW(-MulDiv(pt, g_dpi, 72), 0, 0, 0, weight, 0, 0, 0, DEFAULT_CHARSET,
                       0, 0, CLEARTYPE_QUALITY, 0, L"Microsoft YaHei UI");
}

static int AppMain(void) {
    g_inst = GetModuleHandleW(0);
    InitCommonControls();

    HDC dc = GetDC(0);
    g_dpi = GetDeviceCaps(dc, LOGPIXELSY);
    ReleaseDC(0, dc);
    if (g_dpi < 96) g_dpi = 96;

    g_font      = MakeFont(10, FW_NORMAL);
    g_fontBold  = MakeFont(10, FW_BOLD);
    g_fontTitle = MakeFont(14, FW_BOLD);
    g_fontSmall = MakeFont(9, FW_NORMAL);

    OpenLog();
    WriteFileLine(L"==================== 程序启动 ====================");

    /* 虚拟机门禁：最先执行，虚拟机里不给任何进入机会 */
    if (!VmGateAtStartup()) {
        if (g_log != INVALID_HANDLE_VALUE) CloseHandle(g_log);
        return 3;
    }

    /* 单屏门禁：在创建任何窗口之前执行，多屏时直接拒绝进入 */
    if (!ScreenGateAtStartup()) {
        if (g_log != INVALID_HANDLE_VALUE) CloseHandle(g_log);
        return 2;
    }

    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = g_inst;
    wc.hCursor = LoadCursorW(0, MAKEINTRESOURCEW(32512));
    wc.hIcon = LoadIconW(0, MAKEINTRESOURCEW(32512));
    wc.hbrBackground = GetSysColorBrush(COLOR_WINDOW);
    wc.lpszClassName = L"ExamGuardDemoWnd";
    RegisterClassExW(&wc);

    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
    RECT rc = { 0, 0, S(1110), S(682) };
    AdjustWindowRectEx(&rc, style, 0, 0);

    HWND h = CreateWindowExW(0, wc.lpszClassName, L"模拟考试 · 远程协助检测测试",
                             style, CW_USEDEFAULT, CW_USEDEFAULT,
                             rc.right - rc.left, rc.bottom - rc.top, 0, 0, g_inst, 0);
    if (!h) {
        MessageBoxW(0, L"窗口创建失败", L"ExamGuardDemo", MB_ICONERROR);
        return 1;
    }

    AddLogF(L"程序启动，日志文件：%s", g_logPath);

    /* 先开防截屏再显示窗口，避免第一帧被截到 */
    int ok = ApplyProtection(1);

    /* 低级钩子 */
    g_hkMouse = SetWindowsHookExW(WH_MOUSE_LL, MouseLL, g_inst, 0);
    g_hkKbd   = SetWindowsHookExW(WH_KEYBOARD_LL, KeyboardLL, g_inst, 0);
    if (g_hkMouse && g_hkKbd) AddLog(L"键鼠低级钩子已安装，开始检测 INJECTED 标记");
    else AddLogF(L"【警告】低级钩子安装失败，错误码 %lu", GetLastError());

    /* Raw Input（后台也接收） */
    RAWINPUTDEVICE rid[2];
    rid[0].usUsagePage = 1; rid[0].usUsage = 2; rid[0].dwFlags = RIDEV_INPUTSINK; rid[0].hwndTarget = h;
    rid[1].usUsagePage = 1; rid[1].usUsage = 6; rid[1].dwFlags = RIDEV_INPUTSINK; rid[1].hwndTarget = h;
    if (RegisterRawInputDevices(rid, 2, sizeof(RAWINPUTDEVICE)))
        AddLog(L"Raw Input 已注册，开始统计无设备来源的输入");
    else
        AddLogF(L"【警告】Raw Input 注册失败，错误码 %lu", GetLastError());

    CheckRdp();
    CheckDisplays(1);
    CheckInputDevices(1);
    VmPanelText();
    CheckScreensDuringExam();   /* 门禁到建窗之间若切换了复制模式，这里能补上 */
    UpdatePanel();

    ShowWindow(h, SW_SHOW);
    UpdateWindow(h);
    if (!ok) ApplyProtection(1);   /* 显示后重试一次 */

    SetTimer(h, TIMER_ID, 250, 0);

    MSG m;
    while (GetMessageW(&m, 0, 0, 0) > 0) {
        if (IsDialogMessageW(h, &m)) continue;
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    return (int)m.wParam;
}

void start(void) {
    ExitProcess((UINT)AppMain());
}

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
#include <cfgmgr32.h>
#include <tlhelp32.h>
#include <winsvc.h>
#include <cstdint>

namespace stealth {

void* ResolveExportByHash(HMODULE mod, uint64_t nameHash);
// 仅从 System32 加载（完整路径 + 加载后路径复核），防 DLL 劫持
HMODULE LoadSystemDll(const wchar_t* baseName);

struct ApiTable {
    bool initialized = false;

    // kernel32
    UINT (WINAPI* GetSystemFirmwareTable)(DWORD, DWORD, PVOID, DWORD) = nullptr;
    UINT (WINAPI* EnumSystemFirmwareTables)(DWORD, PVOID, DWORD) = nullptr;
    HANDLE (WINAPI* CreateToolhelp32Snapshot)(DWORD, DWORD) = nullptr;
    BOOL (WINAPI* Process32FirstW)(HANDLE, LPPROCESSENTRY32W) = nullptr;
    BOOL (WINAPI* Process32NextW)(HANDLE, LPPROCESSENTRY32W) = nullptr;
    BOOL (WINAPI* Module32FirstW)(HANDLE, LPMODULEENTRY32W) = nullptr;
    BOOL (WINAPI* Module32NextW)(HANDLE, LPMODULEENTRY32W) = nullptr;
    HANDLE (WINAPI* OpenProcess)(DWORD, BOOL, DWORD) = nullptr;
    BOOL (WINAPI* TerminateProcess)(HANDLE, UINT) = nullptr;
    BOOL (WINAPI* QueryFullProcessImageNameW)(HANDLE, DWORD, LPWSTR, PDWORD) = nullptr;
    BOOL (WINAPI* CheckRemoteDebuggerPresent)(HANDLE, PBOOL) = nullptr;
    BOOL (WINAPI* IsDebuggerPresent)() = nullptr;
    BOOL (WINAPI* GetThreadContext)(HANDLE, LPCONTEXT) = nullptr;
    SIZE_T (WINAPI* VirtualQuery)(LPCVOID, PMEMORY_BASIC_INFORMATION, SIZE_T) = nullptr;
    UINT (WINAPI* GetWindowsDirectoryW)(LPWSTR, UINT) = nullptr;
    BOOL (WINAPI* ProcessIdToSessionId)(DWORD, DWORD*) = nullptr;
    BOOL (WINAPI* GetProcessTimes)(HANDLE, LPFILETIME, LPFILETIME, LPFILETIME, LPFILETIME) = nullptr;

    // ntdll
    LONG (NTAPI* NtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG) = nullptr;
    LONG (NTAPI* NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG) = nullptr;

    // user32
    BOOL (WINAPI* SetWindowDisplayAffinity)(HWND, DWORD) = nullptr;
    BOOL (WINAPI* GetWindowDisplayAffinity)(HWND, DWORD*) = nullptr;
    HHOOK (WINAPI* SetWindowsHookExW)(int, HOOKPROC, HINSTANCE, DWORD) = nullptr;
    BOOL (WINAPI* UnhookWindowsHookEx)(HHOOK) = nullptr;
    LRESULT (WINAPI* CallNextHookEx)(HHOOK, int, WPARAM, LPARAM) = nullptr;
    BOOL (WINAPI* RegisterRawInputDevices)(PCRAWINPUTDEVICE, UINT, UINT) = nullptr;
    UINT (WINAPI* GetRawInputData)(HRAWINPUT, UINT, LPVOID, PUINT, UINT) = nullptr;
    UINT (WINAPI* GetRawInputDeviceList)(PRAWINPUTDEVICELIST, PUINT, UINT) = nullptr;
    UINT (WINAPI* GetRawInputDeviceInfoW)(HANDLE, UINT, LPVOID, PUINT) = nullptr;
    BOOL (WINAPI* EnumDisplayDevicesW)(LPCWSTR, DWORD, PDISPLAY_DEVICEW, DWORD) = nullptr;
    LONG (WINAPI* GetDisplayConfigBufferSizes)(UINT32, UINT32*, UINT32*) = nullptr;
    LONG (WINAPI* QueryDisplayConfig)(UINT32, UINT32*, DISPLAYCONFIG_PATH_INFO*, UINT32*, DISPLAYCONFIG_MODE_INFO*, DISPLAYCONFIG_TOPOLOGY_ID*) = nullptr;
    LONG (WINAPI* DisplayConfigGetDeviceInfo)(DISPLAYCONFIG_DEVICE_INFO_HEADER*) = nullptr;
    BOOL (WINAPI* EnumWindows)(WNDENUMPROC, LPARAM) = nullptr;
    HWND (WINAPI* GetForegroundWindow)() = nullptr;
    DWORD (WINAPI* GetWindowThreadProcessId)(HWND, LPDWORD) = nullptr;
    int (WINAPI* GetClassNameW)(HWND, LPWSTR, int) = nullptr;
    int (WINAPI* GetWindowTextW)(HWND, LPWSTR, int) = nullptr;
    DWORD (WINAPI* GetClipboardSequenceNumber)() = nullptr;
    BOOL (WINAPI* AddClipboardFormatListener)(HWND) = nullptr;
    BOOL (WINAPI* RemoveClipboardFormatListener)(HWND) = nullptr;
    HDESK (WINAPI* CreateDesktopW)(LPCWSTR, LPCWSTR, DEVMODEW*, DWORD, ACCESS_MASK, LPSECURITY_ATTRIBUTES) = nullptr;
    HDESK (WINAPI* OpenInputDesktop)(DWORD, BOOL, ACCESS_MASK) = nullptr;
    BOOL (WINAPI* SwitchDesktop)(HDESK) = nullptr;
    BOOL (WINAPI* CloseDesktop)(HDESK) = nullptr;
    HMODULE user32Mod = nullptr;

    // advapi32
    SC_HANDLE (WINAPI* OpenSCManagerW)(LPCWSTR, LPCWSTR, DWORD) = nullptr;
    SC_HANDLE (WINAPI* OpenServiceW)(SC_HANDLE, LPCWSTR, DWORD) = nullptr;
    BOOL (WINAPI* CloseServiceHandle)(SC_HANDLE) = nullptr;
    BOOL (WINAPI* OpenProcessToken)(HANDLE, DWORD, PHANDLE) = nullptr;
    BOOL (WINAPI* GetTokenInformation)(HANDLE, TOKEN_INFORMATION_CLASS, LPVOID, DWORD, PDWORD) = nullptr;
    BOOLEAN (WINAPI* RtlGenRandom)(PVOID, ULONG) = nullptr; // SystemFunction036

    // cfgmgr32
    CONFIGRET (WINAPI* CM_Locate_DevNodeW)(PDEVINST, DEVINSTID_W, ULONG) = nullptr;
    CONFIGRET (WINAPI* CM_Get_Parent)(PDEVINST, DEVINST, ULONG) = nullptr;
    CONFIGRET (WINAPI* CM_Get_Device_IDW)(DEVINST, PWSTR, ULONG, ULONG) = nullptr;
    CONFIGRET (WINAPI* CM_Get_Device_ID_List_SizeW)(PULONG, PCWSTR, ULONG) = nullptr;
    CONFIGRET (WINAPI* CM_Get_Device_ID_ListW)(PCWSTR, PZZWSTR, ULONG, ULONG) = nullptr;
    CONFIGRET (WINAPI* CM_Get_DevNode_Registry_PropertyW)(DEVINST, ULONG, PULONG, PVOID, PULONG, ULONG) = nullptr;

    // iphlpapi
    DWORD (WINAPI* GetExtendedTcpTable)(PVOID, PDWORD, BOOL, ULONG, int, ULONG) = nullptr;
    DWORD (WINAPI* SetTcpEntry)(PVOID) = nullptr; // PMIB_TCPROW

    // version
    DWORD (WINAPI* GetFileVersionInfoSizeW)(LPCWSTR, LPDWORD) = nullptr;
    BOOL (WINAPI* GetFileVersionInfoW)(LPCWSTR, DWORD, DWORD, LPVOID) = nullptr;
    BOOL (WINAPI* VerQueryValueW)(LPCVOID, LPCWSTR, LPVOID*, PUINT) = nullptr;

    // dwmapi
    HRESULT (WINAPI* DwmSetWindowAttribute)(HWND, DWORD, LPCVOID, DWORD) = nullptr;
    HRESULT (WINAPI* DwmGetWindowAttribute)(HWND, DWORD, PVOID, DWORD) = nullptr;

    // fwpuclnt (WFP)
    void* FwpmEngineOpen0 = nullptr;
    void* FwpmEngineClose0 = nullptr;
    void* FwpmGetAppIdFromFileName0 = nullptr;
    void* FwpmSubLayerAdd0 = nullptr;
    void* FwpmFilterAdd0 = nullptr;
    void* FwpmFreeMemory0 = nullptr;
};

const ApiTable& GetApi();

} // namespace stealth

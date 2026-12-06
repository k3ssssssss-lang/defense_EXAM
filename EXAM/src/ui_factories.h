#pragma once

// D2D / DirectWrite 工厂改为运行期从 System32 解析，不再静态导入 d2d1.dll / dwrite.dll。
// 二者都不在 KnownDLLs 中，静态导入时加载器会先搜索 exe 所在目录，存在 DLL 劫持面。

#include <windows.h>
#include <d2d1.h>
#include <dwrite.h>

#include "obf.h"
#include "stealth_api.h"

namespace ui {

inline HRESULT CreateD2DFactorySafe(ID2D1Factory** out) {
    if (!out) return E_POINTER;
    *out = nullptr;
    using Fn = HRESULT(WINAPI*)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS*, void**);
    static Fn fn = nullptr;
    if (!fn) {
        HMODULE m = stealth::LoadSystemDll(L"d2d1.dll");
        if (!m) return HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
        fn = reinterpret_cast<Fn>(stealth::ResolveExportByHash(m, HASH_A("D2D1CreateFactory")));
        if (!fn) return HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND);
    }
    return fn(D2D1_FACTORY_TYPE_SINGLE_THREADED, __uuidof(ID2D1Factory), nullptr,
              reinterpret_cast<void**>(out));
}

inline HRESULT CreateDWriteFactorySafe(IDWriteFactory** out) {
    if (!out) return E_POINTER;
    *out = nullptr;
    using Fn = HRESULT(WINAPI*)(DWRITE_FACTORY_TYPE, REFIID, IUnknown**);
    static Fn fn = nullptr;
    if (!fn) {
        HMODULE m = stealth::LoadSystemDll(L"dwrite.dll");
        if (!m) return HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
        fn = reinterpret_cast<Fn>(stealth::ResolveExportByHash(m, HASH_A("DWriteCreateFactory")));
        if (!fn) return HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND);
    }
    return fn(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory), reinterpret_cast<IUnknown**>(out));
}

} // namespace ui

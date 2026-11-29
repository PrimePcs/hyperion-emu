// language: C++17, file: find_endpoints.cpp, target: Windows 11 x64, built as DLL
// *one-shot discovery tool — inject into a running RobloxPlayerBeta (with Hyperion ACTIVE)*
// *logs every WinHttpConnect hostname + WinHttpOpenRequest path. Paste the output back into*
// *strip.cpp's k_kill_hosts[] for the hosts that are only hit by Hyperion (not join / assets).*
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>
#include <cstdio>
#include <string>
#include <unordered_map>
#include <mutex>
#include "../src/iat_hook.hpp"

#pragma comment(lib, "winhttp.lib")

static std::unordered_map<HINTERNET, std::wstring> g_conn;
static std::mutex g_m;

static void logf(const wchar_t* fmt, ...) {
    static HANDLE h = INVALID_HANDLE_VALUE;
    if (h == INVALID_HANDLE_VALUE) {
        h = CreateFileW(L"C:\\endpoints.log", FILE_APPEND_DATA, FILE_SHARE_READ, nullptr,
                        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    }
    if (h == INVALID_HANDLE_VALUE) return;
    wchar_t buf[2048]; va_list ap; va_start(ap, fmt);
    int n = _vsnwprintf(buf, 2048, fmt, ap); va_end(ap);
    if (n < 0) return;
    char utf8[4096];
    int m = WideCharToMultiByte(CP_UTF8, 0, buf, n, utf8, sizeof(utf8), nullptr, nullptr);
    DWORD w; WriteFile(h, utf8, m, &w, nullptr);
    WriteFile(h, "\r\n", 2, &w, nullptr);
}

using connect_fn = HINTERNET (WINAPI*)(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);
using open_req   = HINTERNET (WINAPI*)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR*, DWORD);
static connect_fn o_connect = nullptr;
static open_req   o_open    = nullptr;

static HINTERNET WINAPI h_connect(HINTERNET s, LPCWSTR host, INTERNET_PORT port, DWORD flags) {
    HINTERNET r = o_connect(s, host, port, flags);
    if (r && host) {
        logf(L"connect  host=%s  port=%u", host, port);
        std::lock_guard<std::mutex> lk(g_m); g_conn[r] = host;
    }
    return r;
}

static HINTERNET WINAPI h_open(HINTERNET conn, LPCWSTR verb, LPCWSTR path, LPCWSTR ver,
                               LPCWSTR ref, LPCWSTR* accept, DWORD flags) {
    HINTERNET r = o_open(conn, verb, path, ver, ref, accept, flags);
    if (r) {
        std::wstring host;
        { std::lock_guard<std::mutex> lk(g_m); auto it = g_conn.find(conn); if (it != g_conn.end()) host = it->second; }
        logf(L"request  %s %s%s", verb ? verb : L"GET", host.c_str(), path ? path : L"/");
    }
    return r;
}

static DWORD WINAPI worker(LPVOID) {
    auto wh = GetModuleHandleA("winhttp.dll");
    if (!wh) return 1;
    o_connect = (connect_fn)GetProcAddress(wh, "WinHttpConnect");
    o_open    = (open_req)  GetProcAddress(wh, "WinHttpOpenRequest");
    iat::patch_all("winhttp.dll", "WinHttpConnect",     (void*)&h_connect);
    iat::patch_all("winhttp.dll", "WinHttpOpenRequest", (void*)&h_open);
    logf(L"[find_endpoints] hooks installed");
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE, DWORD r, LPVOID) {
    if (r == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(GetModuleHandleW(nullptr));
        CreateThread(nullptr, 0, worker, nullptr, 0, nullptr);
    }
    return TRUE;
}

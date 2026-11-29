// language: C++17, file: strip.cpp, target: Windows 11 x64, built as DLL
// *neutralizes Hyperion's user-mode self-defense inside a decrypted RobloxPlayerBeta*
// *loaded by emu.exe via remote-thread injection AFTER TLS callbacks are neutered from the parent*
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>
#include <winternl.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <vector>
#include <string>

#include "iat_hook.hpp"

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "psapi.lib")

// ---- config: endpoints to swallow ----------------------------------------
// *populate from the find_endpoints tool for your Roblox version — these are the stable baseline*
static const wchar_t* k_kill_hosts[] = {
    L"ecsv2.roblox.com",
    L"metrics.roblox.com",
    L"locale.roblox.com",
    L"apis.roblox.com/sessions-ingest",
    L"telemetry.roblox.com",
    L"client-telemetry.roblox.com",
    L"client-settings.roblox.com/v2/ping",
    L"apis.roblox.com/universes/validate-place-join",
    nullptr,
};

// ---- debug log to a file beside the emu ----------------------------------
static void logf(const char* fmt, ...) {
    static HANDLE h = INVALID_HANDLE_VALUE;
    if (h == INVALID_HANDLE_VALUE) {
        wchar_t path[MAX_PATH];
        GetModuleFileNameW(nullptr, path, MAX_PATH);
        wcscat_s(path, L".strip.log");
        h = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return;
    }
    char buf[1024]; va_list ap; va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    DWORD w; WriteFile(h, buf, n, &w, nullptr);
    WriteFile(h, "\r\n", 2, &w, nullptr);
}

// ---- 1. WinHttpConnect — capture hostname, remember per-session handle ---
using connect_fn = HINTERNET (WINAPI*)(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);
using send_fn    = BOOL      (WINAPI*)(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
using recv_resp  = BOOL      (WINAPI*)(HINTERNET, LPVOID);
using open_req   = HINTERNET (WINAPI*)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR*, DWORD);

static connect_fn o_connect = nullptr;
static send_fn    o_send    = nullptr;
static recv_resp  o_recv    = nullptr;
static open_req   o_open    = nullptr;

// map: request-handle → hostname (we learn hostname at Connect-time, identify at Send-time)
#include <unordered_map>
#include <mutex>
static std::unordered_map<HINTERNET, std::wstring> g_conn_host;
static std::unordered_map<HINTERNET, std::wstring> g_req_host;
static std::mutex g_m;

static bool is_kill_host(const std::wstring& host) {
    for (int i = 0; k_kill_hosts[i]; ++i) {
        if (host.find(k_kill_hosts[i]) != std::wstring::npos) return true;
    }
    return false;
}

static HINTERNET WINAPI h_connect(HINTERNET session, LPCWSTR host, INTERNET_PORT port, DWORD flags) {
    HINTERNET c = o_connect(session, host, port, flags);
    if (c && host) {
        std::lock_guard<std::mutex> lk(g_m);
        g_conn_host[c] = host;
    }
    return c;
}

static HINTERNET WINAPI h_open(HINTERNET conn, LPCWSTR verb, LPCWSTR path, LPCWSTR ver,
                               LPCWSTR referrer, LPCWSTR* accept, DWORD flags) {
    HINTERNET r = o_open(conn, verb, path, ver, referrer, accept, flags);
    if (r) {
        std::lock_guard<std::mutex> lk(g_m);
        auto it = g_conn_host.find(conn);
        if (it != g_conn_host.end()) {
            std::wstring full = it->second;
            if (path) { full += L"/"; full += path; }
            g_req_host[r] = full;
        }
    }
    return r;
}

static BOOL WINAPI h_send(HINTERNET req, LPCWSTR headers, DWORD hlen,
                          LPVOID body, DWORD blen, DWORD total, DWORD_PTR ctx) {
    std::wstring host;
    {
        std::lock_guard<std::mutex> lk(g_m);
        auto it = g_req_host.find(req);
        if (it != g_req_host.end()) host = it->second;
    }
    if (!host.empty() && is_kill_host(host)) {
        logf("[strip] swallow send: %ls", host.c_str());
        SetLastError(ERROR_SUCCESS);
        return TRUE; // lie — pretend send succeeded
    }
    return o_send(req, headers, hlen, body, blen, total, ctx);
}

static BOOL WINAPI h_recv(HINTERNET req, LPVOID ctx) {
    std::wstring host;
    {
        std::lock_guard<std::mutex> lk(g_m);
        auto it = g_req_host.find(req);
        if (it != g_req_host.end()) host = it->second;
    }
    if (!host.empty() && is_kill_host(host)) {
        return TRUE; // nothing to receive — we never sent
    }
    return o_recv(req, ctx);
}

// ---- 2. anti-debug lie on NtQueryInformationProcess ----------------------
using NtQIP = NTSTATUS (NTAPI*)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
static NtQIP o_qip = nullptr;

static NTSTATUS NTAPI h_qip(HANDLE h, PROCESSINFOCLASS cls, PVOID buf, ULONG len, PULONG out) {
    NTSTATUS r = o_qip(h, cls, buf, len, out);
    if (!NT_SUCCESS(r)) return r;
    if (h != GetCurrentProcess() && h != (HANDLE)-1) return r;
    switch ((int)cls) {
        case 7:       if (buf && len >= sizeof(HANDLE)) *(HANDLE*)buf = nullptr; break; // DebugPort
        case 0x1E:    if (buf && len >= sizeof(HANDLE)) *(HANDLE*)buf = nullptr;         // DebugObjectHandle
                      r = 0xC0000353; break;                                              // STATUS_PORT_NOT_SET
        case 0x1F:    if (buf && len >= sizeof(ULONG))  *(ULONG*)buf  = 1; break;         // DebugFlags (1 = not being debugged)
        default: break;
    }
    return r;
}

// ---- 3. IsDebuggerPresent / CheckRemoteDebuggerPresent lies --------------
static BOOL WINAPI h_isdbg(void) { return FALSE; }
static BOOL WINAPI h_rdbg(HANDLE, PBOOL present) { if (present) *present = FALSE; return TRUE; }

// ---- 4. late TLS-callback nuker (fallback if parent missed any) ----------
// *only reached if emu.exe's pre-resume neuter failed; shouldn't normally fire*
static void nuke_tls_in_self() {
    auto base = reinterpret_cast<uint8_t*>(GetModuleHandleW(nullptr));
    auto dos  = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    auto nt   = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    auto& tls_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (!tls_dir.VirtualAddress) return;

    auto tls = reinterpret_cast<IMAGE_TLS_DIRECTORY64*>(base + tls_dir.VirtualAddress);
    auto cb_array = reinterpret_cast<uintptr_t*>(tls->AddressOfCallBacks);
    if (!cb_array) return;

    // allocate a RX page with a single `ret` byte
    static uint8_t* stub = nullptr;
    if (!stub) {
        stub = (uint8_t*)VirtualAlloc(nullptr, 16, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (stub) {
            stub[0] = 0xC3;                     // ret
            DWORD old; VirtualProtect(stub, 16, PAGE_EXECUTE_READ, &old);
        }
    }
    if (!stub) return;

    DWORD old;
    VirtualProtect(cb_array, sizeof(void*) * 32, PAGE_READWRITE, &old);
    for (int i = 0; cb_array[i]; ++i) cb_array[i] = reinterpret_cast<uintptr_t>(stub);
    VirtualProtect(cb_array, sizeof(void*) * 32, old, &old);
    logf("[strip] late TLS neuter fired");
}

// ---- 5. install everything -----------------------------------------------
static void install_hooks() {
    auto wh = GetModuleHandleA("winhttp.dll");
    if (wh) {
        o_connect = (connect_fn)GetProcAddress(wh, "WinHttpConnect");
        o_open    = (open_req)  GetProcAddress(wh, "WinHttpOpenRequest");
        o_send    = (send_fn)   GetProcAddress(wh, "WinHttpSendRequest");
        o_recv    = (recv_resp) GetProcAddress(wh, "WinHttpReceiveResponse");

        iat::patch_all("winhttp.dll", "WinHttpConnect",          (void*)&h_connect);
        iat::patch_all("winhttp.dll", "WinHttpOpenRequest",      (void*)&h_open);
        iat::patch_all("winhttp.dll", "WinHttpSendRequest",      (void*)&h_send);
        iat::patch_all("winhttp.dll", "WinHttpReceiveResponse",  (void*)&h_recv);
    }

    auto nt = GetModuleHandleA("ntdll.dll");
    if (nt) {
        o_qip = (NtQIP)GetProcAddress(nt, "NtQueryInformationProcess");
        iat::patch_all("ntdll.dll", "NtQueryInformationProcess", (void*)&h_qip);
    }

    iat::patch_all("kernel32.dll", "IsDebuggerPresent",          (void*)&h_isdbg);
    iat::patch_all("kernel32.dll", "CheckRemoteDebuggerPresent", (void*)&h_rdbg);
    iat::patch_all("kernelbase.dll", "IsDebuggerPresent",        (void*)&h_isdbg);
    iat::patch_all("kernelbase.dll", "CheckRemoteDebuggerPresent",(void*)&h_rdbg);
}

static DWORD WINAPI worker(LPVOID) {
    nuke_tls_in_self();
    install_hooks();
    logf("[strip] hooks installed");
    HANDLE s = CreateSemaphoreA(nullptr, 0, 1, "Global\\nc_strip_ready");
    if (s) ReleaseSemaphore(s, 1, nullptr);
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(GetModuleHandleW(nullptr));
        CreateThread(nullptr, 0, worker, nullptr, 0, nullptr);
    }
    return TRUE;
}

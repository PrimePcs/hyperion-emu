// language: C++17, file: emu_main.cpp, target: Windows 11 x64
// *emu shell — spawns a decrypted RobloxPlayerBeta suspended, neuters TLS in it from outside,*
// *injects strip.dll before the first byte of main runs, then resumes.*
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <shlwapi.h>
#include <psapi.h>
#include <string>
#include <vector>
#include <cstdio>
#include <cstdint>

#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "psapi.lib")

// ---- CLI --------------------------------------------------------------------
struct Cli {
    std::wstring client_exe;       // full path to decrypted RobloxPlayerBeta.exe
    std::wstring strip_dll;        // full path to strip.dll
    std::wstring launch_args;      // optional: --launch-url, placeId, etc
    std::wstring inject_after;     // optional: path to module.dll to inject post-ready
    bool         skip_tls = false; // debug
};

static Cli parse_cli(int argc, wchar_t** argv) {
    Cli c;
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        auto next = [&](std::wstring& dst){ if (i+1 < argc) dst = argv[++i]; };
        if      (a == L"--client")   next(c.client_exe);
        else if (a == L"--strip")    next(c.strip_dll);
        else if (a == L"--args")     next(c.launch_args);
        else if (a == L"--inject")   next(c.inject_after);
        else if (a == L"--no-tls")   c.skip_tls = true;
    }
    return c;
}

// ---- neuter TLS callbacks in the suspended child ---------------------------
// *read child's PE from memory, find IMAGE_TLS_DIRECTORY, allocate a `ret` stub*
// *in the child, overwrite every callback slot with the stub's address.*
static bool neuter_tls(HANDLE proc, void* image_base) {
    IMAGE_DOS_HEADER dos{};
    SIZE_T n;
    if (!ReadProcessMemory(proc, image_base, &dos, sizeof(dos), &n) || n != sizeof(dos)) return false;
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return false;

    IMAGE_NT_HEADERS64 nt{};
    if (!ReadProcessMemory(proc, (uint8_t*)image_base + dos.e_lfanew, &nt, sizeof(nt), &n)) return false;
    if (nt.Signature != IMAGE_NT_SIGNATURE) return false;

    auto& tls_dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (!tls_dir.VirtualAddress || tls_dir.Size == 0) {
        wprintf(L"[emu] no TLS directory — nothing to neuter\n");
        return true;
    }

    IMAGE_TLS_DIRECTORY64 tls{};
    if (!ReadProcessMemory(proc, (uint8_t*)image_base + tls_dir.VirtualAddress, &tls, sizeof(tls), &n)) return false;
    if (!tls.AddressOfCallBacks) {
        wprintf(L"[emu] TLS dir has no callbacks\n");
        return true;
    }

    // allocate RX page in child with `ret` (0xC3)
    void* stub = VirtualAllocEx(proc, nullptr, 16, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!stub) return false;
    uint8_t ret_byte = 0xC3;
    if (!WriteProcessMemory(proc, stub, &ret_byte, 1, &n)) return false;
    DWORD old;
    if (!VirtualProtectEx(proc, stub, 16, PAGE_EXECUTE_READ, &old)) return false;

    // read the callback array; overwrite each slot with stub
    uint64_t cb_ptr = tls.AddressOfCallBacks;
    for (int i = 0; i < 32; ++i) {
        uint64_t slot = 0;
        if (!ReadProcessMemory(proc, (void*)(cb_ptr + i*8), &slot, 8, &n)) break;
        if (slot == 0) break;
        uint64_t stub_addr = reinterpret_cast<uint64_t>(stub);
        DWORD o2;
        VirtualProtectEx(proc, (void*)(cb_ptr + i*8), 8, PAGE_READWRITE, &o2);
        WriteProcessMemory(proc, (void*)(cb_ptr + i*8), &stub_addr, 8, &n);
        VirtualProtectEx(proc, (void*)(cb_ptr + i*8), 8, o2, &o2);
        wprintf(L"[emu] TLS cb[%d] neutered (was %016llx)\n", i, (unsigned long long)slot);
    }
    return true;
}

// ---- inject a DLL via CreateRemoteThread(LoadLibraryW) ---------------------
static bool inject_dll(HANDLE proc, const std::wstring& dll_path) {
    SIZE_T bytes = (dll_path.size() + 1) * sizeof(wchar_t);
    void* remote = VirtualAllocEx(proc, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) return false;
    SIZE_T n;
    if (!WriteProcessMemory(proc, remote, dll_path.c_str(), bytes, &n)) return false;

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    auto llw   = (LPTHREAD_START_ROUTINE)GetProcAddress(k32, "LoadLibraryW");
    HANDLE th  = CreateRemoteThread(proc, nullptr, 0, llw, remote, 0, nullptr);
    if (!th) return false;
    WaitForSingleObject(th, 15000);

    DWORD exit_code = 0;
    GetExitCodeThread(th, &exit_code);
    CloseHandle(th);
    VirtualFreeEx(proc, remote, 0, MEM_RELEASE);

    if (!exit_code) {
        wprintf(L"[emu] LoadLibraryW in child returned 0 (dll failed)\n");
        return false;
    }
    wprintf(L"[emu] injected %ls (child HMODULE=%08x)\n", dll_path.c_str(), exit_code);
    return true;
}

// ---- helpers ----------------------------------------------------------------
static void* get_remote_image_base(HANDLE proc) {
    PROCESS_BASIC_INFORMATION pbi{};
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto NtQIP = (NTSTATUS(NTAPI*)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG))
                 GetProcAddress(ntdll, "NtQueryInformationProcess");
    ULONG rl = 0;
    if (NtQIP(proc, ProcessBasicInformation, &pbi, sizeof(pbi), &rl) != 0) return nullptr;

    PEB peb{};
    SIZE_T n;
    if (!ReadProcessMemory(proc, pbi.PebBaseAddress, &peb, sizeof(peb), &n)) return nullptr;
    return peb.Reserved3[1]; // ImageBaseAddress — per winternl.h layout
}

static std::wstring abspath(const std::wstring& rel) {
    wchar_t buf[MAX_PATH];
    DWORD n = GetFullPathNameW(rel.c_str(), MAX_PATH, buf, nullptr);
    if (n == 0 || n >= MAX_PATH) return rel;
    return buf;
}

// ---- main -------------------------------------------------------------------
int wmain(int argc, wchar_t** argv) {
    SetConsoleOutputCP(CP_UTF8);
    auto cli = parse_cli(argc, argv);
    if (cli.client_exe.empty() || cli.strip_dll.empty()) {
        wprintf(L"usage: emu.exe --client <RobloxPlayerBeta.exe decrypted> --strip <strip.dll> [--args <launch args>] [--inject <module.dll>]\n");
        return 1;
    }
    cli.client_exe = abspath(cli.client_exe);
    cli.strip_dll  = abspath(cli.strip_dll);

    wprintf(L"[emu] client : %ls\n", cli.client_exe.c_str());
    wprintf(L"[emu] strip  : %ls\n", cli.strip_dll.c_str());

    std::wstring cmdline = L"\"" + cli.client_exe + L"\"";
    if (!cli.launch_args.empty()) { cmdline += L" "; cmdline += cli.launch_args; }

    STARTUPINFOW si{ sizeof(si) };
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, cmdline.data(), nullptr, nullptr, FALSE,
                        CREATE_SUSPENDED | CREATE_NEW_CONSOLE, nullptr, nullptr, &si, &pi)) {
        wprintf(L"[emu] CreateProcess failed: %lu\n", GetLastError());
        return 2;
    }
    wprintf(L"[emu] child pid=%lu suspended\n", pi.dwProcessId);

    if (!cli.skip_tls) {
        void* base = get_remote_image_base(pi.hProcess);
        if (!base) {
            wprintf(L"[emu] failed to resolve child image base; aborting\n");
            TerminateProcess(pi.hProcess, 1); return 3;
        }
        wprintf(L"[emu] child image base: %p\n", base);
        if (!neuter_tls(pi.hProcess, base)) {
            wprintf(L"[emu] TLS neuter failed\n");
            TerminateProcess(pi.hProcess, 1); return 4;
        }
    }

    if (!inject_dll(pi.hProcess, cli.strip_dll)) {
        wprintf(L"[emu] strip injection failed\n");
        TerminateProcess(pi.hProcess, 1); return 5;
    }

    // wait briefly for strip.dll to publish its handoff semaphore
    HANDLE sem = nullptr;
    for (int i = 0; i < 50 && !sem; ++i) {
        sem = OpenSemaphoreA(SYNCHRONIZE, FALSE, "Global\\nc_strip_ready");
        if (!sem) Sleep(20);
    }
    if (sem) { WaitForSingleObject(sem, 3000); CloseHandle(sem); wprintf(L"[emu] strip ready\n"); }

    ResumeThread(pi.hThread);
    wprintf(L"[emu] main thread resumed — Hyperion stripped, client live\n");

    if (!cli.inject_after.empty()) {
        // let the client finish early-init before dropping module in
        Sleep(4000);
        auto mod = abspath(cli.inject_after);
        wprintf(L"[emu] injecting module: %ls\n", mod.c_str());
        inject_dll(pi.hProcess, mod);
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}

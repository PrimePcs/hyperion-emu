// language: C++17, header-only, target: Windows 11 x64
// *tiny IAT hook: swap an import-table entry; no trampoline needed*
#pragma once
#include <windows.h>
#include <psapi.h>
#include <cstdint>
#include <cstring>
#pragma comment(lib, "psapi.lib")

namespace iat {

inline void* patch(HMODULE module_in, const char* dll, const char* name, void* repl) {
    auto base = reinterpret_cast<uint8_t*>(module_in);
    if (!base) return nullptr;
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
    auto nt  = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;

    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress) return nullptr;

    auto desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + dir.VirtualAddress);
    for (; desc->Name; ++desc) {
        auto mod_name = reinterpret_cast<const char*>(base + desc->Name);
        if (_stricmp(mod_name, dll) != 0) continue;

        auto thunk      = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + desc->FirstThunk);
        auto orig_thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + desc->OriginalFirstThunk);

        for (; orig_thunk->u1.AddressOfData; ++orig_thunk, ++thunk) {
            if (orig_thunk->u1.Ordinal & IMAGE_ORDINAL_FLAG64) continue;
            auto by_name = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + orig_thunk->u1.AddressOfData);
            if (strcmp(by_name->Name, name) != 0) continue;

            DWORD old;
            VirtualProtect(&thunk->u1.Function, sizeof(void*), PAGE_READWRITE, &old);
            auto prev = reinterpret_cast<void*>(thunk->u1.Function);
            thunk->u1.Function = reinterpret_cast<uintptr_t>(repl);
            VirtualProtect(&thunk->u1.Function, sizeof(void*), old, &old);
            return prev;
        }
    }
    return nullptr;
}

// patch across every loaded module — Hyperion is in the main exe but its send path may be in a satellite
inline void patch_all(const char* dll, const char* name, void* repl) {
    HMODULE mods[512]; DWORD cb;
    EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &cb);
    size_t n = cb / sizeof(HMODULE);
    for (size_t i = 0; i < n; ++i) patch(mods[i], dll, name, repl);
}

} // namespace iat

# hyperion-emu

User-mode Hyperion neutralizer for running a decrypted `RobloxPlayerBeta.exe`
alongside an executor module. Written for a vibe-coded exec that only needs to
survive on an emulator — **not** a real-client stealth bypass.

## What it does

- Spawns a decrypted `RobloxPlayerBeta.exe` as a suspended child.
- Neuters the child's PE TLS callbacks from outside before any thread starts —
  Hyperion's integrity-scan thread is spawned from a TLS callback, so it never
  runs.
- Injects `strip.dll` into the child before resume. `strip.dll` IAT-patches
  WinHTTP in the child to swallow integrity-report traffic (ecsv2, metrics,
  telemetry, session-ingest), and IAT-patches anti-debug probes.
- Signals a `Global\nc_strip_ready` semaphore so your executor loader can
  inject its own module on handoff.
- Optional `--inject <module.dll>` injects it automatically after strip is up.

## What it doesn't do

- Kernel-mode protections (Hyperion driver, PatchGuard contact). Doesn't try.
- Real-client online-safe operation. The strip breaks the integrity-report
  chain; running it against a real client that is reachable from Roblox will
  flag your account inside a few hours. Emulator or isolated/offline only.
- Fake-join server. Add your own loopback 443 if you need to drive the client
  past the join handshake; most workflows only need to open to the lobby.
- Universal Hyperion defeat across all builds. Per-build endpoint discovery
  is `tools/find_endpoints.dll`, see below.

## Build

Requires Visual Studio 2022 Build Tools with the C++ Desktop workload. No
third-party deps.

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

Artifacts land in `build/`:

```
build/
  emu.exe
  strip.dll
  find_endpoints.dll
```

## Preparing the decrypted client

Not shipped. Dump it from your own install:

1. Install the current Roblox client on a VM. Verify installer hash.
2. Launch `RobloxPlayerBeta.exe` once, let it idle at the join error.
3. Attach x64dbg. Break when `NtProtectVirtualMemory` flips a large region
   to RWX — this is the loader-pack unpack settling.
4. Use Scylla x64:
   - OEP: pick the resolved entry inside the decrypted region
   - IAT Autosearch → Get Imports (expect 300-600, all readable names)
   - Dump → Fix Dump
5. Verify in CFF Explorer: `.text` R+X, `.rdata` R, `.data` R+W, entry inside
   `.text`.
6. Test-launch. If it runs to the join-error screen, you have a clean dump.
   If it crashes in `LdrpInitializeProcess`, IAT is wrong — redump with
   Scylla "Rebuild Import" → "Create new IAT in section".

Alternative one-shot path:

```
pe-sieve.exe /pid <RobloxPlayerBeta_pid> /imp 3 /dmode 4 /shellc 0 /data 1
```

Rename the dumped `*.exe_` to `.exe`. About 60% of builds work with this
without touching Scylla.

## Discovering per-build integrity endpoints

Hyperion's hostname list drifts. To find the current set:

1. Install `find_endpoints.dll` into a running (Hyperion-active) Roblox:
   - Use any DLL injector (Xenos / Process Hacker's "Inject DLL").
   - Log lands at `C:\endpoints.log`.
2. Play a game for 2-3 minutes.
3. Diff the log against known legitimate Roblox hostnames (assetdelivery,
   gamejoin, chat, presence, etc). What's left is Hyperion.
4. Paste the integrity hosts into `src/strip.cpp` → `k_kill_hosts[]`.
5. Rebuild `strip.dll`.

The baseline list in `strip.cpp` covers the stable set observed across
late-2024 → 2025 Hyperion pushes; sanity-check against your actual client.

## Run

```powershell
.\emu.exe `
    --client "C:\path\to\RobloxPlayerBeta_decrypted.exe" `
    --strip  "C:\path\to\strip.dll" `
    --args   "--placeId 999999999" `
    --inject "C:\path\to\module.dll"
```

The emu writes a progress log to the console and `strip.dll` writes
`emu.exe.strip.log` beside itself with every swallowed endpoint.

## Interop with the executor

Your executor's loader waits on the handoff semaphore:

```cpp
HANDLE s = OpenSemaphoreA(SYNCHRONIZE, FALSE, "Global\\nc_strip_ready");
WaitForSingleObject(s, INFINITE);
CloseHandle(s);
// safe to inject module.dll here
```

Or skip that and use `emu.exe --inject <module.dll>` — the emu does the
LoadLibrary-remote-thread injection for you after the strip is up.

## Reef notes

- **Hyperion pushes break offsets**. The TLS-neuter path is signature-free
  so it survives minor pushes, but a major Hyperion rework can move the
  integrity thread off a TLS callback. If that happens, strip's late TLS
  nuker runs inside the child and logs "late TLS neuter fired" — if you see
  that in the log, the parent-side neuter missed; investigate why.
- **Running against the live client with a real account** will get the
  account flagged within hours — the integrity reports are *expected* and
  their absence is itself a signal. Use a throwaway or keep the client fully
  offline / loopback'd.
- **`find_endpoints.dll` runs with Hyperion live** so inject it into a
  normal Roblox, not into the emu. Hyperion will kill the module eventually;
  the log capture before that is enough.

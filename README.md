# MacaroniRocketsNextGenEDR

On a scale of one to America, this NextGen EDR just made enterprise-grade defense free. Built by a Norton, carrying forward a name rooted in cybersecurity history, reimagined for modern threats.

> **Naming.** The product is **Macaroni Rockets NextGen EDR**, from Macaroni Rockets LLC. The
> rename covers every identifier a deployment or a query can depend on **as of v1.4.0**: the
> services are `MrEdr` (agent), `MrEdrFlt` (minifilter) and `MrEdrElam` (ELAM), the binaries are
> `mredr.exe`, `mredr.sys`, `mredrelam.sys` and `mredrhv.sys`, the data root is
> `C:\ProgramData\MacaroniRocketsEDR\`, and the telemetry fields are `mredr.method` /
> `mredr.details` shipping to index `mrockets-edr`.
>
> It is **not** complete in one respect worth stating plainly, because it is what an analyst
> sees: 172 string literals inside the driver still read `NortonEDR`. Some are operator-visible,
> including the `procName` field of anti-tamper alert rows and messages of the form
> `ANTI-TAMPER: NortonEDR delisted from PsLoadedModuleList`. These are cosmetic in effect, they
> change no identifier anything can depend on, and they are not yet fixed.
>
> Two exceptions are deliberate, so that everything in this document stays greppable. **Source
> directories keep their original names** (`NortonEDR/`, `NortonEDRDriver/`, `NortonEDRElam/`,
> `NortonEDRHypervisor/`): they are internal and unshipped, and renaming them would cascade into
> every project file, include path and CI path for no user-visible gain. And the **minifilter's
> `.inf` keeps its filename** while the identifiers inside it are renamed. So a built driver
> package legitimately contains `NortonEDRDriver.inf` next to `mredr.sys` and `mredrflt.cat`.
>
> The rename was done as one coordinated change rather than a search and replace, because four
> registry paths are resolved from the service name at runtime and the anti-tamper gate protects
> all five services by a shared name prefix rather than by enumeration. A source-only rename
> causes silent capability loss, not a build error.

## Current release: v1.4.0

**What ships, and is signed:**

| component | file | signature |
|---|---|---|
| filesystem minifilter | `mredr.sys` + `mredrflt.cat` | **Microsoft attestation** (`Third Party Component CA 2014`), verified with `signtool verify /kp` |
| user-mode agent | `mredr.exe` | EV code-signing, Macaroni Rockets LLC, SHA-384, timestamped |

The driver loads on retail Windows with no test signing and no policy changes. Validated before
release at **33 PASS / 0 MISS / 0 false positives** on the positive detection suite, with every
capability lane reporting ARMED on a clean boot.

**What does NOT ship, and why.** Read this before taking the capability list below at face value:

* **The ELAM boot driver is not shipped.** A production Early Launch Anti-Malware certificate
  requires Microsoft Virus Initiative membership, which this project does not have, and no
  certificate authority sells one. Boot-driver verdicts are therefore **unmeasured, which is not
  the same as clean**. The ELAM builds and works test-signed for lab use, and the product reports
  the missing boot trust anchor at startup instead of staying quiet about it.
* **The agent does not run as AM-PPL.** Same entitlement, same reason. An administrator can stop
  the agent, and `Microsoft-Windows-Threat-Intelligence` ETW is unavailable. See the ETW-TI section.
* **The hypervisor is not shipped.** Demand-start, lab and research use only.
* **The user-mode hook DLL is not shipped.** `HookDll.dll` provides the user-mode half of API
  interception: **83 distinct detection types across 101 hook call sites**, plus two more whose
  type is resolved at runtime. No release up to and including v1.4.0 carried it. CI did build it,
  as part of the solution, and then staged only `mredr.exe`; the canonical build script did not
  build it at all until 2026-11-22. On a host installed from such a release those call-site
  detections are **unmeasured, which is not the same as clean**. Several categories it covers also
  have independent kernel lanes that DO ship, so read its absence as losing the user-mode view
  rather than a whole capability; detections it carries include the TLS-callback tamper guard, VEH
  and hardware-breakpoint hook detection, and the `NtQuerySystemInformation` process-list
  deception. It is unsigned: for a process created with `BLOCK_NON_MICROSOFT_BINARIES` the driver
  clears `MITIGATION_SIGNATURE_OPT_IN` so it can map, and elsewhere it maps normally. That
  mitigation demands a *Microsoft* signature, so code-signing this DLL would not remove that step.
  The v1.4.0 agent configures kernel APC injection whether or not the DLL is present, and the
  driver then reports a per-process row reading `HookDll coverage gap: pid=<n> (<name>) is RUNNING
  and unprotected, and HookDll never mapped into it within 5s`.
* **The product does not register with Windows Security Center**, which also requires MVI. It
  coexists with Microsoft Defender rather than replacing it; expect both to be active.
* **The BYOVD runtime blocklist is inert.** It reads a value written by out-of-band update tooling
  that is not part of this release.

Everything else in this document describes shipped, loaded code, except the components named
above and the `AmsiProvider.dll` section, which is also not shipped.

---

A Windows kernel-mode EDR featuring an Intel VT-x hypervisor with EPT-based memory monitoring, Early Launch Anti-Malware (ELAM) boot driver classification, adversary deception via EPT shadow-page credential poisoning, kernel-level telemetry, hook detection, process & PE scanning, filesystem minifilter with ransomware detection, WFP network callout with port blocking, AMSI bypass detection, user-mode API interception, ETW integration, YARA/Sigma/Capa detection engines, and Sysmon/SACL enrichment.

---

## Defensive Capabilities

### Hypervisor (Intel VT-x)
- Standalone pure-WDM kernel driver (`mredrhv.sys`) implementing a thin Type-1 style VMM using Intel VT-x; the existing Windows kernel becomes the guest and runs unmodified in VMX non-root operation. **Not shipped in releases**: demand-start, lab and research use only
- **Initialization** — `KeIpiGenericCall` broadcasts per-CPU VMX setup atomically: CPUID vendor check → `IA32_FEATURE_CONTROL` lock verification → CR0/CR4 fixed-bit adjustment → VMXON region + VMCS + MSR bitmap + EPT allocation → `VMXON` → VMCS configuration → `VMLAUNCH`; guest resumes at the captured `GUEST_RIP` continuation label in the MASM stub
- **VM exit handler** — `HvVmExitStub` (MASM) captures all 15 GPRs on the per-CPU host stack and calls `HvHandleVmExit` (C++) which dispatches on `VM_EXIT_REASON`:
  - **CPUID** — hides the hypervisor rather than advertising it: clears VMX capability (CPUID.1:ECX bit 5), **clears** the hypervisor-present bit (CPUID.1:ECX bit 31, the most common VM-detection check), returns zeros across the whole vendor-leaf range `0x40000000`–`0x4FFFFFFF` so no hypervisor appears present, clears the AMD SVM and present-bit mirrors at `0x80000001`, and zeros the TSC/crystal frequency leaves `0x15`/`0x16` so a guest cannot catch a TSC discrepancy. The VMM's own identity is reachable **only via `VMCALL`**, never via CPUID
  - **CR3 access** — every CR3 write (process switch) is intercepted and logged: `(old CR3 → new CR3, CPU, RIP)` — foundation for per-process policy enforcement
  - **CR0 write** — alerts if `CR0.WP` (Write Protect) is being cleared by the guest (kernel DKOM defense)
  - **MSR write (IA32_LSTAR)** — detects writes to the SYSCALL target MSR at the hardware level, below all kernel hooks; emits a Critical alert with old/new values and RIP
  - **MSR write (IA32_EFER)** — alerts if `NXE` (No-Execute Enable) bit is being cleared
  - **MSR write (IA32_DEBUGCTL)** — logs branch-tracing enable/disable
  - **VMCALL** — hypercall interface: `PING (0)`, `GET_STATS (1)` (returns per-CPU exit/EPT/MSR counts), `PROTECT_PAGE (2)` (restrict a GPA to EPT read+execute — anti-tamper), `UNPROTECT_PAGE (3)`
  - **EPT violation** — delegates to `HvEptHandleViolation`: logs read/write/execute fault with GPA, GVA, and RIP; detects **write-then-execute** pattern (page was writable but not executable → execute attempt fires → shellcode staging alert)
  - **INVD** — emulated as `WBINVD` to prevent cache corruption
  - **XSETBV** — forwarded to hardware after logging
  - **#GP exception** — re-injected into guest (guest VMX instructions cause #GP)
- **Extended Page Tables (EPT)** — 4-level identity map over all physical memory ranges (`MmGetPhysicalMemoryRanges`); initially uses 2 MB large pages for low overhead; `HvEptSplitPage` promotes a 2 MB PDE to a 512-entry 4 KB PT for page-granular monitoring; `HvEptSetPagePermissions` adjusts R/W/X bits and issues `INVEPT` (single-context); write-then-execute detection wired into the violation handler
- **MSR bitmap** — 4 KB intercept table; selected MSRs cause VM exits without touching all MSR accesses: `IA32_LSTAR` (read+write), `IA32_SYSENTER_EIP` (write), `IA32_DEBUGCTL` (write), `IA32_EFER` (write)
- **MASM stubs** (`HvAsm.asm`) — `VMXON/VMXOFF/VMCLEAR/VMPTRLD/VMREAD/VMWRITE/VMLAUNCH/VMRESUME/INVEPT/VMCALL` wrappers; `HvLaunchVm` captures live RSP/RIP into VMCS then executes `VMLAUNCH`; `HvVmExitStub` is HOST_RIP — saves 15 GPRs, calls C handler, restores registers, `VMRESUME`
- **Unload** — IPI broadcast sets `g_HvShutdown`, triggers VMCALL exit in which the handler issues `VMXOFF` before returning, restoring VMX root operation; all VMX regions and EPT tables freed per-CPU

### Early Launch Anti-Malware (ELAM)
- Standalone pure-WDM kernel driver (`mredrelam.sys`) registered with `StartType=0` and `LoadOrderGroup=Early-Launch` — loaded by the Windows boot loader before every other boot-start driver
- **Boot driver callback** — `IoRegisterBootDriverCallback` registers `NortonElamBootDriverCallback`; called once per boot-start driver before the loader initialises it
- **Classification logic** (evaluated in priority order):
  1. **Signature/integrity failure** — `BDCB_IMAGE_FLAG_FAILED_CODE_INTEGRITY` / `BDCB_IMAGE_FLAG_FAILED_IMAGE_HASH` → `KnownBadImage`; if `BDCB_IMAGE_FLAG_SYSTEM_CRITICAL` is also set → `KnownBadImageBootCritical` (triggers BSOD rather than silently skipping the driver)
  2. **SHA-256 hash blocklist** — 32-byte hashes of known LOLDrivers (WinRing0x64, RTCore64, dbutil_2_3, AsrDrv103, gdrv) matched against `ImageHash`; match → `KnownBadImage`
  3. **Known-good name prefix** — Microsoft boot-critical components (`ntoskrnl`, `hal`, `classpnp`, `disk`, `volmgr`, `fvevol`, `ndis`, `storport`, etc.) → `KnownGoodImage`
  4. **Default** → `UnknownImage` (loader decides)
- **Boot-phase statistics** — total/good/bad/unknown/verify-failed counters emitted to `DbgPrint` at `BdCbStatusOptionalDriversComplete`
- **ETW provider** (`A1B2C3D4-E5F6-7890-ABCD-EF1234567890`) — `EtwRegister` at driver load; three event IDs: `BootDriverClassified(1)`, `KnownBadBlocked(2)`, `VerifyFailed(3)`; each carries the image name (UTF-16) and classification code — accessible to xperf, WPA, and SIEM collectors without the TUI running
- **Secure ETW events (reception)** — ⚠ **NOT IMPLEMENTED, and not available in the current signing posture.** This previously claimed the driver activated ETW-TI reception via `EtwRegisterSecurityProvider`. It does not: that API appears nowhere in the driver. The only ELAM mechanism is the `NORTONAV_GET_ELAM_HANDOFF` IOCTL, which hands a cookie **to the user-mode agent** so the agent can configure itself as AntiMalware-Light PPL. ETW-TI is then consumed in user mode (see the ETW-TI Consumer section), and that consumption requires AM-PPL, which requires an antimalware EKU issued only through Microsoft Virus Initiative membership. An EV code-signing certificate cannot carry it. **Measured on a test-signed build: the lane never establishes and the product reports its own `CAPABILITY LOST: ETW lane ETW-TI ... Threat-Intelligence telemetry is BLIND`.**
- ELAM unload writes final boot-phase statistics to `DbgPrint` and calls `IoUnregisterBootDriverCallback` + `EtwUnregister`

### Filesystem Minifilter (FsFilter)
- Kernel minifilter registered with the Windows Filter Manager at altitude **265000** (FSFilter Activity Monitor range) via `FltRegisterFilter` / `FltStartFiltering`
- **`IRP_MJ_CREATE`** — credential file access detection: flags opens of `SAM`, `SYSTEM`, `SECURITY` hives, `NTDS.dit`, and LSASS dump files; executable drop detection: flags `.exe`/`.dll`/`.ps1`/`.vbs`/`.bat`/`.js`/`.hta` creation in `%Temp%`, `%AppData%`, `%ProgramData%`, `Public`
- **`IRP_MJ_WRITE`** — per-PID sliding-window write burst tracker (64-slot array, 5 s window, 200-write threshold); crossing the threshold emits a Critical alert — high-confidence ransomware signal
- **`IRP_MJ_SET_INFORMATION`** — rename-to-ransomware-extension detection: matches target extension against 15+ known ransomware extensions (`.locky`, `.wncry`, `.petya`, `.cerber`, `.ryuk`, `.conti`, etc.); emits Critical alert
- Altitude registry keys (`DefaultInstance`, `Altitude`, `Flags`) written by the user-mode installer before `StartService`; non-fatal if Filter Manager is absent (telemetry note printed, driver continues)
- All detections surface as `KERNEL_STRUCTURED_NOTIFICATION` with `FsFilterCheck` bit, flowing into the TUI, JSONL log, and Elasticsearch

### Kernel-Level Telemetry
- Kernel callbacks for process/thread creation, image loading, registry operations, and object access
- System call interception via alternative system call handlers — active handlers: `NtAllocateVirtualMemory` (RWX), `NtWriteVirtualMemory`, `NtProtectVirtualMemory`, `NtReadVirtualMemory` (cross-process/lsass), `NtWriteFile`, `NtQueueApcThread`, `NtQueueApcThreadEx`, `NtSetContextThread`, `NtResumeThread`, `NtContinue` (private exec region)
- VAD tree exploitation for image integrity verification
- Shadow Stack (CET) verification for thread call stack integrity
- Code injection detection via thread call stack inspection
- **WFP network callout** — `FwpsCalloutRegister` + `FwpmFilterAdd` on `FWPM_LAYER_OUTBOUND_TRANSPORT_V4`; PID-attributed connection tuples; configurable block list via `--block-ports <port,port,...>`; built-in suspicious-port heuristics (Metasploit 4444, Tor 9001/9002, IRC 6667, Back Orifice 31337, etc.) surface as Warning events in the detection queue, TUI, JSONL, and Elasticsearch

### Hook Detection
- **SSDT integrity** — baseline snapshot of `nt!KiServiceTable` taken at driver load; subsequent scans compare live entries against the snapshot and alert on any modified syscall dispatch pointer
- **Inline hooks** — prologue scan across all ntoskrnl exports detecting `JMP near` (E9), `JMP far` (FF 25), `MOV RAX + JMP RAX` (48 B8 … FF E0), and `PUSH + RET` (68 … C3) trampoline patterns
- **EAT hooks** — export address table walk of the kernel module; flags any EAT entry whose resolved address falls outside the module's image bounds
- **ETW hooks** — prologue scan of `EtwWrite`, `EtwWriteEx`, `EtwWriteTransfer`, and `EtwRegister`; detects inline patches used to silence kernel telemetry
- **Alt syscall handler integrity** — resolves `PspAltSystemCallHandlers` via the same `LEA R14,[RIP+]` scan used at registration; verifies slot 1 still points to the driver's `SyscallHandler` and alerts if it has been nulled out or replaced

All hook detections emit a `KERNEL_STRUCTURED_NOTIFICATION` with severity Critical, the hooked address, hook type, and resolved trampoline target into the driver's notification queue.

### Process & PE Scanning
- **Reflective DLL injection** — VAD tree walk on every new process; flags private executable regions containing an MZ/PE header that have no file backing
- **Anonymous RWX regions** — same VAD walk flags private `EXECUTE_READWRITE` regions with no PE header as shellcode staging areas
- **PE header in protect buffer** — `NtProtectVirtualMemory` hook checks the region content when memory is made executable; alerts if an MZ/PE header is present
- **Cross-process PE write** — `NtWriteVirtualMemory` hook checks written data for an MZ/PE signature on remote writes (process injection in progress)
- **Process ghosting** — `SeAuditProcessCreationInfo` null-check detects processes launched from deleted files
- **PPID spoofing** — parent PID vs. creating thread process mismatch detected at process creation
- **Process hollowing** — VAD/LDR cross-check verifies the main image VAD start address matches the PEB loader entry
- **Section entropy analysis** — Shannon entropy computed per section; alerts at ≥ 7.2 bits/byte (packed/encrypted code)
- **Section anomaly checks** — writable+executable sections (W+X), raw size < virtual size/2 flagged per section
- **TLS callback detection** — `IMAGE_DIRECTORY_ENTRY_TLS` parsed; alerts if `AddressOfCallBacks` is non-zero (TLS injection vector)
- **Import hash (imphash)** — MD5 of sorted `module.funcname` pairs computed for every flagged PE; surfaced as Info event for threat-intel correlation alongside SHA256
- **LOLDrivers hash matching** — SHA256 of loaded `.sys` files checked against hash database in addition to filename lookup; catches renamed known-bad drivers

### AMSI Integration

#### Kernel — Bypass Detection
- **AMSI export scan** — `ImageLoadNotifyRoutine` intercepts `amsi.dll` load events; immediately scans `AmsiScanBuffer`, `AmsiOpenSession`, `AmsiInitialize`, and `AmsiScanString` prologues for known bypass patches
- Detected patch patterns: `XOR EAX,EAX; RET` (33 C0 C3 / 31 C0 C3), `XOR RAX,RAX; RET` (48 31 C0 C3), `MOV EAX,0x80070057; RET` (E_INVALIDARG patch), `JMP near` trampoline, `JMP far` indirect redirect
- Detections emitted as `KERNEL_STRUCTURED_NOTIFICATION` with severity Critical and `AmsiBypassCheck` method flag

#### User-Mode — AMSI Provider (`AmsiProvider.dll`)
- COM in-process server implementing `IAntimalwareProvider` (CLSID `{C18BED31-4E42-4E0F-B00D-A7E3FE09E18D}`)
- Registered under `HKLM\SOFTWARE\Microsoft\AMSI\Providers\` — receives every `AmsiScanBuffer` call from PowerShell, VBScript, .NET, and other AMSI-aware hosts
- Keyword detection engine covers: Mimikatz invocations, credential-theft commands, PowerSploit/PowerView/BloodHound, AMSI bypass reflection patterns, shellcode stager strings, Meterpreter/Cobalt Strike indicators
- Self-registers via `regsvr32 AmsiProvider.dll`; self-unregisters via `regsvr32 /u AmsiProvider.dll`
- Logs detections to `norton_amsi_detections.log` alongside the binary

### Detection Engine
- YARA rule engine with recursive auto-loading from configurable paths
- Sigma-Lite rule support with full boolean logic (`selection`, `filter`, `1 of`, `all of`, `and`, `or`, `not`) and string operators (`contains`, `contains|all`, `startswith`, `endswith`)
- LOLDrivers detection via cached JSON database
- **Capa capabilities scanning** — on every kernel detection event, the flagged PE is submitted to a `capa.exe` worker (deduped by path); matched capabilities surface as High-severity events in the TUI and JSONL telemetry
- Deterministic severity scoring with live UI security score
- PID-level short-window correlation alerts across detection methods

### ETW Integration

#### Kernel as ETW Provider
- Driver registers as an ETW provider (GUID `D6E3E932-B0B9-4E8C-A2C3-F7A9B8C5D4E1`) via `EtwRegister` at load time
- Every detection notification dequeued from the kernel ring is simultaneously written to ETW via `EtwWrite` — enables external consumers (xperf, WPA, SIEMs) without the TUI running
- Six event IDs map to detection families: Hook(1), PE/VAD(2), Process(3), AMSI(4), Syscall(5), Generic(6)
- Fields per event: process name, message, PID, scooped address

#### ETW-TI Consumer (Microsoft-Windows-Threat-Intelligence)

> ⚠ **GATED CAPABILITY — NOT AVAILABLE IN THE CURRENT SIGNING POSTURE. Do not count the
> detections below as coverage.**
>
> `Microsoft-Windows-Threat-Intelligence` can only be consumed by an **AntiMalware-Light PPL**
> process. Becoming one requires an image signed with the **antimalware EKU**, which is issued
> only through **Microsoft Virus Initiative** membership; an EV code-signing certificate cannot
> carry it. The agent's own gate (`NavImageHasAntimalwareEku`) therefore refuses to apply
> `SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT`, and the ETW-TI session never establishes.
>
> Measured on the test-signed build, twice: `sc qprotection MrEdr` = `NONE`, and the product
> reports `CAPABILITY LOST (FINAL): ETW lane ETW-TI will not be retried again —
> Threat-Intelligence telemetry is BLIND`. That row is emitted at Info and tagged
> `(EXPECTED: needs AM-PPL, this build cannot be)` precisely because it is a permanent property
> of the build rather than a fault — but **Info does not mean harmless, it means expected**. The
> lane is off.
>
> The code below is implemented and correct; it is the *entitlement* that is missing. Treat
> everything in this section as available only on an MVI-signed build, and attribute none of it
> to the shipping product until that exists.

- Starts a real-time ETW session for `{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}` via `StartTrace` + `EnableTraceEx2`
- *Would surface* remote injection operations: `AllocVM-Remote`, `ProtectVM-Remote`, `MapView-Remote`, `QueueUserAPC-Remote`, `SetThreadContext-Remote`, `WriteVM-Remote`, `ReadVM-Remote`
- Falls back with an Info-severity capability-loss row if the process is not PPL-AM. ⚠ The older
  note that `SeSystemEnvironmentPrivilege` is a sufficient alternative is **stale**: on current
  Windows the Threat-Intelligence provider is PPL-anti-malware only, so the privilege route does
  not open the lane.
- 🔑 **What still covers this ground without ETW-TI:** cross-process injection is observed by
  other, ungated lanes — the kernel `NtWriteVirtualMemory` hook's MZ/PE check on remote writes,
  the VAD walk for unbacked executable regions, thread-call-stack inspection, and the
  user-mode API hooks on `VirtualAllocEx` / `WriteProcessMemory` / `CreateRemoteThread` /
  `SetThreadContext`. ETW-TI would add kernel-sourced, hook-independent confirmation of the same
  operations; its absence is a loss of corroboration and of resistance to hook removal, not a
  total blind spot for injection.

#### Additional ETW Consumers
- **PowerShell script-block logging** — `Microsoft-Windows-PowerShell/Operational` EID 4104; script content routed through Sigma-Lite rule engine
- **DNS-Client queries** — `Microsoft-Windows-DNS-Client/Operational` EID 3006; query names routed through Sigma for DGA/C2 detection; enables the channel automatically if disabled
- **WinRM lateral movement** — `Microsoft-Windows-WinRM/Operational` EIDs 6, 8, 91, 132; flags WSMan session creation and HTTP requests as Medium/Low severity
- **Security log (extended)** — EIDs 4624/4625 (logon/failure with type filter), 4648 (explicit credential logon / pass-the-hash), 4672 (SeDebug/SeTcb privilege assignment), 4688 (process creation with suspicious command-line heuristics), 4697 (service install), 4698/4702 (scheduled task create/update), 4720/4726 (account create/delete), 4732/4733 (admin group membership changes)
- **Task Scheduler** — `Microsoft-Windows-TaskScheduler/Operational` EIDs 106/129/140/141; surfaces scheduled task registration and execution as persistence indicators
- **Windows Defender** — `Microsoft-Windows-Windows Defender/Operational` EIDs 1116/1117 (threat detection and action), 5001 (real-time protection disabled — tamper detection, Critical severity)
- **Print Spooler** — `Microsoft-Windows-PrintSpooler/Operational` EID 316; printer driver installation flagged as High severity (PrintNightmare vector)
- **RDP logon** — `Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational` EID 1149; successful RDP authentication with source IP surfaced as Medium severity lateral movement indicator
- **BITS Client** — `Microsoft-Windows-Bits-Client/Operational` EIDs 3/59/60; background transfer job creation and completion flagged for T1197 persistence and exfiltration detection

### User-Mode API Hook DLL (`HookDll.dll`)

- Standalone injectable DLL with dual-layer hook engine (IAT patching + inline prologue hooks) targeting 13 Win32/Native APIs
- **Monitored APIs**: `VirtualAlloc` (RWX), `VirtualAllocEx` (remote), `WriteProcessMemory`, `CreateRemoteThread`, `CreateRemoteThreadEx`, `LoadLibraryA/W/ExA/ExW`, `ResumeThread` (cross-process), `SetThreadContext` (cross-process), `RegSetValueExA/W`
- `WriteProcessMemory` hook checks written data for an MZ/PE signature and tags the event
- `SetThreadContext` hook extracts the new RIP from the `CONTEXT` struct and surfaces it
- `RegSetValueExA/W` hook flags known persistence value names (`Run`, `AppInit_DLLs`, etc.) at High severity; all other writes at Info
- **Inline hooks** patch each function's prologue with a 14-byte absolute `JMP [RIP+0]` + 8-byte address, catching callers who resolve APIs via `GetProcAddress` at runtime (IAT patching alone misses these); `IsSafeToCopy` rejects prologues containing relative branches or RIP-relative memory operands before patching
- **Trampolines** per hook: displaced prologue bytes (14) + `JMP` back to `target+14`; allocated in a single `PAGE_EXECUTE_READWRITE` pool; `GetCallThrough()` returns the trampoline when inline hooks are active so IAT stubs don't re-enter the patched prologue
- **SetWindowsHookEx** intentionally excluded — it reaches only GUI message-loop threads and is irrelevant for the targeted injection/persistence APIs
- Telemetry reported via named pipe `\\.\pipe\NortonEDR_HookDll` using a tab-delimited line protocol (`SEVERITY\tCALLER_PID\tAPI_NAME\tTARGET_PID\tDETAIL\n`)
- The agent hosts a multi-client pipe server thread; each client connection is dispatched to a detached thread for concurrent handling
- `DllMain` calls `InstallHooks`/`RemoveHooks` automatically; exports allow explicit control
- **Kernel APC injection** — `DllInjector.cpp` hooks `ImageLoadNotifyRoutine`; on every `ntdll.dll` map the loading thread is used as the APC target (`PsGetCurrentThread()`); path buffer allocated in the target process via `ZwAllocateVirtualMemory(NtCurrentProcess())` while attached; `KeInitializeApc`/`KeInsertQueueApc` queues `LoadLibraryW(hookDllPath)` for user-mode delivery; system processes (`smss`, `csrss`, `wininit`, `lsass`) and the agent itself are excluded
- **IOCTL `NORTONAV_SET_INJECT_CONFIG`** — at startup the agent sends `LoadLibraryW` VA (valid in all processes — shared DLL section, boot-time ASLR only), HookDll full path, and own PID to the driver; injection then applies to all subsequent process creations. Since 2026-11-22 the agent checks the DLL is actually present first and skips this IOCTL when it is not, which leaves the driver unconfigured (`TryInject` returns on its first line) rather than queueing injections of a path that is not there

### Adversary Deception

A four-layer deception stack that serves false data to attackers instead of blocking them — causing credential theft tools to ingest canary credentials, fail authentication, and trigger SIEM alerts, while the adversary believes their tooling is broken rather than detected.

**Canary credential design** — all injected credentials use the MD4(empty string) NTLM hash (`31d6cfe0d16ae931b73c59d7e0c089c0`) and the empty-string LM hash (`aad3b435b51404ee`). These are universally blocked by domain controllers (authentication fails) and flagged by SIEMs (pass-the-hash attempt with a known-bad hash), so any use of captured credentials produces an auditable failure event without the attacker receiving an error.

**Layer 1 — Honeypot registry keys** (`NortonEDRDriver/src/Deception.cpp`)
- Three volatile registry keys created at driver load under `HKLM\SECURITY\Policy\Secrets`, `HKLM\SYSTEM\...\Services\FakeSvcPassword\Parameters`, and `HKLM\SAM\...\Users\HoneypotUser`
- Keys contain: an LSA secret blob with canary NTLM hash at offset 8; a fake service account password (`BackupAdmin2024!`) as `REG_SZ`; a synthetic SAM F-value with canary hash at offset `0x18` (where `samparse` / `impacket` expect the NT hash)
- The `RegOpNotifyCallback` in `Registry.cpp` calls `DeceptionEngine::IsHoneypotRegistryAccess()` on every `RegNtPreCreateKeyEx` event; matches emit a Critical `DeceptionCheck` alert and **allow the open to proceed** so the attacker receives the fake data
- Account name: `svc_backup_admin`, domain: `CORP` — plausible service account names that pass basic sanity checks in credential-theft tools

**Layer 2 — Honeypot file traps** (`NortonEDRDriver/src/Deception.cpp`)
- Five file name patterns monitored: `sam_backup.bak`, `.env.credentials`, `credentials.xml`, `ntds_backup.dit`, `lsass_dump.dmp`
- `FsFilter` pre-create callback checks the file name via `DeceptionEngine::IsHoneypotFilePath()`; match → Critical alert; file open **allowed** so the attacker can read the decoy content
- Alert includes the accessing process name and PID for immediate attribution

**Layer 3 — Kernel LSASS read buffer patching** (`NortonEDRDriver/src/SyscallsTracing.cpp`, `HookDll/HookDll.cpp`)
- *Kernel path*: **🚨 NOT ACTIVE in shipped builds.** `NtReadVmHandler` is reached only from `SyscallsUtils::SyscallHandler` (`SyscallsTracing.cpp:622`), the alt-syscall dispatch, and the `InitAltSyscallHandler` call is commented out at `DriverEntry.cpp:1539` because registering an alt-syscall handler bugchecks PatchGuard 0x109. `DeceptionEngine::PatchLsassReadBuffer()` therefore never runs. This is a consequence of a deliberate stability choice, not a latent bug, and the code is retained intact: it detects cross-process reads targeting LSASS and, when the output buffer is already kernel-mapped, walks it in 8-byte aligned 16-byte windows replacing values that match the NTLM-hash heuristic (≥8 non-zero bytes, high-byte ≥5, max run ≤4) with the canary hash in place. **The LSASS deception that actually runs today is the user-mode path below.**
- *User-mode path*: `HookDll`'s `Hook_ReadProcessMemory` fires post-read (after the real syscall completes); `IsLsassHandle()` confirms the target is lsass.exe; `PatchNtlmHashesInBuffer()` applies the same heuristic walk on the user-mode output buffer; patch count is reported via the named pipe
- Via the user-mode path, the attacker's process receives a buffer with canary hashes in place of real credentials; Mimikatz and similar tools parse and display the fake data without error. Note the scope that follows from the kernel path being inactive: this covers readers that go through the hooked `ReadProcessMemory`, not one issuing a direct syscall

**Layer 4 — Hypervisor EPT shadow-page deception** (`NortonEDRHypervisor/src/HvDeception.cpp`)
- Uses EPT Monitor Trap Flag (MTF) split-page hooking to serve a decoy 4 KB page to any reader of LSASS credential cache pages, while LSASS itself continues to use the real data
- **Decoy page content**: fake `MSV1_0_PRIMARY_CREDENTIAL` header at offset 0 (fake UNICODE_STRING fields for `svc_backup_admin`/`CORP`); canary NTLM hash at `+0x40`; canary LM hash at `+0x50`; repeated at every `0x230`-byte boundary (size of the struct in Windows 10 22H2); WDigest fake plaintext `BackupAdmin2024!` at `+0x800`
- **Mechanism** (per read from a non-LSASS process): EPT marks the protected page execute-only → EPT read violation fires → handler maps the decoy page and enables MTF (bit 27 of Primary Proc Controls) → guest executes one instruction reading the decoy → MTF VM exit (reason 37) → real mapping restored, MTF cleared → guest continues normally with real data
- `HvDeceptionProtectPage()` registers GPAs; `g_MtfRestoreGpa[64]` tracks per-CPU pending restores (nesting is impossible since MTF fires after exactly one instruction)
- `HvDeceptionInit()` / `HvDeceptionCleanup()` called from `HvEntry.cpp` `DriverEntry` / `HvUnload`; EPT read violation dispatch wired into `HvHandleVmExit` before the general `HvEptHandleViolation` path

**NtQuerySystemInformation process list falsification** (`HookDll/HookDll.cpp`)
- `Hook_NtQuerySystemInformation` intercepts class 5 (`SystemProcessInformation`) calls; walks the `SYSTEM_PROCESS_INFORMATION` linked list and unlinks entries whose image names match known EDR process names (`NortonEDR.exe`, `mredr.exe`, `MsMpEng.exe`, `SentinelAgent.exe`, `CSFalconService.exe`) by patching `NextEntryOffset`; first-entry removal uses `MoveMemory` to slide the buffer
- A decoy `svchost_config.exe` entry is injected as a honeypot — any tool that specifically enumerates for and interacts with this process is immediately flagged

### Weaver Ant / China Chopper APT Coverage

Targeted detections for Sygnia-documented Weaver Ant (Chinese-nexus APT) techniques:

- **COM object monitoring** — `CoCreateInstance`, `CoCreateInstanceEx`, and `CLSIDFromProgID` hooks monitor 9 CLSIDs across three categories: script engines (JScript, VBScript, ScriptControl, scrobj Scriptlet), shell execution (WScript.Shell, Shell.Application), and DCOM lateral movement (MMC20.Application, ShellWindows, ShellBrowserWindow); `CLSIDFromProgID` monitors 16 ProgIDs including XMLHTTP downloaders; web server hosts and DCOM remote context flagged Critical
- **Web shell child process detection** — kernel process creation callback flags `cmd.exe`, `powershell.exe`, `certutil.exe`, `csc.exe` (runtime .NET compilation), `vbc.exe`, and 34 other LOLBins spawned from `w3wp.exe`, `httpd.exe`, `nginx.exe`, `tomcat9.exe`, `php-cgi.exe`, or `iisexpress.exe`
- **Web shell file drop detection** — FsFilter monitors creation/write of server-side script files (`.aspx`, `.asp`, `.ashx`, `.asmx`, `.jsp`, `.jspx`, `.php`, `.cfm`, `.cshtml`) in web-accessible directories (`inetpub`, `wwwroot`, `htdocs`, `webapps`); web server processes writing web shell files flagged Critical (web shell uploading web shell)
- **Web server outbound connection detection** — WFP classify callback flags outbound connections from web server processes (`w3wp.exe`, `httpd`, `nginx`, `tomcat`, `php-cgi`) to non-database/non-DNS ports; indicates reverse shell callback, C2 beacon, or data exfiltration
- **Web shell AMSI signatures** — AMSI provider includes 35+ content signatures for China Chopper (`eval(request`), Godzilla (AES cipher patterns), Behinder/Bingxie (`e45e329feb5d925b` key, `Assembly.Load(Convert.FromBase64String`), AntSword (`@eval(base64_decode`), and generic patterns (`Runtime.getRuntime().exec`, `ProcessBuilder`, `proc_open`)
- **IIS AppPool persistence** — FsFilter monitors write operations to `ApplicationHost.config`, `administration.config`, `web.config`, and `machine.config`; non-IIS-admin writers flagged Critical
- **SMB tunnel pivot chain** — npfs PreCreate callback tracks per-PID random-name pipe open rate; >=8 high-entropy pipe names within 10 seconds triggers Critical alert (Cobalt Strike SMB beacon, Weaver Ant relay)
- **NTFS ADS payload hiding** — enhanced ADS detection distinguishes write operations (payload staging) from reads; write-mode ADS access elevated to Critical with Weaver Ant attribution
- **WMI event subscription persistence** — ETW subscriber on `Microsoft-Windows-WMI-Activity/Operational` monitors `__EventFilter` (EID 5859), `__EventConsumer` (EID 5860), and `FilterToConsumerBinding` (EID 5861) creation; fileless persistence via WMI flagged Critical
- **DNS tunnel entropy analysis** — DNS client callback computes Shannon entropy and subdomain depth on query names; high-entropy labels (>3.5 bits/char) with >=5 labels or >=40-char labels flagged Critical (iodine, dnscat2, Cobalt Strike DNS)
- **SOCKS/ORB relay detection** — WFP classify callback flags connections to SOCKS proxy ports (1080, 9050, 9150, 3128) with injection-taint cross-reference; tainted processes elevated to Critical
- **ETW/AMSI prologue integrity** — `EtwEventWrite`, `EtwEventWriteFull`, `NtTraceEvent`, `advapi32!EventWrite`, `advapi32!EventWriteTransfer`, `advapi32!EventRegister`, `advapi32!ReportEventW`, `advapi32!ReportEventA` prologues baselined and periodically verified; tampered prologues auto-restored

### Sysmon & SACL Integration
- Sysmon event ingestion for host-based telemetry enrichment
- SACL (System Access Control List) auditing for object-level access visibility
- Process context cache enrichment: parent PID and image path appended to detection details

### Logging & API
- Persistent JSONL telemetry logging to `events.jsonl`
- Trace targeting (`--trace`) with optional child-process inheritance (`--trace-children`)
- Local REST API on `127.0.0.1` — endpoints: `/api/stats`, `/api/events`, `/api/processes`, `/api/reset`

### Elasticsearch Forwarding
- Background shipper thread batches detection events and POSTs to an Elasticsearch `/_bulk` endpoint via WinHTTP
- Events emitted as **ECS (Elastic Common Schema)** documents — `@timestamp`, `agent.name`, `host.name`, `event.kind/category/severity/action`, `process.pid`, `rule.name`, `message`, `mredr.method`, `mredr.details`
- Severity mapped to ECS numeric scale: Critical=100, High=75, Medium=50, Low=25, Info=10
- Configurable batch size (50 events) and flush interval (5 s); queue capped at 1 000 events
- Supports **API key** auth (`--elastic-api-key`) or **HTTP Basic** auth (`--elastic-user` / `--elastic-pass`); optional TLS verification skip (`--elastic-no-verify`) for self-signed certs
- Default index: `mrockets-edr`; enabled via `--elastic-host https://host:9200`

---

## Requirements

### Running pre-built binaries (GitHub Releases)

Pre-compiled binaries are available on the [Releases](../../releases) page. Because the drivers are test-signed (not production-signed), the target machine must have test signing enabled before loading them:

```
bcdedit /set testsigning on
```

Reboot after running this command. To disable test signing after use:

```
bcdedit /set testsigning off
```

**Additional runtime requirements:**
- Windows 10 20H1 or later (x64)
- Intel CPU with VT-x and EPT support (for `mredrhv.sys`)
- `capa.exe` (FLARE) on `PATH` or alongside `mredr.exe` for capabilities scanning

### Building from source

- Windows 10 20H1–22H2 test VM in `TESTSIGNING` mode
- Visual Studio 2022, C++20, WDK (or EWDK)
- vcpkg with `yara` package installed
- `capa.exe` (FLARE) on `PATH` or alongside the agent binary for capabilities scanning

---

## Disclaimer

For educational and controlled lab use only.

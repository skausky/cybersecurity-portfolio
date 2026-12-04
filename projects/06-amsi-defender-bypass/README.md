# AMSI & Windows Defender Bypass Research

> C# tooling demonstrating how Antimalware Scan Interface (AMSI) and Windows Defender signature detection can be evaded — built to understand what attackers do so defenders can catch it.

> **Disclaimer:** This project was developed as part of academic coursework (university capstone) in authorized, isolated lab environments. All techniques are documented for educational and defensive purposes only. Do not use against systems you do not own or have explicit written permission to test.

## Overview

AMSI (Antimalware Scan Interface) is a Windows API that allows security products to inspect scripts and in-memory content before execution. Modern attackers bypass it before running offensive tooling — understanding that bypass is essential for defenders who need to detect it.

This project covers two layers of evasion:
1. **AMSI bypass** — preventing `amsi.dll` from scanning in-memory PowerShell/C# content
2. **Defender signature evasion** — avoiding static pattern detection of known-bad strings and byte sequences

This was a team capstone where I owned the entire offensive component: AMSI patching, payload encryption, in-memory loading, and automation. A teammate handled the reverse shell payload; I integrated it and built everything around it. We then documented the telemetry that still catches it, which is what this page focuses on.

## Skills & Technologies

- C# (.NET / .NET Framework)
- Windows Antimalware Scan Interface (AMSI) internals
- Reflection and runtime memory patching
- PowerShell Script Block Logging bypass techniques
- Payload obfuscation (string splitting, encoding, runtime assembly)
- AV/EDR signature analysis and evasion concepts

## How It Works

### AMSI Internals (Brief)

```
PowerShell/C# execution
        │
        ▼
    amsi.dll loaded into process
        │
        ▼
    AmsiScanBuffer() called on content
        │
        ├─► AMSI_RESULT_CLEAN     → execution proceeds
        └─► AMSI_RESULT_DETECTED  → block + alert
```

### Bypass Technique 1 — AmsiScanBuffer Patch

The most common technique patches `AmsiScanBuffer` in memory at runtime to always return `AMSI_RESULT_CLEAN`:

```csharp
// Simplified pseudocode — actual implementation in src/
var amsi = LoadLibrary("amsi.dll");
var scanPtr = GetProcAddress(amsi, "AmsiScanBuffer");
// Write a 'ret 0' stub to the function entry point via VirtualProtect + Marshal.Copy
// This makes the function return immediately with a clean result
```

### Bypass Technique 2 — Reflection-based Assembly Loading

Loading a .NET assembly with `Assembly.Load(byte[])` runs it from memory without touching disk, so file-based scanning never sees it. Since .NET Framework 4.8, though, the CLR hands those in-memory assemblies to AMSI as well, which is exactly why loaders patch AMSI *first* and load second. The two techniques depend on each other — I ran into this ordering issue while building it and had to work out why the loader failed when I patched after decrypting.

### The full pipeline

The loader is four stages, each a separate C# program automated end-to-end with a PowerShell script:

1. **AES Encryption Tool** — encrypts the payload for delivery
2. **XOR Encryption Layer** — encrypts commonly flagged strings that would cause static detections (AV string signatures are defeated here, not at runtime)
3. **Loader / Decryption Module** — decrypts AES and XOR in memory, then executes via `Assembly.Load()`, keeping the payload fileless throughout
4. **Payload** — lightly adapted to run correctly when loaded from memory rather than from disk

I also added a 32/64-bit architecture check before loading: a mismatch causes a silent failure with no useful error, which I found out the hard way during testing.

### Defender Evasion — Obfuscation Patterns

- **XOR-encrypted strings** — static signatures can't match what isn't plaintext on disk or in the initial script
- **AES-encrypted payload bytes** — the binary itself is never on disk in a recognizable form
- String concatenation and runtime building of remaining flagged terms

## Detection & Defensive Relevance

This is the reason to build it: understanding the attack makes you better at catching it.

### What a SOC analyst sees when this runs

| Defensive Signal | Log Source | ATT&CK |
|-----------------|------------|--------|
| PowerShell started with `-EncodedCommand` | Sysmon Event ID 1 / Security Event 4688 (with command-line logging) | T1059.001 |
| Bypass code itself: `AmsiUtils`, `amsiInitFailed`, `AmsiScanBuffer` in a script | PowerShell Script Block Logging (Event 4104) | T1562.001 |
| Memory protection changed on `amsi.dll` code in the process | Kernel ETW (Microsoft-Windows-Threat-Intelligence), consumed by EDRs. Sysmon does **not** log in-process memory patching | T1562.001 |
| `amsi.dll` and `clr.dll` loaded by an unusual binary | Sysmon Event ID 7 (image load) | T1620 |
| Assembly loaded from a byte array (no file path) | .NET runtime ETW (Microsoft-Windows-DotNETRuntime, loader events) | T1620 |
| Known patch stubs and bypass strings | Defender / Defender for Endpoint signatures and AMSI-tampering alerts | T1562.001 |
| Encoded or obfuscated PowerShell | Script Block Logging (Event 4104) records the de-obfuscated block | T1027 |

### Key defensive takeaways

1. **Behavioral detection beats signatures.** Signature-based AV loses once the attacker changes one byte. EDR tools (CrowdStrike, Defender for Endpoint) that hook at the kernel/ETW layer are much harder to fully blind.
2. **Script Block Logging is your friend.** Even if AMSI is patched, PowerShell Script Block Logging (Event ID 4104) captures the decoded script content *before* execution — many AMSI bypasses don't address this.
3. **Patch attempts leave artifacts.** Making `amsi.dll` code writable is visible to kernel ETW, so EDRs that consume it can alert on the attempt even when the patch succeeds. Sysmon alone can't see it, which is a real gap for SOCs without an EDR.
4. **Process lineage matters.** `powershell.exe` spawned by `winword.exe` or `outlook.exe` is suspicious; spawned by a C# binary is even more so.

### Sigma rule: AMSI bypass strings in PowerShell

The patch itself isn't visible to Sysmon, but in PowerShell the bypass has to name what it's patching, and Script Block Logging (4104) records it even if AMSI is blinded:

```yaml
title: AMSI Bypass Strings in PowerShell Script Block
status: experimental
description: Script blocks referencing AMSI internals that bypasses patch or flip
tags:
  - attack.defense_evasion
  - attack.t1562.001
logsource:
  product: windows
  category: ps_script          # Event 4104; requires Script Block Logging
detection:
  selection:
    ScriptBlockText|contains:
      - 'AmsiUtils'
      - 'amsiInitFailed'
      - 'AmsiScanBuffer'
      - 'amsiContext'
  condition: selection
falsepositives:
  - Security tooling and research scripts that reference AMSI
level: high
```

Obfuscation (`'Am'+'si'`) can split these strings in the first block, but when the rebuilt code is run through `Invoke-Expression` or `[ScriptBlock]::Create`, 4104 logs that new block in plain text, so the rule still fires there. For compiled C# loaders, which never touch PowerShell, the signals are the image load (Sysmon 7) and EDR telemetry above.

## Source Layout

```
src/
├── AesEncryptor/        ← encrypts payload for delivery
├── XorEncryptor/        ← encrypts flagged strings to defeat static sigs
├── Loader/              ← decrypts AES + XOR in memory, loads via Assembly.Load()
│   └── Loader.cs        ← includes arch check and AMSI patch (patch runs first)
├── Payload/             ← adapted for in-memory execution
└── automate.ps1         ← runs the full pipeline end-to-end
```

> **Note:** Source files are intentionally omitted from the public repo. The techniques documented here are covered in public research (ired.team, S3cur3Th1sSh1t, etc.). This README documents the educational outcome, not a deployment-ready tool.

## What I Learned

- **How AMSI works at the API level** — not just "it scans things" but specifically which functions are called and when.
- **Why memory patching works and where it's visible** — the patch is invisible to Sysmon, but kernel ETW (which EDRs consume) and Script Block Logging still see it.
- **The difference between signature evasion and behavioral evasion** — XOR killed static detections immediately; behavioral detections (ETW, 4104) survived everything I tried.
- **CLR internals matter** — .NET 4.8's AMSI integration for `Assembly.Load()` is the reason patch-before-load is necessary, not just convention.
- **Silent failures are the hardest bugs** — the architecture mismatch gave no error. Adding the 32/64-bit check came from debugging, not from reading docs.
- **How to write detections for evasion attempts** — the attacker has to *do something* to bypass AMSI, and that something is detectable.

## References

- [AMSI Internals — Microsoft Docs](https://docs.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal)
- [MITRE ATT&CK T1562.001 — Impair Defenses: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/)
- [MITRE ATT&CK T1027 — Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/)
- [MITRE ATT&CK T1620 — Reflective Code Loading](https://attack.mitre.org/techniques/T1620/)

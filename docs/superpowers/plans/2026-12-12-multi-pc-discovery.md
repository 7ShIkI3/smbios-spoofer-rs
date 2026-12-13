# Multi-PC Discovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a Windows-first `discover` mode that inventories SMBIOS and storage formats on every physical disk, reports parser gaps without exposing hardware identifiers, and never modifies the system.

**Architecture:** `install.ps1` routes `discover` to a dot-sourced `tools/discover.ps1`. Pure PowerShell inspectors parse byte arrays; injectable providers isolate Win32 calls so tests can use fixtures. `install.sh` forwards the mode under Git Bash and rejects it cleanly on native Linux. The README documents every mode and all discovery states.

**Tech Stack:** PowerShell 5.1, C# `Add-Type` for Win32 (`kernel32`), Bash, Python `unittest`, custom PowerShell test harness without external modules, GitHub Actions.

## Global Constraints

- Work only in `C:\Users\rapha\Documents\kimi\tasks\2026-12-12\17-31-23-90f3ae46\smbios-spoofer-rs`.
- Preserve PowerShell 5.1 compatibility; do not add Pester or any third-party dependency.
- `discover` performs no mount, `bcdedit`, registry write, service operation, build, ESP/NVRAM/profile write, certificate operation, or patch.
- Collect SMBIOS through `GetSystemFirmwareTable('RSMB')`: report `RawSMBIOSData`; EPS anchor/checksum are `NOT_OBSERVABLE_FROM_WINDOWS`.
- Probe only `IOCTL_STORAGE_QUERY_PROPERTY` properties `0, 2, 3, 49, 50, 56, 57, 67, 68`; protocol-specific probes request NVMe Identify Controller only. All PassThrough/SMART commands remain `NOT_PROBED`.
- Do not print or serialize serial numbers, UUIDs, MAC addresses, GPT identifiers, raw buffers, or the computer name.
- Write JSON only with explicit `-OutputPath`; never overwrite an existing file.
- A missing parser is a valid result, not a failed collection.
- Keep existing `status`, `audit`, install, driver, and profile behavior unchanged.
- Do not execute `git commit` or `git push` without an explicit user request. Commit commands below are review checkpoints only until that request exists.

---

### Task 1: Safe shell routing for `discover`

**Files:**
- Modify: `install.sh:5-13,20-43,59-78`
- Test: `tests/install_sh_tests.py`

**Interfaces:**
- Consumes: existing Bash argument parsing and isolated Python test harness.
- Produces: `./install.sh --discover`; Git Bash forwards `-Mode discover`; native Linux exits `2` without building; unknown Git Bash options exit `2`.

- [ ] **Step 1: Add failing shell routing tests**

Append these tests inside `InstallShTests` and add the Windows-branch helper:

```python
    def _prepare_windows_branch(self) -> None:
        script_path = self.project / "install.sh"
        script = (ROOT / "install.sh").read_bytes().decode("utf-8")
        script = script.replace('case "$(uname -s)" in', 'case "MINGW64_NT-10.0" in', 1)
        script_path.write_bytes(script.encode("utf-8"))
        self._stub(
            "powershell.exe",
            'printf "%s\\n" "$*" >> "$COMMAND_LOG"',
        )

    def test_windows_discover_forwards_without_install(self) -> None:
        self._prepare_windows_branch()
        result = self._run("--discover")
        self.assertEqual(result.returncode, 0, result.stdout)
        commands = self._commands()
        self.assertIn("-Mode discover", commands)
        self.assertNotIn("-Mode install", commands)

    def test_windows_unknown_option_never_falls_back_to_install(self) -> None:
        self._prepare_windows_branch()
        result = self._run("--definitely-unknown")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertEqual(self._commands(), "")

    def test_linux_discover_is_explicitly_unavailable(self) -> None:
        result = self._run("--discover")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("nécessite Windows", result.stdout)
        self.assertNotIn("cargo", self._commands())

    def test_help_mentions_discover(self) -> None:
        result = self._run("--help")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("--discover", result.stdout)
```

- [ ] **Step 2: Run tests and verify the new cases fail**

Run: `python tests/install_sh_tests.py`

Expected: the existing five tests pass; the four new tests fail because `--discover` is absent, Linux exits `1`, and the Git Bash unknown option falls back to install.

- [ ] **Step 3: Implement exact shell routing**

In the Git Bash argument loop, add these cases and an unknown-option fallback:

```bash
                --discover)      MODE="discover" ;;
                --help|-h)
                    echo "Usage: ./install.sh [--headless] [--spoof-mac] [--status|--discover|--build-only|--install-only|--reset-profile|--uninstall]"
                    exit 0
                    ;;
                *)
                    echo "Option inconnue: $arg" >&2
                    exit 2
                    ;;
```

In the native Linux argument loop, add:

```bash
        --discover)    MODE="discover" ;;
        --help|-h)
            echo "Usage: ./install.sh [--headless] [--spoof-mac] [--status|--discover|--build-only|--install-only|--uninstall]"
            exit 0
            ;;
```

Immediately after that loop, before `do_build()`, add:

```bash
if [ "$MODE" = "discover" ]; then
    echo "Le mode discover nécessite Windows dans cette version" >&2
    exit 2
fi
```

Add this line to the usage comments at the top:

```bash
#    ./install.sh --discover        # Inventaire Windows en lecture seule
```

- [ ] **Step 4: Re-run shell tests**

Run: `python tests/install_sh_tests.py`

Expected: `Ran 9 tests ... OK`.

- [ ] **Step 5: Review checkpoint — commit only if explicitly requested**

```bash
git add install.sh tests/install_sh_tests.py
git commit -m "feat: add safe discover shell routing"
```

---

### Task 2: Privacy-safe observations and bounded SMBIOS inspection

**Files:**
- Create: `tools/discover.ps1`
- Create: `tests/discovery_tests.ps1`

**Interfaces:**
- Consumes: raw `GetSystemFirmwareTable('RSMB')` bytes with an eight-byte `RawSMBIOSData` header.
- Produces:
  - `New-DiscoveryObservation` returning `[pscustomobject]`;
  - `Get-SmbiosParserSupport([int]$Type, [int]$FormattedLength)` returning `[pscustomobject]@{ Status; Reason }`;
  - `ConvertTo-SmbiosInventory([byte[]]$RawBytes)` returning an array of observations with no raw-buffer property.

- [ ] **Step 1: Create a failing PowerShell fixture test harness**

Create `tests/discovery_tests.ps1`:

```powershell
#Requires -Version 5.1
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "..\tools\discover.ps1")

$script:Failures = 0
function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { $script:Failures++; Write-Host "FAIL: $Message" -ForegroundColor Red }
}
function Assert-Equal($Expected, $Actual, [string]$Message) {
    Assert-True ($Expected -eq $Actual) "$Message (expected=$Expected actual=$Actual)"
}
function New-Structure([byte]$Type, [byte]$Length, [byte[]]$Tail) {
    $bytes = New-Object System.Collections.Generic.List[byte]
    $bytes.Add($Type); $bytes.Add($Length); $bytes.Add(1); $bytes.Add(0)
    for ($i = 4; $i -lt $Length; $i++) { $bytes.Add(0) }
    if ($Tail) { $bytes.AddRange($Tail) }
    $bytes.Add(0); $bytes.Add(0)
    return $bytes.ToArray()
}
function New-RawSmbios([byte[]]$Structures) {
    $bytes = New-Object System.Collections.Generic.List[byte]
    $bytes.AddRange([byte[]](0, 3, 7, 0))
    $bytes.AddRange([BitConverter]::GetBytes([uint32]$Structures.Length))
    $bytes.AddRange($Structures)
    return $bytes.ToArray()
}

$unknown = New-Structure -Type 42 -Length 4 -Tail @()
$obs = @(ConvertTo-SmbiosInventory -RawBytes (New-RawSmbios $unknown))
$unknownObs = @($obs | Where-Object { $_.structure_type -eq 42 })
Assert-Equal 1 $unknownObs.Count "Unknown SMBIOS type must be retained"
Assert-Equal "MISSING_PARSER" $unknownObs[0].parser_status "Unknown type status"
Assert-Equal 6 $unknownObs[0].raw_length "Unknown type total length"

$shortType1 = New-Structure -Type 1 -Length 8 -Tail @()
$shortObs = @(ConvertTo-SmbiosInventory -RawBytes (New-RawSmbios $shortType1) |
    Where-Object { $_.structure_type -eq 1 })
Assert-Equal "PARTIAL" $shortObs[0].parser_status "Type 1 without full UUID must be partial"

$truncated = [byte[]](0, 3, 7, 0, 20, 0, 0, 0, 127, 4, 0, 0, 0, 0)
$truncatedObs = @(ConvertTo-SmbiosInventory -RawBytes $truncated)
Assert-Equal "MALFORMED" $truncatedObs[-1].parser_status "Declared length beyond input must be malformed"

$raw = New-RawSmbios $unknown
$before = $raw.Clone()
[void](ConvertTo-SmbiosInventory -RawBytes $raw)
Assert-True ([System.Collections.StructuralComparisons]::StructuralEqualityComparer.Equals($before, $raw)) "Inspection must not mutate input"
Assert-True (-not (($obs | ConvertTo-Json -Depth 6 -Compress) -match "SerialNumber|UUID|MachineGuid|raw_bytes")) "Report must not expose identifiers or raw bytes"

if ($script:Failures -gt 0) { exit 1 }
Write-Host "Discovery tests: OK"
```

- [ ] **Step 2: Run the test and verify it fails**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/discovery_tests.ps1`

Expected: FAIL because `tools/discover.ps1` does not exist.

- [ ] **Step 3: Implement the observation and SMBIOS functions**

Create `tools/discover.ps1` with these complete functions:

```powershell
#Requires -Version 5.1

function New-DiscoveryObservation {
    param(
        [Parameter(Mandatory=$true)][string]$Domain,
        [Parameter(Mandatory=$true)][string]$ParserStatus,
        [string]$Device = "",
        [object]$StructureType = $null,
        [object]$Property = $null,
        [string]$Ioctl = "",
        [string]$ObservedFormat = "",
        [string]$FormatVersion = "",
        [string]$Reason = "",
        [byte[]]$RawBytes = @()
    )
    $sha = ""
    if ($RawBytes -and $RawBytes.Length -gt 0) {
        $algo = [System.Security.Cryptography.SHA256]::Create()
        try { $sha = ([BitConverter]::ToString($algo.ComputeHash($RawBytes))).Replace("-", "").ToLowerInvariant() }
        finally { $algo.Dispose() }
    }
    return [pscustomobject]@{
        domain = $Domain
        device = $Device
        structure_type = $StructureType
        property = $Property
        ioctl = $Ioctl
        observed_format = $ObservedFormat
        format_version = $FormatVersion
        parser_status = $ParserStatus
        reason = $Reason
        raw_length = $(if ($RawBytes) { $RawBytes.Length } else { 0 })
        raw_sha256 = $sha
    }
}

function Get-SmbiosParserSupport([int]$Type, [int]$FormattedLength) {
    $minimum = @{ 0=0x09; 1=0x08; 2=0x08; 3=0x09; 4=0x21; 11=0x05; 17=0x19; 22=0x0A; 39=0x0A }
    if ($Type -eq 127) { return [pscustomobject]@{ Status="SUPPORTED"; Reason="End-of-table marker" } }
    if (-not $minimum.ContainsKey($Type)) {
        return [pscustomobject]@{ Status="MISSING_PARSER"; Reason="No parser registered for this SMBIOS type" }
    }
    if ($FormattedLength -lt $minimum[$Type]) {
        return [pscustomobject]@{ Status="PARTIAL"; Reason="Formatted structure is shorter than the project accessor requires" }
    }
    if ($Type -eq 1 -and $FormattedLength -lt 0x18) {
        return [pscustomobject]@{ Status="PARTIAL"; Reason="System structure exists but the complete UUID field is not readable" }
    }
    return [pscustomobject]@{ Status="SUPPORTED"; Reason="Known structure and readable formatted fields" }
}

function ConvertTo-SmbiosInventory([byte[]]$RawBytes) {
    $result = New-Object System.Collections.Generic.List[object]
    if (-not $RawBytes -or $RawBytes.Length -lt 8) {
        $result.Add((New-DiscoveryObservation -Domain "SMBIOS" -ParserStatus "MALFORMED" -ObservedFormat "RawSMBIOSData" -Reason "RawSMBIOSData header is truncated" -RawBytes $RawBytes))
        return $result.ToArray()
    }
    $declared = [BitConverter]::ToUInt32($RawBytes, 4)
    $available = $RawBytes.Length - 8
    $version = "{0}.{1}" -f $RawBytes[1], $RawBytes[2]
    $result.Add((New-DiscoveryObservation -Domain "SMBIOS" -ParserStatus "OBSERVED" -ObservedFormat "RawSMBIOSData" -FormatVersion $version -Reason ("DmiRevision={0}; Used20CallingMethod={1}; declared_length={2}" -f $RawBytes[3], $RawBytes[0], $declared) -RawBytes $RawBytes[0..7]))
    $result.Add((New-DiscoveryObservation -Domain "SMBIOS_EPS" -ParserStatus "NOT_OBSERVABLE_FROM_WINDOWS" -Reason "RSMB does not expose the SMBIOS Entry Point or its checksum"))
    if ($declared -eq 0 -or $declared -gt $available) {
        $result.Add((New-DiscoveryObservation -Domain "SMBIOS" -ParserStatus "MALFORMED" -ObservedFormat "RawSMBIOSData" -Reason ("Declared table length {0} exceeds available {1}" -f $declared, $available) -RawBytes $RawBytes))
        return $result.ToArray()
    }

    $offset = 8
    $end = 8 + [int]$declared
    while ($offset -lt $end) {
        if ($end - $offset -lt 4) {
            $result.Add((New-DiscoveryObservation -Domain "SMBIOS" -ParserStatus "MALFORMED" -Reason ("Truncated header at RawBytes offset {0}" -f $offset)))
            break
        }
        $type = [int]$RawBytes[$offset]
        $formatted = [int]$RawBytes[$offset + 1]
        $handle = [BitConverter]::ToUInt16($RawBytes, $offset + 2)
        if ($formatted -lt 4 -or $offset + $formatted -gt $end) {
            $result.Add((New-DiscoveryObservation -Domain "SMBIOS" -ParserStatus "MALFORMED" -StructureType $type -Reason ("Invalid formatted length {0} at RawBytes offset {1}; handle=0x{2:X4}" -f $formatted, $offset, $handle)))
            break
        }
        $cursor = $offset + $formatted
        $terminated = $false
        while ($cursor + 1 -lt $end) {
            if ($RawBytes[$cursor] -eq 0 -and $RawBytes[$cursor + 1] -eq 0) { $terminated = $true; break }
            $cursor++
        }
        if (-not $terminated) {
            $result.Add((New-DiscoveryObservation -Domain "SMBIOS" -ParserStatus "MALFORMED" -StructureType $type -Reason ("Unterminated string table at RawBytes offset {0}; handle=0x{1:X4}" -f $offset, $handle)))
            break
        }
        $total = $cursor + 2 - $offset
        $slice = $RawBytes[$offset..($offset + $total - 1)]
        $support = Get-SmbiosParserSupport -Type $type -FormattedLength $formatted
        $result.Add((New-DiscoveryObservation -Domain "SMBIOS" -ParserStatus $support.Status -StructureType $type -ObservedFormat "SMBIOS_STRUCTURE" -Reason ("handle=0x{0:X4}; formatted_length={1}; {2}" -f $handle, $formatted, $support.Reason) -RawBytes $slice))
        $offset += $total
        if ($type -eq 127) { break }
    }
    return $result.ToArray()
}
```

- [ ] **Step 4: Run SMBIOS tests**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/discovery_tests.ps1`

Expected: `Discovery tests: OK`, exit code `0`.

- [ ] **Step 5: Review checkpoint — commit only if explicitly requested**

```bash
git add tools/discover.ps1 tests/discovery_tests.ps1
git commit -m "feat: inspect raw SMBIOS structures read-only"
```

---

### Task 3: Structured storage-format inspection

**Files:**
- Modify: `tools/discover.ps1`
- Modify: `tests/discovery_tests.ps1`

**Interfaces:**
- Consumes: `New-DiscoveryObservation` from Task 2 and property buffers returned by the provider.
- Produces: `Get-ObservedStorageFormat([uint32]$PropertyId, [byte[]]$Buffer, [string]$Device = "")` returning one observation.

- [ ] **Step 1: Append failing storage fixture tests**

Insert before the final failure-count check in `tests/discovery_tests.ps1`:

```powershell
$nvme = New-Object byte[] (48 + 4096)
[BitConverter]::GetBytes([uint32]48).CopyTo($nvme, 0)
[BitConverter]::GetBytes([uint32]48).CopyTo($nvme, 4)
[BitConverter]::GetBytes([uint32]3).CopyTo($nvme, 8)
[BitConverter]::GetBytes([uint32]1).CopyTo($nvme, 12)
[BitConverter]::GetBytes([uint32]1).CopyTo($nvme, 16)
[BitConverter]::GetBytes([uint32]40).CopyTo($nvme, 24)
[BitConverter]::GetBytes([uint32]4096).CopyTo($nvme, 28)
$nvmeObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $nvme -Device "\\.\PhysicalDrive0"
Assert-Equal "NVME_IDENTIFY_CONTROLLER" $nvmeObs.observed_format "NVMe controller format"
Assert-Equal "SUPPORTED" $nvmeObs.parser_status "NVMe controller parser"

$hostile = $nvme.Clone()
[BitConverter]::GetBytes([uint32]::MaxValue).CopyTo($hostile, 24)
$hostileBefore = $hostile.Clone()
$hostileObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $hostile
Assert-Equal "MALFORMED" $hostileObs.parser_status "Hostile protocol offset must be rejected"
Assert-True ([System.Collections.StructuralComparisons]::StructuralEqualityComparer.Equals($hostileBefore, $hostile)) "Storage inspection must not mutate input"

$unknownProp = Get-ObservedStorageFormat -PropertyId 58 -Buffer ([byte[]](1,2,3,4))
Assert-Equal "UNSUPPORTED" $unknownProp.parser_status "Unknown property must not be guessed"
```

- [ ] **Step 2: Run tests and verify the new storage cases fail**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/discovery_tests.ps1`

Expected: SMBIOS tests pass; storage tests fail because `Get-ObservedStorageFormat` is not defined.

- [ ] **Step 3: Implement the bounded storage inspector**

Append to `tools/discover.ps1`:

```powershell
function Get-ObservedStorageFormat([uint32]$PropertyId, [byte[]]$Buffer, [string]$Device = "") {
    $minimum = @{ 0=40; 2=12; 3=20; 49=48; 50=48; 56=12; 57=16; 67=48; 68=48 }
    if (-not $minimum.ContainsKey([int]$PropertyId)) {
        return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "UNSUPPORTED" -Reason "Property is outside the discovery allowlist" -RawBytes $Buffer
    }
    if (-not $Buffer -or $Buffer.Length -lt $minimum[[int]$PropertyId]) {
        return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "MALFORMED" -Reason "Returned buffer is shorter than the required structure header" -RawBytes $Buffer
    }
    if ($PropertyId -notin @(49, 50, 67, 68)) {
        $formats = @{ 0="STORAGE_DEVICE_DESCRIPTOR"; 2="STORAGE_DEVICE_ID_DESCRIPTOR"; 3="STORAGE_DEVICE_UNIQUE_IDENTIFIER"; 56="STORAGE_DEVICE_MANAGEMENT_STATUS"; 57="STORAGE_ADAPTER_SERIAL_NUMBER" }
        return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "SUPPORTED" -ObservedFormat $formats[[int]$PropertyId] -Reason "Recognized bounded descriptor" -RawBytes $Buffer
    }

    $protocol = [BitConverter]::ToUInt32($Buffer, 8)
    $dataType = [BitConverter]::ToUInt32($Buffer, 12)
    $requestValue = [BitConverter]::ToUInt32($Buffer, 16)
    $relativeOffset = [uint64][BitConverter]::ToUInt32($Buffer, 24)
    $dataLength = [uint64][BitConverter]::ToUInt32($Buffer, 28)
    $format = "STORAGE_PROTOCOL_DATA_DESCRIPTOR"
    if ($protocol -eq 3 -and $dataType -eq 1) {
        $format = $(if ($requestValue -eq 1) { "NVME_IDENTIFY_CONTROLLER" } elseif ($requestValue -eq 0) { "NVME_IDENTIFY_NAMESPACE" } else { "NVME_IDENTIFY_OTHER" })
    } elseif ($protocol -eq 2 -and $dataType -eq 1) {
        $format = "ATA_IDENTIFY_DEVICE"
    }
    if ($relativeOffset -lt 40 -or $relativeOffset -gt [uint64]($Buffer.Length - 8)) {
        return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "MALFORMED" -ObservedFormat $format -Reason "ProtocolDataOffset is outside the returned buffer" -RawBytes $Buffer
    }
    $dataStart = 8 + [int]$relativeOffset
    $remaining = $Buffer.Length - $dataStart
    if ($dataLength -gt [uint64]$remaining) {
        return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "PARTIAL" -ObservedFormat $format -Reason ("Protocol data is truncated: declared={0}, available={1}" -f $dataLength, $remaining) -RawBytes $Buffer
    }
    $required = $(if ($format -like "NVME_*") { 4096 } elseif ($format -eq "ATA_IDENTIFY_DEVICE") { 512 } else { 0 })
    if ($dataLength -lt $required) {
        return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "PARTIAL" -ObservedFormat $format -Reason ("Identify data requires {0} bytes" -f $required) -RawBytes $Buffer
    }
    return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "SUPPORTED" -ObservedFormat $format -Reason "Recognized protocol descriptor and bounded payload" -RawBytes $Buffer
}
```

- [ ] **Step 4: Run all pure inspector tests**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/discovery_tests.ps1`

Expected: `Discovery tests: OK`, including NVMe, hostile offset and unknown property cases.

- [ ] **Step 5: Review checkpoint — commit only if explicitly requested**

```bash
git add tools/discover.ps1 tests/discovery_tests.ps1
git commit -m "feat: classify storage discovery formats"
```

---

### Task 4: Win32 providers, multi-disk report, JSON output and PowerShell routing

**Files:**
- Modify: `tools/discover.ps1`
- Modify: `tests/discovery_tests.ps1`
- Modify: `install.ps1:7-41,1131-1144`
- Modify: `.github/workflows/ci.yml:37-42`

**Interfaces:**
- Consumes: inspectors from Tasks 2 and 3.
- Produces:
  - `Initialize-DiscoveryNative()`;
  - `Read-RawSmbiosInventory()` returning `@{ Status; RawBytes; Reason }`;
  - `Get-PhysicalDiskInventory()` returning objects with `Path`, `DeviceId`, `BusType`;
  - `Read-StoragePropertyInventory([string]$Path, [uint32]$PropertyId)` returning `@{ Status; RawBytes; Reason }`;
  - `Invoke-MultiPcDiscovery` with injectable providers and a report containing `collection_incomplete`;
  - `Write-DiscoveryReport([pscustomobject]$Report, [string]$Path)`;
  - `.\install.ps1 -Mode discover [-OutputPath <path>]`.

- [ ] **Step 1: Add failing orchestration and privacy tests**

Insert before the final failure-count check in `tests/discovery_tests.ps1`:

```powershell
$fakeRaw = New-RawSmbios $unknown
$fakeSmbios = { [pscustomobject]@{ Status="OBSERVED"; RawBytes=$fakeRaw; Reason="" } }
$fakeDisks = { @(
    [pscustomobject]@{ Path="\\.\PhysicalDrive0"; DeviceId="0"; BusType="NVMe" },
    [pscustomobject]@{ Path="\\.\PhysicalDrive1"; DeviceId="1"; BusType="SATA" }
) }
$fakeProperty = {
    param($Path, $PropertyId)
    if ($PropertyId -eq 50) { return [pscustomobject]@{ Status="OBSERVED"; RawBytes=$nvme; Reason="" } }
    return [pscustomobject]@{ Status="UNSUPPORTED"; RawBytes=@(); Reason="Simulated unsupported property" }
}
$report = Invoke-MultiPcDiscovery -SmbiosProvider $fakeSmbios -DiskProvider $fakeDisks -PropertyProvider $fakeProperty
Assert-Equal 1 @($report.observations | Where-Object { $_.domain -eq "UEFI" }).Count "UEFI must have one explicit non-observable status"
Assert-Equal 1 @($report.observations | Where-Object { $_.device -eq "\\.\PhysicalDrive1" -and $_.property -eq 50 }).Count "Second disk must include property 50"
$json = $report | ConvertTo-Json -Depth 8
Assert-True ($json -notmatch "CDA7N|YF0W|MachineGuid|SerialNumber|raw_bytes") "JSON must not contain identifiers or raw buffers"

$existing = Join-Path $PSScriptRoot "existing-discovery.json"
Set-Content -LiteralPath $existing -Value "keep" -Encoding UTF8
$threw = $false
try { Write-DiscoveryReport -Report $report -Path $existing } catch { $threw = $true }
Assert-True $threw "Existing JSON must never be overwritten"
Assert-Equal "keep" (Get-Content -LiteralPath $existing -Raw).Trim() "Existing JSON content must remain unchanged"
Remove-Item -LiteralPath $existing -Force

$deniedProperty = { param($Path, $PropertyId) [pscustomobject]@{ Status="ACCESS_DENIED"; RawBytes=@(); Reason="Simulated denial" } }
$denied = Invoke-MultiPcDiscovery -SmbiosProvider $fakeSmbios -DiskProvider $fakeDisks -PropertyProvider $deniedProperty
Assert-True $denied.collection_incomplete "Access denied must make collection incomplete"
```

- [ ] **Step 2: Run tests and verify orchestration fails**

Run: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/discovery_tests.ps1`

Expected: pure inspectors pass; orchestration fails because `Invoke-MultiPcDiscovery` and `Write-DiscoveryReport` are undefined.

- [ ] **Step 3: Add the native provider and live readers**

Append the following C# loader and provider functions to `tools/discover.ps1`. They contain no mutation entry point:

```powershell
function Initialize-DiscoveryNative {
    if ("SmbiosDiscoveryNative" -as [type]) { return }
    Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class SmbiosDiscoveryNative {
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern uint GetSystemFirmwareTable(uint provider, uint id, byte[] buffer, uint size);
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern IntPtr CreateFileW(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool DeviceIoControl(IntPtr device, uint code, byte[] input, uint inputSize, byte[] output, uint outputSize, out uint returned, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool CloseHandle(IntPtr handle);

    public static byte[] ReadSmbios(out uint error) {
        error = 0;
        uint signature = 0x524D5342; // RSMB in little-endian provider order
        uint size = GetSystemFirmwareTable(signature, 0, null, 0);
        if (size == 0 || size > 1048576) { error = (uint)Marshal.GetLastWin32Error(); return null; }
        byte[] buffer = new byte[size];
        uint written = GetSystemFirmwareTable(signature, 0, buffer, size);
        if (written != size) { error = (uint)Marshal.GetLastWin32Error(); return null; }
        return buffer;
    }

    public static byte[] QueryProperty(string path, uint propertyId, out uint error) {
        error = 0;
        IntPtr handle = CreateFileW(path, 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (handle == new IntPtr(-1)) { error = (uint)Marshal.GetLastWin32Error(); return null; }
        try {
            bool protocol = propertyId == 49 || propertyId == 50 || propertyId == 67 || propertyId == 68;
            int size = protocol ? 48 + 4096 : 65536;
            byte[] input = new byte[size];
            BitConverter.GetBytes(propertyId).CopyTo(input, 0);
            BitConverter.GetBytes((uint)0).CopyTo(input, 4);
            if (protocol) {
                BitConverter.GetBytes((uint)3).CopyTo(input, 8);
                BitConverter.GetBytes((uint)1).CopyTo(input, 12);
                BitConverter.GetBytes((uint)1).CopyTo(input, 16);
                BitConverter.GetBytes((uint)40).CopyTo(input, 24);
                BitConverter.GetBytes((uint)4096).CopyTo(input, 28);
            }
            byte[] output = new byte[size];
            uint returned = 0;
            bool ok = DeviceIoControl(handle, 0x002D1400, input, (uint)input.Length, output, (uint)output.Length, out returned, IntPtr.Zero);
            if (!ok || returned == 0 || returned > (uint)output.Length) {
                error = ok ? 87u : (uint)Marshal.GetLastWin32Error();
                return null;
            }
            byte[] trimmed = new byte[returned];
            Array.Copy(output, trimmed, (int)returned);
            return trimmed;
        } finally { CloseHandle(handle); }
    }
}
"@
}

function Read-RawSmbiosInventory {
    try {
        Initialize-DiscoveryNative
        [uint32]$error = 0
        $bytes = [SmbiosDiscoveryNative]::ReadSmbios([ref]$error)
        if ($bytes) { return [pscustomobject]@{ Status="OBSERVED"; RawBytes=$bytes; Reason="" } }
        return [pscustomobject]@{ Status="UNAVAILABLE"; RawBytes=@(); Reason="GetSystemFirmwareTable error=$error" }
    } catch { return [pscustomobject]@{ Status="UNAVAILABLE"; RawBytes=@(); Reason=$_.Exception.Message } }
}

function Get-PhysicalDiskInventory {
    return @(Get-PhysicalDisk | Sort-Object DeviceId | ForEach-Object {
        [pscustomobject]@{ Path="\\.\PhysicalDrive$($_.DeviceId)"; DeviceId=[string]$_.DeviceId; BusType=[string]$_.BusType }
    })
}

function Read-StoragePropertyInventory([string]$Path, [uint32]$PropertyId) {
    try {
        Initialize-DiscoveryNative
        [uint32]$error = 0
        $bytes = [SmbiosDiscoveryNative]::QueryProperty($Path, $PropertyId, [ref]$error)
        if ($bytes) { return [pscustomobject]@{ Status="OBSERVED"; RawBytes=$bytes; Reason="" } }
        $status = $(if ($error -eq 5) { "ACCESS_DENIED" } elseif ($error -in @(1,50,87,1168)) { "UNSUPPORTED" } else { "UNAVAILABLE" })
        return [pscustomobject]@{ Status=$status; RawBytes=@(); Reason="Storage query error=$error" }
    } catch { return [pscustomobject]@{ Status="UNAVAILABLE"; RawBytes=@(); Reason=$_.Exception.Message } }
}
```

- [ ] **Step 4: Add orchestration, output and non-probed statuses**

Append these complete functions:

```powershell
function Write-DiscoveryReport([pscustomobject]$Report, [string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    $full = [System.IO.Path]::GetFullPath($Path)
    if (Test-Path -LiteralPath $full) { throw "Refusing to overwrite existing report: $full" }
    $parent = Split-Path -Parent $full
    if (-not (Test-Path -LiteralPath $parent)) { throw "Report directory does not exist: $parent" }
    $json = $Report | ConvertTo-Json -Depth 8
    [System.IO.File]::WriteAllText($full, $json, (New-Object System.Text.UTF8Encoding($false)))
}

function Invoke-MultiPcDiscovery {
    param(
        [string]$OutputPath = "",
        [scriptblock]$SmbiosProvider = { Read-RawSmbiosInventory },
        [scriptblock]$DiskProvider = { Get-PhysicalDiskInventory },
        [scriptblock]$PropertyProvider = { param($Path, $PropertyId) Read-StoragePropertyInventory -Path $Path -PropertyId $PropertyId }
    )
    $observations = New-Object System.Collections.Generic.List[object]
    $incomplete = $false
    try {
        $smbios = & $SmbiosProvider
        if ($smbios.Status -eq "OBSERVED") {
            @(ConvertTo-SmbiosInventory -RawBytes $smbios.RawBytes) | ForEach-Object { $observations.Add($_) }
        } else {
            $incomplete = $true
            $observations.Add((New-DiscoveryObservation -Domain "SMBIOS" -ParserStatus $smbios.Status -Reason $smbios.Reason))
        }
    } catch {
        $incomplete = $true
        $observations.Add((New-DiscoveryObservation -Domain "SMBIOS" -ParserStatus "UNAVAILABLE" -Reason $_.Exception.Message))
    }
    $observations.Add((New-DiscoveryObservation -Domain "UEFI" -ParserStatus "NOT_OBSERVABLE_FROM_WINDOWS" -Reason "Pre-boot protocols require the separate UEFI audit path"))

    $disks = @()
    try { $disks = @(& $DiskProvider) } catch {
        $incomplete = $true
        $observations.Add((New-DiscoveryObservation -Domain "STORAGE" -ParserStatus "UNAVAILABLE" -Reason $_.Exception.Message))
    }
    $properties = @(0, 2, 3, 49, 50, 56, 57, 67, 68)
    $notProbed = @("IOCTL_STORAGE_PROTOCOL_COMMAND", "SMART_RCV_DRIVE_DATA", "IOCTL_ATA_PASS_THROUGH", "IOCTL_ATA_PASS_THROUGH_DIRECT", "IOCTL_SCSI_PASS_THROUGH", "IOCTL_SCSI_PASS_THROUGH_DIRECT", "IOCTL_SCSI_MINIPORT", "IOCTL_SCSI_GET_INQUIRY_DATA")
    foreach ($disk in $disks) {
        foreach ($propertyId in $properties) {
            try {
                $native = & $PropertyProvider $disk.Path ([uint32]$propertyId)
                if ($native.Status -eq "OBSERVED") {
                    $observations.Add((Get-ObservedStorageFormat -PropertyId ([uint32]$propertyId) -Buffer $native.RawBytes -Device $disk.Path))
                } else {
                    if ($native.Status -in @("ACCESS_DENIED", "UNAVAILABLE")) { $incomplete = $true }
                    $observations.Add((New-DiscoveryObservation -Domain "STORAGE" -Device $disk.Path -Property $propertyId -ParserStatus $native.Status -Reason $native.Reason))
                }
            } catch {
                $incomplete = $true
                $observations.Add((New-DiscoveryObservation -Domain "STORAGE" -Device $disk.Path -Property $propertyId -ParserStatus "UNAVAILABLE" -Reason $_.Exception.Message))
            }
        }
        foreach ($ioctl in $notProbed) {
            $observations.Add((New-DiscoveryObservation -Domain "STORAGE" -Device $disk.Path -Ioctl $ioctl -ParserStatus "NOT_PROBED" -Reason "Read-only discovery does not issue active PassThrough or SMART commands"))
        }
    }
    $report = [pscustomobject]@{
        schema_version = 1
        captured_at = [DateTimeOffset]::Now.ToString("o")
        source = "WINDOWS_LIVE"
        read_only = $true
        collection_incomplete = $incomplete
        observations = $observations.ToArray()
    }
    Write-Host "DISCOVER scope=WINDOWS_LIVE read_only=true"
    foreach ($obs in $observations) {
        $target = $(if ($obs.device) { $obs.device } elseif ($null -ne $obs.structure_type) { "SMBIOS type=$($obs.structure_type)" } else { $obs.domain })
        $property = $(if ($null -ne $obs.property) { " property=$($obs.property)" } else { "" })
        $format = $(if ($obs.observed_format) { $obs.observed_format } elseif ($obs.ioctl) { $obs.ioctl } else { "-" })
        Write-Host ("{0}{1} status={2} format={3} detail={4}" -f $target, $property, $obs.parser_status, $format, $obs.reason)
    }
    $observations | Group-Object parser_status | Sort-Object Name | ForEach-Object { Write-Host ("  {0}={1}" -f $_.Name, $_.Count) }
    Write-Host ("SUMMARY observations={0} disks={1} incomplete={2}" -f $observations.Count, $disks.Count, $incomplete)
    if ($OutputPath) {
        Write-DiscoveryReport -Report $report -Path $OutputPath
        Write-Host "JSON report written: $OutputPath"
    }
    return $report
}
```

- [ ] **Step 5: Route `discover` in `install.ps1` and add CI execution**

Add `discover` to the `ValidateSet`, add this parameter immediately after `$Mode`, and dot-source the module before the switch:

```powershell
    [string]$OutputPath = "",
```

```powershell
. (Join-Path $ProjectRoot "tools\discover.ps1")
```

Add this branch before `install`:

```powershell
    "discover" {
        $discoveryReport = Invoke-MultiPcDiscovery -OutputPath $OutputPath
        if ($discoveryReport.collection_incomplete) { exit 2 }
        exit 0
    }
```

Add `discover` and `OutputPath` to the comment-based help. In `.github/workflows/ci.yml`, extend the PowerShell validation step:

```yaml
          [void][System.Management.Automation.Language.Parser]::ParseFile("$PWD/tools/discover.ps1", [ref]$null, [ref]$errors)
          if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Error $_ }; exit 1 }
          & "$PWD/tests/discovery_tests.ps1"
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

- [ ] **Step 6: Run all PowerShell and shell tests**

Run:

```bash
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/discovery_tests.ps1
python tests/install_sh_tests.py
python tests/driver_lifetime_tests.py
```

Expected: `Discovery tests: OK`; `Ran 9 tests ... OK`; `Ran 3 tests ... OK`.

- [ ] **Step 7: Review checkpoint — commit only if explicitly requested**

```bash
git add tools/discover.ps1 tests/discovery_tests.ps1 install.ps1 .github/workflows/ci.yml
git commit -m "feat: add multi-PC read-only discovery"
```

---

### Task 5: Complete command guide and final verification

**Files:**
- Modify: `README.md:195-218,243-280`
- Modify: `handoff.md:104-130`
- Test: `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: working CLI from Tasks 1 and 4.
- Produces: user-facing command reference, state table, JSON examples, project structure entries and verified handoff.

- [ ] **Step 1: Add a documentation completeness test**

Append to `tests/discovery_tests.ps1` before the failure-count check:

```powershell
$readme = Get-Content -LiteralPath (Join-Path $PSScriptRoot "..\README.md") -Raw
foreach ($needle in @("-Mode discover", "--discover", "MISSING_PARSER", "NOT_OBSERVABLE_FROM_WINDOWS", "OutputPath", "-Mode audit", "-Mode status")) {
    Assert-True ($readme.Contains($needle)) "README must document $needle"
}
```

Run the test now; expected: FAIL for the discovery documentation strings.

- [ ] **Step 2: Add the complete README discovery guide**

Insert this section immediately before `## 🛠️ Manual Compilation & Testing` and add `discover` to the syntax line and mode table:

````markdown
## 🔍 Multi-PC Read-Only Discovery

`discover` inventories formats; it does not verify that spoofing works. Use `status` for current identifiers and `audit` for post-spoof integrity checks.

```powershell
# Console only; no report file
.\install.ps1 -Mode discover

# Console plus an explicit new JSON report; existing files are never overwritten
.\install.ps1 -Mode discover -OutputPath .\discovery.json
```

```bat
install.bat -Mode discover
install.bat -Mode discover -OutputPath .\discovery.json
```

```bash
# Git Bash / MSYS2 / Cygwin: forwards -Mode discover to PowerShell
./install.sh --discover
```

On native Linux, `--discover` exits `2` with an explicit Windows-only message. Unknown Git Bash options also exit `2`; they never fall back to installation.

The command reads RawSMBIOSData and every enumerated PhysicalDrive. EPS checksums and UEFI protocols are `NOT_OBSERVABLE_FROM_WINDOWS`. PassThrough and SMART commands are `NOT_PROBED`.

| State | Meaning |
| --- | --- |
| `OBSERVED` | Data was returned; this alone is not parser support. |
| `SUPPORTED` | The inspector recognizes the bounded format; it does not imply permission to patch. |
| `PARTIAL` | Known format with missing or truncated fields. |
| `MISSING_PARSER` | Valid observed structure without a project parser. |
| `MALFORMED` | Invalid lengths, offsets, structure headers, or string termination. |
| `UNSUPPORTED` | The source rejected the property or variant. |
| `ACCESS_DENIED` | Windows denied access. |
| `UNAVAILABLE` | API or data unavailable. |
| `NOT_PROBED` | Active command intentionally not sent. |
| `NOT_OBSERVABLE_FROM_WINDOWS` | Pre-boot information unavailable from this Windows API. |

No serial number, UUID, MAC, GPT identifier, computer name, or raw buffer is printed or saved. JSON contains lengths and SHA-256 hashes only. Exit `0` means collection completed, including missing parsers; exit `2` means incomplete collection; exit `1` means an internal or report-writing error.

Example console:

```text
DISCOVER scope=WINDOWS_LIVE read_only=true
  MISSING_PARSER=1
  NOT_PROBED=16
  SUPPORTED=12
SUMMARY observations=31 disks=2 incomplete=False
```
````

Update the project tree with:

```text
├── tools/
│   └── discover.ps1         # Read-only SMBIOS/storage inventory and Win32 providers
├── tests/
│   ├── discovery_tests.ps1  # Offline fixtures, privacy and orchestration tests
│   ├── install_sh_tests.py  # Isolated shell routing tests
│   ├── driver_lifetime_tests.py
│   └── utils_tests.rs
```

Ensure the mode table contains all existing modes, including `discover`, and correct the `audit` property list to `0/2/3/50/56`.

- [ ] **Step 3: Run documentation and complete local validation**

Run:

```bash
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests/discovery_tests.ps1
python tests/install_sh_tests.py
python tests/driver_lifetime_tests.py
C:/Users/rapha/.cargo/bin/cargo.exe test --target x86_64-pc-windows-msvc
C:/Users/rapha/.cargo/bin/cargo.exe clippy --target x86_64-unknown-uefi -- -D warnings
C:/Users/rapha/.cargo/bin/cargo.exe clippy --target x86_64-unknown-uefi --features "headless,spoof-disk,spoof-mac,agentic" -- -D warnings
C:/Users/rapha/.cargo/bin/cargo.exe clippy --manifest-path driver/Cargo.toml --target x86_64-pc-windows-msvc -- -D warnings
bash -n install.sh
git diff --check
```

Expected: all commands exit `0`; Rust remains `159` passing tests; shell is `9`, WDM structural is `3`, discovery fixture count is reported by the PowerShell harness.

Validate both PowerShell files:

```powershell
$errors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile("$PWD/install.ps1", [ref]$null, [ref]$errors)
[void][System.Management.Automation.Language.Parser]::ParseFile("$PWD/tools/discover.ps1", [ref]$null, [ref]$errors)
if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Error $_ }; exit 1 }
```

Expected: no parser error.

- [ ] **Step 4: Rebuild unchanged native artifacts**

Run:

```bash
C:/Users/rapha/.cargo/bin/cargo.exe build --release --target x86_64-unknown-uefi
CARGO_TARGET_DIR=target/headless C:/Users/rapha/.cargo/bin/cargo.exe build --release --target x86_64-unknown-uefi --features headless
C:/Users/rapha/.cargo/bin/cargo.exe build --release --manifest-path driver/Cargo.toml --target x86_64-pc-windows-msvc
C:/Users/rapha/.cargo/bin/cargo.exe build --release --target x86_64-unknown-uefi
```

Expected: all three release builds succeed; the final command restores the GUI artifact after the separate headless build.

- [ ] **Step 5: Update `handoff.md` with observed evidence and remaining limits**

Add the actual observed counts from Step 3, the new commands, and these limits verbatim:

```markdown
- `discover` inventorie uniquement Windows dans cette version : EPS/protocoles UEFI restent non observables et les commandes PassThrough/SMART ne sont pas sondées.
- Les requêtes protocole spécifiques de `discover` ciblent NVMe Identify Controller ; les autres contrôleurs peuvent donc apparaître `UNSUPPORTED` sans être absents.
- Les fixtures et fournisseurs simulés valident la mécanique et la confidentialité, pas la couverture des firmwares/contrôleurs physiques. Des rapports sur plusieurs PC restent nécessaires.
- Aucun commit, push ou déploiement n'est effectué sans demande explicite.
```

- [ ] **Step 6: Final review checkpoint — commit only if explicitly requested**

```bash
git add README.md handoff.md .github/workflows/ci.yml tools/discover.ps1 tests/discovery_tests.ps1 install.ps1 install.sh tests/install_sh_tests.py
git commit -m "docs: explain multi-PC discovery commands"
```

Run `git status --short --branch` and report the exact final state. Do not push.

#Requires -Version 5.1
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "..\tools\discover.ps1")

# Reserve the native type name with a no-hardware test double. This also makes
# RED runs safe before the production injection seam exists.
if (-not ("SmbiosDiscoveryNative" -as [type])) {
    Add-Type -TypeDefinition @"
public static class SmbiosDiscoveryNative {
    public static byte[] ReadSmbios(out uint error) { error = 87; return null; }
    public static byte[] QueryProperty(string path, uint propertyId, out uint error) { error = 87; return null; }
}
"@
}

if (-not ("DiscoveryFaultStream" -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.IO;
public sealed class DiscoveryFaultStream : Stream {
    public static string Fault = "";
    private readonly FileStream inner;
    public DiscoveryFaultStream(string path) {
        inner = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
    }
    public override bool CanRead { get { return false; } }
    public override bool CanSeek { get { return false; } }
    public override bool CanWrite { get { return true; } }
    public override long Length { get { return inner.Length; } }
    public override long Position { get { return inner.Position; } set { throw new NotSupportedException(); } }
    public override void Flush() {
        if (Fault == "Flush") throw new IOException("CANARY-FLUSH-FAULT C:\\private\\flush");
        inner.Flush();
    }
    public override int Read(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
    public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
    public override void SetLength(long value) { throw new NotSupportedException(); }
    public override void Write(byte[] buffer, int offset, int count) {
        if (Fault == "Write") throw new IOException("CANARY-WRITE-FAULT C:\\private\\write");
        inner.Write(buffer, offset, count);
    }
    protected override void Dispose(bool disposing) {
        base.Dispose(disposing);
        if (disposing) inner.Dispose();
        if (Fault == "Dispose") throw new IOException("CANARY-DISPOSE-FAULT C:\\private\\dispose");
    }
}
"@
}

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
Assert-True ($truncatedObs[-1].reason -match "exceeds available") "Declared length overflow must have an exact reason"

$shortHeaderObs = @(ConvertTo-SmbiosInventory -RawBytes ([byte[]](0, 3, 7, 0, 6, 0, 0)))
Assert-Equal 1 $shortHeaderObs.Count "Truncated RawSMBIOSData header must stop collection"
Assert-Equal "MALFORMED" $shortHeaderObs[-1].parser_status "RawSMBIOSData header shorter than eight bytes"
Assert-True ($shortHeaderObs[-1].reason -match "header is truncated") "Truncated RawSMBIOSData header reason"

$declaredZeroObs = @(ConvertTo-SmbiosInventory -RawBytes ([byte[]](0, 3, 7, 0, 0, 0, 0, 0)))
Assert-Equal "MALFORMED" $declaredZeroObs[-1].parser_status "Declared zero table length must be malformed"
Assert-True ($declaredZeroObs[-1].reason -match "^Declared table length is zero") "Declared zero length must have its own reason"
Assert-True ($declaredZeroObs[-1].reason -notmatch "exceeds") "Declared zero length must not be reported as overflow"

$residualHeaderObs = @(ConvertTo-SmbiosInventory -RawBytes (New-RawSmbios ([byte[]](127, 4, 0))))
Assert-Equal "MALFORMED" $residualHeaderObs[-1].parser_status "Residual header shorter than four bytes must stop parsing"
Assert-True ($residualHeaderObs[-1].reason -match "Truncated header") "Residual header truncation reason"

$shortFormattedObs = @(ConvertTo-SmbiosInventory -RawBytes (New-RawSmbios (New-Structure -Type 1 -Length 3 -Tail @())))
Assert-Equal "MALFORMED" $shortFormattedObs[-1].parser_status "Formatted length below four must stop parsing"
Assert-True ($shortFormattedObs[-1].reason -match "Invalid formatted length 3") "Formatted length below four reason"

$oversizedFormatted = [byte[]](1, 20, 1, 0, 0, 0)
$oversizedFormattedObs = @(ConvertTo-SmbiosInventory -RawBytes (New-RawSmbios $oversizedFormatted))
Assert-Equal "MALFORMED" $oversizedFormattedObs[-1].parser_status "Formatted length beyond the table must stop parsing"
Assert-True ($oversizedFormattedObs[-1].reason -match "Invalid formatted length 20") "Formatted length overflow reason"

$unterminated = [byte[]](42, 4, 1, 0, 65, 66, 67)
$unterminatedObs = @(ConvertTo-SmbiosInventory -RawBytes (New-RawSmbios $unterminated))
Assert-Equal "MALFORMED" $unterminatedObs[-1].parser_status "Unterminated strings must stop parsing"
Assert-True ($unterminatedObs[-1].reason -match "Unterminated string table") "Unterminated string table reason"

$multipleObs = @(ConvertTo-SmbiosInventory -RawBytes (New-RawSmbios ([byte[]]($unknown + $shortType1))))
$multipleTypes = @($multipleObs | Where-Object { $_.structure_type -ne $null } | ForEach-Object { [int]$_.structure_type })
Assert-Equal 2 $multipleTypes.Count "Parser must progress through multiple structures"
Assert-Equal "42,1" ($multipleTypes -join ",") "Multiple structures must be retained in input order"
Assert-Equal "MISSING_PARSER" $multipleObs[2].parser_status "First structure must complete before the next"
Assert-Equal "PARTIAL" $multipleObs[3].parser_status "Second structure must be reached and parsed"

$endMarker = New-Structure -Type 127 -Length 4 -Tail @()
$endMarkerObs = @(ConvertTo-SmbiosInventory -RawBytes (New-RawSmbios ([byte[]]($endMarker + $unknown))))
$endMarkerTypes = @($endMarkerObs | Where-Object { $_.structure_type -ne $null } | ForEach-Object { [int]$_.structure_type })
Assert-Equal "127" ($endMarkerTypes -join ",") "Type 127 must stop parsing before following bytes"
Assert-Equal "SUPPORTED" $endMarkerObs[2].parser_status "Type 127 end marker status"

$epsObs = @($obs | Where-Object { $_.domain -eq "SMBIOS_EPS" })
Assert-Equal 1 $epsObs.Count "SMBIOS EPS observation must be retained"
Assert-Equal "NOT_OBSERVABLE_FROM_WINDOWS" $epsObs[0].parser_status "SMBIOS EPS observability status"
Assert-True ($epsObs[0].reason -match "Entry Point") "EPS reason must mention the Entry Point"
Assert-True ($epsObs[0].reason -match "checksum") "EPS reason must mention the checksum"
Assert-True ($epsObs[0].reason -match "_SM_") "EPS reason must mention the SMBIOS 32-bit signature"
Assert-True ($epsObs[0].reason -match "_SM3_") "EPS reason must mention the SMBIOS 64-bit signature"

$canaryValues = [string[]]@(
    "CANARY-SERIAL-ZX927Q",
    "00112233-4455-6677-8899-aabbccddeeff",
    "02:11:22:33:44:55",
    "01234567-89ab-cdef-0123-456789abcdef",
    "CANARY-HOST-ZX927"
)
$canaryTail = [System.Text.Encoding]::ASCII.GetBytes($canaryValues -join "`0")
$privacyRaw = New-RawSmbios (New-Structure -Type 42 -Length 24 -Tail $canaryTail)
$privacyObs = @(ConvertTo-SmbiosInventory -RawBytes $privacyRaw)
$privacyJson = $privacyObs | ConvertTo-Json -Depth 6 -Compress
for ($i = 0; $i -lt $canaryValues.Count; $i++) {
    Assert-True ($privacyJson.IndexOf($canaryValues[$i], [System.StringComparison]::Ordinal) -lt 0) "Privacy canary $($i + 1) must not leak through reason, device, property, or any other field"
}
Assert-True (-not ($privacyJson -match "raw_bytes|raw_buffer|RawBytes|RawBuffer")) "JSON must not expose a raw-buffer property"
$rawHex = [BitConverter]::ToString($privacyRaw)
$rawBase64 = [Convert]::ToBase64String($privacyRaw)
$rawNumericPrefix = ($privacyRaw[0..15] -join ",")
Assert-True ($privacyJson.IndexOf($rawHex, [System.StringComparison]::Ordinal) -lt 0) "JSON must not expose the raw buffer as hexadecimal"
Assert-True ($privacyJson.IndexOf($rawBase64, [System.StringComparison]::Ordinal) -lt 0) "JSON must not expose the raw buffer as Base64"
Assert-True (-not $privacyJson.Contains($rawNumericPrefix)) "JSON must not expose the raw buffer as a byte array"
$rawValueProperties = @($privacyObs | ForEach-Object { $_.PSObject.Properties | Where-Object { $_.Value -is [byte[]] } })
Assert-Equal 0 $rawValueProperties.Count "No observation field may contain a byte array"

$raw = New-RawSmbios $unknown
$before = $raw.Clone()
[void](ConvertTo-SmbiosInventory -RawBytes $raw)
Assert-True ([System.Collections.StructuralComparisons]::StructuralEqualityComparer.Equals($before, $raw)) "Inspection must not mutate input"

$nvme = New-Object byte[] (48 + 4096)
[BitConverter]::GetBytes([uint32]48).CopyTo($nvme, 0)
[BitConverter]::GetBytes([uint32]4144).CopyTo($nvme, 4)
[BitConverter]::GetBytes([uint32]3).CopyTo($nvme, 8)
[BitConverter]::GetBytes([uint32]1).CopyTo($nvme, 12)
[BitConverter]::GetBytes([uint32]1).CopyTo($nvme, 16)
[BitConverter]::GetBytes([uint32]40).CopyTo($nvme, 24)
[BitConverter]::GetBytes([uint32]4096).CopyTo($nvme, 28)
$nvmeObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $nvme -Device "\\.\PhysicalDrive0"
Assert-Equal "NVME_IDENTIFY_CONTROLLER" $nvmeObs.observed_format "NVMe controller format"
Assert-Equal "SUPPORTED" $nvmeObs.parser_status "NVMe controller parser"
Assert-Equal "STORAGE" $nvmeObs.domain "Storage observation domain"
Assert-Equal 50 $nvmeObs.property "Storage property must be retained"

foreach ($protocolProperty in @(49, 67, 68)) {
    $protocolObs = Get-ObservedStorageFormat -PropertyId $protocolProperty -Buffer $nvme
    Assert-Equal "NVME_IDENTIFY_CONTROLLER" $protocolObs.observed_format "NVMe controller format for property $protocolProperty"
    Assert-Equal "SUPPORTED" $protocolObs.parser_status "NVMe controller parser for property $protocolProperty"
}

$descriptorCases = @(
    @{ Id = 0; Length = 40; Format = "STORAGE_DEVICE_DESCRIPTOR" },
    @{ Id = 2; Length = 12; Format = "STORAGE_DEVICE_ID_DESCRIPTOR" },
    @{ Id = 3; Length = 20; Format = "STORAGE_DEVICE_UNIQUE_IDENTIFIER" },
    @{ Id = 56; Length = 12; Format = "STORAGE_DEVICE_MANAGEMENT_STATUS" },
    @{ Id = 57; Length = 264; Format = "STORAGE_ADAPTER_SERIAL_NUMBER" }
)
foreach ($case in $descriptorCases) {
    $descriptorBuffer = New-Object byte[] $case.Length
    [BitConverter]::GetBytes([uint32]$case.Length).CopyTo($descriptorBuffer, 0)
    [BitConverter]::GetBytes([uint32]$case.Length).CopyTo($descriptorBuffer, 4)
    if ($case.Id -eq 57) {
        [System.Text.Encoding]::Unicode.GetBytes("ADAPTER-SERIAL").CopyTo($descriptorBuffer, 8)
    }
    $descriptorObs = Get-ObservedStorageFormat -PropertyId $case.Id -Buffer $descriptorBuffer
    Assert-Equal $case.Format $descriptorObs.observed_format "Descriptor format for property $($case.Id)"
    Assert-Equal "SUPPORTED" $descriptorObs.parser_status "Descriptor parser for property $($case.Id)"
}

$invalidUtf16Adapter = New-Object byte[] 264
[BitConverter]::GetBytes([uint32]264).CopyTo($invalidUtf16Adapter, 0)
[BitConverter]::GetBytes([uint32]264).CopyTo($invalidUtf16Adapter, 4)
[BitConverter]::GetBytes([uint16]0xD800).CopyTo($invalidUtf16Adapter, 8)
$invalidUtf16Obs = Get-ObservedStorageFormat -PropertyId 57 -Buffer $invalidUtf16Adapter
Assert-Equal "MALFORMED" $invalidUtf16Obs.parser_status "Property 57 must reject an unpaired UTF-16 surrogate"
Assert-True ($invalidUtf16Obs.reason -match "UTF-16") "Property 57 invalid UTF-16 reason"

$unterminatedAdapter = New-Object byte[] 264
[BitConverter]::GetBytes([uint32]264).CopyTo($unterminatedAdapter, 0)
[BitConverter]::GetBytes([uint32]264).CopyTo($unterminatedAdapter, 4)
for ($i = 0; $i -lt 128; $i++) { $unterminatedAdapter[8 + $i * 2] = 0x41 }
$unterminatedAdapterObs = Get-ObservedStorageFormat -PropertyId 57 -Buffer $unterminatedAdapter
Assert-Equal "MALFORMED" $unterminatedAdapterObs.parser_status "Property 57 must require an in-bounds UTF-16 terminator"

$descriptorCanary = "CANARY-DESCRIPTOR-VARIABLE-DATA-ZX927"
$descriptorTail = [System.Text.Encoding]::ASCII.GetBytes($descriptorCanary)
$descriptorWithData = New-Object byte[] (40 + $descriptorTail.Length)
[BitConverter]::GetBytes([uint32]40).CopyTo($descriptorWithData, 0)
[BitConverter]::GetBytes([uint32]$descriptorWithData.Length).CopyTo($descriptorWithData, 4)
$descriptorTail.CopyTo($descriptorWithData, 40)
$descriptorWithDataObs = Get-ObservedStorageFormat -PropertyId 0 -Buffer $descriptorWithData
Assert-Equal "STORAGE_DEVICE_DESCRIPTOR" $descriptorWithDataObs.observed_format "Descriptor with appended data must retain its format"
Assert-Equal "SUPPORTED" $descriptorWithDataObs.parser_status "Size greater than Version must allow appended descriptor data"
$descriptorWithDataJson = $descriptorWithDataObs | ConvertTo-Json -Depth 6 -Compress
Assert-True ($descriptorWithDataJson.IndexOf($descriptorCanary, [System.StringComparison]::Ordinal) -lt 0) "Appended descriptor data must not be serialized"
Assert-True (-not ($descriptorWithDataJson -match "raw_bytes|raw_buffer|RawBytes|RawBuffer")) "Descriptor with data must not expose a raw-buffer property"
Assert-True ($descriptorWithDataJson.IndexOf([BitConverter]::ToString($descriptorWithData), [System.StringComparison]::Ordinal) -lt 0) "Descriptor with data must not expose hexadecimal raw data"
Assert-True ($descriptorWithDataJson.IndexOf([Convert]::ToBase64String($descriptorWithData), [System.StringComparison]::Ordinal) -lt 0) "Descriptor with data must not expose Base64 raw data"

$shortDescriptor = Get-ObservedStorageFormat -PropertyId 0 -Buffer (New-Object byte[] 39)
Assert-Equal "MALFORMED" $shortDescriptor.parser_status "Short descriptor header must be rejected"

$hostile = $nvme.Clone()
[BitConverter]::GetBytes([uint32]::MaxValue).CopyTo($hostile, 24)
$hostileBefore = $hostile.Clone()
$hostileObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $hostile
Assert-Equal "MALFORMED" $hostileObs.parser_status "Hostile protocol offset must be rejected"
Assert-True ([System.Collections.StructuralComparisons]::StructuralEqualityComparer.Equals($hostileBefore, $hostile)) "Storage inspection must not mutate input"

$unknownProp = Get-ObservedStorageFormat -PropertyId 58 -Buffer ([byte[]](1,2,3,4))
Assert-Equal "UNSUPPORTED" $unknownProp.parser_status "Unknown property must not be guessed"

$nvmeNamespace = $nvme.Clone()
[BitConverter]::GetBytes([uint32]0).CopyTo($nvmeNamespace, 16)
$nvmeNamespaceObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $nvmeNamespace
Assert-Equal "NVME_IDENTIFY_NAMESPACE" $nvmeNamespaceObs.observed_format "NVMe namespace request must be classified"
Assert-Equal "NOT_PROBED" $nvmeNamespaceObs.parser_status "NVMe namespace request must not be probed"

$nvmeOther = $nvme.Clone()
[BitConverter]::GetBytes([uint32]2).CopyTo($nvmeOther, 16)
$nvmeOtherObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $nvmeOther
Assert-Equal "NOT_PROBED" $nvmeOtherObs.parser_status "Other NVMe Identify requests must not be probed"

$nvmeLog = $nvme.Clone()
[BitConverter]::GetBytes([uint32]2).CopyTo($nvmeLog, 12)
$nvmeLogObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $nvmeLog
Assert-Equal "NOT_PROBED" $nvmeLogObs.parser_status "NVMe log-page requests must not be probed"

$ata = $nvme.Clone()
[BitConverter]::GetBytes([uint32]2).CopyTo($ata, 8)
$ataObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $ata
Assert-Equal "ATA_IDENTIFY_DEVICE" $ataObs.observed_format "ATA request must be classified"
Assert-Equal "NOT_PROBED" $ataObs.parser_status "ATA PassThrough requests must not be probed"

$scsi = $nvme.Clone()
[BitConverter]::GetBytes([uint32]1).CopyTo($scsi, 8)
$scsiObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $scsi
Assert-Equal "NOT_PROBED" $scsiObs.parser_status "SCSI PassThrough requests must not be probed"

$smart = $nvme.Clone()
[BitConverter]::GetBytes([uint32]2).CopyTo($smart, 8)
[BitConverter]::GetBytes([uint32]2).CopyTo($smart, 12)
[BitConverter]::GetBytes([uint32]0xB0).CopyTo($smart, 16)
$smartObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $smart
Assert-Equal "NOT_PROBED" $smartObs.parser_status "SMART requests must not be probed"

$zeroVersion = $nvme.Clone()
[BitConverter]::GetBytes([uint32]0).CopyTo($zeroVersion, 0)
$zeroVersionObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $zeroVersion
Assert-Equal "MALFORMED" $zeroVersionObs.parser_status "Zero descriptor Version must be rejected"

$zeroSize = $nvme.Clone()
[BitConverter]::GetBytes([uint32]0).CopyTo($zeroSize, 4)
$zeroSizeObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $zeroSize
Assert-Equal "MALFORMED" $zeroSizeObs.parser_status "Zero descriptor Size must be rejected"

$zeroDescriptor = New-Object byte[] 40
$zeroDescriptorObs = Get-ObservedStorageFormat -PropertyId 0 -Buffer $zeroDescriptor
Assert-Equal "MALFORMED" $zeroDescriptorObs.parser_status "All-zero non-protocol descriptor must be rejected"

$inconsistentHeader = $nvme.Clone()
[BitConverter]::GetBytes([uint32]44).CopyTo($inconsistentHeader, 4)
$inconsistentHeaderObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $inconsistentHeader
Assert-Equal "MALFORMED" $inconsistentHeaderObs.parser_status "Protocol Size smaller than Version must be rejected"

$inconsistentDescriptor = New-Object byte[] 40
[BitConverter]::GetBytes([uint32]40).CopyTo($inconsistentDescriptor, 0)
[BitConverter]::GetBytes([uint32]36).CopyTo($inconsistentDescriptor, 4)
$inconsistentDescriptorObs = Get-ObservedStorageFormat -PropertyId 0 -Buffer $inconsistentDescriptor
Assert-Equal "MALFORMED" $inconsistentDescriptorObs.parser_status "Descriptor Size smaller than Version must be rejected"

$versionBeyondBuffer = $nvme.Clone()
[BitConverter]::GetBytes([uint32]($nvme.Length + 1)).CopyTo($versionBeyondBuffer, 0)
$versionBeyondBufferObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $versionBeyondBuffer
Assert-Equal "MALFORMED" $versionBeyondBufferObs.parser_status "Version beyond the returned buffer must be rejected"

$sizeBeyondBuffer = $nvme.Clone()
[BitConverter]::GetBytes([uint32]($nvme.Length + 1)).CopyTo($sizeBeyondBuffer, 4)
$sizeBeyondBufferObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $sizeBeyondBuffer
Assert-Equal "MALFORMED" $sizeBeyondBufferObs.parser_status "Size beyond the returned buffer must be rejected"

$oversizedDescriptor = New-Object byte[] 40
[BitConverter]::GetBytes([uint32]41).CopyTo($oversizedDescriptor, 0)
[BitConverter]::GetBytes([uint32]41).CopyTo($oversizedDescriptor, 4)
$oversizedDescriptorObs = Get-ObservedStorageFormat -PropertyId 0 -Buffer $oversizedDescriptor
Assert-Equal "MALFORMED" $oversizedDescriptorObs.parser_status "Descriptor larger than its buffer must be rejected"

$undersizedHeader = $nvme.Clone()
[BitConverter]::GetBytes([uint32]40).CopyTo($undersizedHeader, 0)
[BitConverter]::GetBytes([uint32]40).CopyTo($undersizedHeader, 4)
$undersizedHeaderObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $undersizedHeader
Assert-Equal "MALFORMED" $undersizedHeaderObs.parser_status "Descriptor fields below the required structure size must be rejected"

$sizePayloadMismatch = $nvme.Clone()
[BitConverter]::GetBytes([uint32]4096).CopyTo($sizePayloadMismatch, 4)
$sizePayloadMismatchObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $sizePayloadMismatch
Assert-Equal "MALFORMED" $sizePayloadMismatchObs.parser_status "Protocol Size must match dataStart plus payload length"

$sizeBeyondPayload = New-Object byte[] ($nvme.Length + 8)
$nvme.CopyTo($sizeBeyondPayload, 0)
[BitConverter]::GetBytes([uint32]($nvme.Length + 1)).CopyTo($sizeBeyondPayload, 4)
$sizeBeyondPayloadObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $sizeBeyondPayload
Assert-Equal "MALFORMED" $sizeBeyondPayloadObs.parser_status "Protocol Size exceeding the declared payload bounds must be rejected"

$overlappingNvme = $nvme.Clone()
[BitConverter]::GetBytes([uint32]64).CopyTo($overlappingNvme, 0)
$overlappingNvmeObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $overlappingNvme
Assert-Equal "MALFORMED" $overlappingNvmeObs.parser_status "NVMe payload must not overlap the fixed structure"

$extendedNvme = New-Object byte[] (64 + 4096)
$nvme.CopyTo($extendedNvme, 0)
[BitConverter]::GetBytes([uint32]64).CopyTo($extendedNvme, 0)
[BitConverter]::GetBytes([uint32]$extendedNvme.Length).CopyTo($extendedNvme, 4)
[BitConverter]::GetBytes([uint32]56).CopyTo($extendedNvme, 24)
$extendedNvmeObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $extendedNvme
Assert-Equal "NVME_IDENTIFY_CONTROLLER" $extendedNvmeObs.observed_format "Extended NVMe descriptor must retain its format"
Assert-Equal "SUPPORTED" $extendedNvmeObs.parser_status "NVMe dataStart equal to Version must be supported"

$shortAta = [byte[]]($ata[0..19])
$shortAtaObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $shortAta
Assert-Equal "NOT_PROBED" $shortAtaObs.parser_status "Identifiable ATA in a twenty-byte buffer must be NOT_PROBED"

$shortScsi = [byte[]]($scsi[0..19])
$shortScsiObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $shortScsi
Assert-Equal "NOT_PROBED" $shortScsiObs.parser_status "Identifiable SCSI in a twenty-byte buffer must be NOT_PROBED"

$shortSmart = [byte[]]($smart[0..19])
$shortSmartObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $shortSmart
Assert-Equal "NOT_PROBED" $shortSmartObs.parser_status "Identifiable SMART in a twenty-byte buffer must be NOT_PROBED"

$unclassifiableProtocol = [byte[]]($ata[0..18])
$unclassifiableProtocolObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $unclassifiableProtocol
Assert-Equal "MALFORMED" $unclassifiableProtocolObs.parser_status "Nineteen bytes are insufficient to classify a protocol request"

$shortNvmeController = [byte[]]($nvme[0..19])
$shortNvmeControllerObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $shortNvmeController
Assert-Equal "MALFORMED" $shortNvmeControllerObs.parser_status "Identified NVMe controller request still requires its full fixed header"

$minimumCases = @(
    @{ Id = 0; Length = 40 }, @{ Id = 2; Length = 12 }, @{ Id = 3; Length = 20 },
    @{ Id = 49; Length = 48 }, @{ Id = 50; Length = 48 }, @{ Id = 56; Length = 12 },
    @{ Id = 57; Length = 264 }, @{ Id = 67; Length = 48 }, @{ Id = 68; Length = 48 }
)
foreach ($case in $minimumCases) {
    $minimumBuffer = New-Object byte[] ($case.Length - 1)
    [BitConverter]::GetBytes([uint32]($case.Length - 1)).CopyTo($minimumBuffer, 0)
    [BitConverter]::GetBytes([uint32]($case.Length - 1)).CopyTo($minimumBuffer, 4)
    if ($case.Id -in @(49, 50, 67, 68)) {
        [BitConverter]::GetBytes([uint32]3).CopyTo($minimumBuffer, 8)
        [BitConverter]::GetBytes([uint32]1).CopyTo($minimumBuffer, 12)
        [BitConverter]::GetBytes([uint32]1).CopyTo($minimumBuffer, 16)
    }
    $minimumObs = Get-ObservedStorageFormat -PropertyId $case.Id -Buffer $minimumBuffer
    Assert-Equal "MALFORMED" $minimumObs.parser_status "Property $($case.Id) must reject a minimum-minus-one buffer"
}

foreach ($unsupportedProperty in @(1, 4, 48, 51, 55, 66, 69)) {
    $unsupportedObs = Get-ObservedStorageFormat -PropertyId $unsupportedProperty -Buffer $nvme
    Assert-Equal "UNSUPPORTED" $unsupportedObs.parser_status "Neighboring property $unsupportedProperty must remain unsupported"
}

$ataBadOffset = $ata.Clone()
[BitConverter]::GetBytes([uint32]::MaxValue).CopyTo($ataBadOffset, 24)
$ataBadOffsetObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $ataBadOffset
Assert-Equal "NOT_PROBED" $ataBadOffsetObs.parser_status "ATA with a hostile offset must remain NOT_PROBED"

$scsiTruncated = $scsi.Clone()
[BitConverter]::GetBytes([uint32]::MaxValue).CopyTo($scsiTruncated, 28)
$scsiTruncatedObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $scsiTruncated
Assert-Equal "NOT_PROBED" $scsiTruncatedObs.parser_status "SCSI with excessive data length must remain NOT_PROBED"

$smartInvalid = $smart.Clone()
[BitConverter]::GetBytes([uint32]::MaxValue).CopyTo($smartInvalid, 24)
[BitConverter]::GetBytes([uint32]::MaxValue).CopyTo($smartInvalid, 28)
$smartInvalidObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $smartInvalid
Assert-Equal "NOT_PROBED" $smartInvalidObs.parser_status "SMART with invalid offset and length must remain NOT_PROBED"

$ataInvalidHeader = $ata.Clone()
[BitConverter]::GetBytes([uint32]0).CopyTo($ataInvalidHeader, 0)
[BitConverter]::GetBytes([uint32]0).CopyTo($ataInvalidHeader, 4)
[BitConverter]::GetBytes([uint32]::MaxValue).CopyTo($ataInvalidHeader, 24)
$ataInvalidHeaderObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $ataInvalidHeader
Assert-Equal "NOT_PROBED" $ataInvalidHeaderObs.parser_status "NOT_PROBED must take priority over protocol header validation"

$truncatedProtocol = $nvme.Clone()
[BitConverter]::GetBytes([uint32]8192).CopyTo($truncatedProtocol, 28)
$truncatedProtocolObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $truncatedProtocol
Assert-Equal "PARTIAL" $truncatedProtocolObs.parser_status "Truncated protocol payload must be partial"

$shortIdentify = $nvme.Clone()
[BitConverter]::GetBytes([uint32]512).CopyTo($shortIdentify, 28)
$shortIdentifyObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $shortIdentify
Assert-Equal "PARTIAL" $shortIdentifyObs.parser_status "Short NVMe Identify Controller payload must be partial"

$storageCanaryValues = [string[]]@(
    "CANARY-STORAGE-SERIAL-ZX927Q",
    "00112233-4455-6677-8899-aabbccddeeff",
    "02:11:22:33:44:55",
    "CANARY-GPT-01234567-89ab-cdef-0123-456789abcdef",
    "CANARY-STORAGE-HOST-ZX927"
)
$storageCanaryBytes = [System.Text.Encoding]::ASCII.GetBytes($storageCanaryValues -join "|")
$storagePrivacy = $nvme.Clone()
$storageCanaryBytes.CopyTo($storagePrivacy, 48)
$storagePrivacyObs = Get-ObservedStorageFormat -PropertyId 50 -Buffer $storagePrivacy
Assert-Equal "SUPPORTED" $storagePrivacyObs.parser_status "NVMe with real appended Identify data must be supported"
$storagePrivacyJson = $storagePrivacyObs | ConvertTo-Json -Depth 6 -Compress
for ($i = 0; $i -lt $storageCanaryValues.Count; $i++) {
    Assert-True ($storagePrivacyJson.IndexOf($storageCanaryValues[$i], [System.StringComparison]::Ordinal) -lt 0) "Storage privacy canary $($i + 1) must not leak"
}
Assert-True (-not ($storagePrivacyJson -match "raw_bytes|raw_buffer|RawBytes|RawBuffer")) "Storage JSON must not expose a raw-buffer property"
$storageRawHex = [BitConverter]::ToString($storagePrivacy)
$storageRawBase64 = [Convert]::ToBase64String($storagePrivacy)
$storageRawNumericPrefix = ($storagePrivacy[0..15] -join ",")
Assert-True ($storagePrivacyJson.IndexOf($storageRawHex, [System.StringComparison]::Ordinal) -lt 0) "Storage JSON must not expose hexadecimal raw data"
Assert-True ($storagePrivacyJson.IndexOf($storageRawBase64, [System.StringComparison]::Ordinal) -lt 0) "Storage JSON must not expose Base64 raw data"
Assert-True (-not $storagePrivacyJson.Contains($storageRawNumericPrefix)) "Storage JSON must not expose a raw byte array"
$storageRawValueProperties = @($storagePrivacyObs.PSObject.Properties | Where-Object { $_.Value -is [byte[]] })
Assert-Equal 0 $storageRawValueProperties.Count "Storage observations must not contain byte arrays"

$fakeRaw = New-RawSmbios $unknown
$fakeSmbios = { [pscustomobject]@{ Status="OBSERVED"; RawBytes=$fakeRaw; Reason="" } }
$fakeDisks = { @(
    [pscustomobject]@{ Path="\\.\PhysicalDrive0"; DeviceId="0"; BusType="NVMe" },
    [pscustomobject]@{ Path="\\.\PhysicalDrive1"; DeviceId="1"; BusType="SATA" }
) }
$script:fakePropertyCalls = @()
$fakeProperty = {
    param($Path, $PropertyId)
    $script:fakePropertyCalls += ,([pscustomobject]@{ Path=$Path; PropertyId=[uint32]$PropertyId })
    if ($PropertyId -eq 50) { return [pscustomobject]@{ Status="OBSERVED"; RawBytes=$nvme; Reason="" } }
    return [pscustomobject]@{ Status="UNSUPPORTED"; RawBytes=@(); Reason="Simulated unsupported property" }
}
$report = Invoke-MultiPcDiscovery -SmbiosProvider $fakeSmbios -DiskProvider $fakeDisks -PropertyProvider $fakeProperty
Assert-Equal 1 @($report.observations | Where-Object { $_.domain -eq "UEFI" }).Count "UEFI must have one explicit non-observable status"
Assert-Equal 1 @($report.observations | Where-Object { $_.device -eq "\\.\PhysicalDrive1" -and $_.property -eq 50 }).Count "Second disk must include property 50"
$expectedProperties = @(0, 2, 3, 49, 50, 56, 57, 67, 68)
$expectedNotProbed = @("IOCTL_STORAGE_PROTOCOL_COMMAND", "SMART_RCV_DRIVE_DATA", "IOCTL_ATA_PASS_THROUGH", "IOCTL_ATA_PASS_THROUGH_DIRECT", "IOCTL_SCSI_PASS_THROUGH", "IOCTL_SCSI_PASS_THROUGH_DIRECT", "IOCTL_SCSI_MINIPORT", "IOCTL_SCSI_GET_INQUIRY_DATA")
foreach ($diskPath in @("\\.\PhysicalDrive0", "\\.\PhysicalDrive1")) {
    foreach ($propertyId in $expectedProperties) {
        Assert-Equal 1 @($report.observations | Where-Object { $_.device -eq $diskPath -and $null -ne $_.property -and [uint32]$_.property -eq $propertyId }).Count "Property $propertyId must be reported once for $diskPath"
        Assert-Equal 1 @($script:fakePropertyCalls | Where-Object { $_.Path -eq $diskPath -and $_.PropertyId -eq $propertyId }).Count "Provider must receive property $propertyId and path $diskPath"
    }
    foreach ($ioctl in $expectedNotProbed) {
        $notProbedObs = @($report.observations | Where-Object { $_.device -eq $diskPath -and $_.ioctl -eq $ioctl })
        Assert-Equal 1 $notProbedObs.Count "$ioctl must be reported once for $diskPath"
        Assert-Equal "NOT_PROBED" $notProbedObs[0].parser_status "$ioctl must remain NOT_PROBED for $diskPath"
    }
}
Assert-Equal 18 $script:fakePropertyCalls.Count "Two disks must produce exactly eighteen property calls"
$json = $report | ConvertTo-Json -Depth 8
Assert-True ($json -notmatch "CDA7N|YF0W|MachineGuid|SerialNumber|raw_bytes") "JSON must not contain identifiers or raw buffers"

$existing = Join-Path ([System.IO.Path]::GetTempPath()) "existing-discovery-$PID-$([guid]::NewGuid().ToString('N')).json"
Set-Content -LiteralPath $existing -Value "keep" -Encoding UTF8
$existingException = $null
try { Write-DiscoveryReport -Report $report -Path $existing } catch { $existingException = $_.Exception }
Assert-True ($null -ne $existingException) "Existing JSON must never be overwritten"
Assert-True ($existingException -is [System.IO.IOException]) "CreateNew collision must surface as IOException"
Assert-Equal "keep" (Get-Content -LiteralPath $existing -Raw).Trim() "Existing JSON content must remain unchanged"
Remove-Item -LiteralPath $existing -Force

$deniedProperty = { param($Path, $PropertyId) [pscustomobject]@{ Status="ACCESS_DENIED"; RawBytes=@(); Reason="Simulated denial" } }
$denied = Invoke-MultiPcDiscovery -SmbiosProvider $fakeSmbios -DiskProvider $fakeDisks -PropertyProvider $deniedProperty
Assert-True $denied.collection_incomplete "Access denied must make collection incomplete"

$emptyDisks = { @() }
$missingParserReport = Invoke-MultiPcDiscovery -SmbiosProvider $fakeSmbios -DiskProvider $emptyDisks -PropertyProvider $fakeProperty
Assert-True (-not $missingParserReport.collection_incomplete) "MISSING_PARSER alone must remain non-fatal"

$malformedSmbios = { [pscustomobject]@{ Status="OBSERVED"; RawBytes=$truncated; Reason="" } }
$malformedSmbiosReport = Invoke-MultiPcDiscovery -SmbiosProvider $malformedSmbios -DiskProvider $emptyDisks -PropertyProvider $fakeProperty
Assert-True $malformedSmbiosReport.collection_incomplete "MALFORMED SMBIOS must make collection incomplete"

$malformedStorageProperty = {
    param($Path, $PropertyId)
    if ($PropertyId -eq 0) { return [pscustomobject]@{ Status="OBSERVED"; RawBytes=([byte[]](1,2,3)); Reason="" } }
    return [pscustomobject]@{ Status="UNSUPPORTED"; RawBytes=@(); Reason="" }
}
$malformedStorageReport = Invoke-MultiPcDiscovery -SmbiosProvider $fakeSmbios -DiskProvider $fakeDisks -PropertyProvider $malformedStorageProperty
Assert-True $malformedStorageReport.collection_incomplete "MALFORMED storage must make collection incomplete"

$script:nativeSpyCalls = @()
$nativeSpy = {
    param($Path, $PropertyId)
    $script:nativeSpyCalls += ,([pscustomobject]@{ Path=$Path; PropertyId=[uint32]$PropertyId })
    return ,([byte[]](1, 2, 3))
}
foreach ($propertyId in $expectedProperties) {
    $nativeAllowed = $null
    try {
        $nativeAllowed = Read-StoragePropertyInventory -Path "\\.\PhysicalDrive0" -PropertyId $propertyId -NativeQueryProvider $nativeSpy
    } catch { }
    Assert-Equal "OBSERVED" $nativeAllowed.Status "Allowed native property $propertyId must reach the injected native provider"
}
foreach ($propertyId in @(1, 4, 48, 51, 55, 58, 66, 69, [uint32]::MaxValue)) {
    $nativeDenied = $null
    try {
        $nativeDenied = Read-StoragePropertyInventory -Path "\\.\PhysicalDrive0" -PropertyId $propertyId -NativeQueryProvider $nativeSpy
    } catch { }
    Assert-Equal "UNSUPPORTED" $nativeDenied.Status "Forbidden native property $propertyId must be rejected before any query"
    Assert-Equal 0 @($nativeDenied.RawBytes).Count "Forbidden native property $propertyId must not return a buffer"
}
Assert-Equal $expectedProperties.Count $script:nativeSpyCalls.Count "Native provider must receive exactly the nine allowlisted properties"
for ($i = 0; $i -lt $expectedProperties.Count; $i++) {
    Assert-Equal $expectedProperties[$i] $script:nativeSpyCalls[$i].PropertyId "Native allowlist order and value at index $i"
}

$reviewTemp = Join-Path ([System.IO.Path]::GetTempPath()) "discovery-review-$PID-$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $reviewTemp -Force | Out-Null
function Assert-TextExcludesCanaries([string]$Text, [string[]]$Canaries, [string]$Message) {
    foreach ($canary in $Canaries) {
        Assert-True ($Text.IndexOf($canary, [System.StringComparison]::OrdinalIgnoreCase) -lt 0) $Message
    }
}
try {
    $jsonOutput = Join-Path $reviewTemp "CANARY-OUTPUT-PATH-report.json"
    $jsonConsole = Join-Path $reviewTemp "json-console.txt"
    $jsonReport = Invoke-MultiPcDiscovery -OutputPath $jsonOutput -SmbiosProvider $fakeSmbios -DiskProvider $fakeDisks -PropertyProvider $fakeProperty 6>$jsonConsole
    Assert-True (Test-Path -LiteralPath $jsonOutput) "A new JSON report must be created successfully"
    $writtenReport = Get-Content -LiteralPath $jsonOutput -Raw | ConvertFrom-Json
    Assert-Equal 1 $writtenReport.schema_version "Written JSON schema version"
    Assert-True $writtenReport.read_only "Written JSON must remain marked read-only"
    Assert-Equal $jsonReport.observations.Count $writtenReport.observations.Count "Written JSON must contain every observation"
    $jsonBytes = [System.IO.File]::ReadAllBytes($jsonOutput)
    Assert-True (-not ($jsonBytes.Length -ge 3 -and $jsonBytes[0] -eq 0xEF -and $jsonBytes[1] -eq 0xBB -and $jsonBytes[2] -eq 0xBF)) "JSON output must be UTF-8 without BOM"
    Assert-TextExcludesCanaries (Get-Content -LiteralPath $jsonConsole -Raw) @("CANARY-OUTPUT-PATH") "Console must not echo an external output path"

    $beforeCollision = Get-Content -LiteralPath $jsonOutput -Raw
    $collisionException = $null
    try { Write-DiscoveryReport -Report $jsonReport -Path $jsonOutput } catch { $collisionException = $_.Exception }
    Assert-True ($collisionException -is [System.IO.IOException]) "A collision at write time must throw IOException"
    Assert-Equal $beforeCollision (Get-Content -LiteralPath $jsonOutput -Raw) "A write-time collision must leave existing content unchanged"

    $faultFactory = { param($TempPath) [DiscoveryFaultStream]::new($TempPath) }
    foreach ($fault in @("Write", "Flush", "Dispose")) {
        [DiscoveryFaultStream]::Fault = $fault
        $faultPath = Join-Path $reviewTemp "CANARY-$fault-FINAL.json"
        $beforeFaultFiles = @(Get-ChildItem -LiteralPath $reviewTemp -File | ForEach-Object Name)
        $faultException = $null
        try {
            Write-DiscoveryReport -Report $jsonReport -Path $faultPath -StreamFactory $faultFactory
        } catch { $faultException = $_.Exception }
        Assert-True ($faultException -is [System.IO.IOException]) "$fault failure must surface as IOException"
        Assert-True (-not (Test-Path -LiteralPath $faultPath)) "$fault failure must never publish a partial final file"
        $afterFaultFiles = @(Get-ChildItem -LiteralPath $reviewTemp -File | ForEach-Object Name)
        Assert-Equal ($beforeFaultFiles -join ",") ($afterFaultFiles -join ",") "$fault failure must clean its temporary file"
        Assert-TextExcludesCanaries $faultException.Message @("CANARY", "C:\private", $faultPath) "$fault failure must redact stream and path details"
    }
    [DiscoveryFaultStream]::Fault = ""

    $writeError = $null
    try { Write-DiscoveryReport -Report $jsonReport -Path (Join-Path $reviewTemp "missing\report.json") } catch { $writeError = $_.Exception }
    Assert-True ($null -ne $writeError) "A report write error must be surfaced"

    $reviewCanaries = [string[]]@(
        "CANARY-SMBIOS-EXCEPTION-ZX927",
        "CANARY-SMBIOS-REASON-ZX927",
        "CANARY-DISK-EXCEPTION-ZX927",
        "CANARY-PROPERTY-REASON-ZX927",
        "CANARY-PROPERTY-EXCEPTION-ZX927",
        "CANARY-NATIVE-EXCEPTION-ZX927",
        "CANARY-DEVICE-PATH-ZX927"
    )
    $privacySmbios = { throw "CANARY-SMBIOS-EXCEPTION-ZX927 C:\private\smbios" }
    $privacyProperty = {
        param($Path, $PropertyId)
        if ($PropertyId -eq 0) { return [pscustomobject]@{ Status="ACCESS_DENIED"; RawBytes=@(); Reason="CANARY-PROPERTY-REASON-ZX927 \\.\PhysicalDrivePrivate" } }
        if ($PropertyId -eq 2) { throw "CANARY-PROPERTY-EXCEPTION-ZX927 C:\private\storage" }
        return [pscustomobject]@{ Status="UNSUPPORTED"; RawBytes=@(); Reason="CANARY-PROPERTY-REASON-ZX927" }
    }
    $oneDisk = { @([pscustomobject]@{ Path="\\.\PhysicalDrive0"; DeviceId="0"; BusType="NVMe" }) }
    $privacyConsole = Join-Path $reviewTemp "privacy-console.txt"
    $privacyReport = Invoke-MultiPcDiscovery -SmbiosProvider $privacySmbios -DiskProvider $oneDisk -PropertyProvider $privacyProperty 6>$privacyConsole
    $privacyJson = $privacyReport | ConvertTo-Json -Depth 8
    $privacyObservations = $privacyReport.observations | ForEach-Object { $_.PSObject.Properties.Value } | Out-String
    Assert-TextExcludesCanaries $privacyJson $reviewCanaries "Provider errors must not leak into JSON"
    Assert-TextExcludesCanaries $privacyObservations $reviewCanaries "Provider errors must not leak into observations"
    Assert-TextExcludesCanaries (Get-Content -LiteralPath $privacyConsole -Raw) $reviewCanaries "Provider errors must not leak into console"
    Assert-Equal "UNAVAILABLE" $privacyReport.observations[0].parser_status "SMBIOS exceptions must retain a useful unavailable status"
    Assert-Equal "ACCESS_DENIED" @($privacyReport.observations | Where-Object { $_.property -eq 0 })[0].parser_status "Access denied status must survive reason redaction"
    Assert-Equal "UNAVAILABLE" @($privacyReport.observations | Where-Object { $_.property -eq 2 })[0].parser_status "Provider exceptions must become unavailable"

    $diskErrorConsole = Join-Path $reviewTemp "disk-error-console.txt"
    $diskErrorSmbios = { [pscustomobject]@{ Status="UNAVAILABLE"; RawBytes=@(); Reason="CANARY-SMBIOS-REASON-ZX927" } }
    $diskErrorProvider = { throw "CANARY-DISK-EXCEPTION-ZX927 C:\private\disks" }
    $diskErrorReport = Invoke-MultiPcDiscovery -SmbiosProvider $diskErrorSmbios -DiskProvider $diskErrorProvider -PropertyProvider $fakeProperty 6>$diskErrorConsole
    Assert-TextExcludesCanaries ($diskErrorReport | ConvertTo-Json -Depth 8) $reviewCanaries "SMBIOS reasons and disk exceptions must not leak into JSON"
    Assert-TextExcludesCanaries ($diskErrorReport.observations | Out-String) $reviewCanaries "SMBIOS reasons and disk exceptions must not leak into observations"
    Assert-TextExcludesCanaries (Get-Content -LiteralPath $diskErrorConsole -Raw) $reviewCanaries "SMBIOS reasons and disk exceptions must not leak into console"

    $nativeExceptionProvider = { param($Path, $PropertyId) throw "CANARY-NATIVE-EXCEPTION-ZX927" }
    $nativeExceptionResult = Read-StoragePropertyInventory -Path "\\.\PhysicalDrive0" -PropertyId 0 -NativeQueryProvider $nativeExceptionProvider
    Assert-Equal "UNAVAILABLE" $nativeExceptionResult.Status "Native provider exceptions must become unavailable"
    Assert-TextExcludesCanaries $nativeExceptionResult.Reason $reviewCanaries "Native exception messages must not be copied"

    $script:invalidPathCalls = 0
    $invalidPathProperty = { param($Path, $PropertyId) $script:invalidPathCalls++; return [pscustomobject]@{ Status="UNSUPPORTED"; RawBytes=@(); Reason="" } }
    $invalidPathDisk = { @([pscustomobject]@{ Path="\\.\PhysicalDrive0-CANARY-DEVICE-PATH-ZX927"; DeviceId="x"; BusType="x" }) }
    $invalidPathConsole = Join-Path $reviewTemp "invalid-path-console.txt"
    $invalidPathReport = Invoke-MultiPcDiscovery -SmbiosProvider $fakeSmbios -DiskProvider $invalidPathDisk -PropertyProvider $invalidPathProperty 6>$invalidPathConsole
    Assert-Equal 0 $script:invalidPathCalls "An invalid external device path must never reach the property provider"
    Assert-TextExcludesCanaries ($invalidPathReport | ConvertTo-Json -Depth 8) $reviewCanaries "External device paths must not leak into JSON"
    Assert-TextExcludesCanaries ($invalidPathReport.observations | Out-String) $reviewCanaries "External device paths must not leak into observations"
    Assert-TextExcludesCanaries (Get-Content -LiteralPath $invalidPathConsole -Raw) $reviewCanaries "External device paths must not leak into console"

    $cliRoot = Join-Path $reviewTemp "cli"
    $cliTools = Join-Path $cliRoot "tools"
    New-Item -ItemType Directory -Path $cliTools -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot "..\install.ps1") -Destination (Join-Path $cliRoot "install.ps1")
    @'
function Invoke-MultiPcDiscovery {
    param([string]$OutputPath = "")
    if ($env:DISCOVERY_TEST_SCENARIO -eq "write-error") {
        throw [System.IO.IOException]::new("CANARY-CLI-WRITE-EXCEPTION-ZX927 C:\private\report")
    }
    if ($OutputPath) {
        [System.IO.File]::WriteAllText($OutputPath, '{"provider":"stub"}')
    }
    return [pscustomobject]@{ collection_incomplete = ($env:DISCOVERY_TEST_SCENARIO -eq "incomplete") }
}
'@ | Set-Content -LiteralPath (Join-Path $cliTools "discover.ps1") -Encoding UTF8
    function Invoke-DiscoveryCliStub([string]$Root, [string]$Scenario, [string]$ReportPath = "") {
        $env:DISCOVERY_TEST_SCENARIO = $Scenario
        $cliArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", (Join-Path $Root "install.ps1"), "-Mode", "discover")
        if ($ReportPath) { $cliArgs += @("-OutputPath", $ReportPath) }
        $previousErrorAction = $ErrorActionPreference
        try {
            $ErrorActionPreference = "Continue"
            $text = & powershell.exe @cliArgs 2>&1 | Out-String
            $code = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $previousErrorAction
        }
        return [pscustomobject]@{ ExitCode=$code; Text=$text }
    }
    $previousScenario = $env:DISCOVERY_TEST_SCENARIO
    try {
        $cliJson = Join-Path $reviewTemp "cli-report.json"
        $cliComplete = Invoke-DiscoveryCliStub -Root $cliRoot -Scenario "complete" -ReportPath $cliJson
        Assert-Equal 0 $cliComplete.ExitCode "CLI complete discovery must exit zero"
        Assert-True (Test-Path -LiteralPath $cliJson) "CLI must forward OutputPath to the provider"
        Assert-Equal '{"provider":"stub"}' (Get-Content -LiteralPath $cliJson -Raw).Trim() "CLI stub must receive the exact output path"

        $cliIncomplete = Invoke-DiscoveryCliStub -Root $cliRoot -Scenario "incomplete"
        Assert-Equal 2 $cliIncomplete.ExitCode "CLI incomplete discovery must exit two"

        $cliError = Invoke-DiscoveryCliStub -Root $cliRoot -Scenario "write-error"
        Assert-Equal 1 $cliError.ExitCode "CLI write errors must exit one"
        Assert-TextExcludesCanaries $cliError.Text @("CANARY-CLI-WRITE-EXCEPTION-ZX927", "C:\private\report") "CLI must redact internal and write exception details"

        $realRoot = Join-Path $reviewTemp "real-cli"
        $realTools = Join-Path $realRoot "tools"
        New-Item -ItemType Directory -Path $realTools -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot "..\install.ps1") -Destination (Join-Path $realRoot "install.ps1")
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot "..\tools\discover.ps1") -Destination (Join-Path $realTools "discover.core.ps1")
        @'
. (Join-Path $PSScriptRoot "discover.core.ps1")
Rename-Item -Path Function:\Invoke-MultiPcDiscovery -NewName Invoke-MultiPcDiscoveryCore
function Invoke-MultiPcDiscovery {
    param([string]$OutputPath = "")
    $raw = if ($env:DISCOVERY_TEST_SCENARIO -eq "malformed") {
        [byte[]](0, 3, 7, 0, 20, 0, 0, 0, 127, 4, 0, 0, 0, 0)
    } else {
        [byte[]](0, 3, 7, 0, 6, 0, 0, 0, 42, 4, 1, 0, 0, 0)
    }
    $smbios = { [pscustomobject]@{ Status="OBSERVED"; RawBytes=$raw; Reason="" } }.GetNewClosure()
    $disks = { @() }
    $properties = { param($Path, $PropertyId) [pscustomobject]@{ Status="UNSUPPORTED"; RawBytes=@(); Reason="" } }
    Invoke-MultiPcDiscoveryCore -OutputPath $OutputPath -SmbiosProvider $smbios -DiskProvider $disks -PropertyProvider $properties
}
'@ | Set-Content -LiteralPath (Join-Path $realTools "discover.ps1") -Encoding UTF8

        $realCompletePath = Join-Path $reviewTemp "real-complete.json"
        $realComplete = Invoke-DiscoveryCliStub -Root $realRoot -Scenario "complete" -ReportPath $realCompletePath
        Assert-Equal 0 $realComplete.ExitCode "Real orchestrator with MISSING_PARSER only must exit zero"
        Assert-True (Test-Path -LiteralPath $realCompletePath) "Real orchestrator complete JSON must be published"
        $realCompleteJson = Get-Content -LiteralPath $realCompletePath -Raw | ConvertFrom-Json
        Assert-True $realCompleteJson.read_only "Real orchestrator must preserve read-only mode"
        Assert-True (-not $realCompleteJson.collection_incomplete) "MISSING_PARSER must remain non-fatal through the real CLI"

        $realMalformed = Invoke-DiscoveryCliStub -Root $realRoot -Scenario "malformed"
        Assert-Equal 2 $realMalformed.ExitCode "Real orchestrator MALFORMED must exit two"

        $realWritePath = Join-Path $reviewTemp "CANARY-REAL-MISSING\report.json"
        $realWriteError = Invoke-DiscoveryCliStub -Root $realRoot -Scenario "complete" -ReportPath $realWritePath
        Assert-Equal 1 $realWriteError.ExitCode "Real orchestrator write failure must exit one"
        Assert-TextExcludesCanaries $realWriteError.Text @("CANARY-REAL-MISSING", $realWritePath) "Real CLI write failure must not disclose output paths"
    } finally {
        $env:DISCOVERY_TEST_SCENARIO = $previousScenario
    }
} finally {
    Remove-Item -LiteralPath $reviewTemp -Recurse -Force -ErrorAction SilentlyContinue
}

$readme = Get-Content -LiteralPath (Join-Path $PSScriptRoot "..\README.md") -Raw
foreach ($needle in @(
    "-Mode discover", "--discover", "OutputPath", "-Mode audit", "-Mode status",
    '`OBSERVED`', '`SUPPORTED`', '`PARTIAL`', '`MISSING_PARSER`', '`MALFORMED`',
    '`UNSUPPORTED`', '`ACCESS_DENIED`', '`UNAVAILABLE`', '`NOT_PROBED`', '`NOT_OBSERVABLE_FROM_WINDOWS`',
    '0/2/3/50/56', "never overwritten", 'exit `0`', 'exit `1`', 'exit `2`',
    "simulated two-disk fixture", "SUMMARY observations=38 disks=2 incomplete=False"
)) {
    Assert-True ($readme.Contains($needle)) "README must document $needle"
}

if ($script:Failures -gt 0) { exit 1 }
Write-Host "Discovery tests: OK"
exit 0

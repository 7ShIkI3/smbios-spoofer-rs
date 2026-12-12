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

if ($script:Failures -gt 0) { exit 1 }
Write-Host "Discovery tests: OK"

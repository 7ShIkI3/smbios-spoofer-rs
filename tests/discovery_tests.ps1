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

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
    $result.Add((New-DiscoveryObservation -Domain "SMBIOS_EPS" -ParserStatus "NOT_OBSERVABLE_FROM_WINDOWS" -Reason "RSMB does not expose the SMBIOS Entry Point (_SM_/_SM3_) or its checksum"))
    if ($declared -eq 0) {
        $result.Add((New-DiscoveryObservation -Domain "SMBIOS" -ParserStatus "MALFORMED" -ObservedFormat "RawSMBIOSData" -Reason "Declared table length is zero" -RawBytes $RawBytes))
        return $result.ToArray()
    }
    if ($declared -gt $available) {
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

function Get-ObservedStorageFormat([uint32]$PropertyId, [byte[]]$Buffer, [string]$Device = "") {
    $minimum = @{ 0=40; 2=12; 3=20; 49=48; 50=48; 56=12; 57=16; 67=48; 68=48 }
    if (-not $minimum.ContainsKey([int]$PropertyId)) {
        return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "UNSUPPORTED" -Reason "Property is outside the discovery allowlist" -RawBytes $Buffer
    }

    $isProtocol = $PropertyId -in @(49, 50, 67, 68)
    if ($isProtocol -and $Buffer -and $Buffer.Length -ge 20) {
        $protocol = [BitConverter]::ToUInt32($Buffer, 8)
        $dataType = [BitConverter]::ToUInt32($Buffer, 12)
        $requestValue = [BitConverter]::ToUInt32($Buffer, 16)
        $format = "STORAGE_PROTOCOL_DATA_DESCRIPTOR"
        if ($protocol -eq 3 -and $dataType -eq 1) {
            $format = $(if ($requestValue -eq 1) { "NVME_IDENTIFY_CONTROLLER" } elseif ($requestValue -eq 0) { "NVME_IDENTIFY_NAMESPACE" } else { "NVME_IDENTIFY_OTHER" })
        } elseif ($protocol -eq 2 -and $dataType -eq 1) {
            $format = "ATA_IDENTIFY_DEVICE"
        }
        if ($protocol -ne 3 -or $dataType -ne 1 -or $requestValue -ne 1) {
            return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "NOT_PROBED" -ObservedFormat $format -Reason "Only NVMe Identify Controller is enabled for protocol-specific inspection" -RawBytes $Buffer
        }
    }

    if (-not $Buffer -or $Buffer.Length -lt $minimum[[int]$PropertyId]) {
        return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "MALFORMED" -Reason "Returned buffer is shorter than the required structure header" -RawBytes $Buffer
    }

    $version = [BitConverter]::ToUInt32($Buffer, 0)
    $size = [BitConverter]::ToUInt32($Buffer, 4)
    $headerReason = ""
    if ($version -eq 0 -or $size -eq 0) {
        $headerReason = "Descriptor Version and Size must be nonzero"
    } elseif ($version -lt $minimum[[int]$PropertyId]) {
        $headerReason = "Descriptor Version is smaller than the required fixed structure"
    } elseif ($version -gt $Buffer.Length) {
        $headerReason = "Descriptor Version exceeds the returned buffer"
    } elseif ($size -lt $version) {
        $headerReason = "Descriptor Size is smaller than Version"
    } elseif ($size -gt $Buffer.Length) {
        $headerReason = "Descriptor Size exceeds the returned buffer"
    }

    if (-not $isProtocol) {
        $formats = @{ 0="STORAGE_DEVICE_DESCRIPTOR"; 2="STORAGE_DEVICE_ID_DESCRIPTOR"; 3="STORAGE_DEVICE_UNIQUE_IDENTIFIER"; 56="STORAGE_DEVICE_MANAGEMENT_STATUS"; 57="STORAGE_ADAPTER_SERIAL_NUMBER" }
        $format = $formats[[int]$PropertyId]
        if ($headerReason) {
            return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "MALFORMED" -ObservedFormat $format -Reason $headerReason -RawBytes $Buffer
        }
        return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "SUPPORTED" -ObservedFormat $format -Reason "Recognized bounded descriptor" -RawBytes $Buffer
    }

    if ($headerReason) {
        return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "MALFORMED" -ObservedFormat $format -Reason $headerReason -RawBytes $Buffer
    }

    $relativeOffset = [uint64][BitConverter]::ToUInt32($Buffer, 24)
    $dataLength = [uint64][BitConverter]::ToUInt32($Buffer, 28)
    if ($relativeOffset -lt 40 -or $relativeOffset -gt [uint64]($Buffer.Length - 8)) {
        return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "MALFORMED" -ObservedFormat $format -Reason "ProtocolDataOffset is outside the returned buffer" -RawBytes $Buffer
    }
    $dataStart = 8 + [int]$relativeOffset
    if ($dataStart -lt $version) {
        return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "MALFORMED" -ObservedFormat $format -Reason "Protocol payload overlaps the fixed structure" -RawBytes $Buffer
    }
    $remaining = $Buffer.Length - $dataStart
    if ($dataLength -gt [uint64]$remaining) {
        return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "PARTIAL" -ObservedFormat $format -Reason ("Protocol data is truncated: declared={0}, available={1}" -f $dataLength, $remaining) -RawBytes $Buffer
    }
    if ($dataLength -lt 4096) {
        return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "PARTIAL" -ObservedFormat $format -Reason "Identify data requires 4096 bytes" -RawBytes $Buffer
    }
    $payloadEnd = [uint64]$dataStart + $dataLength
    if ([uint64]$size -ne $payloadEnd) {
        return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "MALFORMED" -ObservedFormat $format -Reason "Descriptor Size is inconsistent with protocol payload bounds" -RawBytes $Buffer
    }
    return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "SUPPORTED" -ObservedFormat $format -Reason "Recognized protocol descriptor and bounded payload" -RawBytes $Buffer
}

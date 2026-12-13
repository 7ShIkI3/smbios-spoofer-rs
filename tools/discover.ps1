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
    $minimum = @{ 0=40; 2=12; 3=20; 49=48; 50=48; 56=12; 57=264; 67=48; 68=48 }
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
        if ($PropertyId -eq 57) {
            $terminator = -1
            for ($i = 0; $i -lt 128; $i++) {
                $offset = 8 + ($i * 2)
                if ($Buffer[$offset] -eq 0 -and $Buffer[$offset + 1] -eq 0) {
                    $terminator = $offset
                    break
                }
            }
            if ($terminator -lt 0) {
                return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "MALFORMED" -ObservedFormat $format -Reason "Adapter serial number has no in-bounds UTF-16 terminator" -RawBytes $Buffer
            }
            try {
                $utf16 = [System.Text.UnicodeEncoding]::new($false, $true, $true)
                $null = $utf16.GetString($Buffer, 8, $terminator - 8)
            } catch [System.Text.DecoderFallbackException] {
                return New-DiscoveryObservation -Domain "STORAGE" -Device $Device -Property $PropertyId -ParserStatus "MALFORMED" -ObservedFormat $format -Reason "Adapter serial number contains invalid UTF-16" -RawBytes $Buffer
            }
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
        return [pscustomobject]@{ Status="UNAVAILABLE"; RawBytes=@(); Reason="SMBIOS inventory is unavailable" }
    } catch { return [pscustomobject]@{ Status="UNAVAILABLE"; RawBytes=@(); Reason="SMBIOS inventory is unavailable" } }
}

function Get-PhysicalDiskInventory {
    return @(Get-PhysicalDisk | Sort-Object DeviceId | ForEach-Object {
        [pscustomobject]@{ Path="\\.\PhysicalDrive$($_.DeviceId)"; DeviceId=[string]$_.DeviceId; BusType=[string]$_.BusType }
    })
}

function Read-StoragePropertyInventory {
    param(
        [string]$Path,
        [uint32]$PropertyId,
        [scriptblock]$NativeQueryProvider = $null
    )
    $allowedProperties = @(0, 2, 3, 49, 50, 56, 57, 67, 68)
    if ($PropertyId -notin $allowedProperties) {
        return [pscustomobject]@{ Status="UNSUPPORTED"; RawBytes=@(); Reason="Storage property is outside the discovery allowlist" }
    }
    try {
        [uint32]$error = 0
        if ($NativeQueryProvider) {
            [byte[]]$bytes = & $NativeQueryProvider $Path $PropertyId
        } else {
            Initialize-DiscoveryNative
            [byte[]]$bytes = [SmbiosDiscoveryNative]::QueryProperty($Path, $PropertyId, [ref]$error)
        }
        if ($bytes -and $bytes.Length -gt 0) { return [pscustomobject]@{ Status="OBSERVED"; RawBytes=$bytes; Reason="" } }
        $status = $(if ($error -eq 5) { "ACCESS_DENIED" } elseif ($error -in @(1,50,87,1168)) { "UNSUPPORTED" } else { "UNAVAILABLE" })
        $reason = $(if ($status -eq "ACCESS_DENIED") { "Storage property access was denied" } elseif ($status -eq "UNSUPPORTED") { "Storage property is unsupported" } else { "Storage property is unavailable" })
        return [pscustomobject]@{ Status=$status; RawBytes=@(); Reason=$reason }
    } catch { return [pscustomobject]@{ Status="UNAVAILABLE"; RawBytes=@(); Reason="Storage property is unavailable" } }
}

function Write-DiscoveryReport {
    param(
        [pscustomobject]$Report,
        [string]$Path,
        [scriptblock]$StreamFactory = $null
    )
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    $temp = $null
    $stream = $null
    try {
        $full = [System.IO.Path]::GetFullPath($Path)
        $parent = [System.IO.Path]::GetDirectoryName($full)
        if ([string]::IsNullOrEmpty($parent) -or -not [System.IO.Directory]::Exists($parent)) {
            throw [System.IO.DirectoryNotFoundException]::new("Discovery report directory does not exist")
        }
        $json = $Report | ConvertTo-Json -Depth 8
        $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($json)
        $temp = Join-Path $parent (".{0}.{1}.tmp" -f [System.IO.Path]::GetFileName($full), [guid]::NewGuid().ToString("N"))
        if ($StreamFactory) {
            $stream = & $StreamFactory $temp
        } else {
            $stream = [System.IO.FileStream]::new($temp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        }
        if ($null -eq $stream) { throw [System.IO.IOException]::new("Discovery report stream is unavailable") }
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()
        $stream.Dispose()
        $stream = $null
        [System.IO.File]::Move($temp, $full)
        $temp = $null
    } catch {
        if ($stream) {
            try { $stream.Dispose() } catch { }
            $stream = $null
        }
        if ($temp) {
            try {
                if ([System.IO.File]::Exists($temp)) { [System.IO.File]::Delete($temp) }
            } catch { }
        }
        throw [System.IO.IOException]::new("Discovery report could not be written")
    } finally {
        if ($stream) {
            try { $stream.Dispose() } catch { }
        }
    }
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
            foreach ($observation in @(ConvertTo-SmbiosInventory -RawBytes $smbios.RawBytes)) {
                $observations.Add($observation)
                if ($observation.parser_status -eq "MALFORMED") { $incomplete = $true }
            }
        } else {
            $incomplete = $true
            $status = $(if ($smbios.Status -in @("ACCESS_DENIED", "UNAVAILABLE", "UNSUPPORTED")) { [string]$smbios.Status } else { "UNAVAILABLE" })
            $reason = $(if ($status -eq "ACCESS_DENIED") { "SMBIOS inventory access was denied" } elseif ($status -eq "UNSUPPORTED") { "SMBIOS inventory is unsupported" } else { "SMBIOS inventory is unavailable" })
            $observations.Add((New-DiscoveryObservation -Domain "SMBIOS" -ParserStatus $status -Reason $reason))
        }
    } catch {
        $incomplete = $true
        $observations.Add((New-DiscoveryObservation -Domain "SMBIOS" -ParserStatus "UNAVAILABLE" -Reason "SMBIOS inventory is unavailable"))
    }
    $observations.Add((New-DiscoveryObservation -Domain "UEFI" -ParserStatus "NOT_OBSERVABLE_FROM_WINDOWS" -Reason "Pre-boot protocols require the separate UEFI audit path"))

    $disks = @()
    try { $disks = @(& $DiskProvider) } catch {
        $incomplete = $true
        $observations.Add((New-DiscoveryObservation -Domain "STORAGE" -ParserStatus "UNAVAILABLE" -Reason "Physical disk inventory is unavailable"))
    }
    $properties = @(0, 2, 3, 49, 50, 56, 57, 67, 68)
    $notProbed = @("IOCTL_STORAGE_PROTOCOL_COMMAND", "SMART_RCV_DRIVE_DATA", "IOCTL_ATA_PASS_THROUGH", "IOCTL_ATA_PASS_THROUGH_DIRECT", "IOCTL_SCSI_PASS_THROUGH", "IOCTL_SCSI_PASS_THROUGH_DIRECT", "IOCTL_SCSI_MINIPORT", "IOCTL_SCSI_GET_INQUIRY_DATA")
    foreach ($disk in $disks) {
        $diskPath = [string]$disk.Path
        if ($diskPath -notmatch '^\\\\\.\\PhysicalDrive(0|[1-9][0-9]*)$') {
            $incomplete = $true
            $observations.Add((New-DiscoveryObservation -Domain "STORAGE" -ParserStatus "UNAVAILABLE" -Reason "Physical disk inventory returned an invalid device path"))
            continue
        }
        foreach ($propertyId in $properties) {
            try {
                $native = & $PropertyProvider $diskPath ([uint32]$propertyId)
                if ($native.Status -eq "OBSERVED") {
                    $observation = Get-ObservedStorageFormat -PropertyId ([uint32]$propertyId) -Buffer $native.RawBytes -Device $diskPath
                    $observations.Add($observation)
                    if ($observation.parser_status -eq "MALFORMED") { $incomplete = $true }
                } else {
                    $status = $(if ($native.Status -in @("ACCESS_DENIED", "UNAVAILABLE", "UNSUPPORTED")) { [string]$native.Status } else { "UNAVAILABLE" })
                    if ($status -in @("ACCESS_DENIED", "UNAVAILABLE")) { $incomplete = $true }
                    $reason = $(if ($status -eq "ACCESS_DENIED") { "Storage property access was denied" } elseif ($status -eq "UNSUPPORTED") { "Storage property is unsupported" } else { "Storage property is unavailable" })
                    $observations.Add((New-DiscoveryObservation -Domain "STORAGE" -Device $diskPath -Property $propertyId -ParserStatus $status -Reason $reason))
                }
            } catch {
                $incomplete = $true
                $observations.Add((New-DiscoveryObservation -Domain "STORAGE" -Device $diskPath -Property $propertyId -ParserStatus "UNAVAILABLE" -Reason "Storage property is unavailable"))
            }
        }
        foreach ($ioctl in $notProbed) {
            $observations.Add((New-DiscoveryObservation -Domain "STORAGE" -Device $diskPath -Ioctl $ioctl -ParserStatus "NOT_PROBED" -Reason "Read-only discovery does not issue active PassThrough or SMART commands"))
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
        Write-Host "JSON report written"
    }
    return $report
}

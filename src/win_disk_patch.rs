//! Windows Kernel Storage IOCTL buffer patchers (`no_std`).
//!
//! Shared between the UEFI/host test suite and the `smbios-disk-filter.sys`
//! Windows kernel filter driver (`driver/`).
//!
//! Handles all 5 Windows disk serial query vectors:
//! 1. `IOCTL_STORAGE_QUERY_PROPERTY` (`0x002D1400`):
//!    - `StorageDeviceProperty (0)` -> `STORAGE_DEVICE_DESCRIPTOR`
//!    - `StorageDeviceIdProperty (2)` -> `STORAGE_DEVICE_ID_DESCRIPTOR` (VPD 0x83)
//!    - `StorageAdapterProtocolSpecificProperty (49)` / `StorageDeviceProtocolSpecificProperty (50)`
//!      -> `STORAGE_PROTOCOL_DATA_DESCRIPTOR` (NVMe 4096-byte Identify Controller & ATA 512-byte Identify)
//!    - `StorageAdapterSerialNumberProperty (57)` -> `STORAGE_ADAPTER_SERIAL_NUMBER` (UTF-16LE)
//! 2. `IOCTL_STORAGE_PROTOCOL_COMMAND` (`0x002D14E0` / `0x002D53C0`)
//! 3. `SMART_RCV_DRIVE_DATA` (`0x0007C088`) -> `SENDCMDOUTPARAMS` (ATA word-swapped serial)
//! 4. `IOCTL_ATA_PASS_THROUGH` (`0x0004D02C`) -> `ATA_PASS_THROUGH_EX`
//! 5. `IOCTL_SCSI_PASS_THROUGH` (`0x0004D004`) / SCSI `INQUIRY` VPD Page `0x80`

/// `IOCTL_STORAGE_QUERY_PROPERTY` (`CTL_CODE(IOCTL_STORAGE_BASE, 0x0500, METHOD_BUFFERED, FILE_ANY_ACCESS)`)
pub const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;

/// `IOCTL_STORAGE_PROTOCOL_COMMAND` (`CTL_CODE(IOCTL_STORAGE_BASE, 0x04F0, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)`)
pub const IOCTL_STORAGE_PROTOCOL_COMMAND: u32 = 0x002D_D3C0;
/// Alternate read-only / any-access code sometimes sent for protocol commands
pub const IOCTL_STORAGE_PROTOCOL_COMMAND_ALT: u32 = 0x002D_13C0;

/// `SMART_RCV_DRIVE_DATA` (`CTL_CODE(IOCTL_DISK_BASE, 0x0022, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)`)
pub const SMART_RCV_DRIVE_DATA: u32 = 0x0007_C088;

/// `IOCTL_ATA_PASS_THROUGH` (`CTL_CODE(IOCTL_SCSI_BASE, 0x040B, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)`)
pub const IOCTL_ATA_PASS_THROUGH: u32 = 0x0004_D02C;

/// `IOCTL_SCSI_PASS_THROUGH` (`CTL_CODE(IOCTL_SCSI_BASE, 0x0401, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)`)
pub const IOCTL_SCSI_PASS_THROUGH: u32 = 0x0004_D004;

/// `IOCTL_SCSI_MINIPORT` (`CTL_CODE(IOCTL_SCSI_BASE, 0x0402, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)`)
pub const IOCTL_SCSI_MINIPORT: u32 = 0x0004_D008;

/// `IOCTL_SCSI_GET_INQUIRY_DATA` (`CTL_CODE(IOCTL_SCSI_BASE, 0x0403, METHOD_BUFFERED, FILE_ANY_ACCESS)`)
pub const IOCTL_SCSI_GET_INQUIRY_DATA: u32 = 0x0004_100C;

/// `IOCTL_SCSI_PASS_THROUGH_DIRECT` (`CTL_CODE(IOCTL_SCSI_BASE, 0x0405, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)`)
pub const IOCTL_SCSI_PASS_THROUGH_DIRECT: u32 = 0x0004_D014;

/// `IOCTL_ATA_PASS_THROUGH_DIRECT` (`CTL_CODE(IOCTL_SCSI_BASE, 0x040C, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)`)
pub const IOCTL_ATA_PASS_THROUGH_DIRECT: u32 = 0x0004_D030;

// `STORAGE_PROPERTY_ID` values from `ntddstor.h` (`10.0.26100.0`)
pub const STORAGE_DEVICE_PROPERTY: u32 = 0;
pub const STORAGE_ADAPTER_PROPERTY: u32 = 1;
pub const STORAGE_DEVICE_ID_PROPERTY: u32 = 2;
pub const STORAGE_DEVICE_UNIQUE_ID_PROPERTY: u32 = 3;
pub const STORAGE_ADAPTER_PROTOCOL_SPECIFIC_PROPERTY: u32 = 49;
pub const STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY: u32 = 50;
pub const STORAGE_DEVICE_MANAGEMENT_STATUS_PROPERTY: u32 = 56;
pub const STORAGE_ADAPTER_SERIAL_NUMBER_PROPERTY: u32 = 57;
pub const STORAGE_ADAPTER_PROTOCOL_SPECIFIC_PROPERTY_EX: u32 = 67;
pub const STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY_EX: u32 = 68;

// `STORAGE_QUERY_TYPE`
pub const PROPERTY_STANDARD_QUERY: u32 = 0;

// `STORAGE_PROTOCOL_TYPE`
pub const PROTOCOL_TYPE_ATA: u32 = 2;
pub const PROTOCOL_TYPE_NVME: u32 = 3;

// `STORAGE_PROTOCOL_NVME_DATA_TYPE` / `STORAGE_PROTOCOL_ATA_DATA_TYPE`
pub const PROTOCOL_DATA_TYPE_IDENTIFY: u32 = 1;

// Completion context tags packed into the upper 32 bits of `Context`
pub const TAG_NONE: u8 = 0;
pub const TAG_STORAGE_DEVICE_DESCRIPTOR: u8 = 1;
pub const TAG_STORAGE_DEVICE_ID_DESCRIPTOR: u8 = 2;
pub const TAG_STORAGE_PROTOCOL_DESCRIPTOR: u8 = 3;
pub const TAG_STORAGE_ADAPTER_SERIAL: u8 = 4;
pub const TAG_STORAGE_PROTOCOL_COMMAND: u8 = 5;
pub const TAG_SMART_RCV_DRIVE_DATA: u8 = 6;
pub const TAG_ATA_PASS_THROUGH: u8 = 7;
pub const TAG_SCSI_PASS_THROUGH: u8 = 8;
pub const TAG_STORAGE_DEVICE_UNIQUE_ID: u8 = 9;
pub const TAG_SCSI_MINIPORT: u8 = 11;
pub const TAG_SCSI_GET_INQUIRY_DATA: u8 = 12;

fn read_u16_at(buf: &[u8], offset: usize) -> Option<u16> {
    let bytes = buf.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32_at(buf: &[u8], offset: usize) -> Option<u32> {
    let bytes = buf.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn is_target_storage_protocol_command(buf: &[u8]) -> bool {
    if buf.len() < 80 || read_u32_at(buf, 0) == Some(0) {
        return false;
    }
    let Some(struct_len) = read_u32_at(buf, 4).map(|value| value as usize) else {
        return false;
    };
    let Some(command_len) = read_u32_at(buf, 24).map(|value| value as usize) else {
        return false;
    };
    let Some(from_len) = read_u32_at(buf, 36).map(|value| value as usize) else {
        return false;
    };
    let Some(from_offset) = read_u32_at(buf, 52).map(|value| value as usize) else {
        return false;
    };
    let minimum_len = 80usize.saturating_add(command_len);
    if struct_len < minimum_len || struct_len > buf.len() || from_offset < minimum_len {
        return false;
    }

    match read_u32_at(buf, 8) {
        Some(PROTOCOL_TYPE_NVME) => {
            command_len == 64
                && from_len >= 4096
                && buf.get(80) == Some(&0x06)
                && read_u32_at(buf, 96) == Some(1)
        }
        Some(PROTOCOL_TYPE_ATA) => {
            command_len == 8 && from_len >= 512 && buf.get(86) == Some(&0xEC)
        }
        _ => false,
    }
}

fn is_smart_identify_request(buf: &[u8]) -> bool {
    buf.len() >= 24 && read_u32_at(buf, 0).is_some_and(|size| size >= 512) && buf[10] == 0xEC
}

fn ata_pass_through_target(buf: &[u8]) -> Option<usize> {
    let struct_len = read_u16_at(buf, 0)? as usize;
    let (data_offset, task_file_offset) = match struct_len {
        40 => (read_u32_at(buf, 20)? as usize, 32usize),
        48 => (
            u64::from_le_bytes(buf.get(24..32)?.try_into().ok()?) as usize,
            40usize,
        ),
        _ => return None,
    };
    if buf.len() < struct_len
        || read_u32_at(buf, 8)? < 512
        || buf.get(task_file_offset + 6) != Some(&0xEC)
        || data_offset < struct_len
        || data_offset > buf.len().checked_sub(512)?
    {
        return None;
    }
    Some(data_offset)
}

fn scsi_pass_through_target(buf: &[u8]) -> Option<(usize, u8)> {
    let struct_len = read_u16_at(buf, 0)? as usize;
    let (data_offset, cdb_offset) = match struct_len {
        44 => (read_u32_at(buf, 20)? as usize, 28usize),
        56 => (
            u64::from_le_bytes(buf.get(24..32)?.try_into().ok()?) as usize,
            36usize,
        ),
        _ => return None,
    };
    if buf.len() < struct_len
        || buf.get(6) != Some(&6)
        || buf.get(8) != Some(&1)
        || read_u32_at(buf, 9)? < 4
        || buf.get(cdb_offset) != Some(&0x12)
        || buf.get(cdb_offset + 1) != Some(&1)
    {
        return None;
    }
    let page = *buf.get(cdb_offset + 2)?;
    if page != 0x80 && page != 0x83 {
        return None;
    }
    Some((data_offset, page))
}

/// Inspects an incoming `IRP_MJ_DEVICE_CONTROL` request (`io_control_code` and `system_buffer`)
/// BEFORE the lower driver overwrites `SystemBuffer`, and returns the completion tag (`TAG_*`)
/// to use when the IRP completes.
pub fn classify_ioctl_request(io_control_code: u32, input_buf: &[u8]) -> u8 {
    match io_control_code {
        IOCTL_STORAGE_QUERY_PROPERTY => {
            if input_buf.len() < 8 {
                return TAG_NONE;
            }
            let property_id =
                u32::from_le_bytes([input_buf[0], input_buf[1], input_buf[2], input_buf[3]]);
            let query_type =
                u32::from_le_bytes([input_buf[4], input_buf[5], input_buf[6], input_buf[7]]);
            if query_type != PROPERTY_STANDARD_QUERY {
                return TAG_NONE;
            }
            match property_id {
                STORAGE_DEVICE_PROPERTY => TAG_STORAGE_DEVICE_DESCRIPTOR,
                STORAGE_DEVICE_ID_PROPERTY => TAG_STORAGE_DEVICE_ID_DESCRIPTOR,
                STORAGE_DEVICE_UNIQUE_ID_PROPERTY => TAG_STORAGE_DEVICE_UNIQUE_ID,
                STORAGE_ADAPTER_PROTOCOL_SPECIFIC_PROPERTY
                | STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY
                | STORAGE_ADAPTER_PROTOCOL_SPECIFIC_PROPERTY_EX
                | STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY_EX => {
                    if input_buf.len() < 48
                        || read_u32_at(input_buf, 12) != Some(PROTOCOL_DATA_TYPE_IDENTIFY)
                    {
                        return TAG_NONE;
                    }
                    match read_u32_at(input_buf, 8) {
                        Some(PROTOCOL_TYPE_NVME) if read_u32_at(input_buf, 16) == Some(1) => {
                            TAG_STORAGE_PROTOCOL_DESCRIPTOR
                        }
                        Some(PROTOCOL_TYPE_ATA) => TAG_STORAGE_PROTOCOL_DESCRIPTOR,
                        _ => TAG_NONE,
                    }
                }
                STORAGE_ADAPTER_SERIAL_NUMBER_PROPERTY => TAG_STORAGE_ADAPTER_SERIAL,
                STORAGE_DEVICE_MANAGEMENT_STATUS_PROPERTY => TAG_NONE,
                _ => TAG_NONE,
            }
        }
        IOCTL_STORAGE_PROTOCOL_COMMAND | IOCTL_STORAGE_PROTOCOL_COMMAND_ALT => {
            if is_target_storage_protocol_command(input_buf) {
                TAG_STORAGE_PROTOCOL_COMMAND
            } else {
                TAG_NONE
            }
        }
        SMART_RCV_DRIVE_DATA => {
            if is_smart_identify_request(input_buf) {
                TAG_SMART_RCV_DRIVE_DATA
            } else {
                TAG_NONE
            }
        }
        IOCTL_ATA_PASS_THROUGH => {
            if ata_pass_through_target(input_buf).is_some() {
                TAG_ATA_PASS_THROUGH
            } else {
                TAG_NONE
            }
        }
        IOCTL_SCSI_PASS_THROUGH => {
            if scsi_pass_through_target(input_buf).is_some() {
                TAG_SCSI_PASS_THROUGH
            } else {
                TAG_NONE
            }
        }
        // These vendor/container formats do not retain a standardized target CDB.
        IOCTL_SCSI_MINIPORT | IOCTL_SCSI_GET_INQUIRY_DATA => TAG_NONE,
        // DIRECT variants use external data buffers; never reinterpret their pointers as offsets.
        _ => TAG_NONE,
    }
}

/// Dispatches the appropriate in-place buffer patcher based on `tag`.
pub fn patch_ioctl_output_by_tag(
    tag: u8,
    buf: &mut [u8],
    new_serial: &[u8; 20],
    seed: u64,
) -> bool {
    match tag {
        TAG_STORAGE_DEVICE_DESCRIPTOR => patch_storage_device_descriptor(buf, new_serial),
        TAG_STORAGE_DEVICE_ID_DESCRIPTOR => {
            patch_storage_device_id_descriptor(buf, new_serial, seed)
        }
        TAG_STORAGE_PROTOCOL_DESCRIPTOR => {
            patch_storage_protocol_descriptor_with_seed(buf, new_serial, seed)
        }
        TAG_STORAGE_ADAPTER_SERIAL => patch_storage_adapter_serial_number(buf, new_serial),
        TAG_STORAGE_PROTOCOL_COMMAND => {
            patch_storage_protocol_command_with_seed(buf, new_serial, seed)
        }
        TAG_SMART_RCV_DRIVE_DATA => patch_smart_rcv_drive_data(buf, new_serial),
        TAG_ATA_PASS_THROUGH => patch_ata_pass_through(buf, new_serial),
        TAG_SCSI_PASS_THROUGH => patch_scsi_pass_through_with_seed(buf, new_serial, seed),
        TAG_STORAGE_DEVICE_UNIQUE_ID => patch_storage_device_unique_id(buf, new_serial, seed),
        _ => false,
    }
}

/// Patches an ASCII serial number slice in-place while preserving:
/// - `stornvme.sys` namespace suffixes such as `"   _00000001."` (`20-byte SN` + `_` + `8-hex NSID` + `.`)
/// - Leading/trailing ASCII space padding (`0x20`)
/// - Hex-encoded serials (when `disk.sys` hex-encodes a 20-byte serial into 40 hex chars)
pub fn patch_ascii_serial_slice(serial_slice: &mut [u8], new_serial: &[u8; 20]) -> bool {
    if serial_slice.is_empty() {
        return false;
    }

    // Case 1: Check for `stornvme.sys` VPD 0x80 synthesized format:
    // `[20-byte Controller SN]_[8-char hex NSID].` (30 bytes total, e.g. `CDA7N706410107T15   _00000001.`)
    if let Some(underscore_pos) = find_stornvme_nsid_suffix(serial_slice) {
        let prefix = &mut serial_slice[..underscore_pos];
        overwrite_preserving_spaces(prefix, new_serial);
        return true;
    }

    // Case 2: 40-char hex-encoded serial (used by `disk.sys` for some SATA/SCSI drives)
    if serial_slice.len() == 40 && serial_slice.iter().all(|&b| b.is_ascii_hexdigit()) {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        for (i, &b) in new_serial.iter().enumerate() {
            serial_slice[i * 2] = HEX[(b >> 4) as usize];
            serial_slice[i * 2 + 1] = HEX[(b & 0x0F) as usize];
        }
        return true;
    }

    // Case 3: Standard ASCII serial string
    overwrite_preserving_spaces(serial_slice, new_serial);
    true
}

/// Detects the `_00000001.` suffix synthesized by `stornvme.sys` (`_<8 hex digits>.`)
/// and returns the index of the `_` separator.
fn find_stornvme_nsid_suffix(s: &[u8]) -> Option<usize> {
    // Look for `_XXXXXXXX.` at the end of the string (10 bytes: `_` + 8 hex digits + `.`)
    if s.len() < 22 {
        return None;
    }
    let suffix_start = s.len() - 10;
    let suffix = &s[suffix_start..];
    if suffix[0] == b'_' && suffix[9] == b'.' && suffix[1..9].iter().all(|&c| c.is_ascii_hexdigit())
    {
        return Some(suffix_start);
    }
    None
}

/// Returns the `idx`-th non-space printable character from `new_serial`, wrapping around
/// non-space characters deterministically if `idx` exceeds the non-space length of `new_serial`.
#[inline]
pub fn non_space_spoof_char_at(new_serial: &[u8; 20], idx: usize) -> u8 {
    let mut non_space = [b'0'; 20];
    let mut count = 0usize;
    for &b in new_serial.iter() {
        if b != b' ' && b != 0 && (0x21..=0x7E).contains(&b) {
            non_space[count] = b;
            count += 1;
        }
    }
    if count == 0 {
        return b'0';
    }
    non_space[idx % count]
}

/// Ensures `spoof_serial` has exactly `target_non_space_len` non-space characters (up to 20)
/// followed by ASCII spaces (`0x20`), matching the factory drive's serial length across all APIs.
pub fn normalize_spoof_serial_len(spoof_serial: &mut [u8; 20], target_non_space_len: usize) {
    let target = core::cmp::min(target_non_space_len, 20);
    if target == 0 {
        return;
    }
    let snapshot = *spoof_serial;
    for (i, slot) in spoof_serial.iter_mut().enumerate() {
        if i < target {
            *slot = non_space_spoof_char_at(&snapshot, i);
        } else {
            *slot = b' ';
        }
    }
}

/// Overwrites `target` with characters from `new_serial` while preserving leading and trailing
/// spaces (`0x20`) in `target`.
fn overwrite_preserving_spaces(target: &mut [u8], new_serial: &[u8; 20]) {
    let mut non_space_idx = 0usize;
    for dst in target.iter_mut() {
        if *dst == b' ' {
            continue;
        }
        *dst = non_space_spoof_char_at(new_serial, non_space_idx);
        non_space_idx += 1;
    }
}

/// 1A. Patches `STORAGE_DEVICE_DESCRIPTOR` (`IOCTL_STORAGE_QUERY_PROPERTY`, `PropertyId = 0`).
///
/// Layout (`ntddstor.h`):
/// - `0..4`: `Version: u32`
/// - `4..8`: `Size: u32`
/// - `24..28`: `SerialNumberOffset: u32` (byte offset to null-terminated ASCII string)
pub fn patch_storage_device_descriptor(buf: &mut [u8], new_serial: &[u8; 20]) -> bool {
    if buf.len() < 36 {
        return false;
    }
    let serial_offset = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]) as usize;
    if serial_offset < 28 || serial_offset >= buf.len() {
        return false;
    }

    // Find null terminator starting at `serial_offset`
    let max_rem = buf.len() - serial_offset;
    let mut str_len = 0usize;
    while str_len < max_rem && buf[serial_offset + str_len] != 0 {
        str_len += 1;
    }
    if str_len == 0 {
        return false;
    }

    patch_ascii_serial_slice(&mut buf[serial_offset..serial_offset + str_len], new_serial)
}

/// Deterministically mutates a binary EUI-64 (8B) or NGUID (16B) slice in-place while preserving
/// the first 3 IEEE OUI vendor bytes (`0..3`), unless the slice is all-zeros or all-`0xFF`.
fn mutate_binary_identifier_slice(id_slice: &mut [u8], new_serial: &[u8; 20], seed: u64) -> bool {
    if id_slice.len() < 8 {
        return false;
    }
    if id_slice.iter().all(|&b| b == 0) || id_slice.iter().all(|&b| b == 0xFF) {
        return false;
    }
    let seed_bytes = seed.to_le_bytes();
    for (i, b) in id_slice[3..].iter_mut().enumerate() {
        let mix = seed_bytes[i % 8] ^ non_space_spoof_char_at(new_serial, i);
        if mix != 0 {
            *b ^= mix;
        } else {
            *b = b.wrapping_add(0x5A);
        }
    }
    true
}

/// 1B. Patches `STORAGE_DEVICE_ID_DESCRIPTOR` (`IOCTL_STORAGE_QUERY_PROPERTY`, `PropertyId = 2`).
///
/// Layout (`ntddstor.h`):
/// - `0..4`: `Version: u32`
/// - `4..8`: `Size: u32`
/// - `8..12`: `NumberOfIdentifiers: u32`
/// - `12..`: Array of `STORAGE_IDENTIFIER`:
///   - `+0..4`: `CodeSet: u32` (`1 = Binary`, `2 = Ascii`, `3 = Utf8`)
///   - `+4..8`: `Type: u32`
///   - `+8..10`: `IdentifierSize: u16`
///   - `+10..12`: `NextOffset: u16`
///   - `+12..16`: `Association: u32`
///   - `+16..16 + IdentifierSize`: `Identifier` bytes
pub fn patch_storage_device_id_descriptor(
    buf: &mut [u8],
    new_serial: &[u8; 20],
    seed: u64,
) -> bool {
    if buf.len() < 16 {
        return false;
    }
    let num_ids = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
    if num_ids == 0 || num_ids > 32 {
        return false;
    }

    let mut offset = 12usize;
    let mut patched = false;

    for _ in 0..num_ids {
        if offset + 16 > buf.len() {
            break;
        }
        let code_set = u32::from_le_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]);
        let id_size = u16::from_le_bytes([buf[offset + 8], buf[offset + 9]]) as usize;
        let next_offset = u16::from_le_bytes([buf[offset + 10], buf[offset + 11]]) as usize;
        let id_start = offset + 16;

        if id_size > 0 && id_start + id_size <= buf.len() {
            let id_slice = &mut buf[id_start..id_start + id_size];
            if code_set == 2 || code_set == 3 {
                // ASCII or UTF-8 VPD 0x83 identifier (often contains Vendor + Model + NSID + Serial)
                if id_slice.len() >= 20 {
                    let tail_len = if find_stornvme_nsid_suffix(id_slice).is_some() {
                        30
                    } else {
                        20
                    };
                    let tail_start = id_slice.len().saturating_sub(tail_len);
                    patch_ascii_serial_slice(&mut id_slice[tail_start..], new_serial);
                } else {
                    patch_ascii_serial_slice(id_slice, new_serial);
                }
                patched = true;
            } else if code_set == 1 && mutate_binary_identifier_slice(id_slice, new_serial, seed) {
                patched = true;
            }
        }

        if next_offset == 0 {
            break;
        }
        offset = offset.saturating_add(next_offset);
    }

    patched
}

/// 1B-2. Patches `STORAGE_DEVICE_UNIQUE_IDENTIFIER` (`IOCTL_STORAGE_QUERY_PROPERTY`, `PropertyId = 3`).
///
/// Layout (`ntddstor.h`):
/// - `0..4`: `Version: u32`
/// - `4..8`: `Size: u32`
/// - `8..12`: `StorageDeviceIdOffset: u32` -> embedded `STORAGE_DEVICE_ID_DESCRIPTOR` (VPD 0x83)
/// - `12..16`: `StorageDeviceOffset: u32` -> embedded `STORAGE_DEVICE_DESCRIPTOR`
/// - `16..20`: `DriveLayoutSignatureOffset: u32` (intentionally NEVER modified to protect GPT/BCD!)
pub fn patch_storage_device_unique_id(buf: &mut [u8], new_serial: &[u8; 20], seed: u64) -> bool {
    if buf.len() < 20 {
        return false;
    }
    let dev_id_off = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
    let dev_desc_off = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]) as usize;
    let mut patched = false;

    if dev_id_off >= 20
        && dev_id_off + 16 <= buf.len()
        && patch_storage_device_id_descriptor(&mut buf[dev_id_off..], new_serial, seed)
    {
        patched = true;
    }

    if dev_desc_off >= 20
        && dev_desc_off + 36 <= buf.len()
        && patch_storage_device_descriptor(&mut buf[dev_desc_off..], new_serial)
    {
        patched = true;
    }

    patched
}

/// 1C. Patches `STORAGE_PROTOCOL_DATA_DESCRIPTOR` (`IOCTL_STORAGE_QUERY_PROPERTY`, `PropertyId = 49 / 50 / 67 / 68`).
///
/// Layout (`ntddstor.h`):
/// - `0..4`: `Version: u32`
/// - `4..8`: `Size: u32`
/// - `8..48`: `STORAGE_PROTOCOL_SPECIFIC_DATA`:
///   - `8..12`: `ProtocolType: u32` (`2 = ATA`, `3 = NVMe`)
///   - `12..16`: `DataType: u32` (`1 = Identify`)
///   - `16..20`: `ProtocolDataRequestValue: u32` (`0 = Namespace`, `1 = Controller`)
///   - `24..28`: `ProtocolDataOffset: u32` (offset from start of `STORAGE_PROTOCOL_SPECIFIC_DATA`, i.e. byte 8!)
///   - `28..32`: `ProtocolDataLength: u32`
pub fn patch_storage_protocol_descriptor(buf: &mut [u8], new_serial: &[u8; 20]) -> bool {
    patch_storage_protocol_descriptor_with_seed(buf, new_serial, 0x534D_4249)
}

pub fn patch_storage_protocol_descriptor_with_seed(
    buf: &mut [u8],
    new_serial: &[u8; 20],
    _seed: u64,
) -> bool {
    if buf.len() < 48 {
        return false;
    }
    let protocol_type = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let data_type = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    let request_value = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
    let data_offset = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]) as usize;
    let data_len = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]) as usize;

    if data_type != PROTOCOL_DATA_TYPE_IDENTIFY {
        return false;
    }

    // `ProtocolDataOffset` is measured from the start of `STORAGE_PROTOCOL_SPECIFIC_DATA` (offset 8)
    let abs_offset = 8usize.saturating_add(data_offset);
    if abs_offset >= buf.len() {
        return false;
    }

    if protocol_type == PROTOCOL_TYPE_NVME {
        if request_value == 1 && abs_offset + 64 <= buf.len() && data_len >= 4096 {
            let ident = &mut buf[abs_offset..];
            // Printable SN+MN plus CNS=1 are required before touching Identify Controller.
            if is_printable_ascii(&ident[4..24]) && is_printable_ascii(&ident[24..64]) {
                patch_ascii_serial_slice(&mut ident[4..24], new_serial);
                return true;
            }
        }
    } else if protocol_type == PROTOCOL_TYPE_ATA && abs_offset + 512 <= buf.len() && data_len >= 512
    {
        write_ata_word_swapped(&mut buf[abs_offset + 20..abs_offset + 40], new_serial);
        return true;
    }

    false
}

fn valid_utf16_serial_len(wchar_bytes: &[u8]) -> Option<usize> {
    if wchar_bytes.len() != 256 {
        return None;
    }
    let mut offset = 0usize;
    while offset < 128 {
        let unit = u16::from_le_bytes([wchar_bytes[offset * 2], wchar_bytes[offset * 2 + 1]]);
        if unit == 0 {
            return Some(offset);
        }
        if (0xD800..=0xDBFF).contains(&unit) {
            let next = wchar_bytes.get(offset * 2 + 2..offset * 2 + 4)?;
            let low = u16::from_le_bytes([next[0], next[1]]);
            if !(0xDC00..=0xDFFF).contains(&low) {
                return None;
            }
            offset += 2;
        } else if (0xDC00..=0xDFFF).contains(&unit) {
            return None;
        } else {
            offset += 1;
        }
    }
    None
}

/// 1D. Patches `STORAGE_ADAPTER_SERIAL_NUMBER` (`IOCTL_STORAGE_QUERY_PROPERTY`, `PropertyId = 57`).
///
/// Layout (`ntddstor.h`):
/// - `0..4`: `Version: u32` (`sizeof(STORAGE_ADAPTER_SERIAL_NUMBER) == 264`)
/// - `4..8`: `Size: u32` (`>= 264`)
/// - `8..264`: `WCHAR SerialNumber[128]` (UTF-16LE null-terminated string)
pub fn patch_storage_adapter_serial_number(buf: &mut [u8], new_serial: &[u8; 20]) -> bool {
    if buf.len() < 264 {
        return false;
    }
    let version = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let size = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if version != 264 || size < 264 || size as usize > buf.len() {
        return false;
    }

    let wchar_bytes = &mut buf[8..264];
    let Some(char_len) = valid_utf16_serial_len(wchar_bytes) else {
        return false;
    };
    if char_len == 0 {
        return false;
    }

    let write_len = core::cmp::min(char_len, new_serial.len());
    for i in 0..write_len {
        let existing = wchar_bytes[i * 2];
        wchar_bytes[i * 2] = if existing == b' ' {
            b' '
        } else {
            non_space_spoof_char_at(new_serial, i)
        };
        wchar_bytes[i * 2 + 1] = 0;
    }
    true
}

/// 2. Patches `STORAGE_PROTOCOL_COMMAND` (`IOCTL_STORAGE_PROTOCOL_COMMAND`).
///
/// Layout (`ntddstor.h`):
/// - `8..12`: `ProtocolType: u32` (`2 = ProtocolTypeAta`, `3 = ProtocolTypeNvme`)
/// - `36..40`: `DataFromDeviceTransferLength: u32`
/// - `52..56`: `DataFromDeviceBufferOffset: u32`
/// - `80..`: `Command` (ATA `CurrentTaskFile[6]` must be `0xEC` for `IDENTIFY DEVICE`)
pub fn patch_storage_protocol_command(buf: &mut [u8], new_serial: &[u8; 20]) -> bool {
    patch_storage_protocol_command_with_seed(buf, new_serial, 0x534D_4249)
}

pub fn patch_storage_protocol_command_with_seed(
    buf: &mut [u8],
    new_serial: &[u8; 20],
    _seed: u64,
) -> bool {
    if !is_target_storage_protocol_command(buf) {
        return false;
    }
    let Some(protocol_type) = read_u32_at(buf, 8) else {
        return false;
    };
    let Some(from_len) = read_u32_at(buf, 36).map(|value| value as usize) else {
        return false;
    };
    let Some(from_offset) = read_u32_at(buf, 52).map(|value| value as usize) else {
        return false;
    };
    if from_offset > buf.len().saturating_sub(from_len) {
        return false;
    }

    if protocol_type == PROTOCOL_TYPE_NVME {
        let data = &mut buf[from_offset..from_offset + from_len];
        if is_printable_ascii(&data[4..24]) && is_printable_ascii(&data[24..64]) {
            patch_ascii_serial_slice(&mut data[4..24], new_serial);
            return true;
        }
    } else if protocol_type == PROTOCOL_TYPE_ATA {
        write_ata_word_swapped(&mut buf[from_offset + 20..from_offset + 40], new_serial);
        return true;
    }
    false
}

/// 3. Patches `SENDCMDOUTPARAMS` (`SMART_RCV_DRIVE_DATA`).
///
/// Layout (`ntdddisk.h`, `#pragma pack(1)`):
/// - `0..4`: `cBufferSize: u32`
/// - `4..16`: `DriverStatus: DRIVERSTATUS` (12 bytes)
/// - `16..528`: `bBuffer: [u8; 512]` (ATA `IDENTIFY DEVICE` sector; serial at `bBuffer[20..40]`)
pub fn patch_smart_rcv_drive_data(buf: &mut [u8], new_serial: &[u8; 20]) -> bool {
    if buf.len() < 528 || read_u32_at(buf, 0).is_none_or(|size| size < 512) {
        return false;
    }
    write_ata_word_swapped(&mut buf[36..56], new_serial);
    true
}

/// 4. Patches `ATA_PASS_THROUGH_EX` (`IOCTL_ATA_PASS_THROUGH`, 64-bit & 32-bit WOW64 layouts).
///
/// Layout (`ntddscsi.h`): `DataTransferLength` is at `8..12` on both ABIs.
/// On x64, `Length == 48`, `DataBufferOffset` (`u64`) is at `24..32`, and
/// `CurrentTaskFile` at `40..48`; on 32-bit WOW64, `Length == 40`,
/// `DataBufferOffset` (`u32`) is at `20..24`, and `CurrentTaskFile` at `32..40`.
pub fn patch_ata_pass_through(buf: &mut [u8], new_serial: &[u8; 20]) -> bool {
    let Some(data_offset) = ata_pass_through_target(buf) else {
        return false;
    };
    let sector = &mut buf[data_offset..data_offset + 512];
    if is_printable_ascii(&sector[20..40]) {
        write_ata_word_swapped(&mut sector[20..40], new_serial);
        return true;
    }
    false
}

/// 5. Patches `SCSI_PASS_THROUGH` (`IOCTL_SCSI_PASS_THROUGH`, 64-bit & 32-bit WOW64 layouts).
///
/// Layout (`ntddscsi.h`):
/// - x64 (`Length == 56`): `DataBufferOffset` (`u64`) is at `24..32`, `SenseInfoOffset` at `32..36`, `Cdb[16]` at `36..52`.
/// - WOW64 (`Length == 44`): `DataBufferOffset` (`u32`) is at `20..24`, `SenseInfoOffset` at `24..28`, `Cdb[16]` at `28..44`.
pub fn patch_scsi_pass_through(buf: &mut [u8], new_serial: &[u8; 20]) -> bool {
    patch_scsi_pass_through_with_seed(buf, new_serial, 0x534D_4249)
}

pub fn patch_scsi_pass_through_with_seed(buf: &mut [u8], new_serial: &[u8; 20], seed: u64) -> bool {
    let Some((data_offset, page)) = scsi_pass_through_target(buf) else {
        return false;
    };
    let struct_len = read_u16_at(buf, 0).unwrap_or(0) as usize;
    if data_offset < struct_len || data_offset > buf.len().saturating_sub(4) {
        return false;
    }
    let inquiry = &mut buf[data_offset..];
    if inquiry[1] != page {
        return false;
    }
    patch_scsi_vpd_inquiry_with_seed(inquiry, new_serial, seed)
}

/// Patches a raw SCSI `INQUIRY` response buffer (VPD Page `0x80` Unit Serial Number,
/// VPD Page `0x83` Device Identification, or Standard Inquiry `0x00`).
pub fn patch_scsi_vpd_inquiry(inq: &mut [u8], new_serial: &[u8; 20]) -> bool {
    patch_scsi_vpd_inquiry_with_seed(inq, new_serial, 0x534D_4249)
}

pub fn patch_scsi_vpd_inquiry_with_seed(inq: &mut [u8], new_serial: &[u8; 20], seed: u64) -> bool {
    if inq.len() < 8 {
        return false;
    }
    // VPD Page 0x80 (`Unit Serial Number`): byte 1 == 0x80, byte 3 == page_length
    if inq[1] == 0x80 {
        let page_len = inq[3] as usize;
        if page_len > 0 && 4 + page_len <= inq.len() {
            return patch_ascii_serial_slice(&mut inq[4..4 + page_len], new_serial);
        }
    }
    // VPD Page 0x83 (`Device Identification`): byte 1 == 0x83, bytes 2..4 == big-endian page_length
    if inq[1] == 0x83 {
        let page_len = u16::from_be_bytes([inq[2], inq[3]]) as usize;
        let end = core::cmp::min(4usize.saturating_add(page_len), inq.len());
        let mut desc_off = 4usize;
        let mut patched = false;
        while desc_off + 4 <= end {
            let code_set = inq[desc_off] & 0x0F;
            let id_len = inq[desc_off + 3] as usize;
            let id_start = desc_off + 4;
            if id_len == 0 || id_start + id_len > end {
                break;
            }
            let id_slice = &mut inq[id_start..id_start + id_len];
            if code_set == 2 || code_set == 3 {
                if id_slice.len() >= 20 {
                    let tail_len = if find_stornvme_nsid_suffix(id_slice).is_some() {
                        30
                    } else {
                        20
                    };
                    let tail_start = id_slice.len().saturating_sub(tail_len);
                    patch_ascii_serial_slice(&mut id_slice[tail_start..], new_serial);
                } else {
                    patch_ascii_serial_slice(id_slice, new_serial);
                }
                patched = true;
            } else if code_set == 1 && mutate_binary_identifier_slice(id_slice, new_serial, seed) {
                patched = true;
            }
            desc_off = id_start + id_len;
        }
        return patched;
    }
    // Standard Inquiry (`byte 1 == 0x00`, vendor-specific serial at 36..56 if printable)
    if inq[1] == 0x00 && inq.len() >= 56 && is_printable_ascii(&inq[36..56]) {
        return patch_ascii_serial_slice(&mut inq[36..56], new_serial);
    }
    false
}

/// 6. Patches `IOCTL_SCSI_MINIPORT` (`0x0004D008`, `SRB_IO_CONTROL` header = 28 bytes).
pub fn patch_scsi_miniport(buf: &mut [u8], new_serial: &[u8; 20]) -> bool {
    if buf.len() < 28 + 64 {
        return false;
    }
    let hdr_len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let payload_off = if (28..=256).contains(&hdr_len) {
        hdr_len
    } else {
        28
    };
    if payload_off + 64 > buf.len() {
        return false;
    }
    let payload = &mut buf[payload_off..];
    // Check if payload starts with an NVMe Identify Controller (`SN` at 4..24 and `MN` at 24..64)
    if is_printable_ascii(&payload[4..24]) && is_printable_ascii(&payload[24..64]) {
        return patch_ascii_serial_slice(&mut payload[4..24], new_serial);
    }
    // Check if payload starts with an ATA IDENTIFY DEVICE sector (`SN` at 20..40 and `MN` at 54..94)
    if payload.len() >= 94
        && is_printable_ascii(&payload[20..40])
        && is_printable_ascii(&payload[54..94])
    {
        write_ata_word_swapped(&mut payload[20..40], new_serial);
        return true;
    }
    false
}

/// 7. Patches `IOCTL_SCSI_GET_INQUIRY_DATA` (`0x0004100C`, `SCSI_ADAPTER_BUS_INFO`).
pub fn patch_scsi_get_inquiry_data(buf: &mut [u8], new_serial: &[u8; 20]) -> bool {
    if buf.len() < 16 {
        return false;
    }
    let num_buses = buf[0] as usize;
    if num_buses == 0 || num_buses > 16 {
        return false;
    }
    let mut patched = false;
    for b in 0..num_buses {
        let bus_off = 4 + b * 8;
        if bus_off + 8 > buf.len() {
            break;
        }
        let mut inq_off = u32::from_le_bytes([
            buf[bus_off + 4],
            buf[bus_off + 5],
            buf[bus_off + 6],
            buf[bus_off + 7],
        ]) as usize;
        let mut guard = 0usize;
        while inq_off >= 12 && inq_off + 12 <= buf.len() && guard < 32 {
            guard += 1;
            let inq_len = u32::from_le_bytes([
                buf[inq_off + 4],
                buf[inq_off + 5],
                buf[inq_off + 6],
                buf[inq_off + 7],
            ]) as usize;
            let next_off = u32::from_le_bytes([
                buf[inq_off + 8],
                buf[inq_off + 9],
                buf[inq_off + 10],
                buf[inq_off + 11],
            ]) as usize;
            let data_start = inq_off + 12;
            if inq_len >= 56
                && data_start + inq_len <= buf.len()
                && patch_scsi_vpd_inquiry(&mut buf[data_start..data_start + inq_len], new_serial)
            {
                patched = true;
            }
            if next_off == 0 || next_off <= inq_off {
                break;
            }
            inq_off = next_off;
        }
    }
    patched
}

#[inline]
fn write_ata_word_swapped(dst_20: &mut [u8], new_serial: &[u8; 20]) {
    for i in (0..20).step_by(2) {
        dst_20[i] = new_serial[i + 1];
        dst_20[i + 1] = new_serial[i];
    }
}

#[inline]
fn is_printable_ascii(bytes: &[u8]) -> bool {
    let mut non_space = 0usize;
    for &b in bytes {
        if !(0x20..=0x7E).contains(&b) {
            return false;
        }
        if b != b' ' {
            non_space += 1;
        }
    }
    non_space >= 4
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEW_SERIAL: &[u8; 20] = b"CA54N299714909Q56   ";

    fn protocol_command(protocol: u32, opcode: u8, cns: u32) -> Vec<u8> {
        let command_len = if protocol == PROTOCOL_TYPE_NVME {
            64usize
        } else {
            8usize
        };
        let transfer_len = if protocol == PROTOCOL_TYPE_NVME {
            4096usize
        } else {
            512usize
        };
        let data_offset = 144usize;
        let mut buf = vec![0u8; data_offset + transfer_len];
        buf[0..4].copy_from_slice(&1u32.to_le_bytes());
        buf[4..8].copy_from_slice(&((80 + command_len) as u32).to_le_bytes());
        buf[8..12].copy_from_slice(&protocol.to_le_bytes());
        buf[24..28].copy_from_slice(&(command_len as u32).to_le_bytes());
        buf[36..40].copy_from_slice(&(transfer_len as u32).to_le_bytes());
        buf[52..56].copy_from_slice(&(data_offset as u32).to_le_bytes());
        if protocol == PROTOCOL_TYPE_NVME {
            buf[80] = opcode;
            buf[96..100].copy_from_slice(&cns.to_le_bytes());
            buf[data_offset + 4..data_offset + 24].copy_from_slice(b"CDA7N706410107T15   ");
            buf[data_offset + 24..data_offset + 64]
                .copy_from_slice(b"HFM001TD3JX013N                         ");
        } else {
            buf[86] = opcode;
            buf[data_offset + 20..data_offset + 40].copy_from_slice(b"CDA7N706410107T15   ");
            buf[data_offset + 54..data_offset + 94]
                .copy_from_slice(b"HFM001TD3JX013N                         ");
        }
        buf
    }

    fn scsi_pass_through(struct_len: u16, opcode: u8, evpd: u8, page: u8) -> Vec<u8> {
        let data_offset = 64usize;
        let mut buf = vec![0u8; 128];
        buf[0..2].copy_from_slice(&struct_len.to_le_bytes());
        buf[6] = 6;
        buf[8] = 1;
        buf[9..13].copy_from_slice(&64u32.to_le_bytes());
        let cdb_offset = if struct_len == 44 { 28usize } else { 36usize };
        if struct_len == 44 {
            buf[20..24].copy_from_slice(&(data_offset as u32).to_le_bytes());
        } else {
            buf[24..32].copy_from_slice(&(data_offset as u64).to_le_bytes());
        }
        buf[cdb_offset] = opcode;
        buf[cdb_offset + 1] = evpd;
        buf[cdb_offset + 2] = page;
        buf[data_offset + 1] = page;
        if page == 0x80 {
            buf[data_offset + 3] = 20;
            buf[data_offset + 4..data_offset + 24].copy_from_slice(b"CDA7N706410107T15   ");
        } else if page == 0x83 {
            buf[data_offset + 2..data_offset + 4].copy_from_slice(&24u16.to_be_bytes());
            buf[data_offset + 4] = 2;
            buf[data_offset + 7] = 20;
            buf[data_offset + 8..data_offset + 28].copy_from_slice(b"CDA7N706410107T15   ");
        } else {
            buf[data_offset + 4..data_offset + 24].copy_from_slice(b"CANARY-NON-TARGET!!!");
        }
        buf
    }

    #[test]
    fn test_unknown_property_and_ioctl_are_never_classified_for_mutation() {
        let unknown_property = [0xE7, 0x03, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            classify_ioctl_request(IOCTL_STORAGE_QUERY_PROPERTY, &unknown_property),
            TAG_NONE
        );
        assert_eq!(classify_ioctl_request(0x0022_2000, &[]), TAG_NONE);
    }

    #[test]
    fn test_direct_passthrough_variants_require_dedicated_buffer_handling() {
        assert_eq!(
            classify_ioctl_request(IOCTL_ATA_PASS_THROUGH_DIRECT, &[]),
            TAG_NONE
        );
        assert_eq!(
            classify_ioctl_request(IOCTL_SCSI_PASS_THROUGH_DIRECT, &[]),
            TAG_NONE
        );
    }

    #[test]
    fn test_patch_storage_device_descriptor_stornvme_format() {
        // Build a synthetic STORAGE_DEVICE_DESCRIPTOR with `CDA7N706410107T15   _00000001.\0` at offset 40
        let mut buf = [0u8; 128];
        buf[0..4].copy_from_slice(&40u32.to_le_bytes()); // Version
        buf[4..8].copy_from_slice(&128u32.to_le_bytes()); // Size
        buf[24..28].copy_from_slice(&40u32.to_le_bytes()); // SerialNumberOffset = 40
        let orig = b"CDA7N706410107T15   _00000001.\0";
        buf[40..40 + orig.len()].copy_from_slice(orig);

        let new_serial = b"CA54N299714909Q56   ";
        let req = [0u8, 0, 0, 0, 0, 0, 0, 0]; // StorageDeviceProperty (0), PropertyStandardQuery (0)
        let tag = classify_ioctl_request(IOCTL_STORAGE_QUERY_PROPERTY, &req);
        assert_eq!(tag, TAG_STORAGE_DEVICE_DESCRIPTOR);

        assert!(patch_ioctl_output_by_tag(tag, &mut buf, new_serial, 0x1234));
        assert_eq!(&buf[40..70], b"CA54N299714909Q56   _00000001.");
        assert_eq!(buf[70], 0);
    }

    #[test]
    fn test_patch_storage_protocol_descriptor_nvme_identify() {
        // 48-byte header + 4096-byte NVMe Identify Controller payload
        let mut buf = [0u8; 48 + 4096];
        buf[0..4].copy_from_slice(&48u32.to_le_bytes());
        buf[4..8].copy_from_slice(&48u32.to_le_bytes());
        buf[8..12].copy_from_slice(&PROTOCOL_TYPE_NVME.to_le_bytes());
        buf[12..16].copy_from_slice(&PROTOCOL_DATA_TYPE_IDENTIFY.to_le_bytes());
        buf[16..20].copy_from_slice(&1u32.to_le_bytes()); // CNS = 1 (Controller)
        buf[24..28].copy_from_slice(&40u32.to_le_bytes()); // Offset from byte 8 -> 8 + 40 = 48
        buf[28..32].copy_from_slice(&4096u32.to_le_bytes());

        buf[48 + 4..48 + 24].copy_from_slice(b"CDA7N706410107T15   ");
        buf[48 + 24..48 + 64].copy_from_slice(b"HFM001TD3JX013N                         ");

        let new_serial = b"CA54N299714909Q56   ";
        assert!(patch_storage_protocol_descriptor(&mut buf, new_serial));
        assert_eq!(&buf[48 + 4..48 + 24], new_serial);
        // Model number must remain untouched
        assert_eq!(
            &buf[48 + 24..48 + 64],
            b"HFM001TD3JX013N                         "
        );
    }

    #[test]
    fn test_patch_smart_rcv_drive_data_word_swapped() {
        let mut buf = [0u8; 528];
        buf[0..4].copy_from_slice(&512u32.to_le_bytes());
        let new_serial = b"S4EVNF0M123456A     ";
        assert!(patch_smart_rcv_drive_data(&mut buf, new_serial));
        // Pair-swapped check: "S4" -> "4S"
        assert_eq!(buf[36], b'4');
        assert_eq!(buf[37], b'S');
        assert_eq!(buf[38], b'V');
        assert_eq!(buf[39], b'E');
    }

    #[test]
    fn test_patch_storage_adapter_serial_utf16() {
        let mut buf = [0u8; 264];
        buf[0..4].copy_from_slice(&264u32.to_le_bytes());
        buf[4..8].copy_from_slice(&264u32.to_le_bytes());
        for (i, &b) in b"CDA7N706410107T15   ".iter().enumerate() {
            buf[8 + i * 2] = b;
            buf[8 + i * 2 + 1] = 0;
        }
        let new_serial = b"CA54N299714909Q56   ";
        assert!(patch_storage_adapter_serial_number(&mut buf, new_serial));
        for (i, &b) in new_serial.iter().enumerate() {
            assert_eq!(buf[8 + i * 2], b);
            assert_eq!(buf[8 + i * 2 + 1], 0);
        }
    }

    #[test]
    fn test_patch_vpd83_t10_unique_id_preserves_nsid() {
        // Exact 68-byte VPD 0x83 string observed on SK Hynix NVMe:
        // "1C5CHFM001TD3JX013N                         0001CDA7N706410107T15   "
        let vpd_str = b"1C5CHFM001TD3JX013N                         0001CDA7N706410107T15   ";
        let mut buf = [0u8; 12 + 16 + 68];
        let total_size = buf.len() as u32;
        buf[0..4].copy_from_slice(&1u32.to_le_bytes()); // Version
        buf[4..8].copy_from_slice(&total_size.to_le_bytes()); // Size
        buf[8..12].copy_from_slice(&1u32.to_le_bytes()); // NumberOfIdentifiers = 1
                                                         // STORAGE_IDENTIFIER at offset 12:
        buf[12..16].copy_from_slice(&2u32.to_le_bytes()); // CodeSet = 2 (Ascii)
        buf[20..22].copy_from_slice(&68u16.to_le_bytes()); // IdentifierSize = 68
        buf[28..28 + 68].copy_from_slice(vpd_str);

        let new_serial = b"YF0W826954803M86Y   ";
        assert!(patch_storage_device_id_descriptor(
            &mut buf, new_serial, 0x9999
        ));
        assert_eq!(
            &buf[28..28 + 68],
            b"1C5CHFM001TD3JX013N                         0001YF0W826954803M86Y   "
        );
    }

    #[test]
    fn test_property_56_management_status_is_never_corrupted() {
        // PropertyId 56 is StorageDeviceManagementStatus (Version=100, Size=84, Health=3)
        let req56 = [56u8, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            classify_ioctl_request(IOCTL_STORAGE_QUERY_PROPERTY, &req56),
            TAG_NONE
        );
        // PropertyId 57 is StorageAdapterSerialNumberProperty
        let req57 = [57u8, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            classify_ioctl_request(IOCTL_STORAGE_QUERY_PROPERTY, &req57),
            TAG_STORAGE_ADAPTER_SERIAL
        );

        let mut mgmt_buf = [0u8; 84];
        mgmt_buf[0..4].copy_from_slice(&100u32.to_le_bytes());
        mgmt_buf[4..8].copy_from_slice(&84u32.to_le_bytes());
        mgmt_buf[8..12].copy_from_slice(&3u32.to_le_bytes()); // DiskHealthHealthy
        let new_serial = b"YF0W826954803M86Y   ";
        assert!(!patch_storage_adapter_serial_number(
            &mut mgmt_buf,
            new_serial
        ));
        assert_eq!(&mgmt_buf[8..12], &3u32.to_le_bytes());
    }

    #[test]
    fn test_intel_rst_vmd_nvme_identify_namespace_not_corrupted() {
        // Simulate Intel RST VMD (`iaStorVD.sys`) returning NVMe Identify Namespace (CNS=0)
        // when StorageDeviceProtocolSpecificProperty (50) is queried with request_val = 1:
        let mut buf = [0u8; 48 + 4096];
        buf[0..4].copy_from_slice(&48u32.to_le_bytes());
        buf[4..8].copy_from_slice(&48u32.to_le_bytes());
        buf[8..12].copy_from_slice(&PROTOCOL_TYPE_NVME.to_le_bytes());
        buf[12..16].copy_from_slice(&PROTOCOL_DATA_TYPE_IDENTIFY.to_le_bytes());
        buf[16..20].copy_from_slice(&1u32.to_le_bytes()); // request_val = 1
        buf[24..28].copy_from_slice(&40u32.to_le_bytes()); // offset 8 + 40 = 48
        buf[28..32].copy_from_slice(&4096u32.to_le_bytes());

        // NSZE, NCAP, NUSE at 0..24 (0x00000000_773BD2B0 = 1TB LBAs)
        let lba_bytes = 0x0000_0000_773B_D2B0u64.to_le_bytes();
        buf[48..56].copy_from_slice(&lba_bytes);
        buf[56..64].copy_from_slice(&lba_bytes);
        buf[64..72].copy_from_slice(&lba_bytes);
        // Binary namespace features at 24..64 (zeros)
        // Populate a non-zero NGUID at 104..120
        let orig_nguid = [
            0x00, 0x25, 0x38, 0xB8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA,
            0xBB, 0xCC,
        ];
        buf[48 + 104..48 + 120].copy_from_slice(&orig_nguid);

        let new_serial = b"YF0W826954803M86Y   ";
        let before = buf;
        assert!(!patch_storage_protocol_descriptor_with_seed(
            &mut buf,
            new_serial,
            0x1234_5678
        ));
        // A namespace-shaped response is not an Identify Controller target, even if CNS says 1.
        assert_eq!(buf, before);
        assert_eq!(&buf[48..56], &lba_bytes);
        assert_eq!(&buf[56..64], &lba_bytes);
        assert_eq!(&buf[64..72], &lba_bytes);
        assert_eq!(&buf[48 + 104..48 + 120], &orig_nguid);
    }

    #[test]
    fn test_unified_17_char_serial_across_all_patchers() {
        // A 16-character v9 serial must be normalized to the factory serial's
        // 17-character length without changing the namespace suffix.
        let spoof_16 = b"YF0W826954803M86    ";
        let mut serial = *b"CDA7N706410107T15   _00000001.";
        assert!(patch_ascii_serial_slice(&mut serial, spoof_16));
        assert_eq!(&serial, b"YF0W826954803M86Y   _00000001.");
    }

    #[test]
    fn test_scsi_pass_through_x64_offset_24_vpd80_and_vpd83() {
        let new_serial = b"YF0W826954803M86Y   ";
        let mut spt = scsi_pass_through(56, 0x12, 1, 0x80);
        spt[64 + 3] = 30;
        spt[64 + 4..64 + 34].copy_from_slice(b"CDA7N706410107T15   _00000001.");

        assert_eq!(
            classify_ioctl_request(IOCTL_SCSI_PASS_THROUGH, &spt),
            TAG_SCSI_PASS_THROUGH
        );
        assert!(patch_scsi_pass_through(&mut spt, new_serial));
        assert_eq!(&spt[64 + 4..64 + 34], b"YF0W826954803M86Y   _00000001.");
    }

    #[test]
    fn test_scsi_pass_through_hostile_offsets_never_overflow_or_mutate() {
        let new_serial = b"YF0W826954803M86Y   ";
        for offset in [u64::MAX, u64::MAX - 3, 129, 125, 124] {
            let mut spt = [0xA5u8; 128];
            spt[0..2].copy_from_slice(&56u16.to_le_bytes());
            spt[24..32].copy_from_slice(&offset.to_le_bytes());
            spt[32..40].copy_from_slice(&0u64.to_le_bytes());
            let before = spt;

            assert!(
                !patch_scsi_pass_through(&mut spt, new_serial),
                "hostile offset {offset} must be rejected"
            );
            assert_eq!(spt, before, "hostile offset {offset} mutated the buffer");
        }
    }

    #[test]
    fn test_patch_storage_device_unique_id_preserves_layout_signature() {
        // Build STORAGE_DEVICE_UNIQUE_IDENTIFIER (20B header + 96B DeviceId + 80B DeviceDesc + 24B LayoutSig)
        let mut buf = [0u8; 220];
        let total_len = buf.len() as u32;
        let dev_id_off = 20usize;
        let dev_desc_off = 116usize;
        let layout_off = 196usize;
        buf[0..4].copy_from_slice(&20u32.to_le_bytes());
        buf[4..8].copy_from_slice(&total_len.to_le_bytes());
        buf[8..12].copy_from_slice(&(dev_id_off as u32).to_le_bytes());
        buf[12..16].copy_from_slice(&(dev_desc_off as u32).to_le_bytes());
        buf[16..20].copy_from_slice(&(layout_off as u32).to_le_bytes());

        // Embedded STORAGE_DEVICE_ID_DESCRIPTOR at offset 20
        buf[dev_id_off..dev_id_off + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[dev_id_off + 4..dev_id_off + 8].copy_from_slice(&96u32.to_le_bytes());
        buf[dev_id_off + 8..dev_id_off + 12].copy_from_slice(&1u32.to_le_bytes());
        buf[dev_id_off + 12..dev_id_off + 16].copy_from_slice(&2u32.to_le_bytes()); // Ascii
        buf[dev_id_off + 20..dev_id_off + 22].copy_from_slice(&20u16.to_le_bytes());
        buf[dev_id_off + 28..dev_id_off + 48].copy_from_slice(b"CDA7N706410107T15   ");

        // Embedded STORAGE_DEVICE_DESCRIPTOR at offset 116
        buf[dev_desc_off..dev_desc_off + 4].copy_from_slice(&40u32.to_le_bytes());
        buf[dev_desc_off + 4..dev_desc_off + 8].copy_from_slice(&80u32.to_le_bytes());
        buf[dev_desc_off + 24..dev_desc_off + 28].copy_from_slice(&40u32.to_le_bytes());
        let orig_ser = b"CDA7N706410107T15   _00000001.\0";
        buf[dev_desc_off + 40..dev_desc_off + 40 + orig_ser.len()].copy_from_slice(orig_ser);

        // Embedded GPT DriveLayoutSignature at offset 196 (MUST NEVER CHANGE!)
        let gpt_sig = [0xAAu8; 24];
        buf[layout_off..layout_off + 24].copy_from_slice(&gpt_sig);

        let new_serial = b"YF0W826954803M86Y   ";
        assert!(patch_ioctl_output_by_tag(
            TAG_STORAGE_DEVICE_UNIQUE_ID,
            &mut buf,
            new_serial,
            0xABCD
        ));
        assert_eq!(&buf[dev_id_off + 28..dev_id_off + 48], new_serial);
        assert_eq!(
            &buf[dev_desc_off + 40..dev_desc_off + 70],
            b"YF0W826954803M86Y   _00000001."
        );
        assert_eq!(&buf[layout_off..layout_off + 24], &gpt_sig);
    }

    #[test]
    fn test_patch_storage_protocol_command_nvme_and_ata() {
        let data_offset = 144usize;
        let mut nvme_cmd = protocol_command(PROTOCOL_TYPE_NVME, 0x06, 1);
        assert!(patch_storage_protocol_command_with_seed(
            &mut nvme_cmd,
            NEW_SERIAL,
            0x1234
        ));
        assert_eq!(&nvme_cmd[data_offset + 4..data_offset + 24], NEW_SERIAL);

        let mut ata_cmd = protocol_command(PROTOCOL_TYPE_ATA, 0xEC, 0);
        assert!(patch_storage_protocol_command_with_seed(
            &mut ata_cmd,
            NEW_SERIAL,
            0x1234
        ));
        assert_eq!(ata_cmd[data_offset + 20], b'A');
        assert_eq!(ata_cmd[data_offset + 21], b'C');
    }

    #[test]
    fn test_patch_scsi_miniport_nvme_and_ata() {
        let new_serial = b"YF0W826954803M86Y   ";
        let mut mp = [0u8; 28 + 128];
        mp[0..4].copy_from_slice(&28u32.to_le_bytes());
        mp[28 + 4..28 + 24].copy_from_slice(b"CDA7N706410107T15   ");
        mp[28 + 24..28 + 64].copy_from_slice(b"HFM001TD3JX013N                         ");
        assert_eq!(classify_ioctl_request(IOCTL_SCSI_MINIPORT, &mp), TAG_NONE);
        let before = mp;
        assert!(!patch_ioctl_output_by_tag(TAG_NONE, &mut mp, new_serial, 0));
        assert_eq!(mp, before);
    }

    #[test]
    fn test_storage_protocol_command_true_ata_abi_and_non_identify_canary() {
        let data_offset = 144usize;
        let mut cmd = protocol_command(PROTOCOL_TYPE_ATA, 0x25, 0);
        cmd[32..36].copy_from_slice(&64u32.to_le_bytes());
        cmd[48..52].copy_from_slice(&64u32.to_le_bytes());
        cmd[80 + 20..80 + 40].copy_from_slice(b"HEADER-CANARY-123456");
        let before = cmd.clone();
        assert!(!patch_storage_protocol_command_with_seed(
            &mut cmd, NEW_SERIAL, 0x1234
        ));
        assert_eq!(cmd, before);

        cmd[86] = 0xEC;
        let header_before = cmd[..data_offset].to_vec();
        assert!(patch_storage_protocol_command_with_seed(
            &mut cmd, NEW_SERIAL, 0x1234
        ));
        assert_eq!(&cmd[..data_offset], header_before.as_slice());
        let mut expected = [0u8; 20];
        write_ata_word_swapped(&mut expected, NEW_SERIAL);
        assert_eq!(&cmd[data_offset + 20..data_offset + 40], &expected);
    }

    #[test]
    fn test_ata_pass_through_identify_true_abi_x64_and_wow64() {
        let new_serial = b"S4EVNF0M123456A     ";
        for struct_len in [48u16, 40u16] {
            let mut buf = vec![0u8; 64 + 512];
            buf[0..2].copy_from_slice(&struct_len.to_le_bytes());
            buf[8..12].copy_from_slice(&512u32.to_le_bytes());
            buf[12..16].copy_from_slice(&1u32.to_le_bytes());
            if struct_len == 40 {
                buf[20..24].copy_from_slice(&64u32.to_le_bytes());
                buf[32 + 6] = 0xEC;
            } else {
                buf[24..32].copy_from_slice(&64u64.to_le_bytes());
                buf[40 + 6] = 0xEC;
            }
            buf[64 + 20..64 + 40].copy_from_slice(b"CDA7N706410107T15   ");
            let header_before = buf[..64].to_vec();

            assert_eq!(
                classify_ioctl_request(IOCTL_ATA_PASS_THROUGH, &buf),
                TAG_ATA_PASS_THROUGH
            );
            assert!(patch_ata_pass_through(&mut buf, new_serial));
            assert_eq!(&buf[..64], header_before.as_slice());
            let mut expected = [0u8; 20];
            write_ata_word_swapped(&mut expected, new_serial);
            assert_eq!(&buf[64 + 20..64 + 40], &expected);
        }
    }

    #[test]
    fn test_ata_pass_through_non_identify_and_zero_transfer_are_untouched() {
        let new_serial = b"S4EVNF0M123456A     ";
        for struct_len in [48u16, 40u16] {
            let mut buf = vec![0u8; 64 + 512];
            buf[0..2].copy_from_slice(&struct_len.to_le_bytes());
            buf[8..12].copy_from_slice(&512u32.to_le_bytes());
            if struct_len == 40 {
                buf[20..24].copy_from_slice(&64u32.to_le_bytes());
                buf[32 + 6] = 0x25;
            } else {
                buf[24..32].copy_from_slice(&64u64.to_le_bytes());
                buf[40 + 6] = 0x25;
            }
            buf[64 + 20..64 + 40].copy_from_slice(b"CDA7N706410107T15   ");
            assert_eq!(
                classify_ioctl_request(IOCTL_ATA_PASS_THROUGH, &buf),
                TAG_NONE
            );
            let before = buf.clone();
            assert!(!patch_ata_pass_through(&mut buf, new_serial));
            assert_eq!(buf, before);
        }

        let mut timeout_only = vec![0u8; 64 + 512];
        timeout_only[0..2].copy_from_slice(&48u16.to_le_bytes());
        timeout_only[8..12].copy_from_slice(&0u32.to_le_bytes());
        timeout_only[12..16].copy_from_slice(&512u32.to_le_bytes());
        timeout_only[24..32].copy_from_slice(&64u64.to_le_bytes());
        timeout_only[40 + 6] = 0xEC;
        timeout_only[64 + 20..64 + 40].copy_from_slice(b"CDA7N706410107T15   ");
        assert_eq!(
            classify_ioctl_request(IOCTL_ATA_PASS_THROUGH, &timeout_only),
            TAG_NONE
        );
        let before = timeout_only.clone();
        assert!(!patch_ata_pass_through(&mut timeout_only, new_serial));
        assert_eq!(timeout_only, before);

        for invalid_len in [32u16, 39, 41, 47, 49] {
            let mut invalid = timeout_only.clone();
            invalid[0..2].copy_from_slice(&invalid_len.to_le_bytes());
            invalid[8..12].copy_from_slice(&512u32.to_le_bytes());
            assert_eq!(
                classify_ioctl_request(IOCTL_ATA_PASS_THROUGH, &invalid),
                TAG_NONE
            );
            let before = invalid.clone();
            assert!(!patch_ata_pass_through(&mut invalid, new_serial));
            assert_eq!(invalid, before);
        }
    }

    #[test]
    fn test_protocol_command_requires_exact_nvme_identify_controller() {
        let valid = protocol_command(PROTOCOL_TYPE_NVME, 0x06, 1);
        assert_eq!(
            classify_ioctl_request(IOCTL_STORAGE_PROTOCOL_COMMAND, &valid),
            TAG_STORAGE_PROTOCOL_COMMAND
        );

        for (opcode, cns) in [(0x00, 1), (0x06, 0), (0x06, 2)] {
            let mut request = protocol_command(PROTOCOL_TYPE_NVME, opcode, cns);
            assert_eq!(
                classify_ioctl_request(IOCTL_STORAGE_PROTOCOL_COMMAND, &request),
                TAG_NONE,
                "opcode={opcode:#x} cns={cns} must not be tagged"
            );
            let before = request.clone();
            assert!(!patch_storage_protocol_command_with_seed(
                &mut request,
                NEW_SERIAL,
                0x1234
            ));
            assert_eq!(request, before);
        }

        let mut patched = valid;
        assert!(patch_storage_protocol_command_with_seed(
            &mut patched,
            NEW_SERIAL,
            0x1234
        ));
        assert_eq!(&patched[148..168], NEW_SERIAL);
    }

    #[test]
    fn test_protocol_command_ata_requires_identify_and_full_transfer() {
        let valid = protocol_command(PROTOCOL_TYPE_ATA, 0xEC, 0);
        assert_eq!(
            classify_ioctl_request(IOCTL_STORAGE_PROTOCOL_COMMAND, &valid),
            TAG_STORAGE_PROTOCOL_COMMAND
        );

        let mut non_identify = protocol_command(PROTOCOL_TYPE_ATA, 0x25, 0);
        assert_eq!(
            classify_ioctl_request(IOCTL_STORAGE_PROTOCOL_COMMAND, &non_identify),
            TAG_NONE
        );
        let before = non_identify.clone();
        assert!(!patch_storage_protocol_command(
            &mut non_identify,
            NEW_SERIAL
        ));
        assert_eq!(non_identify, before);

        let mut short_transfer = valid;
        short_transfer[36..40].copy_from_slice(&40u32.to_le_bytes());
        assert_eq!(
            classify_ioctl_request(IOCTL_STORAGE_PROTOCOL_COMMAND, &short_transfer),
            TAG_NONE
        );
        let before = short_transfer.clone();
        assert!(!patch_storage_protocol_command(
            &mut short_transfer,
            NEW_SERIAL
        ));
        assert_eq!(short_transfer, before);
    }

    #[test]
    fn test_smart_requires_identify_device_input_and_complete_sector() {
        let mut input = [0u8; 24];
        input[0..4].copy_from_slice(&512u32.to_le_bytes());
        input[10] = 0xEC;
        assert_eq!(
            classify_ioctl_request(SMART_RCV_DRIVE_DATA, &input),
            TAG_SMART_RCV_DRIVE_DATA
        );

        input[10] = 0x25;
        assert_eq!(
            classify_ioctl_request(SMART_RCV_DRIVE_DATA, &input),
            TAG_NONE
        );
        input[10] = 0xEC;
        input[0..4].copy_from_slice(&40u32.to_le_bytes());
        assert_eq!(
            classify_ioctl_request(SMART_RCV_DRIVE_DATA, &input),
            TAG_NONE
        );

        let mut output = [0u8; 528];
        output[0..4].copy_from_slice(&512u32.to_le_bytes());
        output[36..56].copy_from_slice(b"CDA7N706410107T15   ");
        let tag = classify_ioctl_request(SMART_RCV_DRIVE_DATA, &{
            let mut valid = [0u8; 24];
            valid[0..4].copy_from_slice(&512u32.to_le_bytes());
            valid[10] = 0xEC;
            valid
        });
        assert!(patch_ioctl_output_by_tag(tag, &mut output, NEW_SERIAL, 0));
        let mut expected = [0u8; 20];
        write_ata_word_swapped(&mut expected, NEW_SERIAL);
        assert_eq!(&output[36..56], &expected);

        let mut short = [0xA5u8; 527];
        short[0..4].copy_from_slice(&512u32.to_le_bytes());
        let before = short;
        assert!(!patch_smart_rcv_drive_data(&mut short, NEW_SERIAL));
        assert_eq!(short, before);
    }

    #[test]
    fn test_scsi_pass_through_requires_inquiry_evpd_exact_page_and_abi() {
        for struct_len in [56u16, 44] {
            for page in [0x80u8, 0x83] {
                let mut request = scsi_pass_through(struct_len, 0x12, 1, page);
                assert_eq!(
                    classify_ioctl_request(IOCTL_SCSI_PASS_THROUGH, &request),
                    TAG_SCSI_PASS_THROUGH
                );
                assert!(patch_scsi_pass_through(&mut request, NEW_SERIAL));
            }

            for (opcode, evpd, page) in [
                (0x00, 1, 0x80),
                (0x12, 0, 0x80),
                (0x12, 1, 0x00),
                (0x12, 1, 0x81),
            ] {
                let mut request = scsi_pass_through(struct_len, opcode, evpd, page);
                assert_eq!(
                    classify_ioctl_request(IOCTL_SCSI_PASS_THROUGH, &request),
                    TAG_NONE,
                    "non-target CDB must not be tagged"
                );
                let before = request.clone();
                assert!(!patch_scsi_pass_through(&mut request, NEW_SERIAL));
                assert_eq!(request, before);
            }
        }

        for invalid_len in [32u16, 39, 40, 41, 47, 48, 55, 57] {
            let mut request = scsi_pass_through(56, 0x12, 1, 0x80);
            request[0..2].copy_from_slice(&invalid_len.to_le_bytes());
            assert_eq!(
                classify_ioctl_request(IOCTL_SCSI_PASS_THROUGH, &request),
                TAG_NONE
            );
            let before = request.clone();
            assert!(!patch_scsi_pass_through(&mut request, NEW_SERIAL));
            assert_eq!(request, before);
        }
    }

    #[test]
    fn test_protocol_specific_query_requires_identify_controller_cns() {
        for (data_type, cns, expected) in [
            (1, 1, TAG_STORAGE_PROTOCOL_DESCRIPTOR),
            (1, 0, TAG_NONE),
            (2, 1, TAG_NONE),
        ] {
            let mut input = [0u8; 48];
            input[0..4].copy_from_slice(&STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY.to_le_bytes());
            input[8..12].copy_from_slice(&PROTOCOL_TYPE_NVME.to_le_bytes());
            input[12..16].copy_from_slice(&(data_type as u32).to_le_bytes());
            input[16..20].copy_from_slice(&(cns as u32).to_le_bytes());
            assert_eq!(
                classify_ioctl_request(IOCTL_STORAGE_QUERY_PROPERTY, &input),
                expected
            );
        }
    }

    #[test]
    fn test_unverifiable_miniport_and_inquiry_requests_are_not_tagged() {
        let input = [0xA5u8; 256];
        for ioctl in [IOCTL_SCSI_MINIPORT, IOCTL_SCSI_GET_INQUIRY_DATA] {
            assert_eq!(classify_ioctl_request(ioctl, &input), TAG_NONE);
            let mut output = input;
            let before = output;
            assert!(!patch_ioctl_output_by_tag(
                TAG_NONE,
                &mut output,
                NEW_SERIAL,
                0
            ));
            assert_eq!(output, before);
        }
    }

    #[test]
    fn test_storage_adapter_serial_rejects_invalid_utf16_and_short_buffers() {
        for length in [16usize, 263] {
            let mut buf = vec![0xA5u8; length];
            let before = buf.clone();
            assert!(!patch_storage_adapter_serial_number(&mut buf, NEW_SERIAL));
            assert_eq!(buf, before);
        }

        let mut unpaired = [0u8; 264];
        unpaired[0..4].copy_from_slice(&264u32.to_le_bytes());
        unpaired[4..8].copy_from_slice(&264u32.to_le_bytes());
        unpaired[8..10].copy_from_slice(&0xD800u16.to_le_bytes());
        let before = unpaired;
        assert!(!patch_storage_adapter_serial_number(
            &mut unpaired,
            NEW_SERIAL
        ));
        assert_eq!(unpaired, before);

        let mut unterminated = [0u8; 264];
        unterminated[0..4].copy_from_slice(&264u32.to_le_bytes());
        unterminated[4..8].copy_from_slice(&264u32.to_le_bytes());
        for index in 0..128 {
            unterminated[8 + index * 2] = b'A';
        }
        let before = unterminated;
        assert!(!patch_storage_adapter_serial_number(
            &mut unterminated,
            NEW_SERIAL
        ));
        assert_eq!(unterminated, before);
    }
}

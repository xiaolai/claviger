use crate::model::{ImportError, MAX_DECOMPRESSED_BYTES};
use flate2::read::DeflateDecoder;
use std::io::Read;

const LOCAL_FILE_HEADER_SIG: u32 = 0x0403_4b50;
const CENTRAL_DIR_HEADER_SIG: u32 = 0x0201_4b50;
const EOCD_SIG: u32 = 0x0605_4b50;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATED: u16 = 8;

fn read_u16_le(data: &[u8], offset: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32_le(data: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn is_safe_entry_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('/')
        && !name.starts_with('\\')
        && !name.contains("..")
        && !name.contains('\0')
}

/// Extracts a named entry (e.g. `export.data`) from a ZIP archive using pure safe Rust.
/// Enforces a strict `<= MAX_DECOMPRESSED_BYTES` (64 MiB) decompressed cap to defeat zip bombs.
pub fn extract_zip_entry(archive: &[u8], target_name: &str) -> Result<Vec<u8>, ImportError> {
    if archive.len() < 22 {
        return Err(ImportError::MalformedArchive(
            "archive is too small to be a valid ZIP".to_owned(),
        ));
    }

    // Locate End of Central Directory (EOCD) scanning backwards up to max comment length (65535).
    let search_start = archive.len().saturating_sub(22 + 65_535);
    let mut eocd_pos = None;
    let mut pos = archive.len() - 22;
    loop {
        if read_u32_le(archive, pos) == Some(EOCD_SIG) {
            let comment_len = usize::from(read_u16_le(archive, pos + 20).unwrap_or(u16::MAX));
            if pos + 22 + comment_len == archive.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
        if pos == search_start {
            break;
        }
        pos -= 1;
    }

    let eocd = eocd_pos.ok_or_else(|| {
        ImportError::MalformedArchive("missing ZIP end-of-central-directory record".to_owned())
    })?;

    let entry_count = usize::from(
        read_u16_le(archive, eocd + 10)
            .ok_or_else(|| ImportError::MalformedArchive("truncated EOCD entry count".to_owned()))?,
    );
    let cd_size = usize::try_from(
        read_u32_le(archive, eocd + 12)
            .ok_or_else(|| ImportError::MalformedArchive("truncated EOCD cd size".to_owned()))?,
    )
    .map_err(|_| ImportError::MalformedArchive("central directory size overflow".to_owned()))?;
    let cd_offset = usize::try_from(
        read_u32_le(archive, eocd + 16)
            .ok_or_else(|| ImportError::MalformedArchive("truncated EOCD cd offset".to_owned()))?,
    )
    .map_err(|_| ImportError::MalformedArchive("central directory offset overflow".to_owned()))?;

    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or_else(|| ImportError::MalformedArchive("central directory bounds overflow".to_owned()))?;
    if cd_end > eocd || cd_end > archive.len() {
        return Err(ImportError::MalformedArchive(
            "central directory lies outside archive".to_owned(),
        ));
    }

    let mut cursor = cd_offset;
    let mut total_declared_uncompressed: usize = 0;

    for _ in 0..entry_count {
        if cursor + 46 > cd_end {
            return Err(ImportError::MalformedArchive(
                "truncated central directory entry".to_owned(),
            ));
        }
        if read_u32_le(archive, cursor) != Some(CENTRAL_DIR_HEADER_SIG) {
            return Err(ImportError::MalformedArchive(
                "invalid central directory header signature".to_owned(),
            ));
        }
        let method = read_u16_le(archive, cursor + 10).unwrap_or(u16::MAX);
        let expected_crc = read_u32_le(archive, cursor + 16).unwrap_or(0);
        let comp_size = usize::try_from(read_u32_le(archive, cursor + 20).unwrap_or(0))
            .map_err(|_| ImportError::MalformedArchive("compressed size overflow".to_owned()))?;
        let uncomp_size = usize::try_from(read_u32_le(archive, cursor + 24).unwrap_or(0))
            .map_err(|_| ImportError::MalformedArchive("uncompressed size overflow".to_owned()))?;
        let name_len = usize::from(read_u16_le(archive, cursor + 28).unwrap_or(0));
        let extra_len = usize::from(read_u16_le(archive, cursor + 30).unwrap_or(0));
        let comment_len = usize::from(read_u16_le(archive, cursor + 32).unwrap_or(0));
        let local_offset = usize::try_from(read_u32_le(archive, cursor + 42).unwrap_or(0))
            .map_err(|_| ImportError::MalformedArchive("local header offset overflow".to_owned()))?;

        let name_start = cursor + 46;
        let name_end = name_start + name_len;
        let next_cursor = name_end + extra_len + comment_len;
        if next_cursor > cd_end {
            return Err(ImportError::MalformedArchive(
                "central directory entry exceeds bounds".to_owned(),
            ));
        }

        let name = std::str::from_utf8(&archive[name_start..name_end]).map_err(|_| {
            ImportError::MalformedArchive("non-UTF-8 entry name in archive".to_owned())
        })?;
        if !is_safe_entry_name(name) {
            return Err(ImportError::MalformedArchive(
                "unsafe entry path in archive".to_owned(),
            ));
        }

        total_declared_uncompressed = total_declared_uncompressed
            .checked_add(uncomp_size)
            .ok_or(ImportError::ArchiveLimitExceeded)?;
        if total_declared_uncompressed > MAX_DECOMPRESSED_BYTES || uncomp_size > MAX_DECOMPRESSED_BYTES {
            return Err(ImportError::ArchiveLimitExceeded);
        }

        if name == target_name {
            if local_offset + 30 > archive.len()
                || read_u32_le(archive, local_offset) != Some(LOCAL_FILE_HEADER_SIG)
            {
                return Err(ImportError::MalformedArchive(
                    "invalid local file header".to_owned(),
                ));
            }
            let local_name_len = usize::from(read_u16_le(archive, local_offset + 26).unwrap_or(0));
            let local_extra_len = usize::from(read_u16_le(archive, local_offset + 28).unwrap_or(0));
            let data_start = local_offset
                .checked_add(30)
                .and_then(|v| v.checked_add(local_name_len))
                .and_then(|v| v.checked_add(local_extra_len))
                .ok_or_else(|| {
                    ImportError::MalformedArchive("local header offset overflow".to_owned())
                })?;
            let data_end = data_start.checked_add(comp_size).ok_or_else(|| {
                ImportError::MalformedArchive("compressed payload bounds overflow".to_owned())
            })?;
            if data_end > archive.len() {
                return Err(ImportError::MalformedArchive(
                    "compressed payload truncated".to_owned(),
                ));
            }
            let compressed = &archive[data_start..data_end];
            let decompressed = match method {
                METHOD_STORED => {
                    if compressed.len() > MAX_DECOMPRESSED_BYTES {
                        return Err(ImportError::ArchiveLimitExceeded);
                    }
                    compressed.to_vec()
                }
                METHOD_DEFLATED => {
                    let mut decoder = DeflateDecoder::new(compressed);
                    let mut out = Vec::with_capacity(uncomp_size.min(1024 * 1024));
                    let limit = (MAX_DECOMPRESSED_BYTES as u64) + 1;
                    decoder
                        .by_ref()
                        .take(limit)
                        .read_to_end(&mut out)
                        .map_err(|_| {
                            ImportError::MalformedArchive("failed to inflate entry".to_owned())
                        })?;
                    if out.len() > MAX_DECOMPRESSED_BYTES {
                        return Err(ImportError::ArchiveLimitExceeded);
                    }
                    out
                }
                _ => {
                    return Err(ImportError::MalformedArchive(format!(
                        "unsupported ZIP compression method {method}"
                    )));
                }
            };
            if crc32_ieee(&decompressed) != expected_crc {
                return Err(ImportError::MalformedArchive(
                    "ZIP entry CRC-32 mismatch".to_owned(),
                ));
            }
            return Ok(decompressed);
        }

        cursor = next_cursor;
    }

    Err(ImportError::MalformedArchive(format!(
        "archive does not contain required entry '{target_name}'"
    )))
}

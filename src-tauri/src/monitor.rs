use std::{
    fs::File,
    io::{BufWriter, Write},
    path::Path,
};

use crate::models::{FileContentPreview, PacketEvent};

pub fn format_hex_dump(bytes: &[u8], limit: usize) -> String {
    let slice = &bytes[..bytes.len().min(limit)];
    let mut out = String::new();
    for (i, chunk) in slice.chunks(16).enumerate() {
        let offset = i * 16;
        let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let ascii: String = chunk
            .iter()
            .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
            .collect();
        out.push_str(&format!("{offset:08x}  {:<47}  |{ascii}|\n", hex.join(" ")));
    }
    if bytes.len() > limit {
        out.push_str(&format!("... ({} more bytes omitted)\n", bytes.len() - limit));
    }
    out
}

pub fn build_file_preview(path: &str, bytes: &[u8]) -> FileContentPreview {
    let sample = &bytes[..bytes.len().min(128 * 1024)];
    let is_binary = sample.contains(&0) || std::str::from_utf8(sample).is_err();
    let text_preview = if is_binary {
        None
    } else {
        Some(String::from_utf8_lossy(sample).into_owned())
    };
    FileContentPreview {
        path: path.to_string(),
        size: bytes.len() as u64,
        is_binary,
        text_preview,
        hex_preview: format_hex_dump(bytes, 4096),
    }
}

/// Writes captured raw Ethernet/IP frames as a standard Wireshark-compatible `.pcap` file.
pub fn export_packets_as_pcap(packets: &[PacketEvent], destination: &Path) -> Result<usize, String> {
    let file = File::create(destination).map_err(|e| format!("Failed to create pcap: {e}"))?;
    let mut w = BufWriter::new(file);

    w.write_all(&0xa1b2c3d4u32.to_le_bytes()).map_err(|e| e.to_string())?;
    w.write_all(&2u16.to_le_bytes()).map_err(|e| e.to_string())?;
    w.write_all(&4u16.to_le_bytes()).map_err(|e| e.to_string())?;
    w.write_all(&0i32.to_le_bytes()).map_err(|e| e.to_string())?;
    w.write_all(&0u32.to_le_bytes()).map_err(|e| e.to_string())?;
    w.write_all(&65535u32.to_le_bytes()).map_err(|e| e.to_string())?;
    w.write_all(&1u32.to_le_bytes()).map_err(|e| e.to_string())?;

    let mut written = 0usize;
    for pkt in packets {
        if pkt.raw_frame.is_empty() {
            continue;
        }
        let len = pkt.raw_frame.len().min(65535) as u32;
        w.write_all(&0u32.to_le_bytes()).map_err(|e| e.to_string())?;
        w.write_all(&0u32.to_le_bytes()).map_err(|e| e.to_string())?;
        w.write_all(&len.to_le_bytes()).map_err(|e| e.to_string())?;
        w.write_all(&len.to_le_bytes()).map_err(|e| e.to_string())?;
        w.write_all(&pkt.raw_frame[..len as usize])
            .map_err(|e| e.to_string())?;
        written += 1;
    }
    w.flush().map_err(|e| e.to_string())?;
    Ok(written)
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Writes in-memory `(relative_path, bytes)` entries into a standard uncompressed (STORED) `.zip` archive.
pub fn write_stored_zip(entries: &[(String, Vec<u8>)], destination: &Path) -> Result<usize, String> {
    let file = File::create(destination).map_err(|e| format!("Failed to create zip: {e}"))?;
    let mut w = BufWriter::new(file);
    let mut central_dir = Vec::<u8>::new();
    let mut offset = 0u32;

    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32_ieee(data);
        let size = data.len() as u32;
        let name_len = name_bytes.len() as u16;

        // Local file header
        w.write_all(&0x0403_4b50u32.to_le_bytes()).map_err(|e| e.to_string())?;
        w.write_all(&20u16.to_le_bytes()).map_err(|e| e.to_string())?; // version needed
        w.write_all(&0u16.to_le_bytes()).map_err(|e| e.to_string())?; // flags
        w.write_all(&0u16.to_le_bytes()).map_err(|e| e.to_string())?; // method = STORE
        w.write_all(&0u16.to_le_bytes()).map_err(|e| e.to_string())?; // mod time
        w.write_all(&0u16.to_le_bytes()).map_err(|e| e.to_string())?; // mod date
        w.write_all(&crc.to_le_bytes()).map_err(|e| e.to_string())?;
        w.write_all(&size.to_le_bytes()).map_err(|e| e.to_string())?;
        w.write_all(&size.to_le_bytes()).map_err(|e| e.to_string())?;
        w.write_all(&name_len.to_le_bytes()).map_err(|e| e.to_string())?;
        w.write_all(&0u16.to_le_bytes()).map_err(|e| e.to_string())?; // extra len
        w.write_all(name_bytes).map_err(|e| e.to_string())?;
        w.write_all(data).map_err(|e| e.to_string())?;

        // Central directory header
        central_dir.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&name_len.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u32.to_le_bytes());
        central_dir.extend_from_slice(&offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);

        offset = offset
            .saturating_add(30)
            .saturating_add(u32::from(name_len))
            .saturating_add(size);
    }

    let cd_size = central_dir.len() as u32;
    let count = entries.len() as u16;
    w.write_all(&central_dir).map_err(|e| e.to_string())?;
    // End of central directory
    w.write_all(&0x0605_4b50u32.to_le_bytes()).map_err(|e| e.to_string())?;
    w.write_all(&0u16.to_le_bytes()).map_err(|e| e.to_string())?;
    w.write_all(&0u16.to_le_bytes()).map_err(|e| e.to_string())?;
    w.write_all(&count.to_le_bytes()).map_err(|e| e.to_string())?;
    w.write_all(&count.to_le_bytes()).map_err(|e| e.to_string())?;
    w.write_all(&cd_size.to_le_bytes()).map_err(|e| e.to_string())?;
    w.write_all(&offset.to_le_bytes()).map_err(|e| e.to_string())?;
    w.write_all(&0u16.to_le_bytes()).map_err(|e| e.to_string())?;
    w.flush().map_err(|e| e.to_string())?;

    Ok(entries.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_zip_writes_valid_headers_and_payloads() {
        let dir = std::env::temp_dir().join(format!("pysand-zip-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let zip_path = dir.join("out.zip");
        let entries = vec![
            ("hello.txt".to_string(), b"hello world".to_vec()),
            ("sub/data.json".to_string(), br#"{"ok":true}"#.to_vec()),
        ];
        let count = write_stored_zip(&entries, &zip_path).unwrap();
        assert_eq!(count, 2);
        let raw = std::fs::read(&zip_path).unwrap();
        assert!(raw.starts_with(b"PK\x03\x04"));
        assert!(raw.windows(9).any(|w| w == b"hello.txt"));
        assert!(raw.windows(13).any(|w| w == b"sub/data.json"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

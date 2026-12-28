use std::{
    fs::File,
    io::{BufWriter, Cursor, Write},
    path::Path,
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use zip::ZipArchive;

use crate::models::{
    ArchiveEntryInfo, FileContentPreview, PacketEvent, SqliteInspectResponse, SqliteQueryResult,
    SqliteTableInfo,
};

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
    const MAX_TEXT_BYTES: usize = 2 * 1024 * 1024;
    const MAX_B64_BYTES: usize = 25 * 1024 * 1024;
    let probe = &bytes[..bytes.len().min(64 * 1024)];
    let is_binary = probe.contains(&0) || std::str::from_utf8(probe).is_err();
    let text_preview = if is_binary {
        None
    } else {
        let slice = &bytes[..bytes.len().min(MAX_TEXT_BYTES)];
        Some(String::from_utf8_lossy(slice).into_owned())
    };
    let content_b64 = if bytes.len() <= MAX_B64_BYTES {
        Some(BASE64.encode(bytes))
    } else {
        None
    };
    FileContentPreview {
        path: path.to_string(),
        size: bytes.len() as u64,
        is_binary,
        text_preview,
        hex_preview: format_hex_dump(bytes, 4096),
        content_b64,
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

/// Inspects an in-memory SQLite database read-only, listing tables and running an optional read-only query.
pub fn inspect_sqlite_bytes(bytes: &[u8], sql_opt: Option<&str>) -> Result<SqliteInspectResponse, String> {
    let tmp_path = std::env::temp_dir().join(format!(
        "pysand-sqlite-{}-{}.db",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::write(&tmp_path, bytes).map_err(|e| format!("Failed staging temporary SQLite view: {e}"))?;

    let inspect_res = (|| -> Result<SqliteInspectResponse, String> {
        let conn = Connection::open_with_flags(
            &tmp_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("Invalid or unreadable SQLite file: {e}"))?;

        let mut tables = Vec::new();
        {
            let mut stmt = conn
                .prepare("SELECT name, COALESCE(sql, '') FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' ORDER BY name")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))
                .map_err(|e| e.to_string())?;
            for item in rows {
                let (name, sql) = item.map_err(|e| e.to_string())?;
                let escaped = name.replace('"', "\"\"");
                let count_q = format!("SELECT COUNT(*) FROM \"{escaped}\"");
                let row_count: i64 = conn.query_row(&count_q, [], |r| r.get(0)).unwrap_or(0);
                tables.push(SqliteTableInfo {
                    name,
                    sql,
                    row_count,
                });
            }
        }

        let default_sql = tables
            .first()
            .map(|t| format!("SELECT * FROM \"{}\" LIMIT 100", t.name.replace('"', "\"\"")));
        let query_str = sql_opt
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or(default_sql);

        let result = if let Some(q) = query_str {
            let upper = q.trim_start().to_uppercase();
            if !upper.starts_with("SELECT") && !upper.starts_with("PRAGMA") && !upper.starts_with("EXPLAIN") {
                return Err("Read-only inspector only permits SELECT, PRAGMA, or EXPLAIN queries.".to_string());
            }
            let mut stmt = conn.prepare(&q).map_err(|e| format!("SQL error: {e}"))?;
            let columns: Vec<String> = stmt.column_names().iter().map(|s| (*s).to_string()).collect();
            let col_count = columns.len();
            let mut qrows = stmt.query([]).map_err(|e| format!("SQL query failed: {e}"))?;
            let mut out_rows = Vec::new();
            while let Some(row) = qrows.next().map_err(|e| e.to_string())? {
                if out_rows.len() >= 300 {
                    break;
                }
                let mut vals = Vec::with_capacity(col_count);
                for idx in 0..col_count {
                    let s = match row.get_ref(idx).unwrap_or(ValueRef::Null) {
                        ValueRef::Null => "NULL".to_string(),
                        ValueRef::Integer(i) => i.to_string(),
                        ValueRef::Real(f) => format!("{f}"),
                        ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned(),
                        ValueRef::Blob(b) => format!("<BLOB {} B>", b.len()),
                    };
                    vals.push(s);
                }
                out_rows.push(vals);
            }
            let row_count = out_rows.len();
            Some(SqliteQueryResult {
                columns,
                rows: out_rows,
                row_count,
                note: format!("Showing {row_count} row(s) from read-only query"),
            })
        } else {
            None
        };

        Ok(SqliteInspectResponse { tables, result })
    })();

    let _ = std::fs::remove_file(&tmp_path);
    inspect_res
}

/// Lists entries inside an in-memory `.zip` / `.whl` archive cleanly without extracting to host.
pub fn inspect_zip_bytes(bytes: &[u8]) -> Result<Vec<ArchiveEntryInfo>, String> {
    let cursor = Cursor::new(bytes);
    let mut archive = ZipArchive::new(cursor).map_err(|e| format!("Invalid ZIP/wheel archive: {e}"))?;
    let mut out = Vec::new();
    let max_entries = archive.len().min(500);
    for i in 0..max_entries {
        let entry = archive.by_index(i).map_err(|e| e.to_string())?;
        out.push(ArchiveEntryInfo {
            path: entry.name().to_string(),
            size: entry.size(),
            compressed_size: entry.compressed_size(),
            is_dir: entry.is_dir(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_and_zip_inspectors_work_readonly() {
        let tmp = std::env::temp_dir().join(format!("pysand-sql-unit-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        {
            let conn = Connection::open(&tmp).unwrap();
            conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)", [])
                .unwrap();
            conn.execute("INSERT INTO items (label) VALUES ('alpha'), ('beta')", [])
                .unwrap();
        }
        let db_bytes = std::fs::read(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);

        let inspected = inspect_sqlite_bytes(&db_bytes, None).unwrap();
        assert_eq!(inspected.tables.len(), 1);
        assert_eq!(inspected.tables[0].name, "items");
        assert_eq!(inspected.tables[0].row_count, 2);
        assert_eq!(inspected.result.as_ref().unwrap().row_count, 2);
        assert!(inspect_sqlite_bytes(&db_bytes, Some("DROP TABLE items")).is_err());

        let ztmp = std::env::temp_dir().join(format!("pysand-arc-unit-{}.zip", std::process::id()));
        write_stored_zip(&[("a/hello.txt".into(), b"hi".to_vec())], &ztmp).unwrap();
        let zbytes = std::fs::read(&ztmp).unwrap();
        let _ = std::fs::remove_file(&ztmp);
        let zentries = inspect_zip_bytes(&zbytes).unwrap();
        assert_eq!(zentries.len(), 1);
        assert_eq!(zentries[0].path, "a/hello.txt");
    }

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

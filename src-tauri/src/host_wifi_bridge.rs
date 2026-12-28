use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::Command,
    sync::{Mutex, oneshot},
};

pub const DEFAULT_WIFI_BRIDGE_PORT: u16 = 8765;
const CACHE_TTL: Duration = Duration::from_secs(4);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostWifiBridgeStatus {
    pub running: bool,
    pub external: bool,
    pub port: u16,
    pub note: String,
}

impl Default for HostWifiBridgeStatus {
    fn default() -> Self {
        Self {
            running: false,
            external: false,
            port: DEFAULT_WIFI_BRIDGE_PORT,
            note: "Built-in host Wi-Fi sensor bridge stopped".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WifiNetwork {
    pub ssid: String,
    pub bssid: String,
    pub rssi_dbm: i32,
    pub signal_percent: i32,
    pub channel: String,
    pub band: String,
    pub security: String,
    pub in_use: bool,
    pub source: String,
}

type CachedScan = (Instant, Vec<WifiNetwork>, String);

pub struct HostWifiBridgeController {
    shutdown_tx: Option<oneshot::Sender<()>>,
    external: bool,
    cache: Arc<Mutex<Option<CachedScan>>>,
}

impl Default for HostWifiBridgeController {
    fn default() -> Self {
        Self {
            shutdown_tx: None,
            external: false,
            cache: Arc::new(Mutex::new(None)),
        }
    }
}

impl HostWifiBridgeController {
    pub async fn status(&mut self) -> HostWifiBridgeStatus {
        if self.shutdown_tx.is_some() {
            return HostWifiBridgeStatus {
                running: true,
                external: false,
                port: DEFAULT_WIFI_BRIDGE_PORT,
                note: format!(
                    "PySand read-only Wi-Fi bridge active on 127.0.0.1:{}",
                    DEFAULT_WIFI_BRIDGE_PORT
                ),
            };
        }
        if self.external && probe_external_health(DEFAULT_WIFI_BRIDGE_PORT).await {
            return HostWifiBridgeStatus {
                running: true,
                external: true,
                port: DEFAULT_WIFI_BRIDGE_PORT,
                note: format!(
                    "External Wi-Fi bridge active on 127.0.0.1:{}",
                    DEFAULT_WIFI_BRIDGE_PORT
                ),
            };
        }
        self.external = false;
        HostWifiBridgeStatus::default()
    }

    pub async fn start(&mut self) -> Result<HostWifiBridgeStatus, String> {
        self.start_on_port(DEFAULT_WIFI_BRIDGE_PORT).await
    }

    pub async fn start_on_port(&mut self, port: u16) -> Result<HostWifiBridgeStatus, String> {
        if self.shutdown_tx.is_some() {
            return Ok(self.status().await);
        }

        match TcpListener::bind(("127.0.0.1", port)).await {
            Ok(listener) => {
                let (tx, mut rx) = oneshot::channel::<()>();
                let cache = Arc::clone(&self.cache);
                self.shutdown_tx = Some(tx);
                self.external = false;

                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = &mut rx => {
                                break;
                            }
                            accept_res = listener.accept() => {
                                match accept_res {
                                    Ok((stream, _)) => {
                                        let cache_ref = Arc::clone(&cache);
                                        tokio::spawn(async move {
                                            handle_http_client(stream, cache_ref).await;
                                        });
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                });

                Ok(HostWifiBridgeStatus {
                    running: true,
                    external: false,
                    port,
                    note: format!("PySand read-only Wi-Fi bridge active on 127.0.0.1:{port}"),
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                if probe_external_health(port).await {
                    self.external = true;
                    return Ok(HostWifiBridgeStatus {
                        running: true,
                        external: true,
                        port,
                        note: format!("External Wi-Fi bridge active on 127.0.0.1:{port}"),
                    });
                }
                Err(format!(
                    "Port {port} is already in use by another process ({e})"
                ))
            }
            Err(e) => Err(format!(
                "Failed to bind built-in Host Wi-Fi Bridge on 127.0.0.1:{port}: {e}"
            )),
        }
    }

    pub fn stop(&mut self) -> HostWifiBridgeStatus {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.external = false;
        HostWifiBridgeStatus::default()
    }
}

async fn probe_external_health(port: u16) -> bool {
    let Ok(Ok(mut stream)) = tokio::time::timeout(
        Duration::from_millis(350),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    else {
        return false;
    };
    if stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .is_err()
    {
        return false;
    }
    let mut buf = [0u8; 256];
    matches!(
        tokio::time::timeout(Duration::from_millis(350), stream.read(&mut buf)).await,
        Ok(Ok(n)) if n > 0 && String::from_utf8_lossy(&buf[..n]).contains("200")
    )
}

async fn handle_http_client(mut stream: TcpStream, cache: Arc<Mutex<Option<CachedScan>>>) {
    let mut buf = [0u8; 2048];
    let n = match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };

    let req_text = String::from_utf8_lossy(&buf[..n]);
    let first_line = req_text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/");

    if method != "GET" {
        let _ = write_http_response(&mut stream, 405, "Method Not Allowed", b"{\"ok\":false}").await;
        return;
    }

    match path {
        "/health" => {
            let _ = write_http_response(&mut stream, 200, "OK", b"{\"ok\":true}").await;
        }
        "/" | "/scan" => {
            let (networks, note) = get_cached_or_live_scan(&cache).await;
            let body = json!({
                "ok": true,
                "note": format!("PySand Host Bridge -> {note}"),
                "networks": networks,
            })
            .to_string();
            let _ = write_http_response(&mut stream, 200, "OK", body.as_bytes()).await;
        }
        _ => {
            let _ = write_http_response(&mut stream, 404, "Not Found", b"{\"ok\":false}").await;
        }
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

async fn get_cached_or_live_scan(cache: &Mutex<Option<CachedScan>>) -> (Vec<WifiNetwork>, String) {
    {
        let guard = cache.lock().await;
        if let Some((ts, nets, note)) = guard.as_ref()
            && ts.elapsed() < CACHE_TTL
            && !nets.is_empty()
        {
            return (nets.clone(), note.clone());
        }
    }
    let (nets, note) = scan_host_wifi().await;
    let mut guard = cache.lock().await;
    *guard = Some((Instant::now(), nets.clone(), note.clone()));
    (nets, note)
}

fn rssi_to_percent(rssi_dbm: i32) -> i32 {
    if rssi_dbm <= -100 {
        0
    } else if rssi_dbm >= -50 {
        100
    } else {
        (2 * (rssi_dbm + 100)).clamp(0, 100)
    }
}

fn percent_to_rssi(pct: i32) -> i32 {
    let clamped = pct.clamp(0, 100);
    (clamped / 2) - 100
}

fn band_from_channel(channel_str: &str) -> String {
    let digits: String = channel_str
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let Ok(ch) = digits.parse::<u32>() else {
        return "Unknown".to_string();
    };
    if (1..=14).contains(&ch) {
        "2.4 GHz".to_string()
    } else if (32..=177).contains(&ch) {
        "5 GHz".to_string()
    } else if ch > 177 {
        "6 GHz".to_string()
    } else {
        "5/6 GHz".to_string()
    }
}

fn extract_rssi_dbm(sig_noise: &str, fallback: i32) -> i32 {
    for tok in sig_noise.split_whitespace() {
        let cleaned = tok.trim_end_matches("dBm").trim_end_matches(',');
        if let Ok(v) = cleaned.parse::<i32>()
            && (-120..=-5).contains(&v)
        {
            return v;
        }
    }
    fallback
}

pub fn parse_macos_system_profiler_json(raw: &str) -> Vec<WifiNetwork> {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let mut nets = Vec::new();
    let Some(entries) = val.get("SPAirPortDataType").and_then(|v| v.as_array()) else {
        return nets;
    };

    for item in entries {
        let Some(ifaces) = item
            .get("spairport_airport_interfaces")
            .and_then(|v| v.as_array())
        else {
            continue;
        };
        for iface in ifaces {
            if let Some(cur) = iface
                .get("spairport_current_network_information")
                .and_then(|v| v.as_object())
                && let Some(ssid_raw) = cur.get("_name").and_then(|v| v.as_str())
            {
                    let sig = cur
                        .get("spairport_signal_noise")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let rssi = extract_rssi_dbm(sig, -55);
                    let chan = cur
                        .get("spairport_network_channel")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let sec = cur
                        .get("spairport_security_mode")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Unknown")
                        .replace("spairport_security_mode_", "");
                    let bssid = cur
                        .get("spairport_network_bssid")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Connected")
                        .to_string();
                    nets.push(WifiNetwork {
                        ssid: if ssid_raw.is_empty() {
                            "<Hidden>".to_string()
                        } else {
                            ssid_raw.to_string()
                        },
                        bssid,
                        rssi_dbm: rssi,
                        signal_percent: rssi_to_percent(rssi),
                        band: band_from_channel(&chan),
                        channel: chan,
                        security: sec,
                        in_use: true,
                        source: "system_profiler".to_string(),
                    });
            }
            if let Some(others) = iface
                .get("spairport_airport_other_local_wireless_networks")
                .and_then(|v| v.as_array())
            {
                for net in others {
                    let Some(obj) = net.as_object() else { continue };
                    let ssid_raw = obj.get("_name").and_then(|v| v.as_str()).unwrap_or("<Hidden>");
                    let sig = obj
                        .get("spairport_signal_noise")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let rssi = extract_rssi_dbm(sig, -75);
                    let chan = obj
                        .get("spairport_network_channel")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let sec = obj
                        .get("spairport_security_mode")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Unknown")
                        .replace("spairport_security_mode_", "");
                    let bssid = obj
                        .get("spairport_network_bssid")
                        .and_then(|v| v.as_str())
                        .unwrap_or("—")
                        .to_string();
                    nets.push(WifiNetwork {
                        ssid: if ssid_raw.is_empty() {
                            "<Hidden>".to_string()
                        } else {
                            ssid_raw.to_string()
                        },
                        bssid,
                        rssi_dbm: rssi,
                        signal_percent: rssi_to_percent(rssi),
                        band: band_from_channel(&chan),
                        channel: chan,
                        security: sec,
                        in_use: false,
                        source: "system_profiler".to_string(),
                    });
                }
            }
        }
    }
    nets
}

#[allow(dead_code)]
pub fn parse_nmcli_wifi_lines(raw: &str) -> Vec<WifiNetwork> {
    let mut nets = Vec::new();
    for line in raw.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() < 7 {
            continue;
        }
        let in_use = parts[0].trim() == "*";
        let sec = parts[parts.len() - 1];
        let sig_s = parts[parts.len() - 2];
        let freq_s = parts[parts.len() - 3];
        let chan = parts[parts.len() - 4];
        let (ssid, bssid) = if parts.len() >= 11 {
            (
                parts[1..parts.len() - 10].join(":"),
                parts[parts.len() - 10..parts.len() - 4].join(":"),
            )
        } else {
            (parts[1].to_string(), parts[2].to_string())
        };
        let pct = sig_s.trim().parse::<i32>().unwrap_or(0);
        let rssi = percent_to_rssi(pct);
        let band = if freq_s.trim().starts_with('5') {
            "5 GHz".to_string()
        } else {
            band_from_channel(chan)
        };
        nets.push(WifiNetwork {
            ssid: if ssid.is_empty() {
                "<Hidden>".to_string()
            } else {
                ssid
            },
            bssid,
            rssi_dbm: rssi,
            signal_percent: pct,
            channel: chan.to_string(),
            band,
            security: if sec.is_empty() {
                "OPEN".to_string()
            } else {
                sec.to_string()
            },
            in_use,
            source: "nmcli".to_string(),
        });
    }
    nets
}

async fn scan_host_wifi() -> (Vec<WifiNetwork>, String) {
    #[cfg(target_os = "macos")]
    {
        if let Ok(Ok(out)) = tokio::time::timeout(
            Duration::from_secs(12),
            Command::new("/usr/sbin/system_profiler")
                .args(["SPAirPortDataType", "-json"])
                .output(),
        )
        .await
            && out.status.success()
        {
            let raw = String::from_utf8_lossy(&out.stdout);
            let nets = parse_macos_system_profiler_json(&raw);
            if !nets.is_empty() {
                return (
                    nets,
                    "Scanned via macOS system_profiler SPAirPortDataType".to_string(),
                );
            }
        }
        (
            Vec::new(),
            "No macOS Wi-Fi scan results returned (check Wi-Fi power or Location Services)".to_string(),
        )
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(Ok(out)) = tokio::time::timeout(
            Duration::from_secs(10),
            Command::new("nmcli")
                .args([
                    "-t",
                    "-e",
                    "no",
                    "-f",
                    "IN-USE,SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY",
                    "dev",
                    "wifi",
                    "list",
                ])
                .output(),
        )
        .await
        {
            if out.status.success() {
                let nets = parse_nmcli_wifi_lines(&String::from_utf8_lossy(&out.stdout));
                if !nets.is_empty() {
                    return (nets, "Scanned via Linux nmcli".to_string());
                }
            }
        }
        (Vec::new(), "No Linux Wi-Fi radio found via nmcli".to_string())
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(Ok(out)) = tokio::time::timeout(
            Duration::from_secs(10),
            Command::new("netsh")
                .args(["wlan", "show", "networks", "mode=bssid"])
                .output(),
        )
        .await
        {
            if out.status.success() {
                let mut nets = Vec::new();
                let mut cur_ssid = String::new();
                let mut cur_sec = "OPEN".to_string();
                let mut cur_bssid = String::new();
                let mut cur_sig = 0i32;
                for raw in String::from_utf8_lossy(&out.stdout).lines() {
                    let line = raw.trim();
                    if let Some(rest) = line.strip_prefix("SSID ") {
                        if let Some((_, val)) = rest.split_once(':') {
                            cur_ssid = val.trim().to_string();
                        }
                    } else if line.starts_with("Authentication") {
                        if let Some((_, val)) = line.split_once(':') {
                            cur_sec = val.trim().to_string();
                        }
                    } else if line.starts_with("BSSID ") {
                        if let Some((_, val)) = line.split_once(':') {
                            cur_bssid = val.trim().to_string();
                        }
                    } else if line.starts_with("Signal") {
                        if let Some((_, val)) = line.split_once(':') {
                            cur_sig = val.trim().trim_end_matches('%').parse::<i32>().unwrap_or(0);
                        }
                    } else if line.starts_with("Channel") && !cur_bssid.is_empty() {
                        let ch = line
                            .split_once(':')
                            .map(|(_, v)| v.trim().to_string())
                            .unwrap_or_else(|| "?".to_string());
                        nets.push(WifiNetwork {
                            ssid: if cur_ssid.is_empty() {
                                "<Hidden>".to_string()
                            } else {
                                cur_ssid.clone()
                            },
                            bssid: cur_bssid.clone(),
                            rssi_dbm: percent_to_rssi(cur_sig),
                            signal_percent: cur_sig,
                            band: band_from_channel(&ch),
                            channel: ch,
                            security: cur_sec.clone(),
                            in_use: false,
                            source: "netsh".to_string(),
                        });
                        cur_bssid.clear();
                    }
                }
                if !nets.is_empty() {
                    return (nets, "Scanned via Windows netsh wlan".to_string());
                }
            }
        }
        (Vec::new(), "No Windows Wi-Fi results returned via netsh".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        HostWifiBridgeController, parse_macos_system_profiler_json, parse_nmcli_wifi_lines,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn bridge_serves_health_and_stops_cleanly() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let tmp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = tmp.local_addr().unwrap().port();
            drop(tmp);

            let mut ctrl = HostWifiBridgeController::default();
            let st = ctrl.start_on_port(port).await.unwrap();
            assert!(st.running);
            assert_eq!(st.port, port);

            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            s.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).await.unwrap();
            assert!(resp.contains("200 OK"));
            assert!(resp.contains("{\"ok\":true}"));

            let stopped = ctrl.stop();
            assert!(!stopped.running);
        });
    }

    #[test]
    fn parses_macos_airport_json_networks() {
        let sample = r#"{
          "SPAirPortDataType": [{
            "spairport_airport_interfaces": [{
              "spairport_current_network_information": {
                "_name": "Office-5G",
                "spairport_signal_noise": "-52 dBm / -91 dBm",
                "spairport_network_channel": "149 (5GHz, 80MHz)",
                "spairport_security_mode": "spairport_security_mode_wpa2_personal"
              },
              "spairport_airport_other_local_wireless_networks": [{
                "_name": "<redacted>",
                "spairport_signal_noise": "-76 dBm / -92 dBm",
                "spairport_network_channel": "6 (2GHz, 20MHz)",
                "spairport_security_mode": "spairport_security_mode_wpa3_transition"
              }]
            }]
          }]
        }"#;
        let nets = parse_macos_system_profiler_json(sample);
        assert_eq!(nets.len(), 2);
        assert!(nets[0].in_use);
        assert_eq!(nets[0].ssid, "Office-5G");
        assert_eq!(nets[0].rssi_dbm, -52);
        assert_eq!(nets[0].band, "5 GHz");
        assert_eq!(nets[0].security, "wpa2_personal");
        assert!(!nets[1].in_use);
        assert_eq!(nets[1].band, "2.4 GHz");
    }

    #[test]
    fn parses_nmcli_terse_lines() {
        let raw = "*:HomeWifi:AA:BB:CC:DD:EE:FF:36:5180 MHz:84:WPA2\n";
        let nets = parse_nmcli_wifi_lines(raw);
        assert_eq!(nets.len(), 1);
        assert!(nets[0].in_use);
        assert_eq!(nets[0].ssid, "HomeWifi");
        assert_eq!(nets[0].bssid, "AA:BB:CC:DD:EE:FF");
        assert_eq!(nets[0].signal_percent, 84);
        assert_eq!(nets[0].band, "5 GHz");
    }
}

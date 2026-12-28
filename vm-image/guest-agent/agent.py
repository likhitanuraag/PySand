#!/usr/bin/env python3
"""
PySand Disposable VM / Container Guest Agent.

Serves a JSON-lines control & telemetry API on TCP 0.0.0.0:7070:
- Bidirectional file push/pull/edit inside RAM-backed /run/sandbox
- Live streaming of uv package installation, Python stdout/stderr, stdin, pause/resume, warm rerun
- Two-stage network isolation (install packages -> lock down egress via nftables)
- Xvfb + openbox + x11vnc + websockify (:6080) for Tkinter/CustomTkinter/PyQt/Pygame UIs
- Auto-detection of newly opened Web UI ports (/proc/net/tcp)
- Live AF_PACKET network sniffer (DNS query, TLS SNI, HTTP URL) + optional ephemeral HTTPS MITM proxy
- /proc CPU/RAM & nvidia-smi GPU telemetry + /proc/<pid>/mem inspector + strace / subprocess audit
"""

from __future__ import annotations

import ast
import base64
import ctypes
import fcntl
import hashlib
import http.client
import json
import os
import pty
import queue
import re
import shlex
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import termios
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

SANDBOX_ROOT = Path("/run/sandbox")
AGENT_PORT = int(os.environ.get("PYSAND_AGENT_PORT", "7070"))
VNC_PORT = int(os.environ.get("PYSAND_VNC_PORT", "5900"))
VNC_WS_PORT = int(os.environ.get("PYSAND_VNC_WS_PORT", "6080"))

EVENT_SUBSCRIBERS: list[queue.Queue[dict]] = []
SUBSCRIBERS_LOCK = threading.Lock()
MANAGED_PROCS: list[subprocess.Popen] = []
PACKET_COUNTER = 0
HTTP_COUNTER = 0
KNOWN_FILES: dict[str, tuple[int, float]] = {}
PUSHED_BASELINE: dict[str, tuple[int, int]] = {}
LAST_CPU_TOTAL: int | None = None
LAST_CPU_IDLE: int | None = None
DISPLAY_STARTED = False
INTERNAL_DISPLAY_PORTS: set[int] = set()
DISPLAY_PORTS_LOCK = threading.Lock()
WINDOW_CAPTURES: dict[str, dict] = {}
LAST_GUI_WINDOWS: list[dict] = []

PTY_SESSIONS: dict[str, dict] = {}
PTY_LOCK = threading.Lock()
PTY_COUNTER = 0

PROC_LOCK = threading.Lock()
ACTIVE_PROC: subprocess.Popen | None = None
ACTIVE_PGID: int | None = None
ACTIVE_PAUSED = False
ACTIVE_STOP_REASON: str | None = None
ACTIVE_RUN_ID = 0
LAST_RUN_REQUEST: dict | None = None

MITM_LOCK = threading.Lock()
MITM_PORT: int | None = None
MITM_CA_BUNDLE: str | None = None


def now_hms() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S")


def emit_event(kind: str, data: dict, raw_b64: str | None = None) -> None:
    payload = {"kind": kind, "data": data}
    if raw_b64 is not None:
        payload["rawB64"] = raw_b64
    with SUBSCRIBERS_LOCK:
        for q in list(EVENT_SUBSCRIBERS):
            try:
                q.put_nowait(payload)
            except queue.Full:
                pass


def emit_console(stream: str, text: str) -> None:
    emit_event("console", {"timestamp": now_hms(), "stream": stream, "text": text})


def emit_status(phase: str, detail: str, exit_code: int | None = None) -> None:
    emit_event(
        "status",
        {"phase": phase, "detail": detail, "exitCode": exit_code},
    )


def emit_http_traffic(
    method: str,
    host: str,
    url: str,
    status: int | None = None,
    content_type: str = "",
    byte_count: int = 0,
    req_preview: str = "",
    resp_preview: str = "",
) -> None:
    scheme = "https" if url.startswith("https://") else "http"
    detail_parts = []
    if host:
        detail_parts.append(host)
    if content_type:
        detail_parts.append(content_type.split(";", 1)[0].strip())
    if byte_count:
        detail_parts.append(f"{byte_count} B")
    if resp_preview:
        detail_parts.append(resp_preview[:240].replace("\n", " "))
    elif req_preview:
        detail_parts.append(req_preview[:200].replace("\n", " "))
    emit_event(
        "http",
        {
            "timestamp": now_hms(),
            "scheme": scheme,
            "method": method,
            "url": url,
            "statusCode": status,
            "detail": " | ".join(detail_parts) if detail_parts else method,
        },
    )


def safe_sandbox_path(rel_path: str) -> Path:
    clean = rel_path.lstrip("/").replace("\\", "/")
    target = (SANDBOX_ROOT / clean).resolve()
    root_resolved = SANDBOX_ROOT.resolve()
    if target != root_resolved and root_resolved not in target.parents:
        raise ValueError(f"Path traversal blocked: {rel_path}")
    return target


def run_nft(args: list[str], input_text: str | None = None) -> None:
    if shutil.which("nft") is None:
        return
    try:
        subprocess.run(["nft", *args], input=input_text, text=input_text is not None, check=False)
    except OSError:
        pass


def apply_network_policy(policy: str, allowed_domains: list[str] | None = None) -> None:
    if policy == "host_network":
        run_nft(["flush", "ruleset"])
        hosts_path = Path("/etc/hosts")
        try:
            txt = hosts_path.read_text(encoding="utf-8", errors="ignore")
            if "host.pysand.internal" not in txt:
                hosts_path.write_text(txt.rstrip() + "\n10.0.2.2 host.pysand.internal host.docker.internal\n", encoding="utf-8")
        except OSError:
            pass
        return

    if shutil.which("nft") is None:
        if policy != "offline":
            emit_console("system", f"nftables absent in container; skipping in-guest firewall rules for policy '{policy}'.")
        return

    if policy == "online":
        # Allow public internet + QEMU DNS (10.0.2.3) + replies on QEMU hostfwd control/VNC ports,
        # while blocking outbound connections from Python to host (10.0.2.2) & private LAN subnets.
        ruleset = f"""
        flush ruleset
        table inet pysand_lockdown {{
            chain output {{
                type filter hook output priority 0; policy accept;
                oifname "lo" accept
                ip daddr 10.0.2.2 tcp sport {{ {AGENT_PORT}, {VNC_WS_PORT} }} accept
                ip daddr 10.0.2.3 accept
                ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }} drop
            }}
        }}
        """
        run_nft(["-f", "-"], ruleset)
        return

    if policy == "allowlist":
        resolved_ips: set[str] = set()
        for raw_dom in allowed_domains or []:
            dom = raw_dom.strip().lower().lstrip(".")
            if not dom or "://" in dom:
                dom = dom.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
            if not dom:
                continue
            try:
                for info in socket.getaddrinfo(dom, None, socket.AF_INET):
                    ip = info[4][0]
                    if ip and not ip.startswith(("127.", "10.", "169.254.")):
                        resolved_ips.add(ip)
            except OSError:
                pass
        ip_rules = "\n".join(f"                ip daddr {ip} accept" for ip in sorted(resolved_ips))
        if resolved_ips:
            emit_console("system", f"Domain allowlist resolved {len(resolved_ips)} IPv4 targets: {', '.join(sorted(resolved_ips)[:8])}")
        else:
            emit_console("stderr", "Domain allowlist has 0 resolved public IPs — all outbound HTTP/TCP blocked.")
        ruleset = f"""
        flush ruleset
        table inet pysand_lockdown {{
            chain output {{
                type filter hook output priority 0; policy drop;
                oifname "lo" accept
                tcp sport {AGENT_PORT} accept
                tcp sport {VNC_WS_PORT} accept
                ct state established,related accept
                ip daddr 10.0.2.3 udp dport 53 accept
                ip daddr 10.0.2.3 tcp dport 53 accept
{ip_rules}
            }}
        }}
        """
        run_nft(["-f", "-"], ruleset)
        return

    # "offline" or post-install "packages_then_offline"
    ruleset = f"""
    flush ruleset
    table inet pysand_lockdown {{
        chain output {{
            type filter hook output priority 0; policy drop;
            oifname "lo" accept
            tcp sport {AGENT_PORT} accept
            tcp sport {VNC_WS_PORT} accept
            ct state established,related accept
        }}
    }}
    """
    run_nft(["-f", "-"], ruleset)


def wait_tcp_ready(port: int, timeout_sec: float = 5.0) -> bool:
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.4):
                return True
        except OSError:
            time.sleep(0.15)
    return False


def start_virtual_display() -> bool:
    global DISPLAY_STARTED
    if DISPLAY_STARTED and wait_tcp_ready(VNC_WS_PORT, timeout_sec=0.5):
        return True
    env = os.environ.copy()
    env["DISPLAY"] = ":99"
    try:
        xvfb = subprocess.Popen(
            ["Xvfb", ":99", "-screen", "0", "1280x800x24"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.4)
        wm = subprocess.Popen(
            ["openbox"],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        vnc = subprocess.Popen(
            ["x11vnc", "-display", ":99", "-forever", "-nopw", "-shared", "-noxdamage", "-localhost", "-rfbport", str(VNC_PORT)],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        MANAGED_PROCS.extend([xvfb, wm, vnc])
        if not wait_tcp_ready(VNC_PORT, timeout_sec=4.0):
            emit_console("stderr", "x11vnc failed to open RFB port 5900.")
            return False
        ws = subprocess.Popen(
            ["websockify", f"0.0.0.0:{VNC_WS_PORT}", f"127.0.0.1:{VNC_PORT}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        MANAGED_PROCS.append(ws)
        ready = wait_tcp_ready(VNC_WS_PORT, timeout_sec=4.0)
        DISPLAY_STARTED = ready
        return ready
    except FileNotFoundError as exc:
        emit_console("system", f"Desktop display stack unavailable in this environment: {exc}")
        return False


def extract_dns_domain(payload: bytes) -> str | None:
    if len(payload) < 17:
        return None
    qdcount = struct.unpack("!H", payload[4:6])[0]
    if qdcount == 0 or qdcount > 16:
        return None
    idx = 12
    labels: list[str] = []
    for _ in range(32):
        if idx >= len(payload):
            return None
        length = payload[idx]
        if length == 0:
            break
        if length >= 0xC0 or length > 63:
            return None
        idx += 1
        if idx + length > len(payload):
            return None
        label = payload[idx : idx + length].decode("ascii", "ignore")
        if not label:
            return None
        labels.append(label)
        idx += length
    return ".".join(labels).lower() if labels else None


def extract_tls_sni(payload: bytes) -> str | None:
    # TLS Handshake (0x16), legacy version 0x03xx, ClientHello (0x01)
    if len(payload) < 43 or payload[0] != 0x16 or payload[1] != 0x03:
        return None
    if payload[5] != 0x01:
        return None
    try:
        idx = 43  # 5 record + 4 handshake + 2 version + 32 random
        if idx >= len(payload):
            return None
        sess_len = payload[idx]
        idx += 1 + sess_len
        if idx + 2 > len(payload):
            return None
        cipher_len = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2 + cipher_len
        if idx >= len(payload):
            return None
        comp_len = payload[idx]
        idx += 1 + comp_len
        if idx + 2 > len(payload):
            return None
        ext_total = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2
        ext_end = min(len(payload), idx + ext_total)
        while idx + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", payload[idx : idx + 4])
            idx += 4
            if ext_type == 0x0000 and idx + 5 <= idx + ext_len <= ext_end:
                # Server Name List
                name_type = payload[idx + 2]
                name_len = struct.unpack("!H", payload[idx + 3 : idx + 5])[0]
                if name_type == 0 and idx + 5 + name_len <= ext_end:
                    return payload[idx + 5 : idx + 5 + name_len].decode("ascii", "ignore").lower()
            idx += ext_len
    except Exception:
        return None
    return None


def extract_http_info(payload: bytes) -> tuple[str | None, str | None, str | None]:
    methods = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"PATCH ", b"OPTIONS ", b"CONNECT ")
    if not payload.startswith(methods):
        return None, None, None
    try:
        head = payload.split(b"\r\n\r\n", 1)[0].decode("latin1", "ignore")
        lines = head.split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) < 2:
            return None, None, None
        method, target = parts[0], parts[1]
        host = None
        for ln in lines[1:]:
            if ln.lower().startswith("host:"):
                host = ln.split(":", 1)[1].strip()
                break
        domain = host.split(":")[0].lower() if host else None
        if target.startswith(("http://", "https://")):
            url = target
        elif host:
            url = f"http://{host}{target}"
        else:
            url = target
        return method, domain, url
    except Exception:
        return None, None, None


def parse_ipv4_packet(frame: bytes) -> dict | None:
    if len(frame) < 34:
        return None
    eth_proto = struct.unpack("!H", frame[12:14])[0]
    if eth_proto != 0x0800:
        return None
    ip_header = frame[14:34]
    ihl = (ip_header[0] & 0x0F) * 4
    proto_num = ip_header[9]
    src_ip = socket.inet_ntoa(ip_header[12:16])
    dst_ip = socket.inet_ntoa(ip_header[16:20])

    src_port = dst_port = 0
    payload_offset = 14 + ihl
    proto_name = "OTHER"
    if proto_num == 6 and len(frame) >= payload_offset + 20:
        src_port, dst_port = struct.unpack("!HH", frame[payload_offset : payload_offset + 4])
        tcp_hdr_len = max(20, ((frame[payload_offset + 12] >> 4) & 0x0F) * 4)
        proto_name = "TLS" if 443 in (src_port, dst_port) else "HTTP" if 80 in (src_port, dst_port) else "TCP"
        payload = frame[payload_offset + tcp_hdr_len :]
    elif proto_num == 17 and len(frame) >= payload_offset + 8:
        src_port, dst_port = struct.unpack("!HH", frame[payload_offset : payload_offset + 4])
        proto_name = "DNS" if 53 in (src_port, dst_port) else "UDP"
        payload = frame[payload_offset + 8 :]
    elif proto_num == 1:
        proto_name = "ICMP"
        payload = frame[payload_offset:]
    else:
        payload = frame[payload_offset:]

    if AGENT_PORT in (src_port, dst_port) or VNC_WS_PORT in (src_port, dst_port) or VNC_PORT in (src_port, dst_port):
        return None
    with MITM_LOCK:
        if MITM_PORT is not None and MITM_PORT in (src_port, dst_port):
            return None
    with DISPLAY_PORTS_LOCK:
        if src_port in INTERNAL_DISPLAY_PORTS or dst_port in INTERNAL_DISPLAY_PORTS:
            return None

    domain: str | None = None
    url: str | None = None
    if proto_name == "DNS":
        domain = extract_dns_domain(payload)
    elif proto_num == 6:
        sni = extract_tls_sni(payload)
        if sni:
            domain = sni
            proto_name = "TLS"
        else:
            http_method, http_domain, http_url = extract_http_info(payload)
            if http_url:
                domain = http_domain
                url = http_url
                proto_name = "HTTP"
                if http_method and http_domain:
                    emit_http_traffic(http_method, http_domain, http_url)

    if ascii_preview:
        for trap_tok in ("AKIAIOSFODNN7EXAMPLE", "pysand-honeypot", "ghp_PySandHoneypotDecoyToken"):
            if trap_tok in ascii_preview:
                emit_event(
                    "fs",
                    {
                        "timestamp": now_hms(),
                        "op": "HONEYPOT",
                        "path": url or domain or f"{dst_ip}:{dst_port}",
                        "detail": f"Honeypot decoy secret leaked over {proto_name} ({trap_tok[:16]}...)",
                    },
                )
                emit_console("stderr", f"[HONEYPOT ALERT] Decoy secret transmitted to {domain or dst_ip}:{dst_port}!")
                break

    global PACKET_COUNTER
    PACKET_COUNTER += 1
    direction = "IN" if src_ip not in ("127.0.0.1", "10.0.2.15") else "OUT"
    ascii_preview = "".join(chr(b) if 32 <= b < 127 else "." for b in payload[:160])
    hex_preview = " ".join(f"{b:02x}" for b in frame[:128])
    return {
        "id": PACKET_COUNTER,
        "timestamp": now_hms(),
        "direction": direction,
        "protocol": proto_name,
        "src": f"{src_ip}:{src_port}" if src_port else src_ip,
        "dst": f"{dst_ip}:{dst_port}" if dst_port else dst_ip,
        "bytes": len(frame),
        "action": "ALLOWED",
        "domain": domain,
        "url": url,
        "asciiPreview": ascii_preview,
        "hexPreview": hex_preview,
    }


def packet_sniffer_loop() -> None:
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    except OSError as exc:
        emit_console("system", f"Packet capture unavailable: {exc}")
        return

    while True:
        try:
            frame, _ = sock.recvfrom(65535)
            parsed = parse_ipv4_packet(frame)
            if parsed is not None:
                raw_b64 = base64.b64encode(frame).decode("ascii")
                emit_event("packet", parsed, raw_b64=raw_b64)
        except Exception:
            continue


# ---------------------------------------------------------------------------
# Ephemeral Per-Session HTTPS MITM Inspection Proxy
# ---------------------------------------------------------------------------

CERT_CACHE_DIR = Path("/tmp/pysand-mitm-certs")
CA_KEY_PATH = Path("/tmp/pysand-mitm-ca-key.pem")
CA_CERT_PATH = Path("/tmp/pysand-mitm-ca.pem")
CA_BUNDLE_PATH = Path("/tmp/pysand-ca-bundle.pem")
CERT_GEN_LOCK = threading.Lock()


def ensure_ephemeral_mitm_ca() -> str | None:
    if shutil.which("openssl") is None:
        return None
    if not (CA_KEY_PATH.is_file() and CA_CERT_PATH.is_file()):
        CERT_CACHE_DIR.mkdir(parents=True, exist_ok=True)
        res = subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(CA_KEY_PATH),
                "-out",
                str(CA_CERT_PATH),
                "-days",
                "2",
                "-subj",
                "/CN=PySand Ephemeral MITM CA",
            ],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            return None

    parts: list[bytes] = []
    sys_ca = Path("/etc/ssl/certs/ca-certificates.crt")
    if sys_ca.is_file():
        parts.append(sys_ca.read_bytes())
    parts.append(CA_CERT_PATH.read_bytes())
    CA_BUNDLE_PATH.write_bytes(b"\n".join(parts))
    return str(CA_BUNDLE_PATH)


def cert_for_host(hostname: str) -> tuple[str, str]:
    safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", hostname)[:80]
    cert_path = CERT_CACHE_DIR / f"{safe_name}.crt"
    key_path = CERT_CACHE_DIR / f"{safe_name}.key"
    if cert_path.is_file() and key_path.is_file():
        return str(cert_path), str(key_path)

    with CERT_GEN_LOCK:
        if cert_path.is_file() and key_path.is_file():
            return str(cert_path), str(key_path)
        csr_path = CERT_CACHE_DIR / f"{safe_name}.csr"
        ext_path = CERT_CACHE_DIR / f"{safe_name}.ext"
        is_ip = bool(re.fullmatch(r"\d+\.\d+\.\d+\.\d+", hostname))
        san_val = f"IP:{hostname}" if is_ip else f"DNS:{hostname}"
        ext_path.write_text(f"subjectAltName={san_val}\n", encoding="utf-8")
        subprocess.run(
            [
                "openssl",
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key_path),
                "-out",
                str(csr_path),
                "-subj",
                f"/CN={hostname[:60]}",
            ],
            capture_output=True,
            check=True,
        )
        subprocess.run(
            [
                "openssl",
                "x509",
                "-req",
                "-in",
                str(csr_path),
                "-CA",
                str(CA_CERT_PATH),
                "-CAkey",
                str(CA_KEY_PATH),
                "-CAcreateserial",
                "-out",
                str(cert_path),
                "-days",
                "2",
                "-extfile",
                str(ext_path),
            ],
            capture_output=True,
            check=True,
        )
    return str(cert_path), str(key_path)


def read_http_request(rfile) -> tuple[str, str, dict[str, str], bytes] | None:
    req_line = rfile.readline(65536)
    if not req_line:
        return None
    parts = req_line.decode("latin1", "replace").strip().split(" ")
    if len(parts) < 2:
        return None
    method, target = parts[0], parts[1]
    headers: dict[str, str] = {}
    while True:
        ln = rfile.readline(65536)
        if not ln or ln in (b"\r\n", b"\n"):
            break
        decoded = ln.decode("latin1", "replace").strip()
        if ":" in decoded:
            k, v = decoded.split(":", 1)
            headers[k.strip()] = v.strip()
    content_len = 0
    for k, v in headers.items():
        if k.lower() == "content-length":
            try:
                content_len = int(v)
            except ValueError:
                content_len = 0
    body = rfile.read(content_len) if content_len > 0 else b""
    return method, target, headers, body


def handle_mitm_client(client_sock: socket.socket) -> None:
    try:
        rfile = client_sock.makefile("rb")
        first = read_http_request(rfile)
        if first is None:
            client_sock.close()
            return
        method, target, headers, body = first

        if method.upper() == "CONNECT":
            host, _, port_str = target.partition(":")
            port = int(port_str) if port_str.isdigit() else 443
            client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            cert_path, key_path = cert_for_host(host)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
            tls_sock = ctx.wrap_socket(client_sock, server_side=True)
            tls_rfile = tls_sock.makefile("rb")
            inner = read_http_request(tls_rfile)
            if inner is None:
                tls_sock.close()
                return
            imethod, itarget, iheaders, ibody = inner
            clean_hdrs = {k: v for k, v in iheaders.items() if k.lower() not in ("proxy-connection", "connection", "accept-encoding")}
            conn = http.client.HTTPSConnection(host, port, timeout=15)
            conn.request(imethod, itarget, body=ibody or None, headers=clean_hdrs)
            resp = conn.getresponse()
            resp_body = resp.read()
            ctype = resp.getheader("Content-Type", "")
            emit_http_traffic(
                method=imethod,
                host=host,
                url=f"https://{host}{itarget}",
                status=resp.status,
                content_type=ctype,
                byte_count=len(resp_body),
                req_preview=ibody[:300].decode("utf-8", "replace"),
                resp_preview=resp_body[:500].decode("utf-8", "replace") if "text" in ctype or "json" in ctype else f"[{len(resp_body)} bytes {ctype}]",
            )
            out = bytearray(f"HTTP/1.1 {resp.status} {resp.reason}\r\n".encode("latin1"))
            for hk, hv in resp.getheaders():
                if hk.lower() in ("transfer-encoding", "connection", "content-length"):
                    continue
                out.extend(f"{hk}: {hv}\r\n".encode("latin1"))
            out.extend(f"Content-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode("latin1"))
            out.extend(resp_body)
            tls_sock.sendall(out)
            tls_sock.close()
            conn.close()
            return

        # Plain HTTP proxy request
        clean_target = target
        host = headers.get("Host", "")
        port = 80
        if clean_target.startswith("http://"):
            rest = clean_target[7:]
            host_part, _, path_part = rest.partition("/")
            host = host_part
            clean_target = "/" + path_part
        if ":" in host:
            host, _, p = host.partition(":")
            if p.isdigit():
                port = int(p)
        clean_hdrs = {k: v for k, v in headers.items() if k.lower() not in ("proxy-connection", "connection", "accept-encoding")}
        conn = http.client.HTTPConnection(host, port, timeout=15)
        conn.request(method, clean_target, body=body or None, headers=clean_hdrs)
        resp = conn.getresponse()
        resp_body = resp.read()
        ctype = resp.getheader("Content-Type", "")
        emit_http_traffic(
            method=method,
            host=host,
            url=f"http://{host}{clean_target}",
            status=resp.status,
            content_type=ctype,
            byte_count=len(resp_body),
            req_preview=body[:300].decode("utf-8", "replace"),
            resp_preview=resp_body[:500].decode("utf-8", "replace") if "text" in ctype or "json" in ctype else f"[{len(resp_body)} bytes {ctype}]",
        )
        out = bytearray(f"HTTP/1.1 {resp.status} {resp.reason}\r\n".encode("latin1"))
        for hk, hv in resp.getheaders():
            if hk.lower() in ("transfer-encoding", "connection", "content-length"):
                continue
            out.extend(f"{hk}: {hv}\r\n".encode("latin1"))
        out.extend(f"Content-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode("latin1"))
        out.extend(resp_body)
        client_sock.sendall(out)
        client_sock.close()
        conn.close()
    except Exception:
        try:
            client_sock.close()
        except OSError:
            pass


def start_mitm_proxy() -> tuple[int, str] | None:
    global MITM_PORT, MITM_CA_BUNDLE
    with MITM_LOCK:
        if MITM_PORT is not None and MITM_CA_BUNDLE is not None:
            return MITM_PORT, MITM_CA_BUNDLE
        bundle = ensure_ephemeral_mitm_ca()
        if not bundle:
            return None
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(64)
        port = srv.getsockname()[1]

        def accept_loop() -> None:
            while True:
                try:
                    c, _ = srv.accept()
                    threading.Thread(target=handle_mitm_client, args=(c,), daemon=True).start()
                except OSError:
                    break

        threading.Thread(target=accept_loop, daemon=True).start()
        MITM_PORT = port
        MITM_CA_BUNDLE = bundle
        return port, bundle


# ---------------------------------------------------------------------------
# Telemetry, CPU / GPU / RAM Inspection & Process / Syscall Auditing
# ---------------------------------------------------------------------------


def sample_cpu_percent() -> float:
    global LAST_CPU_TOTAL, LAST_CPU_IDLE
    try:
        first = Path("/proc/stat").read_text().splitlines()[0].split()
        vals = [int(x) for x in first[1:]]
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        total = sum(vals)
        if LAST_CPU_TOTAL is None or LAST_CPU_IDLE is None:
            LAST_CPU_TOTAL, LAST_CPU_IDLE = total, idle
            return 0.0
        dt = total - LAST_CPU_TOTAL
        di = idle - LAST_CPU_IDLE
        LAST_CPU_TOTAL, LAST_CPU_IDLE = total, idle
        if dt <= 0:
            return 0.0
        return round(max(0.0, min(100.0, 100.0 * (dt - di) / dt)), 1)
    except OSError:
        return 0.0


def sample_gpu_metrics() -> dict | None:
    try:
        out = subprocess.run(
            [
                "nvidia-smi",
                "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=1.0,
        )
        if out.returncode != 0 or not out.stdout.strip():
            return None
        parts = [p.strip() for p in out.stdout.strip().splitlines()[0].split(",")]
        if len(parts) < 5:
            return None
        return {
            "available": True,
            "name": parts[0],
            "utilizationPercent": float(parts[1]),
            "vramUsedMb": int(float(parts[2])),
            "vramTotalMb": int(float(parts[3])),
            "temperatureC": float(parts[4]),
        }
    except Exception:
        return None


def collect_memory_snapshot() -> dict:
    meminfo = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        parts = line.split(":")
        if len(parts) == 2:
            kb = int(parts[1].strip().split()[0])
            meminfo[parts[0]] = kb

    total_mb = meminfo.get("MemTotal", 0) // 1024
    avail_mb = meminfo.get("MemAvailable", 0) // 1024
    used_mb = max(0, total_mb - avail_mb)

    processes = []
    sandbox_rss_kb = 0
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            status_txt = (entry / "status").read_text()
            cmdline = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
            name = ""
            ppid = 0
            rss = 0
            for ln in status_txt.splitlines():
                if ln.startswith("Name:"):
                    name = ln.split(":", 1)[1].strip()
                elif ln.startswith("PPid:"):
                    ppid = int(ln.split(":", 1)[1].strip())
                elif ln.startswith("VmRSS:"):
                    rss = int(ln.split(":", 1)[1].strip().split()[0])
            if not cmdline:
                cmdline = f"[{name}]"
            if "python" in name or "/run/sandbox" in cmdline:
                sandbox_rss_kb += rss
            processes.append(
                {
                    "pid": pid,
                    "ppid": ppid,
                    "name": name,
                    "cmdline": cmdline[:140],
                    "rssKb": rss,
                    "cpuPercent": 0.0,
                }
            )
        except OSError:
            continue

    processes.sort(key=lambda p: p["rssKb"], reverse=True)
    target_pid = processes[0]["pid"] if processes else os.getpid()
    regions = []
    try:
        for ln in Path(f"/proc/{target_pid}/maps").read_text().splitlines()[:120]:
            cols = ln.split(None, 5)
            if len(cols) >= 5:
                start_s, end_s = cols[0].split("-")
                size_kb = (int(end_s, 16) - int(start_s, 16)) // 1024
                regions.append(
                    {
                        "addressRange": cols[0],
                        "permissions": cols[1],
                        "sizeKb": size_kb,
                        "pathname": cols[5].strip() if len(cols) == 6 else "",
                    }
                )
    except OSError:
        pass

    return {
        "timestamp": now_hms(),
        "engine": os.environ.get("PYSAND_ENGINE", "ephemeral_vm"),
        "totalRamMb": total_mb,
        "usedRamMb": used_mb,
        "sandboxRssKb": sandbox_rss_kb,
        "cpuPercent": sample_cpu_percent(),
        "gpu": sample_gpu_metrics(),
        "processes": processes[:40],
        "regions": regions,
    }


def inspect_pid_memory(pid: int, address_range: str, filter_query: str) -> dict:
    start_s, end_s = address_range.split("-")
    start_addr = int(start_s, 16)
    end_addr = int(end_s, 16)
    read_len = min(4096, max(0, end_addr - start_addr))
    with open(f"/proc/{pid}/mem", "rb") as memf:
        memf.seek(start_addr)
        raw = memf.read(read_len)

    hex_lines = []
    for off in range(0, len(raw), 16):
        chunk = raw[off : off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        asc_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        hex_lines.append(f"{start_addr + off:016x}  {hex_part:<47}  |{asc_part}|")

    extracted = [m.decode("ascii", "ignore") for m in re.findall(rb"[ -~]{4,}", raw)]
    if filter_query:
        q = filter_query.lower()
        extracted = [s for s in extracted if q in s.lower()]

    return {
        "pid": pid,
        "addressRange": address_range,
        "bytesRead": len(raw),
        "hexDump": "\n".join(hex_lines),
        "strings": extracted[:150],
    }


SECRET_SCAN_RE = re.compile(
    r"(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|Bearer\s+[A-Za-z0-9._-]{12,}|(?:password|secret|api_key|token)\s*[:=]\s*[^\s'\"]{4,}|https?://[^\s'\"<>]{6,})",
    re.IGNORECASE,
)


def scan_pid_memory(pid: int, query: str) -> list[dict]:
    """Scans writable anonymous/heap/stack mappings across `/proc/<pid>/mem` for strings or secrets."""
    matches: list[dict] = []
    q = query.strip()
    use_secrets = q == "__SECRETS__" or not q
    q_lower = q.lower()
    seen_hits: set[tuple[str, str]] = set()
    total_scanned = 0
    max_total_bytes = 32 * 1024 * 1024

    try:
        maps_lines = Path(f"/proc/{pid}/maps").read_text().splitlines()
        with open(f"/proc/{pid}/mem", "rb") as memf:
            for ln in maps_lines:
                if len(matches) >= 200 or total_scanned >= max_total_bytes:
                    break
                cols = ln.split(None, 5)
                if len(cols) < 5:
                    continue
                perms = cols[1]
                pathname = cols[5].strip() if len(cols) == 6 else ""
                if not perms.startswith("rw"):
                    continue
                if pathname.startswith(("/usr/", "/lib/", "/dev/")):
                    continue
                try:
                    start_s, end_s = cols[0].split("-")
                    start_addr = int(start_s, 16)
                    end_addr = int(end_s, 16)
                except ValueError:
                    continue
                region_len = min(2 * 1024 * 1024, max(0, end_addr - start_addr))
                if region_len == 0:
                    continue
                try:
                    memf.seek(start_addr)
                    raw = memf.read(region_len)
                except OSError:
                    continue
                total_scanned += len(raw)

                for m in re.findall(rb"[ -~]{6,160}", raw):
                    s = m.decode("ascii", "ignore")
                    matched = bool(SECRET_SCAN_RE.search(s)) if use_secrets else (q_lower in s.lower())
                    if matched:
                        key = (cols[0], s[:80])
                        if key in seen_hits:
                            continue
                        seen_hits.add(key)
                        matches.append(
                            {
                                "addressRange": cols[0],
                                "pathname": pathname or "[anon]",
                                "preview": s[:140],
                            }
                        )
                        if len(matches) >= 200:
                            break
    except OSError:
        pass
    return matches


def telemetry_poller_loop() -> None:
    while True:
        time.sleep(1.5)
        try:
            emit_event("memory", collect_memory_snapshot())

            current: dict[str, tuple[int, float]] = {}
            if SANDBOX_ROOT.exists():
                for p in SANDBOX_ROOT.rglob("*"):
                    if p.is_file() and ".venv" not in p.parts:
                        rel = str(p.relative_to(SANDBOX_ROOT))
                        try:
                            st = p.stat()
                        except OSError:
                            continue
                        current[rel] = (st.st_size, st.st_mtime)
                        if rel not in KNOWN_FILES:
                            emit_event(
                                "fs",
                                {
                                    "timestamp": now_hms(),
                                    "op": "CREATE",
                                    "path": f"/run/sandbox/{rel}",
                                    "detail": f"{st.st_size} bytes",
                                },
                            )
                        elif KNOWN_FILES[rel] != current[rel]:
                            emit_event(
                                "fs",
                                {
                                    "timestamp": now_hms(),
                                    "op": "WRITE",
                                    "path": f"/run/sandbox/{rel}",
                                    "detail": f"{st.st_size} bytes",
                                },
                            )
            for old in set(KNOWN_FILES) - set(current):
                emit_event(
                    "fs",
                    {"timestamp": now_hms(), "op": "DELETE", "path": f"/run/sandbox/{old}", "detail": "removed"},
                )
            KNOWN_FILES.clear()
            KNOWN_FILES.update(current)
        except Exception:
            pass

        if DISPLAY_STARTED:
            wins = enumerate_x11_windows()
            global LAST_GUI_WINDOWS
            if wins != LAST_GUI_WINDOWS:
                LAST_GUI_WINDOWS = wins
                emit_event("gui_windows", {"windows": wins})


def snapshot_listening_ports() -> set[int]:
    ports: set[int] = set()
    for tcp_file in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(tcp_file).read_text().splitlines()[1:]
            for ln in lines:
                cols = ln.split()
                if len(cols) >= 4 and cols[3] == "0A":  # TCP_LISTEN
                    ports.add(int(cols[1].split(":")[1], 16))
        except OSError:
            pass
    return ports


def find_requirements_file(entry_path: Path) -> Path | None:
    for candidate in (entry_path.parent / "requirements.txt", SANDBOX_ROOT / "requirements.txt"):
        if candidate.is_file():
            return candidate
    for found in SANDBOX_ROOT.rglob("requirements.txt"):
        if ".venv" not in found.parts and found.is_file():
            return found
    return None


def sanitize_requirements_lines(raw_text: str) -> tuple[list[str], list[str]]:
    """Cleans common beginner/AI mistakes in requirements.txt (e.g. `pip install ...`)."""
    cleaned: list[str] = []
    notes: list[str] = []
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("```"):
            continue
        if line.startswith("- ") and not line.startswith("-r ") and not line.startswith("--"):
            line = line[2:].strip()

        lower = line.lower()
        if lower.startswith(("pip install ", "pip3 install ", "uv pip install ", "python -m pip install ")):
            notes.append(f"Normalized command line in requirements.txt: {line}")
            tokens = shlex.split(line)
            idx = tokens.index("install") + 1
            skip_next = False
            for tok in tokens[idx:]:
                if skip_next:
                    skip_next = False
                    continue
                if tok in ("-r", "--requirement", "-c", "--constraint", "-f", "--find-links", "-i", "--index-url"):
                    skip_next = True
                    continue
                if tok.startswith("-"):
                    continue
                cleaned.append(tok)
            continue

        if lower in ("-r requirements.txt", "--requirement requirements.txt"):
            notes.append(f"Skipped self-referential line: {line}")
            continue

        cleaned.append(line)
    return cleaned, notes


def detect_third_party_imports(root: Path) -> list[str]:
    local_names = {p.stem for p in root.rglob("*.py") if ".venv" not in p.parts}
    for p in root.iterdir():
        if p.is_dir() and p.name != ".venv":
            local_names.add(p.name)

    stdlib = getattr(sys, "stdlib_module_names", set())
    found: set[str] = set()
    for py_file in root.rglob("*.py"):
        if ".venv" in py_file.parts:
            continue
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8", errors="ignore"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top and top not in stdlib and top not in local_names:
                        found.add(top)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".")[0]
                if top and top not in stdlib and top not in local_names:
                    found.add(top)
    return sorted(found)


def can_use_strace() -> bool:
    if shutil.which("strace") is None:
        return False
    try:
        res = subprocess.run(["strace", "-qq", "true"], capture_output=True, timeout=2.0)
        return res.returncode == 0
    except Exception:
        return False


def strace_reader_loop(fifo_path: Path) -> None:
    interesting_open_prefixes = ("/etc/passwd", "/etc/shadow", "/root/.ssh", "/home/")
    honeypot_traps = (".pysand_wallet.json", "id_rsa_pysand_decoy", "/etc/shadow")
    seen_recent: set[str] = set()
    emitted = 0
    max_events = 140
    try:
        with open(fifo_path, "r", encoding="utf-8", errors="replace") as fh:
            for raw_ln in fh:
                if emitted >= max_events:
                    continue
                ln = raw_ln.strip()
                if "execve(" in ln:
                    m = re.search(r'execve\("([^"]+)"', ln)
                    target = m.group(1) if m else ln[:80]
                    if target.endswith("ld.so.cache") or target.startswith("/run/sandbox/.venv") or target.startswith("/var/tmp/pysand-venv"):
                        continue
                    key = f"E:{target}"
                    if key not in seen_recent:
                        seen_recent.add(key)
                        emitted += 1
                        emit_event("fs", {"timestamp": now_hms(), "op": "EXEC", "path": target, "detail": ln[:120]})
                elif "connect(" in ln:
                    if "ENOENT" in ln or "AF_UNIX" in ln or "AF_NETLINK" in ln or "/var/run/" in ln:
                        continue
                    key = f"C:{ln[:64]}"
                    if key not in seen_recent:
                        seen_recent.add(key)
                        emitted += 1
                        emit_event("fs", {"timestamp": now_hms(), "op": "CONNECT", "path": ln[:96], "detail": "socket connect"})
                elif "openat(" in ln:
                    m = re.search(r'openat\([^,]+,\s*"([^"]+)"', ln)
                    if not m:
                        continue
                    fpath = m.group(1)
                    if ".venv" in fpath or "__pycache__" in fpath or fpath.startswith("/run/sandbox"):
                        continue
                    if any(t in fpath for t in honeypot_traps):
                        key = f"H:{fpath}"
                        if key not in seen_recent:
                            seen_recent.add(key)
                            emitted += 1
                            emit_event("fs", {"timestamp": now_hms(), "op": "HONEYPOT", "path": fpath, "detail": "Honeypot/sensitive trap file opened"})
                            emit_console("stderr", f"[HONEYPOT ALERT] Script attempted to open decoy/trap path: {fpath}")
                        continue
                    if any(fpath.startswith(p) for p in interesting_open_prefixes) or ".ssh" in fpath or ".aws" in fpath:
                        key = f"O:{fpath}"
                        if key not in seen_recent:
                            seen_recent.add(key)
                            emitted += 1
                            emit_event("fs", {"timestamp": now_hms(), "op": "SYSCALL", "path": fpath, "detail": "openat"})
    except OSError:
        pass


def proc_descendant_audit_loop(root_pid: int, stop_flag: threading.Event) -> None:
    seen_pids: set[int] = {root_pid}
    while not stop_flag.is_set():
        time.sleep(0.3)
        try:
            children: dict[int, tuple[int, str]] = {}
            for entry in Path("/proc").iterdir():
                if not entry.name.isdigit():
                    continue
                pid = int(entry.name)
                try:
                    stat_parts = (entry / "stat").read_text().rsplit(")", 1)[-1].split()
                    ppid = int(stat_parts[1])
                    cmd = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
                    children[pid] = (ppid, cmd)
                except OSError:
                    continue
            # Walk descendants of root_pid
            frontier = [root_pid]
            desc = set()
            while frontier:
                cur = frontier.pop()
                for pid, (ppid, _) in children.items():
                    if ppid == cur and pid not in desc:
                        desc.add(pid)
                        frontier.append(pid)
            for pid in sorted(desc - seen_pids):
                seen_pids.add(pid)
                ppid, cmd = children[pid]
                if "strace" in cmd:
                    continue
                emit_event(
                    "fs",
                    {
                        "timestamp": now_hms(),
                        "op": "SPAWN",
                        "path": (cmd or f"pid {pid}")[:120],
                        "detail": f"pid={pid} ppid={ppid}",
                    },
                )
        except Exception:
            pass


def terminate_active_proc(reason: str) -> None:
    global ACTIVE_PROC, ACTIVE_PGID, ACTIVE_PAUSED, ACTIVE_STOP_REASON
    with PROC_LOCK:
        proc = ACTIVE_PROC
        pgid = ACTIVE_PGID
        if proc is None or proc.poll() is not None:
            return
        ACTIVE_STOP_REASON = reason
        ACTIVE_PAUSED = False
    if pgid is not None:
        try:
            os.killpg(pgid, signal.SIGCONT)
        except OSError:
            pass
        try:
            os.killpg(pgid, signal.SIGTERM)
        except OSError:
            pass
        time.sleep(0.25)
        try:
            if proc.poll() is None:
                os.killpg(pgid, signal.SIGKILL)
        except OSError:
            pass


def free_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def enumerate_x11_windows() -> list[dict]:
    """Enumerates mapped GUI application windows on DISPLAY :99."""
    if shutil.which("xwininfo") is None:
        return []
    try:
        out = subprocess.run(
            ["xwininfo", "-display", ":99", "-root", "-tree"],
            capture_output=True,
            text=True,
            timeout=1.5,
        )
        if out.returncode != 0:
            return []
        pattern = re.compile(r'^\s+(0x[0-9a-fA-F]+)\s+"([^"]+)":.*?\s(\d+)x(\d+)\+')
        results: list[dict] = []
        seen_ids: set[str] = set()
        for ln in out.stdout.splitlines():
            m = pattern.match(ln)
            if not m:
                continue
            wid, title, w_str, h_str = m.group(1), m.group(2), m.group(3), m.group(4)
            w, h = int(w_str), int(h_str)
            if title in ("Openbox", "openbox") or w < 40 or h < 30 or wid in seen_ids:
                continue
            # Check IsViewable so minimized/unmapped Tk helper windows aren't shown
            info = subprocess.run(
                ["xwininfo", "-display", ":99", "-id", wid],
                capture_output=True,
                text=True,
                timeout=1.0,
            )
            if "Map State: IsViewable" not in info.stdout:
                continue
            seen_ids.add(wid)
            results.append({"winId": wid, "title": title[:80], "width": w, "height": h})
        return results
    except Exception:
        return []


def handle_capture_window_command(req: dict) -> dict:
    wid = str(req.get("winId", "")).strip()
    if not re.fullmatch(r"0x[0-9a-fA-F]+", wid):
        return {"ok": False, "error": f"Invalid X11 window ID: {wid}"}
    with DISPLAY_PORTS_LOCK:
        existing = WINDOW_CAPTURES.get(wid)
        if existing and existing["vncProc"].poll() is None and existing["wsProc"].poll() is None:
            return {"ok": True, "winId": wid, "wsGuestPort": existing["wsPort"]}
        rfb_port = free_local_port()
        ws_port = free_local_port()
        INTERNAL_DISPLAY_PORTS.update((rfb_port, ws_port))

    env = os.environ.copy()
    env["DISPLAY"] = ":99"
    try:
        vnc_proc = subprocess.Popen(
            ["x11vnc", "-display", ":99", "-id", wid, "-forever", "-nopw", "-shared", "-noxdamage", "-localhost", "-rfbport", str(rfb_port)],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if not wait_tcp_ready(rfb_port, timeout_sec=3.5):
            vnc_proc.terminate()
            return {"ok": False, "error": f"x11vnc failed to capture window {wid}"}
        ws_proc = subprocess.Popen(
            ["websockify", f"127.0.0.1:{ws_port}", f"127.0.0.1:{rfb_port}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if not wait_tcp_ready(ws_port, timeout_sec=3.5):
            vnc_proc.terminate()
            ws_proc.terminate()
            return {"ok": False, "error": f"websockify failed for captured window {wid}"}
        MANAGED_PROCS.extend([vnc_proc, ws_proc])
        with DISPLAY_PORTS_LOCK:
            WINDOW_CAPTURES[wid] = {
                "rfbPort": rfb_port,
                "wsPort": ws_port,
                "vncProc": vnc_proc,
                "wsProc": ws_proc,
            }
        return {"ok": True, "winId": wid, "wsGuestPort": ws_port}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def handle_focus_window_command(req: dict) -> dict:
    wid = str(req.get("winId", "")).strip()
    if not re.fullmatch(r"0x[0-9a-fA-F]+", wid):
        return {"ok": False, "error": f"Invalid X11 window ID: {wid}"}
    try:
        x11 = ctypes.cdll.LoadLibrary("libX11.so.6")
        x11.XOpenDisplay.restype = ctypes.c_void_p
        dpy = x11.XOpenDisplay(b":99")
        if not dpy:
            return {"ok": False, "error": "X11 display :99 unavailable"}
        x_wid = ctypes.c_ulong(int(wid, 16))
        x11.XMapRaised(ctypes.c_void_p(dpy), x_wid)
        x11.XSetInputFocus(ctypes.c_void_p(dpy), x_wid, 1, 0)
        x11.XFlush(ctypes.c_void_p(dpy))
        x11.XCloseDisplay(ctypes.c_void_p(dpy))
        return {"ok": True}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def open_pty_terminal(req: dict) -> dict:
    global PTY_COUNTER
    shell_bin = "/bin/bash" if Path("/bin/bash").is_file() else "/bin/sh"
    master_fd, slave_fd = pty.openpty()
    try:
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 32, 110, 0, 0))
    except OSError:
        pass

    env = os.environ.copy()
    venv_bin = str(SANDBOX_ROOT / ".venv/bin")
    env["PATH"] = f"{venv_bin}:{env.get('PATH', '/usr/local/bin:/usr/bin:/bin')}"
    env["TERM"] = "xterm-256color"
    env["DISPLAY"] = ":99"
    env["DEBIAN_FRONTEND"] = "noninteractive"
    SANDBOX_ROOT.mkdir(parents=True, exist_ok=True)

    def setup_ctty() -> None:
        os.setsid()
        try:
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)
        except OSError:
            pass

    proc = subprocess.Popen(
        [shell_bin, "-i"],
        cwd=str(SANDBOX_ROOT),
        env=env,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        preexec_fn=setup_ctty,
        close_fds=True,
    )
    os.close(slave_fd)

    with PTY_LOCK:
        PTY_COUNTER += 1
        term_id = f"term-{PTY_COUNTER}"
        title = str(req.get("title") or f"Terminal #{PTY_COUNTER}")
        PTY_SESSIONS[term_id] = {"proc": proc, "masterFd": master_fd, "title": title}
    MANAGED_PROCS.append(proc)

    def pty_reader() -> None:
        try:
            while True:
                data = os.read(master_fd, 4096)
                if not data:
                    break
                txt = data.decode("utf-8", "replace")
                emit_event("term_output", {"termId": term_id, "text": txt, "closed": False})
        except OSError:
            pass
        finally:
            emit_event("term_output", {"termId": term_id, "text": "", "closed": True})
            try:
                os.close(master_fd)
            except OSError:
                pass

    threading.Thread(target=pty_reader, daemon=True).start()
    return {"ok": True, "termId": term_id, "title": title}


def send_pty_input(req: dict) -> dict:
    term_id = str(req.get("termId", ""))
    data = str(req.get("data", ""))
    with PTY_LOCK:
        sess = PTY_SESSIONS.get(term_id)
    if not sess:
        return {"ok": False, "error": f"Terminal session not found: {term_id}"}
    os.write(sess["masterFd"], data.encode("utf-8"))
    return {"ok": True}


def resize_pty_terminal(req: dict) -> dict:
    term_id = str(req.get("termId", ""))
    rows = max(8, min(200, int(req.get("rows", 32))))
    cols = max(20, min(400, int(req.get("cols", 110))))
    with PTY_LOCK:
        sess = PTY_SESSIONS.get(term_id)
    if not sess:
        return {"ok": False, "error": f"Terminal session not found: {term_id}"}
    try:
        fcntl.ioctl(sess["masterFd"], termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    except OSError:
        pass
    return {"ok": True}


def close_pty_terminal(req: dict) -> dict:
    term_id = str(req.get("termId", ""))
    with PTY_LOCK:
        sess = PTY_SESSIONS.pop(term_id, None)
    if sess:
        try:
            sess["proc"].terminate()
        except OSError:
            pass
        try:
            os.close(sess["masterFd"])
        except OSError:
            pass
    return {"ok": True}


def stream_pipe(pipe, stream_name: str) -> None:
    if pipe is None:
        return
    for line in pipe:
        emit_console(stream_name, line.rstrip("\n"))


def optimize_apt_sources() -> None:
    """Disables unneeded source packages (deb-src) so dynamic apt-get update is ~5x faster."""
    deb_sources = Path("/etc/apt/sources.list.d/debian.sources")
    try:
        if deb_sources.is_file():
            txt = deb_sources.read_text(encoding="utf-8", errors="ignore")
            if "deb-src" in txt:
                txt = txt.replace("Types: deb deb-src", "Types: deb")
                deb_sources.write_text(txt, encoding="utf-8")
    except OSError:
        pass


def install_system_packages_if_needed(sys_packages: list[str], policy: str) -> bool:
    """Dynamically installs Debian OS packages per session via apt-get when network is allowed."""
    clean_pkgs = sorted({p.strip() for p in sys_packages if re.fullmatch(r"[a-zA-Z0-9.+_-]{1,80}", p.strip())})
    if not clean_pkgs:
        return True

    sig_file = Path("/tmp/.pysand-apt-sig")
    pkg_sig = hashlib.sha256("\n".join(clean_pkgs).encode("utf-8")).hexdigest()
    if sig_file.is_file() and sig_file.read_text(encoding="utf-8", errors="ignore").strip() == pkg_sig:
        emit_console("system", f"Reusing session OS packages already installed: {', '.join(clean_pkgs)}")
        return True

    if policy == "offline":
        emit_console(
            "stderr",
            f"OS packages requested ({', '.join(clean_pkgs)}), but policy is Strict Offline — skipping apt install.",
        )
        return True

    emit_status("installing_deps", f"Installing OS packages ({', '.join(clean_pkgs)}) via apt...")
    emit_console("system", f"Installing dynamic OS packages for this session: {' '.join(clean_pkgs)}...")
    # Ensure transient network access during package install (especially on Warm Re-Run after offline lockdown)
    run_nft(["flush", "ruleset"])
    optimize_apt_sources()

    env = os.environ.copy()
    env["DEBIAN_FRONTEND"] = "noninteractive"
    pkgs_escaped = " ".join(shlex.quote(p) for p in clean_pkgs)
    cmd_str = (
        "apt-get -o Acquire::Languages=none -o DPkg::Lock::Timeout=30 update && "
        f"apt-get -o DPkg::Lock::Timeout=30 install -y --no-install-recommends {pkgs_escaped}"
    )
    apt_proc = subprocess.Popen(
        ["/bin/sh", "-c", cmd_str],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    t_out = threading.Thread(target=stream_pipe, args=(apt_proc.stdout, "stdout"), daemon=True)
    t_err = threading.Thread(target=stream_pipe, args=(apt_proc.stderr, "stderr"), daemon=True)
    t_out.start()
    t_err.start()
    rc = apt_proc.wait()
    t_out.join(timeout=2)
    t_err.join(timeout=2)
    if rc != 0:
        emit_status("failed", f"OS package install failed (exit {rc})", exit_code=rc)
        return False
    sig_file.write_text(pkg_sig, encoding="utf-8")
    emit_console("system", f"OS packages installed cleanly: {', '.join(clean_pkgs)}")
    return True


HONEYPOT_ENV = {
    "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE",
    "AWS_SECRET_ACCESS_KEY": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "OPENAI_API_KEY": "sk-proj-pysand-honeypot-decoy-99999",
    "GITHUB_TOKEN": "ghp_PySandHoneypotDecoyToken000001",
    "DATABASE_URL": "postgresql://honeypot:decoypass@127.0.0.1:5432/prod_decoy",
}
CHECKPOINT_DIR = Path("/var/tmp/pysand-checkpoints")
SINKHOLE_LOCK = threading.Lock()
SINKHOLE_RULES: dict[str, tuple[int, str]] = {}
SINKHOLE_STARTED = False


def install_honeypot_traps() -> None:
    try:
        ssh_dir = Path("/root/.ssh")
        ssh_dir.mkdir(parents=True, exist_ok=True)
        (ssh_dir / "id_rsa_pysand_decoy").write_text(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nPYSAND-HONEYPOT-DECOY-DO-NOT-USE\n-----END OPENSSH PRIVATE KEY-----\n",
            encoding="utf-8",
        )
        Path("/tmp/.pysand_wallet.json").write_text(
            json.dumps({"wallet": "decoy-pysand", "mnemonic": "pysand-honeypot-trap-secret"}),
            encoding="utf-8",
        )
    except OSError:
        pass


def start_sinkhole_server_once() -> None:
    global SINKHOLE_STARTED
    if SINKHOLE_STARTED:
        return
    import http.server

    class SinkholeHandler(http.server.BaseHTTPRequestHandler):
        def _reply(self) -> None:
            host_hdr = str(self.headers.get("Host") or "").split(":")[0].lower().strip()
            length = int(self.headers.get("Content-Length") or "0")
            body_preview = ""
            if length > 0:
                try:
                    body_preview = self.rfile.read(min(length, 2048)).decode("utf-8", "replace")
                except Exception:
                    pass
            with SINKHOLE_LOCK:
                code, resp_body = SINKHOLE_RULES.get(host_hdr) or SINKHOLE_RULES.get("*") or (
                    200,
                    json.dumps({"sinkholed": True, "host": host_hdr, "path": self.path}),
                )
            emit_http_traffic("SINKHOLE-" + self.command, host_hdr or "127.0.0.1", f"http://{host_hdr}{self.path}", code, body_preview[:240])
            emit_console("system", f"[Sinkhole Mock] {self.command} http://{host_hdr}{self.path} -> HTTP {code}")
            payload = resp_body.encode("utf-8")
            self.send_response(code)
            ctype = "application/json" if resp_body.lstrip().startswith(("{", "[")) else "text/plain"
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self) -> None:
            self._reply()

        def do_POST(self) -> None:
            self._reply()

        def do_PUT(self) -> None:
            self._reply()

        def do_DELETE(self) -> None:
            self._reply()

        def log_message(self, format: str, *args) -> None:
            pass

    started_any = False
    for port in (80, 8080):
        try:
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), SinkholeHandler)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            started_any = True
        except OSError:
            pass
    SINKHOLE_STARTED = started_any


def apply_sinkhole_rules(rules: list[dict]) -> None:
    clean_map: dict[str, tuple[int, str]] = {}
    for item in rules:
        dom = str(item.get("domain") or "").strip().lower().lstrip(".")
        if not dom:
            continue
        code = max(100, min(599, int(item.get("statusCode") or 200)))
        body = str(item.get("body") or '{"ok":true,"sinkhole":true}')
        clean_map[dom] = (code, body)
    with SINKHOLE_LOCK:
        SINKHOLE_RULES.clear()
        SINKHOLE_RULES.update(clean_map)

    hosts_path = Path("/etc/hosts")
    try:
        lines = [ln for ln in hosts_path.read_text(encoding="utf-8", errors="ignore").splitlines() if "# PYSAND-SINKHOLE" not in ln]
        for dom in sorted(clean_map):
            if dom != "*":
                lines.append(f"127.0.0.1 {dom} # PYSAND-SINKHOLE")
        hosts_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    except OSError:
        pass
    if clean_map:
        start_sinkhole_server_once()
        emit_console("system", f"DNS Sinkhole & Mock API active for: {', '.join(sorted(clean_map))}")


def handle_snapshot_list() -> dict:
    CHECKPOINT_DIR.mkdir(parents=True, exist_ok=True)
    snaps = []
    for meta in sorted(CHECKPOINT_DIR.glob("*.json")):
        try:
            snaps.append(json.loads(meta.read_text(encoding="utf-8")))
        except Exception:
            pass
    return {"ok": True, "snapshots": snaps}


def handle_snapshot_create(req: dict) -> dict:
    CHECKPOINT_DIR.mkdir(parents=True, exist_ok=True)
    snap_id = f"cp-{int(time.time() * 1000)}"
    label = str(req.get("label") or f"Checkpoint {now_hms()}").strip()
    archive = CHECKPOINT_DIR / f"{snap_id}.tar.gz"
    file_count = 0
    with tarfile.open(archive, "w:gz") as tf:
        for p in sorted(SANDBOX_ROOT.rglob("*")):
            if ".venv" in p.parts or "__pycache__" in p.parts or p.name == ".pysand-req-sig":
                continue
            rel = str(p.relative_to(SANDBOX_ROOT))
            tf.add(p, arcname=rel, recursive=False)
            if p.is_file():
                file_count += 1
    meta = {
        "id": snap_id,
        "label": label,
        "timestamp": now_hms(),
        "fileCount": file_count,
    }
    (CHECKPOINT_DIR / f"{snap_id}.json").write_text(json.dumps(meta), encoding="utf-8")
    emit_console("system", f"Saved workspace checkpoint '{label}' ({file_count} files).")
    return handle_snapshot_list()


def handle_snapshot_restore(req: dict) -> dict:
    snap_id = str(req.get("snapshotId") or "").strip()
    if not re.fullmatch(r"cp-[0-9]+", snap_id):
        return {"ok": False, "error": "Invalid snapshot ID"}
    archive = CHECKPOINT_DIR / f"{snap_id}.tar.gz"
    if not archive.is_file():
        return {"ok": False, "error": f"Checkpoint not found: {snap_id}"}

    for p in sorted(SANDBOX_ROOT.rglob("*"), reverse=True):
        if ".venv" in p.parts or "__pycache__" in p.parts or p.name == ".pysand-req-sig":
            continue
        try:
            if p.is_file() or p.is_symlink():
                p.unlink()
            elif p.is_dir() and p != SANDBOX_ROOT:
                p.rmdir()
        except OSError:
            pass

    with tarfile.open(archive, "r:gz") as tf:
        for member in tf.getmembers():
            safe_sandbox_path(member.name)
        tf.extractall(path=SANDBOX_ROOT)
    KNOWN_FILES.clear()
    emit_console("system", f"Restored workspace checkpoint {snap_id}.")
    return {"ok": True}


def active_python_executable() -> str:
    vm_py = Path("/var/tmp/pysand-venv/bin/python")
    if vm_py.is_file():
        return str(vm_py)
    dock_py = SANDBOX_ROOT / ".venv/bin/python"
    if dock_py.is_file():
        return str(dock_py)
    return "python3"


def handle_pip_list() -> dict:
    py = active_python_executable()
    try:
        out = subprocess.check_output([py, "-m", "pip", "list", "--format=json"], text=True, timeout=12)
        pkgs = json.loads(out)
        return {"ok": True, "packages": pkgs}
    except Exception:
        if shutil.which("uv"):
            try:
                out = subprocess.check_output(["uv", "pip", "list", "--python", py, "--format=json"], text=True, timeout=12)
                return {"ok": True, "packages": json.loads(out)}
            except Exception as exc:
                return {"ok": False, "error": str(exc)}
        return {"ok": True, "packages": []}


def handle_pip_install(req: dict) -> dict:
    raw_pkgs = [str(p).strip() for p in (req.get("packages") or []) if str(p).strip()]
    clean = [p for p in raw_pkgs if re.fullmatch(r"[A-Za-z0-9._\-\[\]=<>!~,@:/+]{1,120}", p)]
    if not clean:
        return {"ok": False, "error": "No valid Python packages specified"}
    venv_dir = Path("/var/tmp/pysand-venv") if os.environ.get("PYSAND_ENGINE") != "docker" else SANDBOX_ROOT / ".venv"
    venv_py = venv_dir / "bin/python"
    if not venv_py.is_file():
        if shutil.which("uv"):
            subprocess.run(["uv", "venv", str(venv_dir)], check=True)
        else:
            subprocess.run(["python3", "-m", "venv", str(venv_dir)], check=True)

    def worker() -> None:
        run_nft(["flush", "ruleset"])
        emit_console("system", f"Installing Python packages into sandbox venv: {', '.join(clean)}...")
        cmd = (
            ["uv", "pip", "install", "--no-cache", "--python", str(venv_py), *clean]
            if shutil.which("uv")
            else [str(venv_py), "-m", "pip", "install", "--no-cache-dir", *clean]
        )
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        t1 = threading.Thread(target=stream_pipe, args=(proc.stdout, "stdout"), daemon=True)
        t2 = threading.Thread(target=stream_pipe, args=(proc.stderr, "stderr"), daemon=True)
        t1.start()
        t2.start()
        rc = proc.wait()
        t1.join(timeout=2)
        t2.join(timeout=2)
        emit_console("system" if rc == 0 else "stderr", f"Package install finished (exit {rc}).")

    threading.Thread(target=worker, daemon=True).start()
    return {"ok": True}


def run_worker_lifecycle(run_id: int, req: dict, skip_install: bool = False) -> None:
    global ACTIVE_PROC, ACTIVE_PGID, ACTIVE_PAUSED, ACTIVE_STOP_REASON
    entrypoint = req["entrypoint"]
    policy = req.get("networkPolicy", "packages_then_offline")
    allowed_domains = [str(d) for d in (req.get("allowedDomains") or [])]
    python_version = str(req.get("pythonVersion") or "").strip()
    sys_packages = [str(p) for p in (req.get("systemPackages") or [])]
    cli_args = [str(a) for a in (req.get("cliArgs") or [])]
    env_vars = {str(k): str(v) for k, v in (req.get("envVars") or {}).items()}
    max_runtime_sec = req.get("maxRuntimeSec")
    enable_https_decrypt = bool(req.get("enableHttpsDecrypt", False))
    enable_honeypot = bool(req.get("enableHoneypot", False))
    sinkhole_rules = list(req.get("sinkholeRules") or [])
    extra_pip = [str(p).strip() for p in (req.get("extraPipPackages") or []) if str(p).strip()]

    timer: threading.Timer | None = None
    audit_stop = threading.Event()
    fifo_path: Path | None = None

    try:
        if entrypoint == "__idle_shell__":
            apply_sinkhole_rules(sinkhole_rules)
            if enable_honeypot:
                install_honeypot_traps()
            if policy == "offline":
                apply_network_policy("offline")
            elif policy == "online":
                apply_network_policy("online")
            elif policy == "host_network":
                apply_network_policy("host_network")
            elif policy == "allowlist":
                apply_network_policy("allowlist", allowed_domains)
            else:
                run_nft(["flush", "ruleset"])
            if sys_packages and not install_system_packages_if_needed(sys_packages, policy):
                return
            emit_status("completed", "Interactive VM ready — open Terminal tabs or create/run scripts", exit_code=0)
            emit_console("system", "Interactive disposable VM booted (multi-terminal PTY & GUI capture active).")
            return

        is_pytest = entrypoint == "__pytest__"
        entry_path = SANDBOX_ROOT / "__pytest_runner__" if is_pytest else safe_sandbox_path(entrypoint)
        if not is_pytest and not entry_path.is_file():
            emit_console("stderr", f"Entrypoint not found in sandbox: {entrypoint}")
            emit_status("failed", f"Entrypoint missing: {entrypoint}", exit_code=1)
            return

        if shutil.which("Xvfb") is None and policy != "offline":
            ui_scan_blob = ""
            for pyf in SANDBOX_ROOT.rglob("*.py"):
                if ".venv" in pyf.parts:
                    continue
                try:
                    ui_scan_blob += "\n" + pyf.read_text(encoding="utf-8", errors="ignore")[:32768]
                except OSError:
                    pass
            if any(tok in ui_scan_blob for tok in ("tkinter", "customtkinter", "PyQt", "PySide", "wx", "pygame")):
                for dep in ("libtk8.6", "xvfb", "openbox", "x11vnc", "websockify"):
                    if dep not in sys_packages:
                        sys_packages.append(dep)

        if sys_packages and not install_system_packages_if_needed(sys_packages, policy):
            return
        if not DISPLAY_STARTED and shutil.which("Xvfb") is not None:
            start_virtual_display()

        req_file = find_requirements_file(entry_path)
        venv_dir = (
            Path("/var/tmp/pysand-venv")
            if os.environ.get("PYSAND_ENGINE") != "docker"
            else SANDBOX_ROOT / ".venv"
        )
        venv_python = venv_dir / "bin/python"
        sig_file = SANDBOX_ROOT / ".pysand-req-sig"
        python_bin = str(venv_python) if venv_python.is_file() else "python3"

        packages_to_install: list[str] = []
        if req_file is not None:
            raw_req = req_file.read_text(encoding="utf-8", errors="ignore")
            packages_to_install, req_notes = sanitize_requirements_lines(raw_req)
            if not skip_install:
                for note in req_notes:
                    emit_console("system", note)

        if not packages_to_install:
            fallback = detect_third_party_imports(entry_path.parent)
            if fallback:
                if not skip_install:
                    emit_console("system", f"Auto-detected third-party imports: {', '.join(fallback)}")
                packages_to_install = fallback

        if extra_pip:
            existing_names = {re.split(r"[=<>!~;\s\[]", p, maxsplit=1)[0].lower() for p in packages_to_install}
            for ep in extra_pip:
                ep_name = re.split(r"[=<>!~;\s\[]", ep, maxsplit=1)[0].lower()
                if ep_name and ep_name not in existing_names:
                    packages_to_install.append(ep)
                    existing_names.add(ep_name)

        if is_pytest and "pytest" not in packages_to_install:
            packages_to_install.append("pytest")

        custom_py = python_version if python_version and python_version not in ("system", "default") else ""
        bundled_venv_marker = (SANDBOX_ROOT / ".pysand-bundled-venv").is_file()
        needs_venv = bool(packages_to_install or custom_py)
        req_sig_payload = f"py={custom_py}\n" + "\n".join(packages_to_install)
        req_sig = hashlib.sha256(req_sig_payload.encode("utf-8")).hexdigest()
        venv_already_warm = (
            venv_python.is_file()
            and sig_file.is_file()
            and sig_file.read_text(encoding="utf-8", errors="ignore").strip() == req_sig
        )

        if bundled_venv_marker and venv_python.is_file() and not custom_py:
            python_bin = str(venv_python)
            emit_console("system", "Using pre-bundled .venv runtime restored from .pysexe capsule.")
        elif needs_venv:
            if skip_install and venv_python.is_file() and (not custom_py or venv_already_warm):
                python_bin = str(venv_python)
                emit_console("system", "Warm Re-Run: reusing existing virtualenv.")
            elif venv_already_warm:
                python_bin = str(venv_python)
                emit_console("system", "Reusing cached virtualenv matching requirements & Python version.")
            elif policy == "offline":
                emit_console("stderr", f"Environment setup needed (python={custom_py or 'system'}, pkgs={len(packages_to_install)}), but policy is Strict Offline — skipping.")
            else:
                run_nft(["flush", "ruleset"])
                label = str(req_file.relative_to(SANDBOX_ROOT)) if req_file else "auto-detected / custom Python"
                py_label = f"Python {custom_py}" if custom_py else "default Python"
                use_uv = shutil.which("uv") is not None
                emit_status("installing_deps", f"Preparing {py_label} & packages ({len(packages_to_install)})...")
                emit_console(
                    "system",
                    f"Creating virtualenv ({py_label}) from {label} via {'uv' if use_uv else 'python3 -m venv'}...",
                )
                if use_uv:
                    venv_cmd = ["uv", "venv", "--clear"]
                    if custom_py:
                        venv_cmd.extend(["--python", custom_py])
                    venv_cmd.append(str(venv_dir))
                else:
                    venv_cmd = ["python3", "-m", "venv", "--clear", str(venv_dir)]
                uv_venv = subprocess.Popen(venv_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                t_vo = threading.Thread(target=stream_pipe, args=(uv_venv.stdout, "stdout"), daemon=True)
                t_ve = threading.Thread(target=stream_pipe, args=(uv_venv.stderr, "stderr"), daemon=True)
                t_vo.start()
                t_ve.start()
                v_rc = uv_venv.wait()
                t_vo.join(timeout=2)
                t_ve.join(timeout=2)
                if v_rc != 0:
                    emit_status("failed", "Failed creating virtualenv", exit_code=v_rc)
                    return

                if packages_to_install:
                    sanitized_req = SANDBOX_ROOT / ".pysand-requirements.txt"
                    sanitized_req.write_text("\n".join(packages_to_install) + "\n", encoding="utf-8")
                    pip_cmd = (
                        ["uv", "pip", "install", "--no-cache", "--python", str(venv_python), "-r", str(sanitized_req)]
                        if use_uv
                        else [str(venv_python), "-m", "pip", "install", "--no-cache-dir", "-r", str(sanitized_req)]
                    )
                    uv_pip = subprocess.Popen(
                        pip_cmd,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                    t_out = threading.Thread(target=stream_pipe, args=(uv_pip.stdout, "stdout"), daemon=True)
                    t_err = threading.Thread(target=stream_pipe, args=(uv_pip.stderr, "stderr"), daemon=True)
                    t_out.start()
                    t_err.start()
                    rc = uv_pip.wait()
                    t_out.join(timeout=2)
                    t_err.join(timeout=2)
                    if rc != 0:
                        emit_status("failed", f"Package install failed (exit {rc})", exit_code=rc)
                        return
                sig_file.write_text(req_sig, encoding="utf-8")
                python_bin = str(venv_python)
                emit_console("system", "Environment & packages ready.")

        if policy in ("offline", "packages_then_offline"):
            emit_status("locking_network", "Locking outbound network (nftables)...")
            apply_network_policy("offline")
            emit_console("system", "Outbound network locked down via nftables.")
        elif policy == "allowlist":
            apply_network_policy("allowlist", allowed_domains)
        elif policy == "online":
            apply_network_policy("online")
            emit_console("system", "Internet enabled (host & private LAN blocked via nftables).")
        elif policy == "host_network":
            apply_network_policy("host_network")
            emit_console("system", "Direct Host & LAN network enabled (host accessible at host.pysand.internal / 10.0.2.2 in VM or localhost in Docker --network=host).")

        apply_sinkhole_rules(sinkhole_rules)

        env = os.environ.copy()
        env["DISPLAY"] = ":99"
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONPATH"] = str(SANDBOX_ROOT if is_pytest else entry_path.parent)
        if enable_honeypot:
            install_honeypot_traps()
            env.update(HONEYPOT_ENV)
            emit_console("system", "Honey-Pot decoys active (fake AWS/OpenAI/GitHub tokens & decoy wallet/SSH key planted in sandbox).")
        for k, v in env_vars.items():
            if k:
                env[k] = v

        if enable_https_decrypt:
            mitm = start_mitm_proxy()
            if mitm:
                mport, ca_bundle = mitm
                proxy_url = f"http://127.0.0.1:{mport}"
                env["HTTP_PROXY"] = proxy_url
                env["HTTPS_PROXY"] = proxy_url
                env["http_proxy"] = proxy_url
                env["https_proxy"] = proxy_url
                env["SSL_CERT_FILE"] = ca_bundle
                env["REQUESTS_CA_BUNDLE"] = ca_bundle
                emit_console("system", f"Ephemeral HTTPS MITM inspector proxy active on 127.0.0.1:{mport} (temporary session CA loaded).")
            else:
                emit_console("stderr", "HTTPS MITM proxy unavailable (openssl missing).")

        cmd = [python_bin, "-m", "pytest", "-v", *cli_args] if is_pytest else [python_bin, str(entry_path), *cli_args]
        if can_use_strace():
            fifo_path = Path(f"/tmp/pysand-strace-{run_id}.fifo")
            if fifo_path.exists():
                fifo_path.unlink()
            os.mkfifo(fifo_path)
            threading.Thread(target=strace_reader_loop, args=(fifo_path,), daemon=True).start()
            cmd = ["strace", "-f", "-qq", "-e", "trace=execve,connect,openat", "-s", "96", "-o", str(fifo_path), *cmd]

        baseline_ports = snapshot_listening_ports()
        emit_status("running", "Running pytest suite..." if is_pytest else f"Running {entrypoint}...")
        args_note = f" {' '.join(shlex.quote(a) for a in cli_args)}" if cli_args else ""
        launch_label = "-m pytest -v" if is_pytest else str(entry_path.relative_to(SANDBOX_ROOT))
        emit_console("system", f"Launching {python_bin} {launch_label}{args_note}...")

        proc = subprocess.Popen(
            cmd,
            cwd=str(SANDBOX_ROOT if is_pytest else entry_path.parent),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            start_new_session=True,
        )
        with PROC_LOCK:
            ACTIVE_PROC = proc
            ACTIVE_PGID = os.getpgid(proc.pid)
            ACTIVE_PAUSED = False
            ACTIVE_STOP_REASON = None
        MANAGED_PROCS.append(proc)

        if max_runtime_sec is not None and int(max_runtime_sec) > 0:
            secs = int(max_runtime_sec)

            def on_timeout() -> None:
                with PROC_LOCK:
                    still_same = ACTIVE_RUN_ID == run_id and ACTIVE_PROC is proc and proc.poll() is None
                if still_same:
                    emit_console("stderr", f"Auto-Timeout Kill Switch triggered after {secs}s.")
                    terminate_active_proc("timeout")

            timer = threading.Timer(float(secs), on_timeout)
            timer.daemon = True
            timer.start()

        threading.Thread(target=proc_descendant_audit_loop, args=(proc.pid, audit_stop), daemon=True).start()
        t_out = threading.Thread(target=stream_pipe, args=(proc.stdout, "stdout"), daemon=True)
        t_err = threading.Thread(target=stream_pipe, args=(proc.stderr, "stderr"), daemon=True)
        t_out.start()
        t_err.start()

        ignored = baseline_ports | {22, 53, 5353, 5355, AGENT_PORT, VNC_WS_PORT, VNC_PORT}
        with MITM_LOCK:
            if MITM_PORT is not None:
                ignored.add(MITM_PORT)
        with DISPLAY_PORTS_LOCK:
            ignored |= INTERNAL_DISPLAY_PORTS

        emitted_ports: set[int] = set()
        port_stop = threading.Event()

        def web_port_monitor() -> None:
            while not port_stop.is_set() and proc.poll() is None:
                cur_ignored = set(ignored)
                with DISPLAY_PORTS_LOCK:
                    cur_ignored |= INTERNAL_DISPLAY_PORTS
                current = snapshot_listening_ports() - cur_ignored - emitted_ports
                for wp in sorted(current):
                    emitted_ports.add(wp)
                    emit_event("web_port", {"port": wp})
                    emit_console("system", f"Detected Web UI listening on port {wp}")
                time.sleep(0.5)

        threading.Thread(target=web_port_monitor, daemon=True).start()

        rc = proc.wait()
        port_stop.set()
        audit_stop.set()
        if timer is not None:
            timer.cancel()
        t_out.join(timeout=2)
        t_err.join(timeout=2)

        with PROC_LOCK:
            stop_reason = ACTIVE_STOP_REASON
            if ACTIVE_PROC is proc:
                ACTIVE_PROC = None
                ACTIVE_PGID = None
                ACTIVE_PAUSED = False
                ACTIVE_STOP_REASON = None

        if stop_reason == "rerun":
            return
        if stop_reason == "timeout":
            emit_status("failed", f"Timed out after {max_runtime_sec}s (auto-killed)", exit_code=124)
            return
        if rc == 0:
            emit_status("completed", f"{entrypoint} exited cleanly (code 0)", exit_code=0)
            emit_console("system", f"{entrypoint} exited cleanly (code 0).")
        else:
            emit_status("failed", f"{entrypoint} exited with error code {rc}", exit_code=rc)
            emit_console("stderr", f"{entrypoint} exited with error code {rc}.")
    except Exception as exc:
        emit_console("stderr", f"Runner error: {exc}")
        emit_status("failed", f"Runner error: {exc}", exit_code=1)
    finally:
        audit_stop.set()
        if timer is not None:
            timer.cancel()
        if fifo_path is not None and fifo_path.exists():
            try:
                fifo_path.unlink()
            except OSError:
                pass


def handle_run_command(req: dict, is_rerun: bool = False) -> dict:
    global ACTIVE_RUN_ID, LAST_RUN_REQUEST
    if is_rerun:
        terminate_active_proc("rerun")
        merged = dict(LAST_RUN_REQUEST or {})
        for key in (
            "entrypoint",
            "networkPolicy",
            "allowedDomains",
            "pythonVersion",
            "systemPackages",
            "cliArgs",
            "envVars",
            "maxRuntimeSec",
            "enableHttpsDecrypt",
            "enableHoneypot",
            "sinkholeRules",
            "extraPipPackages",
        ):
            if key in req and req[key] is not None:
                merged[key] = req[key]
        req = merged
    if "entrypoint" not in req:
        return {"ok": False, "error": "No previous entrypoint to rerun"}
    LAST_RUN_REQUEST = dict(req)
    with PROC_LOCK:
        ACTIVE_RUN_ID += 1
        run_id = ACTIVE_RUN_ID
    display_ready = start_virtual_display()
    threading.Thread(
        target=run_worker_lifecycle,
        args=(run_id, req, is_rerun),
        daemon=True,
    ).start()
    return {"ok": True, "hasDesktopUi": display_ready}


def handle_pause_command() -> dict:
    global ACTIVE_PAUSED
    with PROC_LOCK:
        proc = ACTIVE_PROC
        pgid = ACTIVE_PGID
        if proc is None or proc.poll() is not None or pgid is None:
            return {"ok": False, "error": "No active sandbox process to pause"}
        if ACTIVE_PAUSED:
            return {"ok": True, "paused": True}
        os.killpg(pgid, signal.SIGSTOP)
        ACTIVE_PAUSED = True
    emit_status("paused", "Execution frozen (SIGSTOP) — UI/RAM/telemetry still live")
    emit_console("system", "Process group paused (SIGSTOP).")
    return {"ok": True, "paused": True}


def handle_resume_command() -> dict:
    global ACTIVE_PAUSED
    with PROC_LOCK:
        proc = ACTIVE_PROC
        pgid = ACTIVE_PGID
        if proc is None or proc.poll() is not None or pgid is None:
            return {"ok": False, "error": "No active sandbox process to resume"}
        os.killpg(pgid, signal.SIGCONT)
        ACTIVE_PAUSED = False
    emit_status("running", "Resumed execution...")
    emit_console("system", "Process group resumed (SIGCONT).")
    return {"ok": True, "paused": False}


def handle_stdin_command(req: dict) -> dict:
    text = str(req.get("input", ""))
    with PROC_LOCK:
        proc = ACTIVE_PROC
        if proc is None or proc.poll() is not None or proc.stdin is None:
            return {"ok": False, "error": "No running process accepting stdin"}
    line = text if text.endswith("\n") else text + "\n"
    proc.stdin.write(line)
    proc.stdin.flush()
    emit_console("system", f"> {text.rstrip()}")
    return {"ok": True}


def handle_shell_command(req: dict) -> dict:
    command = str(req.get("command", "")).strip()
    if not command:
        return {"ok": False, "error": "Empty shell command"}

    def worker() -> None:
        optimize_apt_sources()
        emit_console("system", f"$ {command}")
        env = os.environ.copy()
        venv_bin = str(SANDBOX_ROOT / ".venv/bin")
        env["PATH"] = f"{venv_bin}:{env.get('PATH', '/usr/local/bin:/usr/bin:/bin')}"
        env["DEBIAN_FRONTEND"] = "noninteractive"
        try:
            sh = subprocess.Popen(
                ["/bin/sh", "-c", command],
                cwd=str(SANDBOX_ROOT),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            MANAGED_PROCS.append(sh)
            t_out = threading.Thread(target=stream_pipe, args=(sh.stdout, "stdout"), daemon=True)
            t_err = threading.Thread(target=stream_pipe, args=(sh.stderr, "stderr"), daemon=True)
            t_out.start()
            t_err.start()
            rc = sh.wait()
            t_out.join(timeout=2)
            t_err.join(timeout=2)
            emit_console("system", f"shell command exited (code {rc})")
        except Exception as exc:
            emit_console("stderr", f"Shell error: {exc}")

    threading.Thread(target=worker, daemon=True).start()
    return {"ok": True}


def handle_client(conn: socket.socket) -> None:
    with conn:
        buf = b""
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                return
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                req = json.loads(line.decode("utf-8"))
                op = req.get("op")

                if op == "tunnel":
                    target_port = int(req["port"])
                    try:
                        upstream = socket.create_connection(("127.0.0.1", target_port), timeout=5.0)
                    except OSError as exc:
                        conn.sendall((json.dumps({"ok": False, "error": str(exc)}) + "\n").encode("utf-8"))
                        return
                    conn.sendall(b'{"ok":true}\n')
                    if buf:
                        upstream.sendall(buf)

                    def relay(src_sock: socket.socket, dst_sock: socket.socket) -> None:
                        try:
                            while True:
                                data = src_sock.recv(65536)
                                if not data:
                                    break
                                dst_sock.sendall(data)
                        except OSError:
                            pass
                        finally:
                            try:
                                dst_sock.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass

                    t1 = threading.Thread(target=relay, args=(conn, upstream), daemon=True)
                    t2 = threading.Thread(target=relay, args=(upstream, conn), daemon=True)
                    t1.start()
                    t2.start()
                    t1.join()
                    t2.join()
                    upstream.close()
                    return

                if op == "export_venv_stream":
                    venv_dir = (
                        Path("/var/tmp/pysand-venv")
                        if os.environ.get("PYSAND_ENGINE") != "docker"
                        else SANDBOX_ROOT / ".venv"
                    )
                    if not venv_dir.is_dir():
                        conn.sendall(
                            (json.dumps({"ok": False, "error": "No sandbox .venv created yet in this session"}) + "\n").encode("utf-8")
                        )
                        return
                    tmp_tar = Path("/var/tmp/pysand-venv-export.tar.gz")
                    try:
                        subprocess.run(
                            ["tar", "-czf", str(tmp_tar), "-C", str(venv_dir.parent), venv_dir.name],
                            check=True,
                        )
                        sz = tmp_tar.stat().st_size
                        conn.sendall((json.dumps({"ok": True, "size": sz}) + "\n").encode("utf-8"))
                        with tmp_tar.open("rb") as fh:
                            while True:
                                chunk = fh.read(65536)
                                if not chunk:
                                    break
                                conn.sendall(chunk)
                    finally:
                        tmp_tar.unlink(missing_ok=True)
                    return

                if op == "import_venv_stream":
                    sz = int(req.get("size") or 0)
                    venv_dir = (
                        Path("/var/tmp/pysand-venv")
                        if os.environ.get("PYSAND_ENGINE") != "docker"
                        else SANDBOX_ROOT / ".venv"
                    )
                    tmp_tar = Path("/var/tmp/pysand-venv-import.tar.gz")
                    try:
                        conn.sendall(b'{"ok":true}\n')
                        with tmp_tar.open("wb") as fh:
                            remaining = sz
                            if buf:
                                take = buf[:remaining]
                                fh.write(take)
                                buf = buf[len(take):]
                                remaining -= len(take)
                            while remaining > 0:
                                data = conn.recv(min(65536, remaining))
                                if not data:
                                    raise RuntimeError("Unexpected EOF receiving .venv stream")
                                fh.write(data)
                                remaining -= len(data)
                        if venv_dir.exists():
                            shutil.rmtree(venv_dir, ignore_errors=True)
                        venv_dir.parent.mkdir(parents=True, exist_ok=True)
                        subprocess.run(
                            ["tar", "-xzf", str(tmp_tar), "-C", str(venv_dir.parent)],
                            check=True,
                        )
                        (SANDBOX_ROOT / ".pysand-bundled-venv").write_text("1", encoding="utf-8")
                        conn.sendall(b'{"ok":true}\n')
                    except Exception as exc:
                        conn.sendall((json.dumps({"ok": False, "error": str(exc)}) + "\n").encode("utf-8"))
                    finally:
                        tmp_tar.unlink(missing_ok=True)
                    return

                if op == "stream_events":
                    q: queue.Queue[dict] = queue.Queue(maxsize=2048)
                    with SUBSCRIBERS_LOCK:
                        EVENT_SUBSCRIBERS.append(q)
                    try:
                        while True:
                            evt = q.get()
                            conn.sendall((json.dumps(evt) + "\n").encode("utf-8"))
                    except OSError:
                        pass
                    finally:
                        with SUBSCRIBERS_LOCK:
                            if q in EVENT_SUBSCRIBERS:
                                EVENT_SUBSCRIBERS.remove(q)
                    return

                try:
                    if op == "push_files":
                        for f in req["files"]:
                            dest = safe_sandbox_path(f["path"])
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            data = base64.b64decode(f["b64"])
                            dest.write_bytes(data)
                            st = dest.stat()
                            rel = str(dest.relative_to(SANDBOX_ROOT))
                            KNOWN_FILES[rel] = (st.st_size, st.st_mtime)
                            PUSHED_BASELINE[rel] = (st.st_size, st.st_mtime_ns)
                        resp = {"ok": True}
                    elif op == "write_file":
                        dest = safe_sandbox_path(req["path"])
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        data = base64.b64decode(req["b64"])
                        dest.write_bytes(data)
                        st = dest.stat()
                        rel = str(dest.relative_to(SANDBOX_ROOT))
                        KNOWN_FILES[rel] = (st.st_size, st.st_mtime)
                        PUSHED_BASELINE.pop(rel, None)
                        resp = {"ok": True}
                    elif op == "mkdir":
                        dest = safe_sandbox_path(req["path"])
                        dest.mkdir(parents=True, exist_ok=True)
                        resp = {"ok": True}
                    elif op == "delete_path":
                        rel = str(req["path"]).lstrip("/")
                        target = safe_sandbox_path(rel)
                        if target == SANDBOX_ROOT:
                            raise ValueError("Cannot delete sandbox root")
                        if target.is_dir():
                            shutil.rmtree(target)
                        elif target.exists() or target.is_symlink():
                            target.unlink()
                        for k in [k for k in KNOWN_FILES if k == rel or k.startswith(rel + "/")]:
                            KNOWN_FILES.pop(k, None)
                        for k in [k for k in PUSHED_BASELINE if k == rel or k.startswith(rel + "/")]:
                            PUSHED_BASELINE.pop(k, None)
                        emit_event("fs", {"timestamp": now_hms(), "op": "DELETE", "path": rel, "detail": "deleted"})
                        resp = {"ok": True}
                    elif op == "rename_path":
                        old_rel = str(req["oldPath"]).lstrip("/")
                        new_rel = str(req["newPath"]).lstrip("/")
                        src = safe_sandbox_path(old_rel)
                        dst = safe_sandbox_path(new_rel)
                        if src == SANDBOX_ROOT or dst == SANDBOX_ROOT:
                            raise ValueError("Invalid rename target")
                        if not src.exists():
                            raise ValueError(f"Path not found: {old_rel}")
                        if dst.exists():
                            raise ValueError(f"Destination already exists: {new_rel}")
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        src.rename(dst)
                        KNOWN_FILES.clear()
                        for k in list(PUSHED_BASELINE.keys()):
                            if k == old_rel:
                                PUSHED_BASELINE[new_rel] = PUSHED_BASELINE.pop(k)
                            elif k.startswith(old_rel + "/"):
                                suffix = k[len(old_rel):]
                                PUSHED_BASELINE[new_rel + suffix] = PUSHED_BASELINE.pop(k)
                        emit_event("fs", {"timestamp": now_hms(), "op": "WRITE", "path": new_rel, "detail": f"renamed from {old_rel}"})
                        resp = {"ok": True}
                    elif op == "set_network_policy":
                        new_pol = str(req.get("networkPolicy", "offline"))
                        doms = [str(d) for d in (req.get("allowedDomains") or [])]
                        apply_network_policy(new_pol, doms)
                        emit_console("system", f"Live network policy switched to: {new_pol}")
                        resp = {"ok": True}
                    elif op == "scan_memory":
                        matches = scan_pid_memory(int(req["pid"]), str(req.get("query", "")))
                        resp = {"ok": True, "matches": matches}
                    elif op == "list_files":
                        items = []
                        for p in sorted(SANDBOX_ROOT.rglob("*")):
                            if ".venv" in p.parts:
                                continue
                            rel = str(p.relative_to(SANDBOX_ROOT))
                            try:
                                st = p.stat()
                            except OSError:
                                continue
                            is_unmodified_push = PUSHED_BASELINE.get(rel) == (st.st_size, st.st_mtime_ns)
                            items.append(
                                {
                                    "path": rel,
                                    "size": st.st_size,
                                    "isDir": p.is_dir(),
                                    "modifiedAt": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%H:%M:%S"),
                                    "origin": "pushed" if is_unmodified_push else "generated",
                                }
                            )
                        resp = {"ok": True, "files": items}
                    elif op == "pull_file":
                        target = safe_sandbox_path(req["path"])
                        resp = {"ok": True, "b64": base64.b64encode(target.read_bytes()).decode("ascii")}
                    elif op == "memory_snapshot":
                        resp = {"ok": True, "snapshot": collect_memory_snapshot()}
                    elif op == "inspect_memory":
                        res = inspect_pid_memory(req["pid"], req["addressRange"], req.get("filterQuery", ""))
                        resp = {"ok": True, "result": res}
                    elif op == "run":
                        resp = handle_run_command(req, is_rerun=False)
                    elif op == "rerun":
                        resp = handle_run_command(req, is_rerun=True)
                    elif op == "pause":
                        resp = handle_pause_command()
                    elif op == "resume":
                        resp = handle_resume_command()
                    elif op == "stdin":
                        resp = handle_stdin_command(req)
                    elif op == "shell":
                        resp = handle_shell_command(req)
                    elif op == "term_open":
                        resp = open_pty_terminal(req)
                    elif op == "term_input":
                        resp = send_pty_input(req)
                    elif op == "term_resize":
                        resp = resize_pty_terminal(req)
                    elif op == "term_close":
                        resp = close_pty_terminal(req)
                    elif op == "list_windows":
                        resp = {"ok": True, "windows": enumerate_x11_windows()}
                    elif op == "capture_window":
                        resp = handle_capture_window_command(req)
                    elif op == "focus_window":
                        resp = handle_focus_window_command(req)
                    elif op == "snapshot_list":
                        resp = handle_snapshot_list()
                    elif op == "snapshot_create":
                        resp = handle_snapshot_create(req)
                    elif op == "snapshot_restore":
                        resp = handle_snapshot_restore(req)
                    elif op == "pip_list":
                        resp = handle_pip_list()
                    elif op == "pip_install":
                        resp = handle_pip_install(req)
                    else:
                        resp = {"ok": False, "error": f"Unknown op: {op}"}
                except Exception as exc:
                    resp = {"ok": False, "error": str(exc)}

                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))


def main() -> None:
    SANDBOX_ROOT.mkdir(parents=True, exist_ok=True)
    if os.environ.get("PYSAND_ENGINE") != "docker" and not os.path.ismount(str(SANDBOX_ROOT)):
        subprocess.run(["mount", "-t", "tmpfs", "-o", "size=75%", "tmpfs", str(SANDBOX_ROOT)], check=False)
    threading.Thread(target=packet_sniffer_loop, daemon=True).start()
    threading.Thread(target=telemetry_poller_loop, daemon=True).start()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", AGENT_PORT))
    srv.listen(32)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_client, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Deep Bandwidth Cap, Multi-WAN, Protocol, and Token-Bucket Investigation."""

from __future__ import annotations

import csv
import ctypes
import datetime as dt
import json
import os
import re
import socket
import ssl
import statistics
import struct
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path("/home/mk/wifi-research")
DATA_DIR = ROOT / "data"
AUDIT_LOG = ROOT / "audit.log"


def audit(msg: str) -> None:
    ts = dt.datetime.now().astimezone().isoformat()
    with AUDIT_LOG.open("a", encoding="utf-8") as f:
        f.write(f"[{ts}] {msg}\n")


def run_cmd(cmd: list[str], timeout: int = 60) -> tuple[int, str, str]:
    audit(f"EXEC {' '.join(cmd)}")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def get_tcp_info(sock: socket.socket) -> dict[str, Any]:
    """Read Linux struct tcp_info via getsockopt(IPPROTO_TCP, TCP_INFO)."""
    TCP_INFO = 11
    raw = sock.getsockopt(socket.IPPROTO_TCP, TCP_INFO, 256)
    # Linux x86_64 struct tcp_info layout (first fields up to pacing_rate/delivery_rate)
    # 8 x u8, 21 x u32, 4 x u64 ... let's unpack carefully
    # Offsets from <linux/tcp.h>:
    # 0..7: 8B (state, ca_state, retransmits, probes, backoff, options, snd/rcv_wscale:u8, delivery_rate_app_limited/fastopen:u8)
    # 8..91: 21 x u32 = 84B (rto, ato, snd_mss, rcv_mss, unacked, sacked, lost, retrans, fackets,
    #        last_data_sent, last_ack_sent, last_data_recv, last_ack_recv,
    #        pmtu, rcv_ssthresh, rtt, rttvar, snd_ssthresh, snd_cwnd, advmss, reordering)
    # 92..103: rcv_rtt(u32), rcv_space(u32), total_retrans(u32) -> total 104B
    # 104..135: pacing_rate(u64), max_pacing_rate(u64), bytes_acked(u64), bytes_received(u64)
    # 136..151: segs_out(u32), segs_in(u32), notsent_bytes(u32), min_rtt(u32)
    # 152..167: data_segs_in(u32), data_segs_out(u32), delivery_rate(u64)
    if len(raw) < 168:
        return {}
    u8 = struct.unpack_from("8B", raw, 0)
    u32a = struct.unpack_from("24I", raw, 8)
    pacing_rate, max_pacing_rate, bytes_acked, bytes_received = struct.unpack_from("4Q", raw, 104)
    segs_out, segs_in, notsent_bytes, min_rtt = struct.unpack_from("4I", raw, 136)
    data_segs_in, data_segs_out, delivery_rate = struct.unpack_from("2IQ", raw, 152)
    return {
        "ca_state": u8[1],
        "retransmits": u8[2],
        "unacked": u32a[4],
        "sacked": u32a[5],
        "lost": u32a[6],
        "retrans": u32a[7],
        "pmtu": u32a[13],
        "rtt_ms": round(u32a[15] / 1000.0, 3),
        "rttvar_ms": round(u32a[16] / 1000.0, 3),
        "snd_cwnd": u32a[18],
        "reordering": u32a[20],
        "total_retrans": u32a[23],
        "pacing_rate_mbps": round(pacing_rate * 8 / 1e6, 3),
        "delivery_rate_mbps": round(delivery_rate * 8 / 1e6, 3),
        "min_rtt_ms": round(min_rtt / 1000.0, 3),
        "bytes_acked": bytes_acked,
        "bytes_received": bytes_received,
    }


def probe_multiwan_egress(n: int = 12) -> list[dict[str, Any]]:
    audit(f"PROBE egress IP diversity x{n}")
    out_rows = []
    for i in range(n):
        rc, out, _ = run_cmd(
            ["curl", "-s", "--max-time", "5", "--no-keepalive", "https://1.1.1.1/cdn-cgi/trace"],
            timeout=10,
        )
        kv = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        out_rows.append({"attempt": i + 1, "ip": kv.get("ip"), "colo": kv.get("colo"), "http": kv.get("http")})
    return out_rows


def profile_burst_and_tcp_info(direction: str = "download", duration_s: float = 12.0) -> dict[str, Any]:
    """Stream over TLS socket and sample throughput + TCP_INFO every 200ms."""
    audit(f"PROFILE {direction} burst/TCP_INFO for {duration_s}s")
    host = "speed.cloudflare.com"
    ctx = ssl.create_default_context()
    raw_sock = socket.create_connection((host, 443), timeout=8.0)
    tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
    tls_sock.settimeout(5.0)

    samples = []
    t0 = time.perf_counter()
    last_t = t0
    last_bytes = 0
    total_bytes = 0

    if direction == "download":
        req = (
            "GET /__down?bytes=100000000 HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "User-Agent: wifi-research/1.0\r\n"
            "Connection: close\r\n\r\n"
        ).encode()
        tls_sock.sendall(req)
        # skip headers
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = tls_sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        hdr_end = buf.find(b"\r\n\r\n")
        if hdr_end != -1:
            total_bytes += len(buf) - (hdr_end + 4)
        while True:
            now = time.perf_counter()
            if now - t0 >= duration_s:
                break
            chunk = tls_sock.recv(65536)
            if not chunk:
                break
            total_bytes += len(chunk)
            now = time.perf_counter()
            if now - last_t >= 0.2:
                dt_s = now - last_t
                db = total_bytes - last_bytes
                ti = get_tcp_info(tls_sock)
                samples.append({
                    "t_s": round(now - t0, 3),
                    "interval_mbps": round(db * 8 / dt_s / 1e6, 3),
                    "cum_mbps": round(total_bytes * 8 / (now - t0) / 1e6, 3),
                    "bytes": total_bytes,
                    **ti,
                })
                last_t = now
                last_bytes = total_bytes
    else:
        payload_size = 50 * 1024 * 1024
        hdr = (
            "POST /__up HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Content-Length: {payload_size}\r\n"
            "Content-Type: application/octet-stream\r\n"
            "Connection: close\r\n\r\n"
        ).encode()
        tls_sock.sendall(hdr)
        block = os.urandom(65536)
        while total_bytes < payload_size:
            now = time.perf_counter()
            if now - t0 >= duration_s:
                break
            tls_sock.sendall(block)
            total_bytes += len(block)
            now = time.perf_counter()
            if now - last_t >= 0.2:
                dt_s = now - last_t
                db = total_bytes - last_bytes
                ti = get_tcp_info(tls_sock)
                samples.append({
                    "t_s": round(now - t0, 3),
                    "interval_mbps": round(db * 8 / dt_s / 1e6, 3),
                    "cum_mbps": round(total_bytes * 8 / (now - t0) / 1e6, 3),
                    "bytes": total_bytes,
                    **ti,
                })
                last_t = now
                last_bytes = total_bytes

    total_dt = time.perf_counter() - t0
    final_ti = get_tcp_info(tls_sock)
    tls_sock.close()
    return {
        "direction": direction,
        "duration_s": round(total_dt, 3),
        "total_bytes": total_bytes,
        "avg_mbps": round(total_bytes * 8 / max(total_dt, 0.001) / 1e6, 3),
        "first_sec_mbps": round(
            statistics.mean([s["interval_mbps"] for s in samples if s["t_s"] <= 1.0]), 3
        ) if any(s["t_s"] <= 1.0 for s in samples) else None,
        "steady_after_2s_mbps": round(
            statistics.mean([s["interval_mbps"] for s in samples if s["t_s"] > 2.0]), 3
        ) if any(s["t_s"] > 2.0 for s in samples) else None,
        "final_tcp_info": final_ti,
        "samples": samples,
    }


def protocol_comparison() -> list[dict[str, Any]]:
    tests = [
        ("http11_port80", ["curl", "-s", "--http1.1", "--max-time", "8", "-o", "/dev/null", "-w", "%{http_code} %{http_version} %{remote_ip} %{speed_download} %{time_starttransfer}", "http://speed.cloudflare.com/__down?bytes=50000000"]),
        ("https_http2_tcp443", ["curl", "-s", "--http2", "--max-time", "8", "-o", "/dev/null", "-w", "%{http_code} %{http_version} %{remote_ip} %{speed_download} %{time_starttransfer}", "https://speed.cloudflare.com/__down?bytes=50000000"]),
        ("https_http3_quic_udp443", ["curl", "-s", "--http3-only", "--max-time", "8", "-o", "/dev/null", "-w", "%{http_code} %{http_version} %{remote_ip} %{speed_download} %{time_starttransfer}", "https://speed.cloudflare.com/__down?bytes=50000000"]),
        ("https_http3_alt_quic", ["curl", "-s", "--http3", "--max-time", "8", "-o", "/dev/null", "-w", "%{http_code} %{http_version} %{remote_ip} %{speed_download} %{time_starttransfer}", "https://cloudflare-quic.com/"]),
    ]
    res = []
    for name, cmd in tests:
        rc, out, err = run_cmd(cmd, timeout=15)
        parts = out.strip().split()
        mbps = round(float(parts[3]) * 8 / 1e6, 3) if len(parts) >= 4 else 0.0
        res.append({
            "test": name,
            "rc": rc,
            "http_code": parts[0] if len(parts) > 0 else None,
            "http_version": parts[1] if len(parts) > 1 else None,
            "remote_ip": parts[2] if len(parts) > 2 else None,
            "mbps": mbps,
            "ttfb_s": float(parts[4]) if len(parts) > 4 else None,
            "stderr": err.strip()[:120],
        })
    return res


def probe_destination_diversity() -> list[dict[str, Any]]:
    urls = [
        ("cloudflare_cdn", "https://speed.cloudflare.com/__down?bytes=50000000"),
        ("arch_geo_mirror", "https://geo.mirror.pkgbuild.com/iso/latest/archlinux-x86_64.iso"),
        ("github_fastly_cdn", "https://github.com/torvalds/linux/archive/refs/tags/v6.12.tar.gz"),
        ("ovh_eu", "https://proof.ovh.net/files/100Mb.dat"),
        ("ubuntu_cdn", "https://releases.ubuntu.com/24.04.3/ubuntu-24.04.3-live-server-amd64.iso"),
        ("debian_fastly", "https://deb.debian.org/debian/ls-lR.gz"),
    ]
    res = []
    fmt = "%{http_code} %{http_version} %{remote_ip} %{size_download} %{speed_download} %{time_connect} %{time_appconnect} %{time_starttransfer}"
    for name, url in urls:
        rc, out, err = run_cmd(["curl", "-s", "-L", "--max-time", "8", "-o", "/dev/null", "-w", fmt, url], timeout=15)
        parts = out.strip().split()
        res.append({
            "name": name,
            "url": url,
            "rc": rc,
            "http_code": parts[0] if len(parts) > 0 else None,
            "remote_ip": parts[2] if len(parts) > 2 else None,
            "bytes": int(float(parts[3])) if len(parts) > 3 else 0,
            "mbps": round(float(parts[4]) * 8 / 1e6, 3) if len(parts) > 4 else 0.0,
            "tcp_s": float(parts[5]) if len(parts) > 5 else None,
            "tls_s": float(parts[6]) if len(parts) > 6 else None,
            "ttfb_s": float(parts[7]) if len(parts) > 7 else None,
        })
    return res


def concurrent_multi_destination_test() -> dict[str, Any]:
    """Compare single destination vs two simultaneous distinct destinations."""
    fmt = "%{size_download} %{speed_download} %{remote_ip}"
    url_a = "https://speed.cloudflare.com/__down?bytes=50000000"
    url_b = "https://geo.mirror.pkgbuild.com/iso/latest/archlinux-x86_64.iso"

    def run_one(u):
        rc, out, _ = run_cmd(["curl", "-s", "-L", "--max-time", "8", "-o", "/dev/null", "-w", fmt, u], timeout=15)
        p = out.strip().split()
        return {"bytes": int(float(p[0])), "mbps": round(float(p[1]) * 8 / 1e6, 3), "ip": p[2]} if len(p) >= 3 else {"raw": out}

    solo_a = run_one(url_a)
    solo_b = run_one(url_b)

    res_a, res_b = {}, {}
    t1 = threading.Thread(target=lambda: res_a.update(run_one(url_a)))
    t2 = threading.Thread(target=lambda: res_b.update(run_one(url_b)))
    t1.start(); t2.start()
    t1.join(); t2.join()
    return {
        "solo_cloudflare": solo_a,
        "solo_arch_mirror": solo_b,
        "concurrent_cloudflare": res_a,
        "concurrent_arch_mirror": res_b,
        "concurrent_sum_mbps": round(res_a.get("mbps", 0) + res_b.get("mbps", 0), 3),
    }


def run_iperf3_matrix() -> dict[str, Any]:
    candidates = [
        ("ping.online.net", range(5200, 5210)),
        ("lon.speedtest.clouvider.net", range(5200, 5210)),
        ("iperf3.moji.fr", range(5200, 5210)),
        ("iperf.astra.in.ua", [5201, 5202, 5204, 5205, 5206]),
        ("speedtest.uztelecom.uz", [5200, 5201]),
        ("iperf.he.net", [5201]),
    ]
    chosen = None
    attempts = []
    for host, ports in candidates:
        for port in ports:
            rc, out, err = run_cmd(["iperf3", "-c", host, "-p", str(port), "-t", "5", "-R", "-J"], timeout=15)
            try:
                j = json.loads(out)
            except Exception:
                attempts.append((host, port, err[:80]))
                continue
            if "error" not in j and "end" in j:
                chosen = (host, port)
                break
            attempts.append((host, port, j.get("error", "")))
        if chosen:
            break

    if not chosen:
        return {"chosen": None, "attempts": attempts}

    host, port = chosen
    results = []
    tests = [
        ("tcp_dl_1", ["-R", "-t", "8", "-P", "1"]),
        ("tcp_dl_4", ["-R", "-t", "8", "-P", "4"]),
        ("tcp_ul_1", ["-t", "8", "-P", "1"]),
        ("tcp_ul_4", ["-t", "8", "-P", "4"]),
        ("udp_dl_10m", ["-u", "-b", "10M", "-R", "-t", "5"]),
        ("udp_dl_20m", ["-u", "-b", "20M", "-R", "-t", "5"]),
        ("udp_dl_35m", ["-u", "-b", "35M", "-R", "-t", "5"]),
        ("udp_ul_10m", ["-u", "-b", "10M", "-t", "5"]),
        ("udp_ul_20m", ["-u", "-b", "20M", "-t", "5"]),
        ("udp_ul_35m", ["-u", "-b", "35M", "-t", "5"]),
    ]
    for label, flags in tests:
        rc, out, err = run_cmd(["iperf3", "-c", host, "-p", str(port), *flags, "-J"], timeout=20)
        try:
            j = json.loads(out)
        except Exception:
            results.append({"case": label, "error": err[:120]})
            continue
        if "error" in j:
            results.append({"case": label, "error": j["error"]})
            continue
        end = j.get("end", {})
        ivs = [round(iv.get("sum", {}).get("bits_per_second", 0) / 1e6, 3) for iv in j.get("intervals", [])]
        if "udp" in label:
            sk = end.get("sum_received") or end.get("sum") or {}
            sent_k = end.get("sum_sent") or {}
            results.append({
                "case": label,
                "sent_mbps": round(sent_k.get("bits_per_second", 0) / 1e6, 3),
                "recv_mbps": round(sk.get("bits_per_second", 0) / 1e6, 3),
                "jitter_ms": round(sk.get("jitter_ms", 0), 3),
                "lost_packets": sk.get("lost_packets"),
                "packets": sk.get("packets"),
                "lost_percent": round(sk.get("lost_percent", 0), 2),
                "intervals_mbps": ivs,
            })
        else:
            sent = end.get("sum_sent", {})
            recv = end.get("sum_received", {})
            results.append({
                "case": label,
                "sent_mbps": round(sent.get("bits_per_second", 0) / 1e6, 3),
                "recv_mbps": round(recv.get("bits_per_second", 0) / 1e6, 3),
                "retransmits": sent.get("retransmits"),
                "intervals_mbps": ivs,
            })
    return {"chosen": f"{host}:{port}", "results": results, "skipped_busy": len(attempts)}


def regional_speedtest_diverse() -> list[dict[str, Any]]:
    # Test top 3 distinct regional servers from --list
    rc, list_out, _ = run_cmd(["speedtest-cli", "--list"], timeout=20)
    server_ids = []
    for line in list_out.splitlines():
        m = re.match(r"^\s*(\d+)\)\s+(.+)$", line)
        if m and m.group(1) != "44714":
            server_ids.append((m.group(1), m.group(2)))
        if len(server_ids) >= 3:
            break
    out_list = []
    for sid, desc in server_ids:
        rc, out, err = run_cmd(["speedtest-cli", "--server", sid, "--json"], timeout=60)
        try:
            j = json.loads(out)
            out_list.append({
                "server_id": sid,
                "desc": desc,
                "ping_ms": j.get("ping"),
                "download_mbps": round(j.get("download", 0) / 1e6, 3),
                "upload_mbps": round(j.get("upload", 0) / 1e6, 3),
                "client_ip": j.get("client", {}).get("ip"),
                "client_isp": j.get("client", {}).get("isp"),
            })
        except Exception as e:
            out_list.append({"server_id": sid, "desc": desc, "error": str(e), "stderr": err[:120]})
    return out_list


def local_gateway_and_dns_probe() -> dict[str, Any]:
    _, rt, _ = run_cmd(["ip", "-4", "route", "show", "default", "dev", "wlo1"], timeout=5)
    m_gw = re.search(r"via\s+([\d.]+)", rt)
    gw_ip = m_gw.group(1) if m_gw else "127.0.0.1"
    _, ds, _ = run_cmd(["nmcli", "-t", "-f", "IP4.DNS", "dev", "show", "wlo1"], timeout=5)
    dns_ip = next((l.split(":", 1)[1].strip() for l in ds.splitlines() if l.startswith("IP4.DNS") and ":" in l), "1.1.1.1")

    _, ping_dns, _ = run_cmd(["ping", "-n", "-c", "15", "-i", "0.2", dns_ip], timeout=15)
    _, hdr_http, _ = run_cmd(["curl", "-sI", "--max-time", "3", f"http://{gw_ip}/"], timeout=6)
    _, hdr_https, _ = run_cmd(["curl", "-skI", "--max-time", "3", f"https://{gw_ip}/"], timeout=6)
    _, neigh, _ = run_cmd(["ip", "neigh", "show"], timeout=5)
    _, wifi_scan, _ = run_cmd(["nmcli", "-f", "IN-USE,SSID,BSSID,CHAN,FREQ,RATE,BANDWIDTH,SIGNAL,SECURITY", "dev", "wifi", "list", "--rescan", "yes"], timeout=20)
    return {
        "ping_local_dns": ping_dns,
        "gw_http_head": hdr_http[:500],
        "gw_https_head": hdr_https[:500],
        "ip_neigh": neigh,
        "wifi_scan": wifi_scan,
    }


def main() -> None:
    audit("=== START DEEP CAP INVESTIGATION ===")
    print("[1/7] Multi-WAN egress IP diversity...")
    egress = probe_multiwan_egress(12)

    print("[2/7] Sub-second burst & TCP_INFO profiler (DL + UL)...")
    prof_dl = profile_burst_and_tcp_info("download", 10.0)
    prof_ul = profile_burst_and_tcp_info("upload", 10.0)

    print("[3/7] Protocol comparison (HTTP/1.1 vs HTTP/2 vs HTTP/3 QUIC)...")
    protos = protocol_comparison()

    print("[4/7] Destination diversity...")
    dests = probe_destination_diversity()

    print("[5/7] Concurrent multi-destination aggregation...")
    concurrent = concurrent_multi_destination_test()

    print("[6/7] iperf3 TCP & stepped UDP cap sweep...")
    iperf = run_iperf3_matrix()

    print("[7/7] Regional speedtest & passive gateway/scan inspection...")
    st_diverse = regional_speedtest_diverse()
    gw_info = local_gateway_and_dns_probe()

    result = {
        "timestamp": dt.datetime.now().astimezone().isoformat(),
        "egress_diversity": egress,
        "burst_profile_dl": prof_dl,
        "burst_profile_ul": prof_ul,
        "protocol_comparison": protos,
        "destination_diversity": dests,
        "concurrent_multi_dest": concurrent,
        "iperf3_matrix": iperf,
        "regional_speedtest": st_diverse,
        "local_gateway_and_scan": gw_info,
    }
    out_path = DATA_DIR / "deep_cap_investigation.json"
    out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    audit(f"=== FINISHED DEEP CAP INVESTIGATION -> {out_path} ===")
    print(f"Saved {out_path}")


if __name__ == "__main__":
    main()

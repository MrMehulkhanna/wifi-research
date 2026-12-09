#!/usr/bin/env python3
"""Baseline Network Diagnostic Suite (read-only/no system modifications)."""

from __future__ import annotations

import csv
import datetime as dt
import json
import os
import random
import re
import statistics
import string
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import dns.resolver

ROOT = Path("/home/mk/wifi-research")
DATA_DIR = ROOT / "data"
AUDIT_LOG = ROOT / "audit.log"
DATA_DIR.mkdir(parents=True, exist_ok=True)


def audit(msg: str) -> None:
    ts = dt.datetime.now().astimezone().isoformat()
    with AUDIT_LOG.open("a", encoding="utf-8") as f:
        f.write(f"[{ts}] {msg}\n")


def run_cmd(cmd: list[str], timeout: int = 60) -> tuple[int, str, str]:
    audit(f"EXEC {' '.join(cmd)}")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def read_snmp_tcp() -> dict[str, int]:
    lines = Path("/proc/net/snmp").read_text().splitlines()
    for i in range(0, len(lines) - 1, 2):
        if lines[i].startswith("Tcp:") and lines[i + 1].startswith("Tcp:"):
            keys = lines[i].split()[1:]
            vals = [int(x) for x in lines[i + 1].split()[1:]]
            return dict(zip(keys, vals))
    return {}


def read_netstat_tcpext() -> dict[str, int]:
    lines = Path("/proc/net/netstat").read_text().splitlines()
    for i in range(0, len(lines) - 1, 2):
        if lines[i].startswith("TcpExt:") and lines[i + 1].startswith("TcpExt:"):
            keys = lines[i].split()[1:]
            vals = [int(x) for x in lines[i + 1].split()[1:]]
            return dict(zip(keys, vals))
    return {}


def sample_wifi_state(iface: str = "wlo1") -> dict[str, Any]:
    ts = dt.datetime.now().astimezone().isoformat()
    _, link_out, _ = run_cmd(["iw", "dev", iface, "link"], timeout=5)
    _, sta_out, _ = run_cmd(["iw", "dev", iface, "station", "dump"], timeout=5)
    _, ps_out, _ = run_cmd(["iw", "dev", iface, "get", "power_save"], timeout=5)

    def grab(pattern: str, text: str, cast=str, default=None):
        m = re.search(pattern, text, re.MULTILINE)
        if not m:
            return default
        try:
            return cast(m.group(1))
        except Exception:
            return default

    bssid = grab(r"Connected to ([0-9a-fA-F:]+)", link_out)
    bss_cu = None
    bss_sta = None
    if bssid:
        rc, bss_out, _ = run_cmd(["wpa_cli", "-i", iface, "bss", bssid], timeout=5)
        if rc == 0:
            m = re.search(r"^beacon_ie=([0-9a-fA-F]+)", bss_out, re.MULTILINE)
            if m:
                raw = bytes.fromhex(m.group(1))
                idx = 0
                while idx + 2 <= len(raw):
                    eid, elen = raw[idx], raw[idx + 1]
                    payload = raw[idx + 2 : idx + 2 + elen]
                    if eid == 11 and len(payload) >= 3:
                        bss_sta = int.from_bytes(payload[0:2], "little")
                        bss_cu = round(payload[2] / 255.0 * 100.0, 2)
                    idx += 2 + elen

    return {
        "timestamp": ts,
        "bssid": bssid,
        "ssid": grab(r"SSID:\s*(.+)", link_out),
        "freq_mhz": grab(r"freq:\s*([\d.]+)", link_out, float),
        "signal_dbm": grab(r"signal:\s*(-?\d+)\s*dBm", link_out, int),
        "signal_avg_dbm": grab(r"signal avg:\s*(-?\d+)\s*dBm", sta_out, int),
        "beacon_signal_avg_dbm": grab(r"beacon signal avg:\s*(-?\d+)\s*dBm", sta_out, int),
        "rx_bitrate_mbps": grab(r"rx bitrate:\s*([\d.]+)", link_out, float),
        "tx_bitrate_mbps": grab(r"tx bitrate:\s*([\d.]+)", link_out, float),
        "expected_throughput_mbps": grab(r"expected throughput:\s*([\d.]+)Mbps", sta_out, float),
        "rx_packets": grab(r"rx packets:\s*(\d+)", sta_out, int),
        "tx_packets": grab(r"tx packets:\s*(\d+)", sta_out, int),
        "tx_retries": grab(r"tx retries:\s*(\d+)", sta_out, int),
        "tx_failed": grab(r"tx failed:\s*(\d+)", sta_out, int),
        "beacon_loss": grab(r"beacon loss:\s*(\d+)", sta_out, int),
        "rx_drop_misc": grab(r"rx drop misc:\s*(\d+)", sta_out, int),
        "power_save": grab(r"Power save:\s*(\S+)", ps_out),
        "bss_stations": bss_sta,
        "bss_channel_util_pct": bss_cu,
    }


def parse_ping(host: str, count: int = 30, interval: float = 0.2) -> dict[str, Any]:
    rc, out, err = run_cmd(["ping", "-n", "-c", str(count), "-i", str(interval), host], timeout=count + 15)
    rtts = [float(x) for x in re.findall(r"time=([\d.]+)\s*ms", out)]
    loss_m = re.search(r"([\d.]+)%\s*packet loss", out)
    loss_pct = float(loss_m.group(1)) if loss_m else 100.0
    mdev_m = re.search(r"rtt min/avg/max/mdev = ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)", out)
    jitter = statistics.stdev(rtts) if len(rtts) >= 2 else 0.0
    diffs = [abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))]
    ipdv = statistics.mean(diffs) if diffs else 0.0
    return {
        "host": host,
        "count": count,
        "received": len(rtts),
        "loss_pct": loss_pct,
        "min_ms": float(mdev_m.group(1)) if mdev_m else (min(rtts) if rtts else None),
        "avg_ms": float(mdev_m.group(2)) if mdev_m else (statistics.mean(rtts) if rtts else None),
        "max_ms": float(mdev_m.group(3)) if mdev_m else (max(rtts) if rtts else None),
        "mdev_ms": float(mdev_m.group(4)) if mdev_m else jitter,
        "p95_ms": sorted(rtts)[int(0.95 * (len(rtts) - 1))] if rtts else None,
        "ipdv_jitter_ms": round(ipdv, 3),
        "rtts_ms": rtts,
        "rc": rc,
    }


def run_mtr_json(host: str, count: int = 20) -> dict[str, Any]:
    rc, out, err = run_cmd(["mtr", "-n", "-r", "-c", str(count), "-j", host], timeout=count + 30)
    try:
        return json.loads(out)
    except Exception:
        return {"rc": rc, "raw": out, "err": err}


def detect_gateway_and_dns(iface: str = "wlo1") -> tuple[str, str]:
    _, rt, _ = run_cmd(["ip", "-4", "route", "show", "default", "dev", iface], timeout=5)
    m = re.search(r"via\s+([\d.]+)", rt)
    gw = m.group(1) if m else "127.0.0.1"
    _, ds, _ = run_cmd(["nmcli", "-t", "-f", "IP4.DNS", "dev", "show", iface], timeout=5)
    dns_ip = next((l.split(":", 1)[1].strip() for l in ds.splitlines() if l.startswith("IP4.DNS") and ":" in l), "1.1.1.1")
    return gw, dns_ip


def benchmark_dns(dhcp_dns: str) -> list[dict[str, Any]]:
    servers = [
        ("systemd-resolved-stub", "127.0.0.53"),
        ("dhcp-primary", dhcp_dns),
        ("dhcp-secondary-google", "8.8.8.8"),
        ("cloudflare", "1.1.1.1"),
        ("quad9", "9.9.9.9"),
    ]
    domains = ["cloudflare.com", "google.com", "archlinux.org", "github.com", "wikipedia.org"]
    results = []
    for label, ip in servers:
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = [ip]
        res.lifetime = 3.0
        res.timeout = 2.0
        cached_ms = []
        uncached_ms = []
        failures = 0
        for d in domains:
            t0 = time.perf_counter()
            try:
                res.resolve(d, "A")
                cached_ms.append((time.perf_counter() - t0) * 1000.0)
            except Exception:
                failures += 1
            rand_lbl = "".join(random.choices(string.ascii_lowercase + string.digits, k=10))
            t1 = time.perf_counter()
            try:
                res.resolve(f"{rand_lbl}.{d}", "A")
                uncached_ms.append((time.perf_counter() - t1) * 1000.0)
            except dns.resolver.NXDOMAIN:
                uncached_ms.append((time.perf_counter() - t1) * 1000.0)
            except Exception:
                failures += 1
        all_ms = cached_ms + uncached_ms
        results.append({
            "label": label,
            "server": ip,
            "samples": len(all_ms),
            "failures": failures,
            "min_ms": round(min(all_ms), 2) if all_ms else None,
            "median_ms": round(statistics.median(all_ms), 2) if all_ms else None,
            "avg_ms": round(statistics.mean(all_ms), 2) if all_ms else None,
            "max_ms": round(max(all_ms), 2) if all_ms else None,
            "uncached_avg_ms": round(statistics.mean(uncached_ms), 2) if uncached_ms else None,
        })
    return results


def curl_transfer(url: str, max_time: int = 10, upload_bytes: int = 0) -> dict[str, Any]:
    fmt = json.dumps({
        "http_code": "%{http_code}",
        "http_version": "%{http_version}",
        "remote_ip": "%{remote_ip}",
        "remote_port": "%{remote_port}",
        "dns_s": "%{time_namelookup}",
        "tcp_s": "%{time_connect}",
        "tls_s": "%{time_appconnect}",
        "ttfb_s": "%{time_starttransfer}",
        "total_s": "%{time_total}",
        "size_download": "%{size_download}",
        "size_upload": "%{size_upload}",
        "speed_download_Bps": "%{speed_download}",
        "speed_upload_Bps": "%{speed_upload}",
    })
    cmd = ["curl", "-s", "-L", "--max-time", str(max_time), "-o", "/dev/null", "-w", fmt]
    tmp_file = None
    if upload_bytes > 0:
        tmp_file = Path("/tmp/wifi_research_upload.bin")
        if not tmp_file.exists() or tmp_file.stat().st_size != upload_bytes:
            tmp_file.write_bytes(os.urandom(upload_bytes))
        cmd.extend(["-X", "POST", "--data-binary", f"@{tmp_file}"])
    cmd.append(url)
    rc, out, err = run_cmd(cmd, timeout=max_time + 10)
    try:
        data = json.loads(out)
    except Exception:
        data = {"raw": out, "err": err}
    data["url"] = url
    data["rc"] = rc
    if "speed_download_Bps" in data:
        data["download_mbps"] = round(float(data["speed_download_Bps"]) * 8 / 1e6, 3)
        data["upload_mbps"] = round(float(data["speed_upload_Bps"]) * 8 / 1e6, 3)
    return data


def parallel_curl_download(url: str, streams: int, max_time: int = 10) -> dict[str, Any]:
    snmp_before = read_snmp_tcp()
    ext_before = read_netstat_tcpext()
    t0 = time.perf_counter()
    procs = []
    audit(f"EXEC parallel curl x{streams} {url}")
    fmt = "%{size_download} %{speed_download} %{time_total} %{remote_ip}"
    for _ in range(streams):
        procs.append(subprocess.Popen(
            ["curl", "-s", "-L", "--max-time", str(max_time), "-o", "/dev/null", "-w", fmt, url],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        ))
    # Capture ss -ti mid-transfer
    time.sleep(min(3.0, max_time / 2))
    _, ss_mid, _ = run_cmd(["ss", "-ti", "state", "established"], timeout=5)
    per_stream = []
    total_bytes = 0.0
    for p in procs:
        out, _ = p.communicate(timeout=max_time + 10)
        parts = out.strip().split()
        if len(parts) >= 3:
            b = float(parts[0])
            sp = float(parts[1]) * 8 / 1e6
            tt = float(parts[2])
            ip = parts[3] if len(parts) > 3 else ""
            total_bytes += b
            per_stream.append({"bytes": b, "mbps": round(sp, 3), "time_s": tt, "remote_ip": ip})
    elapsed = time.perf_counter() - t0
    snmp_after = read_snmp_tcp()
    ext_after = read_netstat_tcpext()
    out_segs = snmp_after.get("OutSegs", 0) - snmp_before.get("OutSegs", 0)
    retrans = snmp_after.get("RetransSegs", 0) - snmp_before.get("RetransSegs", 0)
    in_segs = snmp_after.get("InSegs", 0) - snmp_before.get("InSegs", 0)
    sack_rec = ext_after.get("TCPSackRecovery", 0) - ext_before.get("TCPSackRecovery", 0)
    return {
        "url": url,
        "streams": streams,
        "elapsed_s": round(elapsed, 3),
        "total_bytes": int(total_bytes),
        "aggregate_mbps": round(total_bytes * 8 / max(elapsed, 0.001) / 1e6, 3),
        "sum_stream_mbps": round(sum(s["mbps"] for s in per_stream), 3),
        "per_stream": per_stream,
        "tcp_delta": {
            "in_segs": in_segs,
            "out_segs": out_segs,
            "retrans_segs": retrans,
            "retrans_pct_of_out": round(retrans / max(out_segs, 1) * 100.0, 3),
            "sack_recovery_events": sack_rec,
        },
        "ss_sample_lines": [l.strip() for l in ss_mid.splitlines() if "delivery_rate" in l or "bytes_retrans" in l][:10],
    }


def loaded_latency_test(direction: str, gw_ip: str) -> dict[str, Any]:
    ping_gw_res: dict[str, Any] = {}
    ping_ext_res: dict[str, Any] = {}

    def p_gw():
        ping_gw_res.update(parse_ping(gw_ip, count=40, interval=0.2))

    def p_ext():
        ping_ext_res.update(parse_ping("1.1.1.1", count=40, interval=0.2))

    t1 = threading.Thread(target=p_gw)
    t2 = threading.Thread(target=p_ext)
    t1.start()
    t2.start()
    time.sleep(0.6)
    if direction == "download":
        xfer = parallel_curl_download("https://speed.cloudflare.com/__down?bytes=100000000", streams=4, max_time=8)
    else:
        xfer = curl_transfer("https://speed.cloudflare.com/__up", max_time=10, upload_bytes=20 * 1024 * 1024)
    t1.join()
    t2.join()
    return {"direction": direction, "transfer": xfer, "gateway_ping": ping_gw_res, "external_ping": ping_ext_res}


def run_iperf3_tests() -> list[dict[str, Any]]:
    servers = [
        ("lon.speedtest.clouvider.net", 5201),
        ("ping.online.net", 5201),
        ("iperf3.moji.fr", 5201),
        ("iperf.he.net", 5201),
        ("iperf.astra.in.ua", 5201),
        ("la.speedtest.clouvider.net", 5201),
    ]
    results = []
    # Find first server that isn't busy for full matrix, plus try 2 servers for destination comparison
    working_servers = []
    for host, port in servers:
        rc, out, err = run_cmd(["iperf3", "-c", host, "-p", str(port), "-t", "5", "-R", "-J"], timeout=20)
        try:
            j = json.loads(out)
        except Exception:
            j = {"error": err or out}
        if "error" not in j and "end" in j:
            working_servers.append((host, port, j))
            if len(working_servers) >= 2:
                break
        else:
            results.append({"host": host, "port": port, "probe_error": j.get("error", err)})

    for idx, (host, port, first_j) in enumerate(working_servers):
        cases = [
            ("tcp_dl_1stream", ["-R", "-t", "8", "-P", "1"]),
            ("tcp_dl_4stream", ["-R", "-t", "8", "-P", "4"]),
            ("tcp_ul_1stream", ["-t", "8", "-P", "1"]),
            ("tcp_ul_4stream", ["-t", "8", "-P", "4"]),
        ]
        if idx == 0:
            cases.extend([
                ("udp_dl_100m", ["-u", "-b", "100M", "-R", "-t", "6"]),
                ("udp_ul_100m", ["-u", "-b", "100M", "-t", "6"]),
            ])
        for label, flags in cases:
            if label == "tcp_dl_1stream" and idx == 0:
                pass
            rc, out, err = run_cmd(["iperf3", "-c", host, "-p", str(port), *flags, "-J"], timeout=25)
            try:
                j = json.loads(out)
            except Exception:
                results.append({"host": host, "case": label, "error": err or out[:200]})
                continue
            if "error" in j:
                results.append({"host": host, "case": label, "error": j["error"]})
                continue
            end = j.get("end", {})
            intervals = [
                round(iv.get("sum", {}).get("bits_per_second", 0) / 1e6, 3)
                for iv in j.get("intervals", [])
            ]
            if "udp" in label:
                sum_key = end.get("sum", {}) or end.get("sum_received", {})
                results.append({
                    "host": host,
                    "port": port,
                    "case": label,
                    "mbps": round(sum_key.get("bits_per_second", 0) / 1e6, 3),
                    "jitter_ms": round(sum_key.get("jitter_ms", 0), 3),
                    "lost_packets": sum_key.get("lost_packets"),
                    "packets": sum_key.get("packets"),
                    "lost_percent": round(sum_key.get("lost_percent", 0), 3),
                    "interval_mbps": intervals,
                })
            else:
                sent = end.get("sum_sent", {})
                recv = end.get("sum_received", {})
                results.append({
                    "host": host,
                    "port": port,
                    "case": label,
                    "sent_mbps": round(sent.get("bits_per_second", 0) / 1e6, 3),
                    "recv_mbps": round(recv.get("bits_per_second", 0) / 1e6, 3),
                    "retransmits": sent.get("retransmits"),
                    "mean_rtt_ms": round(
                        statistics.mean(
                            [s["sender"]["mean_rtt"] / 1000.0 for s in end.get("streams", []) if "sender" in s and "mean_rtt" in s["sender"]]
                        ), 2
                    ) if end.get("streams") else None,
                    "max_snd_cwnd": max(
                        [s["sender"].get("max_snd_cwnd", 0) for s in end.get("streams", []) if "sender" in s],
                        default=None,
                    ),
                    "interval_mbps": intervals,
                })
    return results


def run_speedtest_cli(runs: int = 3) -> list[dict[str, Any]]:
    out_list = []
    for i in range(runs):
        rc, out, err = run_cmd(["speedtest-cli", "--json"], timeout=90)
        try:
            j = json.loads(out)
            out_list.append({
                "run": i + 1,
                "timestamp": j.get("timestamp"),
                "server_id": j.get("server", {}).get("id"),
                "server_sponsor": j.get("server", {}).get("sponsor"),
                "server_name": j.get("server", {}).get("name"),
                "ping_ms": j.get("ping"),
                "download_mbps": round(j.get("download", 0) / 1e6, 3),
                "upload_mbps": round(j.get("upload", 0) / 1e6, 3),
                "client_ip": j.get("client", {}).get("ip"),
                "client_isp": j.get("client", {}).get("isp"),
            })
        except Exception as e:
            out_list.append({"run": i + 1, "rc": rc, "error": str(e), "stderr": err[:200]})
        time.sleep(1)
    return out_list


def main() -> None:
    started = dt.datetime.now().astimezone().isoformat()
    audit("=== START BASELINE SUITE ===")

    gw_ip, dhcp_dns = detect_gateway_and_dns()
    wifi_before = sample_wifi_state()
    snmp_start = read_snmp_tcp()

    print("[1/7] Idle ping & MTR...")
    idle_pings = {
        "gateway": parse_ping(gw_ip, 30, 0.2),
        "cloudflare": parse_ping("1.1.1.1", 30, 0.2),
        "google": parse_ping("8.8.8.8", 30, 0.2),
    }
    mtr_results = {
        "1.1.1.1": run_mtr_json("1.1.1.1", 20),
        "8.8.8.8": run_mtr_json("8.8.8.8", 20),
    }

    print("[2/7] DNS resolution timing...")
    dns_results = benchmark_dns(dhcp_dns)

    print("[3/7] HTTP vs HTTPS & destination comparison (single stream)...")
    http_vs_https = [
        curl_transfer("http://speed.cloudflare.com/__down?bytes=25000000", max_time=8),
        curl_transfer("https://speed.cloudflare.com/__down?bytes=25000000", max_time=8),
        curl_transfer("https://fsn1-speed.hetzner.com/100MB.bin", max_time=8),
        curl_transfer("https://sin-speed.hetzner.com/100MB.bin", max_time=8),
        curl_transfer("https://proof.ovh.net/files/100Mb.dat", max_time=8),
        curl_transfer("https://speed.cloudflare.com/__up", max_time=8, upload_bytes=10 * 1024 * 1024),
    ]

    print("[4/7] Single vs multi-stream throughput scaling...")
    stream_scaling = [
        parallel_curl_download("https://speed.cloudflare.com/__down?bytes=50000000", 1, 8),
        parallel_curl_download("https://speed.cloudflare.com/__down?bytes=50000000", 4, 8),
        parallel_curl_download("https://speed.cloudflare.com/__down?bytes=50000000", 8, 8),
    ]

    print("[5/7] Loaded latency (bufferbloat) tests...")
    loaded_dl = loaded_latency_test("download", gw_ip)
    loaded_ul = loaded_latency_test("upload", gw_ip)

    print("[6/7] speedtest-cli repeatable runs (x3)...")
    speedtest_runs = run_speedtest_cli(3)

    print("[7/7] iperf3 multi-protocol tests...")
    iperf_runs = run_iperf3_tests()

    wifi_after = sample_wifi_state()
    snmp_end = read_snmp_tcp()

    report = {
        "started_at": started,
        "finished_at": dt.datetime.now().astimezone().isoformat(),
        "wifi_before": wifi_before,
        "wifi_after": wifi_after,
        "snmp_tcp_delta": {k: snmp_end.get(k, 0) - snmp_start.get(k, 0) for k in snmp_end},
        "idle_pings": idle_pings,
        "mtr": mtr_results,
        "dns": dns_results,
        "http_vs_https_destinations": http_vs_https,
        "stream_scaling": stream_scaling,
        "loaded_latency": {"download": loaded_dl, "upload": loaded_ul},
        "speedtest_cli": speedtest_runs,
        "iperf3": iperf_runs,
    }

    json_path = DATA_DIR / "baseline_results.json"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Save flat summary CSV for reproducible comparison
    csv_path = DATA_DIR / "baseline_summary.csv"
    rows = []
    for k, p in idle_pings.items():
        rows.append(["idle_ping", k, p["avg_ms"], p["mdev_ms"], p["loss_pct"], f"min={p['min_ms']} max={p['max_ms']} ipdv={p['ipdv_jitter_ms']}"])
    for d in dns_results:
        rows.append(["dns", d["label"], d["median_ms"], d["avg_ms"], d["failures"], f"server={d['server']} uncached_avg={d['uncached_avg_ms']}"])
    for h in http_vs_https:
        rows.append(["curl_single", h["url"], h.get("download_mbps") or h.get("upload_mbps"), h.get("ttfb_s"), h.get("rc"), f"ip={h.get('remote_ip')} tls={h.get('tls_s')}"])
    for s in stream_scaling:
        rows.append(["curl_parallel", f"{s['streams']}streams", s["aggregate_mbps"], s["tcp_delta"]["retrans_pct_of_out"], 0, f"retrans={s['tcp_delta']['retrans_segs']}/{s['tcp_delta']['out_segs']}"])
    for dname, ld in [("dl_load", loaded_dl), ("ul_load", loaded_ul)]:
        rows.append(["loaded_latency", f"{dname}_gw", ld["gateway_ping"]["avg_ms"], ld["gateway_ping"]["mdev_ms"], ld["gateway_ping"]["loss_pct"], f"max={ld['gateway_ping']['max_ms']}"])
        rows.append(["loaded_latency", f"{dname}_ext", ld["external_ping"]["avg_ms"], ld["external_ping"]["mdev_ms"], ld["external_ping"]["loss_pct"], f"max={ld['external_ping']['max_ms']}"])
    for st in speedtest_runs:
        rows.append(["speedtest_cli", f"run{st.get('run')}_{st.get('server_sponsor')}", st.get("download_mbps"), st.get("upload_mbps"), st.get("ping_ms"), f"isp={st.get('client_isp')}"])
    for ipf in iperf_runs:
        rows.append(["iperf3", f"{ipf.get('host')}_{ipf.get('case')}", ipf.get("recv_mbps") or ipf.get("mbps"), ipf.get("sent_mbps"), ipf.get("retransmits") or ipf.get("lost_percent"), f"intervals={ipf.get('interval_mbps')}"])

    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["category", "test_name", "primary_value", "secondary_value", "loss_or_err", "details"])
        w.writerows(rows)

    audit(f"=== FINISHED BASELINE SUITE -> {json_path} & {csv_path} ===")
    print(f"Saved {json_path} and {csv_path}")


if __name__ == "__main__":
    main()

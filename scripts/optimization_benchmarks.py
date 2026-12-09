#!/usr/bin/env python3
"""Controlled Before-and-After Client Optimization Benchmarks."""

from __future__ import annotations

import csv
import datetime as dt
import glob
import json
import os
import random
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


def run_cmd(cmd: list[str], timeout: int = 45) -> tuple[int, str, str]:
    audit(f"EXEC {' '.join(cmd)}")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s"


def read_snmp_tcp() -> dict[str, int]:
    lines = Path("/proc/net/snmp").read_text().splitlines()
    for i in range(0, len(lines) - 1, 2):
        if lines[i].startswith("Tcp:") and lines[i + 1].startswith("Tcp:"):
            return dict(zip(lines[i].split()[1:], [int(x) for x in lines[i + 1].split()[1:]]))
    return {}


def check_idle_background_traffic(seconds: float = 3.0) -> dict[str, Any]:
    rx_p = Path("/sys/class/net/wlo1/statistics/rx_bytes")
    tx_p = Path("/sys/class/net/wlo1/statistics/tx_bytes")
    rx0, tx0 = int(rx_p.read_text()), int(tx_p.read_text())
    time.sleep(seconds)
    rx1, tx1 = int(rx_p.read_text()), int(tx_p.read_text())
    return {
        "window_s": seconds,
        "idle_rx_kbps": round((rx1 - rx0) * 8 / seconds / 1000.0, 2),
        "idle_tx_kbps": round((tx1 - tx0) * 8 / seconds / 1000.0, 2),
    }


def ping_stats(host: str, count: int = 30, interval: float = 0.2) -> dict[str, Any]:
    rc, out, _ = run_cmd(["ping", "-n", "-c", str(count), "-i", str(interval), host], timeout=count + 15)
    rtts = [float(x) for x in re.findall(r"time=([\d.]+)\s*ms", out)]
    loss_m = re.search(r"([\d.]+)%\s*packet loss", out)
    loss_pct = float(loss_m.group(1)) if loss_m else 100.0
    s_rtts = sorted(rtts)
    return {
        "host": host,
        "loss_pct": loss_pct,
        "min_ms": round(min(rtts), 3) if rtts else None,
        "avg_ms": round(statistics.mean(rtts), 3) if rtts else None,
        "p95_ms": round(s_rtts[int(0.95 * (len(s_rtts) - 1))], 3) if s_rtts else None,
        "max_ms": round(max(rtts), 3) if rtts else None,
        "mdev_ms": round(statistics.stdev(rtts), 3) if len(rtts) >= 2 else 0.0,
    }


def get_tcp_info(sock: socket.socket) -> dict[str, Any]:
    raw = sock.getsockopt(socket.IPPROTO_TCP, 11, 256)
    if len(raw) < 168:
        return {}
    u32a = struct.unpack_from("24I", raw, 8)
    pacing_rate, _, bytes_acked, _ = struct.unpack_from("4Q", raw, 104)
    _, _, _, min_rtt = struct.unpack_from("4I", raw, 136)
    _, _, delivery_rate = struct.unpack_from("2IQ", raw, 152)
    return {
        "rtt_ms": round(u32a[15] / 1000.0, 2),
        "snd_cwnd": u32a[18],
        "total_retrans": u32a[23],
        "delivery_rate_mbps": round(delivery_rate * 8 / 1e6, 2),
        "min_rtt_ms": round(min_rtt / 1000.0, 2),
        "bytes_acked": bytes_acked,
    }


def measure_cf_upload_with_loaded_ping(payload_mb: int = 12) -> dict[str, Any]:
    ping_res: dict[str, Any] = {}
    t_ping = threading.Thread(target=lambda: ping_res.update(ping_stats("1.1.1.1", 30, 0.2)))
    t_ping.start()
    time.sleep(0.3)

    host = "speed.cloudflare.com"
    ctx = ssl.create_default_context()
    sock = ctx.wrap_socket(socket.create_connection((host, 443), timeout=8), server_hostname=host)
    payload_size = payload_mb * 1024 * 1024
    hdr = (
        "POST /__up HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Content-Length: {payload_size}\r\n"
        "Content-Type: application/octet-stream\r\n"
        "Connection: close\r\n\r\n"
    ).encode()
    sock.sendall(hdr)
    block = os.urandom(65536)
    sent = 0
    t0 = time.perf_counter()
    while sent < payload_size and (time.perf_counter() - t0) < 9.0:
        sock.sendall(block)
        sent += len(block)
    dt_s = time.perf_counter() - t0
    ti = get_tcp_info(sock)
    sock.close()
    t_ping.join()
    return {
        "upload_mbps": round(sent * 8 / max(dt_s, 0.001) / 1e6, 3),
        "duration_s": round(dt_s, 3),
        "tcp_info": ti,
        "loaded_ping_1111": ping_res,
    }


def measure_curl_dl_runs(runs: int = 3) -> dict[str, Any]:
    snmp0 = read_snmp_tcp()
    speeds = []
    for _ in range(runs):
        rc, out, _ = run_cmd(
            ["curl", "-s", "--max-time", "8", "-o", "/dev/null", "-w", "%{speed_download}", "https://speed.cloudflare.com/__down?bytes=50000000"],
            timeout=14,
        )
        try:
            speeds.append(round(float(out.strip()) * 8 / 1e6, 3))
        except Exception:
            speeds.append(0.0)
    snmp1 = read_snmp_tcp()
    out_segs = max(snmp1.get("OutSegs", 0) - snmp0.get("OutSegs", 0), 1)
    retrans = snmp1.get("RetransSegs", 0) - snmp0.get("RetransSegs", 0)
    return {
        "runs_mbps": speeds,
        "avg_mbps": round(statistics.mean(speeds), 3),
        "max_mbps": round(max(speeds), 3),
        "stdev_mbps": round(statistics.stdev(speeds), 3) if len(speeds) >= 2 else 0.0,
        "tcp_retrans": retrans,
        "tcp_out_segs": out_segs,
    }


def run_iperf3_tcp_pair() -> dict[str, Any]:
    pool = []
    for h in ("lon.speedtest.clouvider.net", "ping.online.net", "iperf3.moji.fr"):
        for p in range(5200, 5210):
            pool.append((h, p))
    random.shuffle(pool)
    out: dict[str, Any] = {}
    for label, flags in [("tcp_dl_1", ["-R", "-t", "6", "-P", "1"]), ("tcp_ul_1", ["-t", "6", "-P", "1"])]:
        res = {"error": "busy"}
        for host, port in pool[:8]:
            rc, txt, _ = run_cmd(["iperf3", "-c", host, "-p", str(port), "--connect-timeout", "3000", *flags, "-J"], timeout=14)
            try:
                j = json.loads(txt)
            except Exception:
                continue
            if "error" not in j and "end" in j:
                sent = j["end"].get("sum_sent", {})
                recv = j["end"].get("sum_received", {})
                res = {
                    "host": f"{host}:{port}",
                    "sent_mbps": round(sent.get("bits_per_second", 0) / 1e6, 3),
                    "recv_mbps": round(recv.get("bits_per_second", 0) / 1e6, 3),
                    "retransmits": sent.get("retransmits"),
                }
                break
        out[label] = res
    return out


def wifi_state_snap() -> dict[str, Any]:
    _, link_out, _ = run_cmd(["iw", "dev", "wlo1", "link"], timeout=5)
    _, sta_out, _ = run_cmd(["iw", "dev", "wlo1", "station", "dump"], timeout=5)
    _, ps_out, _ = run_cmd(["iw", "dev", "wlo1", "get", "power_save"], timeout=5)
    _, qdisc, _ = run_cmd(["tc", "qdisc", "show", "dev", "wlo1"], timeout=5)
    _, cc, _ = run_cmd(["sysctl", "-n", "net.ipv4.tcp_congestion_control"], timeout=5)
    gov = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor").read_text().strip()
    m_sig = re.search(r"signal:\s*(-?\d+)", link_out)
    m_rx = re.search(r"rx bitrate:\s*([\d.]+)", link_out)
    m_tx = re.search(r"tx bitrate:\s*([\d.]+)", link_out)
    m_ret = re.search(r"tx retries:\s*(\d+)", sta_out)
    return {
        "power_save": ps_out.strip(),
        "tcp_cc": cc.strip(),
        "cpu_governor": gov,
        "qdisc": qdisc.strip(),
        "signal_dbm": int(m_sig.group(1)) if m_sig else None,
        "rx_mbps": float(m_rx.group(1)) if m_rx else None,
        "tx_mbps": float(m_tx.group(1)) if m_tx else None,
        "tx_retries_cum": int(m_ret.group(1)) if m_ret else None,
    }


def benchmark_state(name: str) -> dict[str, Any]:
    print(f"=== BENCHMARKING STATE: {name} ===")
    _, rt, _ = run_cmd(["ip", "-4", "route", "show", "default", "dev", "wlo1"], timeout=5)
    m_gw = re.search(r"via\s+([\d.]+)", rt)
    gw_ip = m_gw.group(1) if m_gw else "127.0.0.1"
    snap_before = wifi_state_snap()
    gw_ping = ping_stats(gw_ip, 30, 0.2)
    ext_ping = ping_stats("1.1.1.1", 30, 0.2)
    cf_dl = measure_curl_dl_runs(3)
    cf_ul = measure_cf_upload_with_loaded_ping(12)
    iperf_pair = run_iperf3_tcp_pair()
    snap_after = wifi_state_snap()
    retries_delta = None
    if snap_before["tx_retries_cum"] is not None and snap_after["tx_retries_cum"] is not None:
        retries_delta = snap_after["tx_retries_cum"] - snap_before["tx_retries_cum"]
    res = {
        "state": name,
        "config": snap_before,
        "tx_retries_delta": retries_delta,
        "gw_ping": gw_ping,
        "ext_ping": ext_ping,
        "cf_download": cf_dl,
        "cf_upload": cf_ul,
        "iperf3_tcp": iperf_pair,
    }
    print(f"  gw_avg={gw_ping['avg_ms']}ms p95={gw_ping['p95_ms']}ms mdev={gw_ping['mdev_ms']}ms | cf_dl={cf_dl['avg_mbps']}Mbps | cf_ul={cf_ul['upload_mbps']}Mbps (retrans={cf_ul['tcp_info'].get('total_retrans')}, ul_ping_loss={cf_ul['loaded_ping_1111']['loss_pct']}%) | iperf={iperf_pair}")
    return res


def set_cpu_governor(gov: str) -> None:
    audit(f"SET cpu_governor -> {gov}")
    for p in sorted(glob.glob("/sys/devices/system/cpu/cpu*/cpufreq/scaling_governor")):
        Path(p).write_text(gov)


def main() -> None:
    audit("=== START OPTIMIZATION BENCHMARKS ===")
    idle_bg = check_idle_background_traffic(3.0)
    print("Idle background traffic:", idle_bg)

    results = []
    # State 0: Unmodified baseline (power_save=on, bbr, cpu=powersave, noqueue)
    results.append(benchmark_state("S0_baseline_ps_on_bbr"))

    # State 1: Disable Wi-Fi Power Save
    audit("OPT1 iw dev wlo1 set power_save off (rollback: iw dev wlo1 set power_save on)")
    run_cmd(["iw", "dev", "wlo1", "set", "power_save", "off"], timeout=5)
    time.sleep(1)
    results.append(benchmark_state("S1_ps_off_bbr"))

    # State 2: Switch TCP CC from BBR to CUBIC (with power_save off)
    audit("OPT2 sysctl -w net.ipv4.tcp_congestion_control=cubic (rollback: sysctl -w net.ipv4.tcp_congestion_control=bbr)")
    run_cmd(["sysctl", "-w", "net.ipv4.tcp_congestion_control=cubic"], timeout=5)
    time.sleep(1)
    results.append(benchmark_state("S2_ps_off_cubic"))

    # State 3: CPU governor performance (with power_save off + cubic)
    set_cpu_governor("performance")
    time.sleep(0.5)
    results.append(benchmark_state("S3_ps_off_cubic_cpugov_perf"))

    # State 4: Attach fq_codel root qdisc (no rate cap!) on wlo1
    audit("OPT4 tc qdisc replace dev wlo1 root fq_codel (rollback: tc qdisc del dev wlo1 root)")
    run_cmd(["tc", "qdisc", "replace", "dev", "wlo1", "root", "fq_codel"], timeout=5)
    time.sleep(0.5)
    results.append(benchmark_state("S4_ps_off_cubic_perf_fqcodel"))

    # Rollback speculative/neutral changes or evaluate best state:
    # Roll back fq_codel qdisc and cpu governor to clean defaults unless clearly superior,
    # Wait: let's roll back fq_codel, cpu governor=powersave, and decide bbr vs cubic based on S1 vs S2!
    audit("ROLLBACK tc qdisc del dev wlo1 root")
    run_cmd(["tc", "qdisc", "del", "dev", "wlo1", "root"], timeout=5)
    set_cpu_governor("powersave")

    # Pick better CC between S1 (bbr) and S2 (cubic) by comparing UL retrans + DL/UL throughput
    s1, s2 = results[1], results[2]
    s1_score = s1["cf_download"]["avg_mbps"] + s1["cf_upload"]["upload_mbps"] - 0.002 * (s1["cf_upload"]["tcp_info"].get("total_retrans") or 0)
    s2_score = s2["cf_download"]["avg_mbps"] + s2["cf_upload"]["upload_mbps"] - 0.002 * (s2["cf_upload"]["tcp_info"].get("total_retrans") or 0)
    if s1_score > s2_score:
        audit(f"KEEP bbr (s1_score={s1_score:.2f} > s2_score={s2_score:.2f})")
        run_cmd(["sysctl", "-w", "net.ipv4.tcp_congestion_control=bbr"], timeout=5)
        kept_cc = "bbr"
    else:
        audit(f"KEEP cubic (s2_score={s2_score:.2f} >= s1_score={s1_score:.2f})")
        kept_cc = "cubic"

    # Record final active state without mutating unrelated connection profiles.
    final_snap = wifi_state_snap()

    summary_rows = []
    for r in results:
        summary_rows.append([
            r["state"],
            r["config"]["power_save"],
            r["config"]["tcp_cc"],
            r["config"]["cpu_governor"],
            r["gw_ping"]["avg_ms"],
            r["gw_ping"]["p95_ms"],
            r["gw_ping"]["mdev_ms"],
            r["ext_ping"]["avg_ms"],
            r["ext_ping"]["loss_pct"],
            r["cf_download"]["avg_mbps"],
            r["cf_download"]["max_mbps"],
            r["cf_upload"]["upload_mbps"],
            r["cf_upload"]["tcp_info"].get("total_retrans"),
            r["cf_upload"]["loaded_ping_1111"]["loss_pct"],
            r["cf_upload"]["loaded_ping_1111"]["avg_ms"],
            r["iperf3_tcp"]["tcp_dl_1"].get("recv_mbps"),
            r["iperf3_tcp"]["tcp_ul_1"].get("recv_mbps"),
            r["iperf3_tcp"]["tcp_ul_1"].get("retransmits"),
        ])

    csv_path = DATA_DIR / "optimization_comparison.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow([
            "state", "power_save", "tcp_cc", "cpu_gov",
            "gw_avg_ms", "gw_p95_ms", "gw_mdev_ms",
            "ext_avg_ms", "ext_loss_pct",
            "cf_dl_avg_mbps", "cf_dl_max_mbps",
            "cf_ul_mbps", "cf_ul_retrans", "ul_ping_loss_pct", "ul_ping_avg_ms",
            "iperf_tcp_dl_mbps", "iperf_tcp_ul_mbps", "iperf_ul_retrans",
        ])
        w.writerows(summary_rows)

    json_path = DATA_DIR / "optimization_benchmarks.json"
    json_path.write_text(json.dumps({
        "timestamp": dt.datetime.now().astimezone().isoformat(),
        "idle_background": idle_bg,
        "states": results,
        "kept_cc": kept_cc,
        "final_state": final_snap,
    }, indent=2), encoding="utf-8")
    audit(f"=== FINISHED OPTIMIZATION BENCHMARKS -> {json_path} & {csv_path} ===")
    print(f"Saved {json_path} and {csv_path}")


if __name__ == "__main__":
    main()

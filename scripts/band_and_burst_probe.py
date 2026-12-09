#!/usr/bin/env python3
"""200ms download burst profile (via curl stream + iperf3 -i 0.2) and 2.4 GHz vs 5 GHz BSSID comparison."""

from __future__ import annotations

import datetime as dt
import json
import random
import re
import statistics
import subprocess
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


def run_cmd(cmd: list[str], timeout: int = 30) -> tuple[int, str, str]:
    audit(f"EXEC {' '.join(cmd)}")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def curl_burst_profile(url: str = "https://speed.cloudflare.com/__down?bytes=50000000", max_time: int = 10) -> dict[str, Any]:
    audit(f"CURL_BURST {url}")
    proc = subprocess.Popen(
        ["curl", "-s", "-L", "--max-time", str(max_time), url],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    t0 = time.perf_counter()
    last_t = t0
    last_b = 0
    total_b = 0
    samples = []
    assert proc.stdout is not None
    while True:
        chunk = proc.stdout.read(32768)
        now = time.perf_counter()
        if not chunk:
            break
        total_b += len(chunk)
        if now - last_t >= 0.2:
            dt_s = now - last_t
            db = total_b - last_b
            samples.append({
                "t_s": round(now - t0, 3),
                "interval_mbps": round(db * 8 / dt_s / 1e6, 3),
                "cum_mbps": round(total_b * 8 / (now - t0) / 1e6, 3),
                "bytes": total_b,
            })
            last_t = now
            last_b = total_b
    proc.wait(timeout=15)
    total_dt = time.perf_counter() - t0
    return {
        "url": url,
        "duration_s": round(total_dt, 3),
        "total_bytes": total_b,
        "avg_mbps": round(total_b * 8 / max(total_dt, 0.001) / 1e6, 3),
        "first_1s_mbps": round(statistics.mean([s["interval_mbps"] for s in samples if s["t_s"] <= 1.0]), 3) if any(s["t_s"] <= 1.0 for s in samples) else None,
        "after_2s_mbps": round(statistics.mean([s["interval_mbps"] for s in samples if s["t_s"] > 2.0]), 3) if any(s["t_s"] > 2.0 for s in samples) else None,
        "peak_200ms_mbps": max((s["interval_mbps"] for s in samples), default=0.0),
        "samples": samples,
    }


def iperf3_subsecond_udp(direction: str = "dl", rate: str = "35M") -> dict[str, Any]:
    pool = []
    for h, ports in [
        ("lon.speedtest.clouvider.net", range(5200, 5210)),
        ("ping.online.net", range(5200, 5210)),
        ("iperf3.moji.fr", range(5200, 5210)),
        ("la.speedtest.clouvider.net", range(5200, 5210)),
    ]:
        for p in ports:
            pool.append((h, p))
    random.shuffle(pool)
    flags = ["-u", "-b", rate, "-i", "0.2", "-t", "4", "-J"]
    if direction == "dl":
        flags.append("-R")
    for host, port in pool[:15]:
        rc, out, err = run_cmd(["iperf3", "-c", host, "-p", str(port), *flags], timeout=18)
        try:
            j = json.loads(out)
        except Exception:
            continue
        if "error" not in j and "end" in j:
            ivs = [
                {
                    "t": round(iv["sum"]["end"], 2),
                    "mbps": round(iv["sum"]["bits_per_second"] / 1e6, 3),
                    "lost_pct": round(iv["sum"].get("lost_percent", 0), 2) if "lost_percent" in iv["sum"] else None,
                }
                for iv in j.get("intervals", [])
            ]
            sk = j["end"].get("sum_received") or j["end"].get("sum") or {}
            return {
                "host": f"{host}:{port}",
                "direction": direction,
                "recv_mbps": round(sk.get("bits_per_second", 0) / 1e6, 3),
                "lost_percent": round(sk.get("lost_percent", 0), 2),
                "jitter_ms": round(sk.get("jitter_ms", 0), 3),
                "intervals_200ms": ivs,
            }
    return {"error": "no_free_slot"}


def link_snapshot() -> dict[str, Any]:
    _, link_out, _ = run_cmd(["iw", "dev", "wlo1", "link"], timeout=5)
    _, sta_out, _ = run_cmd(["iw", "dev", "wlo1", "station", "dump"], timeout=5)
    def g(p, t):
        m = re.search(p, t)
        return m.group(1) if m else None
    return {
        "bssid": g(r"Connected to ([0-9a-fA-F:]+)", link_out),
        "freq": g(r"freq:\s*([\d.]+)", link_out),
        "signal_dbm": g(r"signal:\s*(-?\d+)", link_out),
        "rx_bitrate": g(r"rx bitrate:\s*(.+)", link_out),
        "tx_bitrate": g(r"tx bitrate:\s*(.+)", link_out),
        "expected_tp": g(r"expected throughput:\s*(.+)", sta_out),
        "tx_retries": g(r"tx retries:\s*(\d+)", sta_out),
    }


def detect_gw() -> str:
    _, rt, _ = run_cmd(["ip", "-4", "route", "show", "default", "dev", "wlo1"], timeout=5)
    m = re.search(r"via\s+([\d.]+)", rt)
    return m.group(1) if m else "127.0.0.1"


def measure_current_bssid(label: str) -> dict[str, Any]:
    snap = link_snapshot()
    gw_ip = detect_gw()
    _, ping_gw, _ = run_cmd(["ping", "-n", "-c", "15", "-i", "0.2", gw_ip], timeout=12)
    gw_m = re.search(r"rtt min/avg/max/mdev = ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)", ping_gw)
    _, dl_out, _ = run_cmd(["curl", "-s", "--max-time", "8", "-o", "/dev/null", "-w", "%{speed_download} %{size_download}", "https://speed.cloudflare.com/__down?bytes=50000000"], timeout=14)
    dl_parts = dl_out.strip().split()
    dl_mbps = round(float(dl_parts[0]) * 8 / 1e6, 3) if dl_parts else 0.0

    # Upload 10MB
    ul_file = Path("/tmp/wifi_research_upload_10m.bin")
    if not ul_file.exists():
        import os
        ul_file.write_bytes(os.urandom(10 * 1024 * 1024))
    _, ul_out, _ = run_cmd(["curl", "-s", "--max-time", "10", "-o", "/dev/null", "-w", "%{speed_upload} %{size_upload}", "-X", "POST", "--data-binary", f"@{ul_file}", "https://speed.cloudflare.com/__up"], timeout=16)
    ul_parts = ul_out.strip().split()
    ul_mbps = round(float(ul_parts[0]) * 8 / 1e6, 3) if ul_parts else 0.0
    return {
        "label": label,
        "link": snap,
        "gw_rtt_ms": {"min": gw_m.group(1), "avg": gw_m.group(2), "max": gw_m.group(3), "mdev": gw_m.group(4)} if gw_m else None,
        "cf_download_mbps": dl_mbps,
        "cf_upload_mbps": ul_mbps,
    }


def test_bssid_matrix() -> list[dict[str, Any]]:
    _, conn_out, _ = run_cmd(["nmcli", "-t", "-f", "GENERAL.CONNECTION", "dev", "show", "wlo1"], timeout=5)
    conn_name = conn_out.strip().split(":", 1)[1] if ":" in conn_out else "wifi"
    _, scan_out, _ = run_cmd(["nmcli", "-t", "-f", "SSID,BSSID,FREQ,SIGNAL", "dev", "wifi", "list", "--rescan", "no"], timeout=5)
    seen = []
    for line in scan_out.splitlines():
        parts = line.replace("\\:", "|").split(":")
        if len(parts) >= 4 and parts[0] == conn_name:
            seen.append((parts[1].replace("|", ":"), int(parts[2]), int(parts[3])))
    targets = []
    for label, cond in [
        ("5ghz_primary", lambda f: f >= 5000),
        ("24ghz_alt", lambda f: f < 3000),
        ("5ghz_secondary", lambda f: f >= 5000),
    ]:
        used = {b for _, b in targets}
        cand = sorted([s for s in seen if cond(s[1]) and s[0] not in used], key=lambda x: -x[2])
        if cand:
            targets.append((label, cand[0][0]))
    results = []
    try:
        for label, bssid in targets:
            audit(f"TEMP_PIN_BSSID {label} -> {bssid}")
            run_cmd(["nmcli", "connection", "modify", conn_name, "802-11-wireless.bssid", bssid], timeout=10)
            run_cmd(["nmcli", "connection", "down", conn_name], timeout=15)
            rc, _, err = run_cmd(["nmcli", "connection", "up", conn_name], timeout=25)
            if rc != 0:
                results.append({"label": label, "bssid": bssid, "error": err.strip()})
                continue
            time.sleep(3)
            results.append(measure_current_bssid(label))
    finally:
        # Always restore auto BSSID selection and reconnect cleanly
        audit(f"RESTORE_BSSID clear pin on {conn_name}")
        run_cmd(["nmcli", "connection", "modify", conn_name, "802-11-wireless.bssid", ""], timeout=10)
        run_cmd(["nmcli", "connection", "down", conn_name], timeout=15)
        run_cmd(["nmcli", "connection", "up", conn_name], timeout=25)
        time.sleep(2)
    return results


def main() -> None:
    audit("=== START BAND & BURST PROBE ===")
    print("[1/3] 200ms curl download burst waveform...")
    dl_burst = curl_burst_profile()
    print(f"  curl dl avg={dl_burst['avg_mbps']} first_1s={dl_burst['first_1s_mbps']} after_2s={dl_burst['after_2s_mbps']} peak={dl_burst['peak_200ms_mbps']}")

    print("[2/3] 200ms iperf3 UDP 35M burst probe (DL + UL)...")
    udp_dl_burst = iperf3_subsecond_udp("dl", "35M")
    udp_ul_burst = iperf3_subsecond_udp("ul", "35M")
    print("  udp_dl_burst:", udp_dl_burst)
    print("  udp_ul_burst:", udp_ul_burst)

    print("[3/3] 5 GHz Ch48 vs 2.4 GHz Ch4 vs 5 GHz Ch100 comparison...")
    bssid_res = test_bssid_matrix()
    for r in bssid_res:
        print(" ", r)

    out = {
        "timestamp": dt.datetime.now().astimezone().isoformat(),
        "curl_dl_burst": dl_burst,
        "iperf_udp_dl_burst": udp_dl_burst,
        "iperf_udp_ul_burst": udp_ul_burst,
        "bssid_band_comparison": bssid_res,
        "restored_link": link_snapshot(),
    }
    p = DATA_DIR / "band_and_burst.json"
    p.write_text(json.dumps(out, indent=2), encoding="utf-8")
    audit(f"=== FINISHED BAND & BURST PROBE -> {p} ===")


if __name__ == "__main__":
    main()

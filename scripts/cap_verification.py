#!/usr/bin/env python3
"""Verify download 200ms burst/TCP_INFO waveform and run non-busy iperf3 TCP + stepped UDP sweep."""

from __future__ import annotations

import datetime as dt
import http.client
import json
import random
import socket
import statistics
import struct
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


def get_tcp_info(sock: socket.socket) -> dict[str, Any]:
    raw = sock.getsockopt(socket.IPPROTO_TCP, 11, 256)
    if len(raw) < 168:
        return {}
    u8 = struct.unpack_from("8B", raw, 0)
    u32a = struct.unpack_from("24I", raw, 8)
    pacing_rate, max_pacing_rate, bytes_acked, bytes_received = struct.unpack_from("4Q", raw, 104)
    segs_out, segs_in, notsent_bytes, min_rtt = struct.unpack_from("4I", raw, 136)
    data_segs_in, data_segs_out, delivery_rate = struct.unpack_from("2IQ", raw, 152)
    return {
        "ca_state": u8[1],
        "rtt_ms": round(u32a[15] / 1000.0, 3),
        "rttvar_ms": round(u32a[16] / 1000.0, 3),
        "snd_cwnd": u32a[18],
        "total_retrans": u32a[23],
        "pacing_rate_mbps": round(pacing_rate * 8 / 1e6, 3),
        "delivery_rate_mbps": round(delivery_rate * 8 / 1e6, 3),
        "min_rtt_ms": round(min_rtt / 1000.0, 3),
        "bytes_received": bytes_received,
    }


def profile_download_http(duration_s: float = 10.0) -> dict[str, Any]:
    audit(f"PROFILE_DL http.client speed.cloudflare.com for {duration_s}s")
    conn = http.client.HTTPSConnection("speed.cloudflare.com", timeout=10)
    conn.request("GET", "/__down?bytes=100000000", headers={"User-Agent": "curl/8.23.0", "Accept": "*/*"})
    resp = conn.getresponse()
    sock = conn.sock
    samples = []
    t0 = time.perf_counter()
    last_t = t0
    last_b = 0
    total_b = 0
    while True:
        now = time.perf_counter()
        if now - t0 >= duration_s:
            break
        chunk = resp.read(32768)
        if not chunk:
            break
        total_b += len(chunk)
        now = time.perf_counter()
        if now - last_t >= 0.2:
            dt_s = now - last_t
            db = total_b - last_b
            ti = get_tcp_info(sock) if sock else {}
            samples.append({
                "t_s": round(now - t0, 3),
                "interval_mbps": round(db * 8 / dt_s / 1e6, 3),
                "cum_mbps": round(total_b * 8 / (now - t0) / 1e6, 3),
                "bytes": total_b,
                **ti,
            })
            last_t = now
            last_b = total_b
    total_dt = time.perf_counter() - t0
    final_ti = get_tcp_info(sock) if sock else {}
    conn.close()
    return {
        "status": resp.status,
        "duration_s": round(total_dt, 3),
        "total_bytes": total_b,
        "avg_mbps": round(total_b * 8 / max(total_dt, 0.001) / 1e6, 3),
        "first_1s_mbps": round(statistics.mean([s["interval_mbps"] for s in samples if s["t_s"] <= 1.0]), 3) if any(s["t_s"] <= 1.0 for s in samples) else None,
        "after_2s_mbps": round(statistics.mean([s["interval_mbps"] for s in samples if s["t_s"] > 2.0]), 3) if any(s["t_s"] > 2.0 for s in samples) else None,
        "final_tcp_info": final_ti,
        "samples": samples,
    }


def run_iperf3_free_slot(flags: list[str], timeout: int = 20) -> dict[str, Any]:
    pool = []
    for h, ports in [
        ("lon.speedtest.clouvider.net", range(5200, 5210)),
        ("ping.online.net", range(5200, 5210)),
        ("iperf3.moji.fr", range(5200, 5210)),
        ("iperf.astra.in.ua", [5201, 5202, 5204, 5205, 5206]),
        ("la.speedtest.clouvider.net", range(5200, 5210)),
    ]:
        for p in ports:
            pool.append((h, p))
    random.shuffle(pool)
    for host, port in pool[:18]:
        rc, out, err = run_cmd(["iperf3", "-c", host, "-p", str(port), *flags, "-J"], timeout=timeout)
        try:
            j = json.loads(out)
        except Exception:
            continue
        if "error" not in j and "end" in j:
            end = j["end"]
            ivs = [round(iv.get("sum", {}).get("bits_per_second", 0) / 1e6, 3) for iv in j.get("intervals", [])]
            if "-u" in flags:
                sk = end.get("sum_received") or end.get("sum") or {}
                sent_k = end.get("sum_sent") or {}
                return {
                    "host": f"{host}:{port}",
                    "sent_mbps": round(sent_k.get("bits_per_second", 0) / 1e6, 3),
                    "recv_mbps": round(sk.get("bits_per_second", 0) / 1e6, 3),
                    "jitter_ms": round(sk.get("jitter_ms", 0), 3),
                    "lost_packets": sk.get("lost_packets"),
                    "packets": sk.get("packets"),
                    "lost_percent": round(sk.get("lost_percent", 0), 2),
                    "intervals_mbps": ivs,
                }
            sent = end.get("sum_sent", {})
            recv = end.get("sum_received", {})
            return {
                "host": f"{host}:{port}",
                "sent_mbps": round(sent.get("bits_per_second", 0) / 1e6, 3),
                "recv_mbps": round(recv.get("bits_per_second", 0) / 1e6, 3),
                "retransmits": sent.get("retransmits"),
                "intervals_mbps": ivs,
            }
    return {"error": "all_tried_slots_busy_or_failed"}


def main() -> None:
    audit("=== START CAP VERIFICATION ===")
    print("[1/3] 200ms download burst & TCP_INFO profile...")
    dl_prof = profile_download_http(10.0)
    print(f"  DL avg={dl_prof['avg_mbps']} Mbps first_1s={dl_prof['first_1s_mbps']} after_2s={dl_prof['after_2s_mbps']}")

    print("[2/3] iperf3 TCP tests (DL 1/4 stream, UL 1/4 stream)...")
    iperf_res = {}
    for name, flags in [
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
    ]:
        r = run_iperf3_free_slot(flags, timeout=22)
        iperf_res[name] = r
        print(f"  {name}: {r}")

    print("[3/3] DNS detailed failure/timeout breakdown...")
    _, ds, _ = run_cmd(["nmcli", "-t", "-f", "IP4.DNS", "dev", "show", "wlo1"], timeout=5)
    dhcp_dns = next((l.split(":", 1)[1].strip() for l in ds.splitlines() if l.startswith("IP4.DNS") and ":" in l), "1.1.1.1")
    import dns.resolver
    dns_check = []
    for srv in [dhcp_dns, "8.8.8.8", "1.1.1.1"]:
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = [srv]
        res.lifetime = 4.0
        res.timeout = 2.0
        times, errs = [], []
        for dom in ["cloudflare.com", "google.com", "archlinux.org", "github.com", "example.com"]:
            t0 = time.perf_counter()
            try:
                res.resolve(dom, "A")
                times.append(round((time.perf_counter() - t0) * 1000, 2))
            except Exception as e:
                errs.append(f"{dom}:{type(e).__name__}")
        dns_check.append({"server": srv, "ok_ms": times, "errors": errs})

    out = {
        "timestamp": dt.datetime.now().astimezone().isoformat(),
        "dl_burst_profile": dl_prof,
        "iperf3": iperf_res,
        "dns_check": dns_check,
    }
    p = DATA_DIR / "cap_verification.json"
    p.write_text(json.dumps(out, indent=2), encoding="utf-8")
    audit(f"=== FINISHED CAP VERIFICATION -> {p} ===")
    print(f"Saved {p}")


if __name__ == "__main__":
    main()

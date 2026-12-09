"""Live telemetry and active diagnostic runners using iw, nmcli, ip, ss, curl, ping, iperf3."""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import os
import random
import re
import socket
import statistics
import subprocess
import time
from pathlib import Path
from typing import Any, Optional

from .models import (
    InterfaceInfo,
    NetworkMetrics,
    NetworkStatus,
    WifiStatus,
)

ROOT = Path("/home/mk/wifi-research")
AUDIT_LOG = ROOT / "audit.log"

PUBLIC_IPERF3_POOL: list[tuple[str, list[int]]] = [
    ("lon.speedtest.clouvider.net", list(range(5200, 5210))),
    ("ping.online.net", list(range(5200, 5210))),
    ("iperf3.moji.fr", list(range(5200, 5210))),
    ("la.speedtest.clouvider.net", list(range(5200, 5210))),
    ("iperf.astra.in.ua", [5201, 5202, 5204, 5205, 5206]),
]


def audit(msg: str) -> None:
    ts = dt.datetime.now().astimezone().isoformat()
    with AUDIT_LOG.open("a", encoding="utf-8") as f:
        f.write(f"[{ts}] APP {msg}\n")


def _run(cmd: list[str], timeout: int = 15) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s"


def freq_to_channel(freq_mhz: Optional[float]) -> Optional[int]:
    if not freq_mhz:
        return None
    f = int(round(freq_mhz))
    if 2412 <= f <= 2472:
        return (f - 2407) // 5
    if f == 2484:
        return 14
    if 5180 <= f <= 5885:
        return (f - 5000) // 5
    return None


def _is_locally_administered(mac: Optional[str]) -> bool:
    if not mac:
        return False
    try:
        first_octet = int(mac.split(":")[0], 16)
        return bool(first_octet & 0x02)
    except Exception:
        return False


def collect_interfaces() -> list[InterfaceInfo]:
    _, ip_json, _ = _run(["ip", "-j", "addr"], timeout=5)
    try:
        ifaces_raw = json.loads(ip_json)
    except Exception:
        ifaces_raw = []

    _, tc_out, _ = _run(["tc", "qdisc", "show"], timeout=5)
    qdiscs: dict[str, str] = {}
    for line in tc_out.splitlines():
        m = re.search(r"dev\s+(\S+)", line)
        if m:
            qdiscs[m.group(1)] = line.strip()

    out: list[InterfaceInfo] = []
    for item in ifaces_raw:
        name = item.get("ifname", "")
        if name == "lo":
            continue
        mac = item.get("address", "")
        permaddr = item.get("permaddr")
        ipv4 = []
        ipv6 = []
        for addr in item.get("addr_info", []):
            local = f"{addr.get('local')}/{addr.get('prefixlen')}"
            if addr.get("family") == "inet":
                ipv4.append(local)
            elif addr.get("family") == "inet6":
                ipv6.append(local)

        stats: dict[str, int] = {}
        stat_dir = Path(f"/sys/class/net/{name}/statistics")
        for key in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "tx_dropped"):
            p = stat_dir / key
            stats[key] = int(p.read_text().strip()) if p.exists() else 0

        out.append(
            InterfaceInfo(
                name=name,
                operstate=item.get("operstate", "UNKNOWN"),
                mac=mac,
                permaddr=permaddr,
                is_locally_administered=_is_locally_administered(mac),
                mtu=int(item.get("mtu", 1500)),
                ipv4=ipv4,
                ipv6=ipv6,
                qdisc=qdiscs.get(name),
                **stats,
            )
        )
    return out


def collect_wifi_status(iface: str = "wlo1") -> WifiStatus:
    rc_l, link_out, _ = _run(["iw", "dev", iface, "link"], timeout=5)
    _, dev_out, _ = _run(["iw", "dev", iface, "info"], timeout=5)
    _, sta_out, _ = _run(["iw", "dev", iface, "station", "dump"], timeout=5)
    _, ps_out, _ = _run(["iw", "dev", iface, "get", "power_save"], timeout=5)
    _, reg_out, _ = _run(["iw", "reg", "get"], timeout=5)

    if rc_l != 0 or "Not connected." in link_out:
        return WifiStatus(interface=iface, connected=False)

    def grab(pattern: str, text: str, cast=str, default=None):
        m = re.search(pattern, text, re.MULTILINE)
        if not m:
            return default
        try:
            return cast(m.group(1).strip())
        except Exception:
            return default

    bssid = grab(r"Connected to ([0-9a-fA-F:]+)", link_out)
    freq = grab(r"freq:\s*([\d.]+)", link_out, float)
    width = grab(r"width:\s*(\d+)\s*MHz", dev_out, int)
    rx_mbps = grab(r"rx bitrate:\s*([\d.]+)", link_out, float)
    tx_mbps = grab(r"tx bitrate:\s*([\d.]+)", link_out, float)
    mcs_info = grab(r"tx bitrate:\s*[\d.]+\s*MBit/s\s*(.+)", link_out)
    sig = grab(r"signal:\s*(-?\d+)\s*dBm", link_out, int)
    sig_avg = grab(r"signal avg:\s*(-?\d+)\s*dBm", sta_out, int)
    regdom = None
    phy_reg = re.search(r"phy#0.*?country (\S+):", reg_out, re.S)
    if phy_reg:
        regdom = phy_reg.group(1)

    noise_dbm = None
    snr_db = None
    bss_stations = None
    bss_cu = None
    if bssid:
        rc_b, bss_out, _ = _run(["wpa_cli", "-i", iface, "bss", bssid], timeout=4)
        if rc_b == 0:
            noise_dbm = grab(r"^noise=(-?\d+)", bss_out, int)
            snr_db = grab(r"^snr=(\d+)", bss_out, int)
            m_ie = re.search(r"^beacon_ie=([0-9a-fA-F]+)", bss_out, re.MULTILINE)
            if m_ie:
                raw = bytes.fromhex(m_ie.group(1))
                idx = 0
                while idx + 2 <= len(raw):
                    eid, elen = raw[idx], raw[idx + 1]
                    pay = raw[idx + 2 : idx + 2 + elen]
                    if eid == 11 and len(pay) >= 3:
                        bss_stations = int.from_bytes(pay[0:2], "little")
                        bss_cu = round(pay[2] / 255.0 * 100.0, 2)
                    idx += 2 + elen

    return WifiStatus(
        interface=iface,
        connected=True,
        ssid=grab(r"SSID:\s*(.+)", link_out),
        bssid=bssid,
        freq_mhz=freq,
        channel=freq_to_channel(freq),
        channel_width_mhz=width,
        signal_dbm=sig,
        signal_avg_dbm=sig_avg,
        noise_dbm=noise_dbm,
        snr_db=snr_db,
        rx_bitrate_mbps=rx_mbps,
        tx_bitrate_mbps=tx_mbps,
        expected_throughput_mbps=grab(r"expected throughput:\s*([\d.]+)Mbps", sta_out, float),
        mcs_info=mcs_info,
        power_save=grab(r"Power save:\s*(\S+)", ps_out),
        tx_retries=grab(r"tx retries:\s*(\d+)", sta_out, int),
        tx_failed=grab(r"tx failed:\s*(\d+)", sta_out, int),
        beacon_loss=grab(r"beacon loss:\s*(\d+)", sta_out, int),
        bss_stations=bss_stations,
        bss_channel_util_pct=bss_cu,
        regdom=regdom,
    )


def collect_network_status(iface: str = "wlo1") -> NetworkStatus:
    _, nm_gen, _ = _run(["nmcli", "-t", "-f", "STATE,CONNECTIVITY", "general"], timeout=5)
    parts = nm_gen.strip().split(":")
    nm_state = parts[0] if len(parts) > 0 and parts[0] else "unknown"
    conn_state = parts[1] if len(parts) > 1 and parts[1] else "unknown"

    _, dev_show, _ = _run(["nmcli", "-t", "-f", "GENERAL.CONNECTION,IP4.GATEWAY,IP4.DNS", "dev", "show", iface], timeout=5)
    active_conn = None
    gw = None
    dns_list: list[str] = []
    for line in dev_show.splitlines():
        if line.startswith("GENERAL.CONNECTION:"):
            active_conn = line.split(":", 1)[1].strip()
        elif line.startswith("IP4.GATEWAY:"):
            gw = line.split(":", 1)[1].strip()
        elif line.startswith("IP4.DNS"):
            val = line.split(":", 1)[1].strip()
            if val:
                dns_list.append(val)

    gw_mac = None
    if gw:
        _, neigh_out, _ = _run(["ip", "neigh", "show", gw], timeout=4)
        m = re.search(r"lladdr\s+([0-9a-fA-F:]+)", neigh_out)
        if m:
            gw_mac = m.group(1)

    _, cc_out, _ = _run(["sysctl", "-n", "net.ipv4.tcp_congestion_control"], timeout=4)
    _, tc_out, _ = _run(["tc", "qdisc", "show", "dev", iface], timeout=4)
    has_local_cap = any(tok in tc_out for tok in ("tbf", "htb", "cake", "police"))

    return NetworkStatus(
        timestamp=dt.datetime.now().astimezone().isoformat(),
        nm_state=nm_state,
        connectivity=conn_state,
        active_connection=active_conn,
        default_gateway=gw,
        gateway_mac=gw_mac,
        dns_servers=dns_list,
        tcp_congestion_control=cc_out.strip() or None,
        local_tc_cap_detected=has_local_cap,
        wifi=collect_wifi_status(iface),
    )


def quick_ping(host: str, count: int = 5, interval: float = 0.2) -> tuple[Optional[float], Optional[float], Optional[float]]:
    _, out, _ = _run(["ping", "-n", "-c", str(count), "-i", str(interval), "-W", "1", host], timeout=count + 4)
    rtts = [float(x) for x in re.findall(r"time=([\d.]+)\s*ms", out)]
    loss_m = re.search(r"([\d.]+)%\s*packet loss", out)
    loss = float(loss_m.group(1)) if loss_m else 100.0
    if not rtts:
        return None, None, loss
    avg = round(statistics.mean(rtts), 3)
    jit = round(statistics.stdev(rtts), 3) if len(rtts) >= 2 else 0.0
    return avg, jit, loss


def read_snmp_tcp_counters() -> tuple[int, int]:
    lines = Path("/proc/net/snmp").read_text().splitlines()
    for i in range(0, len(lines) - 1, 2):
        if lines[i].startswith("Tcp:") and lines[i + 1].startswith("Tcp:"):
            d = dict(zip(lines[i].split()[1:], [int(x) for x in lines[i + 1].split()[1:]]))
            return d.get("RetransSegs", 0), d.get("OutSegs", 0)
    return 0, 0


def collect_metrics(iface: str = "wlo1", with_ping: bool = True) -> NetworkMetrics:
    rx_p = Path(f"/sys/class/net/{iface}/statistics/rx_bytes")
    tx_p = Path(f"/sys/class/net/{iface}/statistics/tx_bytes")
    rx0 = int(rx_p.read_text()) if rx_p.exists() else 0
    tx0 = int(tx_p.read_text()) if tx_p.exists() else 0
    time.sleep(0.5)
    rx1 = int(rx_p.read_text()) if rx_p.exists() else 0
    tx1 = int(tx_p.read_text()) if tx_p.exists() else 0

    wifi = collect_wifi_status(iface)
    retrans, out_segs = read_snmp_tcp_counters()
    gw_rtt = gw_jit = gw_loss = ext_rtt = ext_jit = ext_loss = None
    if with_ping:
        status = collect_network_status(iface)
        if status.default_gateway:
            gw_rtt, gw_jit, gw_loss = quick_ping(status.default_gateway, 4, 0.15)
        ext_rtt, ext_jit, ext_loss = quick_ping("1.1.1.1", 4, 0.15)

    return NetworkMetrics(
        timestamp=dt.datetime.now().astimezone().isoformat(),
        gateway_rtt_ms=gw_rtt,
        gateway_jitter_ms=gw_jit,
        gateway_loss_pct=gw_loss,
        external_rtt_ms=ext_rtt,
        external_jitter_ms=ext_jit,
        external_loss_pct=ext_loss,
        live_rx_mbps=round((rx1 - rx0) * 8 / 0.5 / 1e6, 3),
        live_tx_mbps=round((tx1 - tx0) * 8 / 0.5 / 1e6, 3),
        tcp_retrans_segs=retrans,
        tcp_out_segs=out_segs,
        signal_dbm=wifi.signal_dbm,
        tx_bitrate_mbps=wifi.tx_bitrate_mbps,
        rx_bitrate_mbps=wifi.rx_bitrate_mbps,
    )


def execute_speed_test(
    endpoint_url: str,
    upload_url: str,
    duration_s: int,
    parallel_streams: int,
    measure_upload: bool,
) -> dict[str, Any]:
    """Run an uncapped curl speed test (no client rate cap applied)."""
    audit(f"SPEED_TEST dl={endpoint_url} streams={parallel_streams} dur={duration_s}s")
    retrans0, out0 = read_snmp_tcp_counters()
    procs = []
    t0 = time.perf_counter()
    for _ in range(parallel_streams):
        procs.append(
            subprocess.Popen(
                [
                    "curl",
                    "-s",
                    "-L",
                    "--max-time",
                    str(duration_s),
                    "-o",
                    "/dev/null",
                    "-w",
                    "%{size_download} %{speed_download} %{remote_ip} %{http_code}",
                    endpoint_url,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
        )
    total_bytes = 0.0
    ips: set[str] = set()
    http_codes: list[str] = []
    for p in procs:
        out, _ = p.communicate(timeout=duration_s + 10)
        parts = out.strip().split()
        if len(parts) >= 2:
            total_bytes += float(parts[0])
        if len(parts) >= 3 and parts[2] != "0":
            ips.add(parts[2])
        if len(parts) >= 4:
            http_codes.append(parts[3])
    dl_dt = max(time.perf_counter() - t0, 0.001)
    dl_mbps = round(total_bytes * 8 / dl_dt / 1e6, 3)

    ul_mbps = None
    if measure_upload:
        tmp = Path("/tmp/wifi_research_app_ul.bin")
        if not tmp.exists():
            tmp.write_bytes(os.urandom(15 * 1024 * 1024))
        rc_u, u_out, _ = _run(
            [
                "curl",
                "-s",
                "--max-time",
                str(duration_s),
                "-o",
                "/dev/null",
                "-w",
                "%{speed_upload}",
                "-X",
                "POST",
                "--data-binary",
                f"@{tmp}",
                upload_url,
            ],
            timeout=duration_s + 10,
        )
        try:
            ul_mbps = round(float(u_out.strip()) * 8 / 1e6, 3)
        except Exception:
            ul_mbps = None

    retrans1, out1 = read_snmp_tcp_counters()
    gw_rtt, gw_jit, gw_loss = quick_ping("1.1.1.1", 5, 0.2)
    wifi = collect_wifi_status()
    return {
        "timestamp": dt.datetime.now().astimezone().isoformat(),
        "test_type": "curl_speed",
        "target": endpoint_url,
        "download_mbps": dl_mbps,
        "upload_mbps": ul_mbps,
        "rtt_ms": gw_rtt,
        "jitter_ms": gw_jit,
        "loss_pct": gw_loss,
        "tcp_retrans": max(retrans1 - retrans0, 0),
        "wifi_signal_dbm": wifi.signal_dbm,
        "phy_rate_mbps": wifi.tx_bitrate_mbps,
        "details": {
            "streams": parallel_streams,
            "duration_s": round(dl_dt, 2),
            "bytes_downloaded": int(total_bytes),
            "remote_ips": sorted(ips),
            "http_codes": http_codes,
            "tcp_out_segs": max(out1 - out0, 0),
        },
    }


def execute_iperf_test(
    host: Optional[str],
    port: int,
    duration_s: int,
    parallel: int,
    reverse: bool,
    udp: bool,
    udp_bitrate: Optional[str],
) -> dict[str, Any]:
    """Run an uncapped iperf3 TCP (or specified-rate UDP) benchmark."""
    targets: list[tuple[str, int]]
    if host:
        targets = [(host, port)]
    else:
        targets = [(h, p) for h, ports in PUBLIC_IPERF3_POOL for p in ports]
        random.shuffle(targets)
        targets = targets[:12]

    flags = ["-t", str(duration_s), "-P", str(parallel), "--connect-timeout", "3000", "-J"]
    if reverse:
        flags.append("-R")
    if udp:
        flags.extend(["-u", "-b", udp_bitrate or "35M"])

    last_err = "no_server_available"
    for h, p in targets:
        audit(f"IPERF3 {h}:{p} {' '.join(flags)}")
        rc, out, err = _run(["iperf3", "-c", h, "-p", str(p), *flags], timeout=duration_s + 12)
        try:
            j = json.loads(out)
        except Exception:
            last_err = err.strip() or f"rc={rc}"
            continue
        if "error" in j:
            last_err = j["error"]
            continue
        end = j.get("end", {})
        ivs = [round(iv.get("sum", {}).get("bits_per_second", 0) / 1e6, 3) for iv in j.get("intervals", [])]
        wifi = collect_wifi_status()
        if udp:
            sk = end.get("sum_received") or end.get("sum") or {}
            mbps = round(sk.get("bits_per_second", 0) / 1e6, 3)
            return {
                "timestamp": dt.datetime.now().astimezone().isoformat(),
                "test_type": "iperf3_udp",
                "target": f"{h}:{p}",
                "download_mbps": mbps if reverse else None,
                "upload_mbps": mbps if not reverse else None,
                "jitter_ms": round(sk.get("jitter_ms", 0), 3),
                "loss_pct": round(sk.get("lost_percent", 0), 2),
                "wifi_signal_dbm": wifi.signal_dbm,
                "phy_rate_mbps": wifi.tx_bitrate_mbps,
                "details": {"intervals_mbps": ivs, "packets": sk.get("packets"), "lost_packets": sk.get("lost_packets")},
            }
        sent = end.get("sum_sent", {})
        recv = end.get("sum_received", {})
        dl = round(recv.get("bits_per_second", 0) / 1e6, 3) if reverse else None
        ul = round(recv.get("bits_per_second", 0) / 1e6, 3) if not reverse else None
        return {
            "timestamp": dt.datetime.now().astimezone().isoformat(),
            "test_type": "iperf3_tcp",
            "target": f"{h}:{p}",
            "download_mbps": dl,
            "upload_mbps": ul,
            "tcp_retrans": sent.get("retransmits"),
            "wifi_signal_dbm": wifi.signal_dbm,
            "phy_rate_mbps": wifi.tx_bitrate_mbps,
            "details": {"intervals_mbps": ivs, "sent_mbps": round(sent.get("bits_per_second", 0) / 1e6, 3), "parallel": parallel},
        }
    return {
        "timestamp": dt.datetime.now().astimezone().isoformat(),
        "test_type": "iperf3_error",
        "target": host or "public_pool",
        "details": {"error": last_err},
    }

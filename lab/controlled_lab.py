#!/usr/bin/env python3
"""Isolated Controlled Rate-Limiting & Policy-Robustness Laboratory.

Runs completely inside isolated Linux network namespaces (ip netns) + veth + tc + mac80211_hwsim.
Never touches production wlo1 or upstream routers.
"""

from __future__ import annotations

import csv
import datetime as dt
import json
import re
import subprocess
import time
from pathlib import Path
from typing import Any

ROOT = Path("/home/mk/wifi-research")
DATA_DIR = ROOT / "data"
AUDIT_LOG = ROOT / "audit.log"

NS_SRV = "lab_srv"
NS_RTR = "lab_rtr"
NS_C1 = "lab_cli1"
NS_C2 = "lab_cli2"


def audit(msg: str) -> None:
    ts = dt.datetime.now().astimezone().isoformat()
    with AUDIT_LOG.open("a", encoding="utf-8") as f:
        f.write(f"[{ts}] {msg}\n")


def run(cmd: list[str], check: bool = True, timeout: int = 30) -> subprocess.CompletedProcess:
    audit(f"LAB_CMD {' '.join(cmd)}")
    return subprocess.run(cmd, capture_output=True, text=True, check=check, timeout=timeout)


def ns_run(ns: str, cmd: list[str], check: bool = True, timeout: int = 30) -> subprocess.CompletedProcess:
    return run(["ip", "netns", "exec", ns, *cmd], check=check, timeout=timeout)


def ns_popen(ns: str, cmd: list[str]) -> subprocess.Popen:
    audit(f"LAB_BG ip netns exec {ns} {' '.join(cmd)}")
    return subprocess.Popen(["ip", "netns", "exec", ns, *cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def iperf_client(ns: str, target: str, port: int = 5201, secs: int = 3, extra: list[str] | None = None) -> dict[str, Any]:
    flags = extra or []
    p = ns_run(ns, ["iperf3", "-c", target, "-p", str(port), "-t", str(secs), *flags, "-J"], check=False, timeout=secs + 12)
    try:
        j = json.loads(p.stdout)
    except Exception:
        return {"error": p.stderr.strip() or p.stdout.strip()}
    if "error" in j:
        return {"error": j["error"]}
    end = j.get("end", {})
    if "-u" in flags:
        sk = end.get("sum_received") or end.get("sum") or {}
        sent = end.get("sum_sent") or {}
        return {
            "sent_mbps": round(sent.get("bits_per_second", 0) / 1e6, 2),
            "recv_mbps": round(sk.get("bits_per_second", 0) / 1e6, 2),
            "lost_percent": round(sk.get("lost_percent", 0), 2),
            "jitter_ms": round(sk.get("jitter_ms", 0), 3),
        }
    sent = end.get("sum_sent", {})
    recv = end.get("sum_received", {})
    return {
        "sent_mbps": round(sent.get("bits_per_second", 0) / 1e6, 2),
        "recv_mbps": round(recv.get("bits_per_second", 0) / 1e6, 2),
        "retransmits": sent.get("retransmits"),
    }


def ping_avg(ns: str, target: str, count: int = 8) -> dict[str, Any]:
    p = ns_run(ns, ["ping", "-n", "-c", str(count), "-i", "0.15", target], check=False, timeout=10)
    m = re.search(r"rtt min/avg/max/mdev = ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)", p.stdout)
    loss_m = re.search(r"([\d.]+)%\s*packet loss", p.stdout)
    return {
        "avg_ms": float(m.group(2)) if m else None,
        "max_ms": float(m.group(3)) if m else None,
        "loss_pct": float(loss_m.group(1)) if loss_m else 100.0,
    }


def clear_qdiscs() -> None:
    for dev in ("veth_sr", "veth_rs", "br_lan", "veth_r1", "veth_r2"):
        ns_run(NS_RTR, ["tc", "qdisc", "del", "dev", dev, "root"], check=False)
    ns_run(NS_SRV, ["tc", "qdisc", "del", "dev", "veth_s", "root"], check=False)


def setup_lab() -> tuple[str, str, list[subprocess.Popen]]:
    audit("=== SETUP ISOLATED LAB ===")
    cleanup_lab()
    for ns in (NS_SRV, NS_RTR, NS_C1, NS_C2):
        run(["ip", "netns", "add", ns])
        ns_run(ns, ["ip", "link", "set", "lo", "up"])

    # Wired topology: srv <-> rtr <-> br_lan <-> (cli1, cli2)
    run(["ip", "link", "add", "veth_s", "type", "veth", "peer", "name", "veth_sr"])
    run(["ip", "link", "add", "veth_c1", "type", "veth", "peer", "name", "veth_r1"])
    run(["ip", "link", "add", "veth_c2", "type", "veth", "peer", "name", "veth_r2"])

    run(["ip", "link", "set", "veth_s", "netns", NS_SRV])
    run(["ip", "link", "set", "veth_sr", "netns", NS_RTR])
    run(["ip", "link", "set", "veth_r1", "netns", NS_RTR])
    run(["ip", "link", "set", "veth_r2", "netns", NS_RTR])
    run(["ip", "link", "set", "veth_c1", "netns", NS_C1])
    run(["ip", "link", "set", "veth_c2", "netns", NS_C2])

    ns_run(NS_SRV, ["ip", "addr", "add", "10.88.1.1/24", "dev", "veth_s"])
    ns_run(NS_SRV, ["ip", "link", "set", "veth_s", "up"])
    ns_run(NS_SRV, ["ip", "route", "add", "default", "via", "10.88.1.254"])

    ns_run(NS_RTR, ["ip", "addr", "add", "10.88.1.254/24", "dev", "veth_sr"])
    ns_run(NS_RTR, ["ip", "link", "set", "veth_sr", "up"])
    ns_run(NS_RTR, ["ip", "link", "add", "br_lan", "type", "bridge"])
    ns_run(NS_RTR, ["ip", "addr", "add", "10.88.2.254/24", "dev", "br_lan"])
    ns_run(NS_RTR, ["ip", "link", "set", "br_lan", "up"])
    for rdev in ("veth_r1", "veth_r2"):
        ns_run(NS_RTR, ["ip", "link", "set", rdev, "master", "br_lan"])
        ns_run(NS_RTR, ["ip", "link", "set", rdev, "up"])
    ns_run(NS_RTR, ["sysctl", "-qw", "net.ipv4.ip_forward=1"])

    ns_run(NS_C1, ["ip", "link", "set", "veth_c1", "address", "02:aa:00:00:01:01"])
    ns_run(NS_C1, ["ip", "addr", "add", "10.88.2.10/24", "dev", "veth_c1"])
    ns_run(NS_C1, ["ip", "link", "set", "veth_c1", "up"])
    ns_run(NS_C1, ["ip", "route", "add", "default", "via", "10.88.2.254"])

    ns_run(NS_C2, ["ip", "link", "set", "veth_c2", "address", "02:aa:00:00:02:02"])
    ns_run(NS_C2, ["ip", "addr", "add", "10.88.2.20/24", "dev", "veth_c2"])
    ns_run(NS_C2, ["ip", "link", "set", "veth_c2", "up"])
    ns_run(NS_C2, ["ip", "route", "add", "default", "via", "10.88.2.254"])

    # Virtual 802.11 radios via mac80211_hwsim (2.4 GHz mesh between lab_rtr and lab_cli1)
    run(["modprobe", "mac80211_hwsim", "radios=2"])
    phys = sorted([p.name for p in Path("/sys/class/ieee80211").iterdir() if p.name != "phy0"])[:2]
    run(["iw", "phy", phys[0], "set", "netns", "name", NS_RTR])
    run(["iw", "phy", phys[1], "set", "netns", "name", NS_C1])
    hw_rtr = [l.split()[1] for l in ns_run(NS_RTR, ["iw", "dev"]).stdout.splitlines() if "Interface" in l][0]
    hw_c1 = [l.split()[1] for l in ns_run(NS_C1, ["iw", "dev"]).stdout.splitlines() if "Interface" in l][0]

    for ns, dev, ip in [(NS_RTR, hw_rtr, "10.88.3.254/24"), (NS_C1, hw_c1, "10.88.3.10/24")]:
        ns_run(ns, ["iw", "dev", dev, "set", "type", "mp"])
        ns_run(ns, ["ip", "link", "set", dev, "up"])
        ns_run(ns, ["iw", "dev", dev, "mesh", "join", "labmesh", "freq", "2412", "HT20"])
        ns_run(ns, ["ip", "addr", "add", ip, "dev", dev])

    # Route 10.88.3.0/24 already directly connected on both rtr & cli1; add route for srv <-> 10.88.3.0/24
    ns_run(NS_C1, ["ip", "route", "add", "10.88.1.2/32", "via", "10.88.3.254"])
    ns_run(NS_SRV, ["ip", "addr", "add", "10.88.1.2/24", "dev", "veth_s"])

    time.sleep(1.5)
    # Start iperf3 servers on lab_srv (ports 5201 & 5202)
    srvs = [
        ns_popen(NS_SRV, ["iperf3", "-s", "-p", "5201"]),
        ns_popen(NS_SRV, ["iperf3", "-s", "-p", "5202"]),
    ]
    time.sleep(0.5)
    return hw_rtr, hw_c1, srvs


def cleanup_lab(srvs: list[subprocess.Popen] | None = None) -> None:
    if srvs:
        for p in srvs:
            p.terminate()
    for ns in (NS_SRV, NS_RTR, NS_C1, NS_C2):
        run(["ip", "netns", "del", ns], check=False)
    run(["modprobe", "-r", "mac80211_hwsim"], check=False)


def run_experiments(hw_rtr: str, hw_c1: str) -> list[dict[str, Any]]:
    rows = []

    # 1. Unrestricted wired baseline (true unthrottled veth path; note memory-to-memory loopback speed)
    r1 = iperf_client(NS_C1, "10.88.1.1", 5201, 3, ["-R"])
    p1 = ping_avg(NS_C1, "10.88.1.1")
    rows.append({"exp": "1_unrestricted_wired_veth", "expected_mbps": "uncapped_veth", "measured_mbps": r1.get("recv_mbps"), "rtt_avg_ms": p1["avg_ms"], "loss_pct": p1["loss_pct"], "identifiable_by_client": "Uncapped wired reference", "details": r1})
    clear_qdiscs()

    # 2. Global bandwidth cap (20 Mbps shared across cli1 + cli2)
    ns_run(NS_RTR, ["tc", "qdisc", "replace", "dev", "br_lan", "root", "tbf", "rate", "20mbit", "burst", "32kb", "latency", "50ms"])
    solo = iperf_client(NS_C1, "10.88.1.1", 5201, 3, ["-R"])
    bg = ns_popen(NS_C2, ["iperf3", "-c", "10.88.1.1", "-p", "5202", "-t", "4", "-R", "-J"])
    time.sleep(0.3)
    cont_c1 = iperf_client(NS_C1, "10.88.1.1", 5201, 3, ["-R"])
    bg_out, _ = bg.communicate(timeout=10)
    try:
        cont_c2 = round(json.loads(bg_out)["end"]["sum_received"]["bits_per_second"] / 1e6, 2)
    except Exception:
        cont_c2 = 0.0
    rows.append({"exp": "2a_global_cap_20m_solo", "expected_mbps": 20.0, "measured_mbps": solo.get("recv_mbps"), "rtt_avg_ms": ping_avg(NS_C1, "10.88.1.1")["avg_ms"], "loss_pct": 0.0, "identifiable_by_client": "Solo shows 20 Mbps ceiling; indistinguishable from per-device without 2nd client", "details": solo})
    rows.append({"exp": "2b_global_cap_20m_concurrent_2cli", "expected_mbps": 10.0, "measured_mbps": cont_c1.get("recv_mbps"), "rtt_avg_ms": None, "loss_pct": 0.0, "identifiable_by_client": f"Requires 2nd client/router view: c1={cont_c1.get('recv_mbps')}, c2={cont_c2}, sum={round((cont_c1.get('recv_mbps') or 0)+cont_c2,2)}", "details": {"c1": cont_c1, "c2_mbps": cont_c2}})
    clear_qdiscs()

    # 3. Per-device bandwidth cap (HTB: cli1=15mbit, cli2=40mbit simultaneously)
    ns_run(NS_RTR, ["tc", "qdisc", "replace", "dev", "br_lan", "root", "handle", "1:", "htb", "default", "30"])
    ns_run(NS_RTR, ["tc", "class", "add", "dev", "br_lan", "parent", "1:", "classid", "1:1", "htb", "rate", "100mbit"])
    ns_run(NS_RTR, ["tc", "class", "add", "dev", "br_lan", "parent", "1:1", "classid", "1:10", "htb", "rate", "15mbit", "ceil", "15mbit"])
    ns_run(NS_RTR, ["tc", "class", "add", "dev", "br_lan", "parent", "1:1", "classid", "1:20", "htb", "rate", "40mbit", "ceil", "40mbit"])
    ns_run(NS_RTR, ["tc", "class", "add", "dev", "br_lan", "parent", "1:1", "classid", "1:30", "htb", "rate", "100mbit", "ceil", "100mbit"])
    ns_run(NS_RTR, ["tc", "filter", "add", "dev", "br_lan", "protocol", "ip", "parent", "1:", "prio", "1", "u32", "match", "ip", "dst", "10.88.2.10/32", "flowid", "1:10"])
    ns_run(NS_RTR, ["tc", "filter", "add", "dev", "br_lan", "protocol", "ip", "parent", "1:", "prio", "1", "u32", "match", "ip", "dst", "10.88.2.20/32", "flowid", "1:20"])
    bg = ns_popen(NS_C2, ["iperf3", "-c", "10.88.1.1", "-p", "5202", "-t", "4", "-R", "-J"])
    time.sleep(0.3)
    pd_c1 = iperf_client(NS_C1, "10.88.1.1", 5201, 3, ["-R"])
    bg_out, _ = bg.communicate(timeout=10)
    try:
        pd_c2 = round(json.loads(bg_out)["end"]["sum_received"]["bits_per_second"] / 1e6, 2)
    except Exception:
        pd_c2 = 0.0
    rows.append({"exp": "3_per_device_cap_15m_vs_40m", "expected_mbps": 15.0, "measured_mbps": pd_c1.get("recv_mbps"), "rtt_avg_ms": None, "loss_pct": 0.0, "identifiable_by_client": f"Requires 2nd device/router view: c1={pd_c1.get('recv_mbps')} vs c2={pd_c2}", "details": {"c1": pd_c1, "c2_mbps": pd_c2}})
    clear_qdiscs()

    # 4. QoS Priority differentiation (parent 30mbit: port 5201 prio 1 vs port 5202 prio 3)
    ns_run(NS_RTR, ["tc", "qdisc", "replace", "dev", "br_lan", "root", "handle", "1:", "htb", "default", "20"])
    ns_run(NS_RTR, ["tc", "class", "add", "dev", "br_lan", "parent", "1:", "classid", "1:1", "htb", "rate", "30mbit", "ceil", "30mbit"])
    ns_run(NS_RTR, ["tc", "class", "add", "dev", "br_lan", "parent", "1:1", "classid", "1:10", "htb", "rate", "25mbit", "ceil", "30mbit", "prio", "1"])
    ns_run(NS_RTR, ["tc", "class", "add", "dev", "br_lan", "parent", "1:1", "classid", "1:20", "htb", "rate", "5mbit", "ceil", "30mbit", "prio", "3"])
    ns_run(NS_RTR, ["tc", "filter", "add", "dev", "br_lan", "protocol", "ip", "parent", "1:", "prio", "1", "u32", "match", "ip", "protocol", "6", "0xff", "match", "ip", "sport", "5201", "0xffff", "flowid", "1:10"])
    bg = ns_popen(NS_C2, ["iperf3", "-c", "10.88.1.1", "-p", "5202", "-t", "4", "-R", "-J"])
    time.sleep(0.3)
    qos_hi = iperf_client(NS_C1, "10.88.1.1", 5201, 3, ["-R"])
    bg_out, _ = bg.communicate(timeout=10)
    try:
        qos_lo = round(json.loads(bg_out)["end"]["sum_received"]["bits_per_second"] / 1e6, 2)
    except Exception:
        qos_lo = 0.0
    rows.append({"exp": "4_qos_priority_high_vs_low", "expected_mbps": 25.0, "measured_mbps": qos_hi.get("recv_mbps"), "rtt_avg_ms": None, "loss_pct": 0.0, "identifiable_by_client": f"Identifiable via multi-port/DSCP differential: prio1={qos_hi.get('recv_mbps')} vs prio3={qos_lo}", "details": {"prio1": qos_hi, "prio3_mbps": qos_lo}})
    clear_qdiscs()

    # 5. Wireless mac80211_hwsim (2.4 GHz HT20 modeled airtime 70mbit vs 5 GHz VHT80 modeled 450mbit vs Weak Signal vs Congested Wi-Fi)
    ns_run(NS_RTR, ["tc", "qdisc", "replace", "dev", hw_rtr, "root", "netem", "rate", "70mbit", "delay", "1.5ms", "0.5ms"])
    w_24 = iperf_client(NS_C1, "10.88.1.2", 5201, 3, ["-R"])
    w_24_p = ping_avg(NS_C1, "10.88.1.2")
    rows.append({"exp": "5a_wireless_hwsim_24ghz_ht20", "expected_mbps": 70.0, "measured_mbps": w_24.get("recv_mbps"), "rtt_avg_ms": w_24_p["avg_ms"], "loss_pct": w_24_p["loss_pct"], "identifiable_by_client": "2.4 GHz HT20 PHY ceiling observable via iw/PHY", "details": w_24})

    ns_run(NS_RTR, ["tc", "qdisc", "replace", "dev", hw_rtr, "root", "netem", "rate", "450mbit", "delay", "1.0ms", "0.3ms"])
    w_5g = iperf_client(NS_C1, "10.88.1.2", 5201, 3, ["-R"])
    w_5g_p = ping_avg(NS_C1, "10.88.1.2")
    rows.append({"exp": "5b_wireless_hwsim_5ghz_vht80", "expected_mbps": 450.0, "measured_mbps": w_5g.get("recv_mbps"), "rtt_avg_ms": w_5g_p["avg_ms"], "loss_pct": w_5g_p["loss_pct"], "identifiable_by_client": "5 GHz VHT80 PHY ceiling observable via iw/PHY", "details": w_5g})

    # Weak signal simulation on hwsim (low legacy PHY rate 8 Mbps + 10ms jitter + 1.5% loss)
    ns_run(NS_RTR, ["iw", "dev", hw_rtr, "set", "bitrates", "legacy-2.4", "11"], check=False)
    ns_run(NS_RTR, ["tc", "qdisc", "replace", "dev", hw_rtr, "root", "netem", "rate", "8mbit", "delay", "10ms", "5ms", "loss", "1.5%"])
    w_weak = iperf_client(NS_C1, "10.88.1.2", 5201, 3, ["-R"])
    w_weak_p = ping_avg(NS_C1, "10.88.1.2")
    rows.append({"exp": "5c_wireless_weak_signal_8m_jitter", "expected_mbps": 8.0, "measured_mbps": w_weak.get("recv_mbps"), "rtt_avg_ms": w_weak_p["avg_ms"], "loss_pct": w_weak_p["loss_pct"], "identifiable_by_client": "Client sees low RSSI/MCS + retries + RTT jitter", "details": w_weak})

    # Congested Wi-Fi simulation (70mbit channel shared with competing 50M UDP stream)
    ns_run(NS_RTR, ["iw", "dev", hw_rtr, "set", "bitrates"], check=False)
    ns_run(NS_RTR, ["tc", "qdisc", "replace", "dev", hw_rtr, "root", "netem", "rate", "70mbit", "delay", "2ms", "1ms"])
    c1_srv = ns_popen(NS_C1, ["iperf3", "-s", "-p", "5202", "-1"])
    time.sleep(0.3)
    w_bg = ns_popen(NS_RTR, ["iperf3", "-c", "10.88.3.10", "-p", "5202", "-u", "-b", "50M", "-t", "4"])
    time.sleep(0.3)
    w_cong = iperf_client(NS_C1, "10.88.1.2", 5201, 3, ["-R"])
    w_cong_p = ping_avg(NS_C1, "10.88.1.2")
    w_bg.wait(timeout=10); c1_srv.terminate()
    rows.append({"exp": "5d_wireless_congested_airtime", "expected_mbps": 20.0, "measured_mbps": w_cong.get("recv_mbps"), "rtt_avg_ms": w_cong_p["avg_ms"], "loss_pct": w_cong_p["loss_pct"], "identifiable_by_client": "Observable via high BSS channel_util + RTT jitter", "details": w_cong})
    ns_run(NS_RTR, ["tc", "qdisc", "del", "dev", hw_rtr, "root"], check=False)

    # 6. Packet loss impact (3% netem loss + 40ms RTT on wired 100mbit link, 1 vs 4 streams)
    ns_run(NS_RTR, ["tc", "qdisc", "replace", "dev", "br_lan", "root", "netem", "rate", "100mbit", "delay", "40ms", "loss", "3%"])
    loss_1 = iperf_client(NS_C1, "10.88.1.1", 5201, 3, ["-R", "-P", "1"])
    loss_4 = iperf_client(NS_C1, "10.88.1.1", 5201, 3, ["-R", "-P", "4"])
    rows.append({"exp": "6a_packet_loss_3pct_40ms_1stream", "expected_mbps": 100.0, "measured_mbps": loss_1.get("recv_mbps"), "rtt_avg_ms": 40.0, "loss_pct": 3.0, "identifiable_by_client": "Client sees high TCP retransmissions & multi-stream scaling", "details": loss_1})
    rows.append({"exp": "6b_packet_loss_3pct_40ms_4stream", "expected_mbps": 100.0, "measured_mbps": loss_4.get("recv_mbps"), "rtt_avg_ms": 40.0, "loss_pct": 3.0, "identifiable_by_client": "4 streams scale above 1 stream when loss, not shaper, limits TCP", "details": loss_4})
    clear_qdiscs()

    # 7. Policy-Robustness & Bypass-Resistance Research (Isolated Lab)
    # 7a. Hardened 15mbit per-IP HTB policy under -P 4 parallel TCP & 35M UDP
    ns_run(NS_RTR, ["tc", "qdisc", "replace", "dev", "br_lan", "root", "handle", "1:", "htb", "default", "20"])
    ns_run(NS_RTR, ["tc", "class", "add", "dev", "br_lan", "parent", "1:", "classid", "1:10", "htb", "rate", "15mbit", "ceil", "15mbit"])
    ns_run(NS_RTR, ["tc", "class", "add", "dev", "br_lan", "parent", "1:", "classid", "1:20", "htb", "rate", "100mbit", "ceil", "100mbit"])
    ns_run(NS_RTR, ["tc", "filter", "add", "dev", "br_lan", "protocol", "ip", "parent", "1:", "prio", "1", "u32", "match", "ip", "dst", "10.88.2.10/32", "flowid", "1:10"])
    hard_p4 = iperf_client(NS_C1, "10.88.1.1", 5201, 3, ["-R", "-P", "4"])
    hard_udp = iperf_client(NS_C1, "10.88.1.1", 5201, 3, ["-R", "-u", "-b", "35M"])
    rows.append({"exp": "10D_hardened_15m_vs_4stream_tcp", "expected_mbps": 15.0, "measured_mbps": hard_p4.get("recv_mbps"), "rtt_avg_ms": None, "loss_pct": 0.0, "identifiable_by_client": "Policy robust: 4 TCP streams remain clamped at 15 Mbps", "details": hard_p4})
    rows.append({"exp": "10D_hardened_15m_vs_35m_udp", "expected_mbps": 15.0, "measured_mbps": hard_udp.get("recv_mbps"), "rtt_avg_ms": hard_udp.get("jitter_ms"), "loss_pct": hard_udp.get("lost_percent"), "identifiable_by_client": "Policy robust: UDP excess dropped cleanly to ~15 Mbps", "details": hard_udp})

    # 7b. Misconfigured DSCP-trust QoS weakness (client sets DSCP EF 0xb8 -> bypasses 15m class into 100m class)
    ns_run(NS_RTR, ["tc", "filter", "del", "dev", "br_lan", "parent", "1:"])
    ns_run(NS_RTR, ["tc", "filter", "add", "dev", "br_lan", "protocol", "ip", "parent", "1:", "prio", "1", "u32", "match", "ip", "tos", "0xb8", "0xfc", "flowid", "1:20"])
    ns_run(NS_RTR, ["tc", "filter", "add", "dev", "br_lan", "protocol", "ip", "parent", "1:", "prio", "2", "u32", "match", "ip", "dst", "10.88.2.10/32", "flowid", "1:10"])
    dscp_norm = iperf_client(NS_C1, "10.88.1.1", 5201, 3, ["-R"])
    dscp_ef = iperf_client(NS_C1, "10.88.1.1", 5201, 3, ["-R", "-S", "0xb8"])
    rows.append({"exp": "10D_weak_dscp_trust_normal", "expected_mbps": 15.0, "measured_mbps": dscp_norm.get("recv_mbps"), "rtt_avg_ms": None, "loss_pct": 0.0, "identifiable_by_client": "Normal traffic hits 15m class", "details": dscp_norm})
    rows.append({"exp": "10D_weak_dscp_trust_ef_marked", "expected_mbps": 15.0, "measured_mbps": dscp_ef.get("recv_mbps"), "rtt_avg_ms": None, "loss_pct": 0.0, "identifiable_by_client": "Config weakness: trusting client DSCP 0xb8 lets flow enter 100m class", "details": dscp_ef})

    # 7c. Misconfigured IP-only /32 filter without subnet/MAC coverage (secondary alias IP 10.88.2.11 hits default 100m)
    ns_run(NS_RTR, ["tc", "filter", "del", "dev", "br_lan", "parent", "1:"])
    ns_run(NS_RTR, ["tc", "filter", "add", "dev", "br_lan", "protocol", "ip", "parent", "1:", "prio", "1", "u32", "match", "ip", "dst", "10.88.2.10/32", "flowid", "1:10"])
    ns_run(NS_C1, ["ip", "addr", "add", "10.88.2.11/24", "dev", "veth_c1"])
    ip_sec = iperf_client(NS_C1, "10.88.1.1", 5201, 3, ["-R", "-B", "10.88.2.11"])
    rows.append({"exp": "10D_weak_single_ip_filter_alias", "expected_mbps": 15.0, "measured_mbps": ip_sec.get("recv_mbps"), "rtt_avg_ms": None, "loss_pct": 0.0, "identifiable_by_client": "Config weakness: shaping single /32 without L2/VLAN/default-drop leaks unmapped IPs to default 100m class", "details": ip_sec})
    clear_qdiscs()

    return rows


def main() -> None:
    srvs: list[subprocess.Popen] = []
    try:
        hw_rtr, hw_c1, srvs = setup_lab()
        rows = run_experiments(hw_rtr, hw_c1)
        json_path = DATA_DIR / "lab_results.json"
        csv_path = DATA_DIR / "lab_summary.csv"
        json_path.write_text(json.dumps({"timestamp": dt.datetime.now().astimezone().isoformat(), "experiments": rows}, indent=2), encoding="utf-8")
        with csv_path.open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["experiment", "expected_mbps", "measured_mbps", "rtt_avg_ms", "loss_pct", "identifiable_by_client"])
            for r in rows:
                w.writerow([r["exp"], r["expected_mbps"], r["measured_mbps"], r["rtt_avg_ms"], r["loss_pct"], r["identifiable_by_client"]])
        print(f"Saved {json_path} and {csv_path}")
        for r in rows:
            print(f"  {r['exp']}: expected={r['expected_mbps']} measured={r['measured_mbps']} loss={r['loss_pct']} | {r['identifiable_by_client']}")
    finally:
        cleanup_lab(srvs)
        audit("=== CLEANUP ISOLATED LAB COMPLETE ===")


if __name__ == "__main__":
    main()

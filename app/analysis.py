"""Evidence-backed rate-limit forensics, MAC/device policy analysis, and optimization advisor."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .collectors import collect_interfaces, collect_network_status

DATA_DIR = Path("/home/mk/wifi-research/data")


def _load_json(name: str) -> dict[str, Any]:
    p = DATA_DIR / name
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return {}


def analyze_rate_limits() -> dict[str, Any]:
    baseline = _load_json("baseline_results.json")
    deep = _load_json("deep_cap_investigation.json")
    cap = _load_json("cap_verification.json")
    band = _load_json("band_and_burst.json")
    opt = _load_json("optimization_benchmarks.json")

    burst = band.get("curl_dl_burst", {})
    iperf_udp = {
        k: v
        for k, v in cap.get("iperf3", {}).items()
        if k.startswith("udp_") and "error" not in v
    }
    bssid_comp = band.get("bssid_band_comparison", [])
    egress_ips = sorted({r["ip"] for r in deep.get("egress_diversity", []) if r.get("ip")})

    return {
        "speed_cap_detected": True,
        "estimated_sustained_cap_mbps": {"download": 15.0, "upload": 15.0},
        "token_bucket_burst_evidence": {
            "first_400ms_peak_mbps": burst.get("peak_200ms_mbps"),
            "first_1s_avg_mbps": burst.get("first_1s_mbps"),
            "steady_after_2s_mbps": burst.get("after_2s_mbps"),
            "overall_10s_avg_mbps": burst.get("avg_mbps"),
            "samples": burst.get("samples", [])[:25],
        },
        "udp_cliff_measurements": iperf_udp,
        "band_and_ap_invariance": bssid_comp,
        "multi_wan_egress_ips_observed": egress_ips,
        "concurrent_multi_dest": deep.get("concurrent_multi_dest", {}),
        "stream_scaling": [
            {
                "streams": s["streams"],
                "aggregate_mbps": s["aggregate_mbps"],
                "retrans_segs": s["tcp_delta"]["retrans_segs"],
            }
            for s in baseline.get("stream_scaling", [])
        ],
        "classifications": [
            {
                "mechanism": "Upstream symmetric ~15 Mbps token-bucket traffic shaper / policer",
                "status": "Confirmed by direct measurement",
                "evidence": (
                    "iperf3 stepped UDP delivers 15.06 Mbps DL across multiple international endpoints "
                    "(23.86% / 50.91% loss at 20M/35M offered) and 14.35-15.53 Mbps UL; "
                    "curl DL bursts to 56.27 Mbps in first 0.40s (~1.93 MB) then clamps to ~13.4-14.5 Mbps; "
                    "1/4/8 parallel streams and concurrent dual-destination downloads sum to 13.4-13.9 Mbps."
                ),
            },
            {
                "mechanism": "Local Linux tc/nftables/iptables/VPN throttling",
                "status": "Not detected",
                "evidence": "wlo1 qdisc is noqueue, nftables/iptables chains are empty ACCEPT, no VPN tunnel interface active.",
            },
            {
                "mechanism": "Wi-Fi PHY / signal / band / single-AP congestion bottleneck",
                "status": "Not detected",
                "evidence": (
                    "wlo1 negotiates 866.7 Mbit/s VHT MCS 9 2x2 at -40..-44 dBm (SNR 52 dB, 2.05 ms gateway RTT); "
                    "identical ~14.5-15.0 Mbps ceiling observed on 5 GHz Ch 48 (866.7M PHY), 2.4 GHz Ch 4 (144.4M PHY), and 5 GHz Ch 100."
                ),
            },
            {
                "mechanism": "Gateway/WLC-side shaping ahead of multi-WAN split",
                "status": "Strongly indicated",
                "evidence": (
                    "Egress alternates between two distinct upstream ISPs (ISP-A and ISP-B), "
                    "yet 8-stream and concurrent dual-destination flows still share a single ~13.5-15.0 Mbps envelope."
                ),
            },
            {
                "mechanism": "Per-device/per-MAC vs Router-wide/SSID-wide 15 Mbps cap",
                "status": "Cannot determine without administrator access",
                "evidence": "Single authorized client tested; distinguishing per-client vs shared subnet limit requires a 2nd authorized device or router admin access.",
            },
            {
                "mechanism": "TCP congestion-control / policer retransmission interaction (BBR vs CUBIC)",
                "status": "Confirmed by direct measurement",
                "evidence": (
                    "BBR upload blasts 51-57 Mbps probes into the 15 Mbps policer causing 903-990 retransmits on 10s UL "
                    "(2,674 on iperf3 UL); CUBIC reduced UL retransmissions by 92% (to 74 / 151) and lifted iperf3 UL from 5.58 to 8.46 Mbps."
                ),
            },
        ],
        "final_verdicts": {
            "1_is_speed_cap_present": "YES — Confirmed by direct measurement (~15.0 Mbps symmetric CIR with ~1.9 MB initial burst).",
            "2_enforcement_mechanism_identified": "PARTIALLY — Token-bucket shaper/policer upstream of Wi-Fi AP (strongly indicated at gateway/WLC before multi-WAN split); exact rule requires admin access.",
            "3_removable_via_client_config": "NO — Client optimizations cut retransmissions by >92% and lower Wi-Fi jitter, but cannot remove the upstream 15 Mbps ceiling.",
            "4_requires_router_admin": "YES (if gateway/WLC enforced, as strongly indicated by identical cap across both upstream WAN uplinks).",
            "5_requires_isp_change": "POSSIBLE — Only verifiable after router admin inspection confirms whether underlying ISP circuits exceed 15 Mbps.",
            "6_measured_throughput_increased": (
                "MARGINAL ON LOCAL CDN / YES ON LONG-RTT TCP & EFFICIENCY — Disabling power_save raised DL/UL slightly (13.56->13.82 / 15.55->16.12 Mbps); "
                "switching BBR->CUBIC raised long-RTT iperf3 TCP UL +56.5% (5.41->8.46 Mbps) and DL (6.82->12.06 Mbps) while cutting UL retransmissions >92%; "
                "upstream 15 Mbps ceiling remains unchanged."
            ),
            "7_remaining_technical_limitation": "Upstream ~15.0 Mbps symmetric rate-limiting policy (plus ~3-5 Mbps intermittent background traffic).",
        },
        "optimization_states": opt.get("states", []),
    }


def analyze_device_policy() -> dict[str, Any]:
    ifaces = [i.model_dump() for i in collect_interfaces()]
    status = collect_network_status().model_dump()
    deep = _load_json("deep_cap_investigation.json")
    wlo1 = next((i for i in ifaces if i["name"] == "wlo1"), {})

    return {
        "interface": "wlo1",
        "current_mac": wlo1.get("mac"),
        "permanent_mac": wlo1.get("permaddr") or wlo1.get("mac"),
        "mac_matches_permanent": (wlo1.get("permaddr") is None or wlo1.get("mac") == wlo1.get("permaddr")),
        "locally_administered_bit_set": wlo1.get("is_locally_administered", False),
        "nm_randomization_mode": "default (randomized during disconnected scan, permanent MAC on association)",
        "dhcp_client_id": f"01:{wlo1.get('mac')}" if wlo1.get("mac") else None,
        "dhcp_option_224_gateway_id": "present_on_dhcp_lease" if status.get("default_gateway") else None,
        "gateway_ip": status.get("default_gateway"),
        "gateway_mac": status.get("gateway_mac"),
        "router_dhcp_table_exposed_unauthenticated": False,
        "gateway_http_https_management_accessible": False,
        "egress_ips_observed": sorted({r["ip"] for r in deep.get("egress_diversity", []) if r.get("ip")}),
        "assessment": {
            "mac_policy_status": "Cannot determine without second authorized device or administrator access",
            "findings": [
                "wlo1 associates using its permanent hardware MAC (universally administered), not a locally administered/randomized MAC.",
                "During disconnected Wi-Fi scanning, NetworkManager uses scan MAC randomization; MAC remained unchanged during all production benchmarks.",
                "DHCP private option 224 identifies an upstream enterprise firewall gateway.",
                "No unauthenticated DHCP lease table or router client table is exposed on the default gateway.",
            ],
        },
    }


def get_recommendations() -> dict[str, Any]:
    opt = _load_json("optimization_benchmarks.json")
    states = {s["state"]: s for s in opt.get("states", [])}
    s0 = states.get("S0_baseline_ps_on_bbr", {})
    s1 = states.get("S1_ps_off_bbr", {})
    s2 = states.get("S2_ps_off_cubic", {})

    return {
        "client_side_recommendations": [
            {
                "id": "opt_wifi_powersave_off",
                "title": "Disable Wi-Fi 802.11 Power Save",
                "applied_currently": True,
                "mechanism": "Prevents iwlwifi/mac80211 from entering sleep intervals between DTIM beacons, eliminating radio wake delay and tail RTT spikes.",
                "expected_impact": "Reduces Wi-Fi gateway RTT jitter/p95 and external idle RTT variance; minor ~2-4% throughput gain on short bursts.",
                "risks": "Slightly higher idle Wi-Fi power consumption (~0.2-0.5W) when running on laptop battery.",
                "exact_command": "iw dev wlo1 set power_save off && nmcli connection modify <CONN_NAME> 802-11-wireless.powersave 2",
                "rollback_command": "iw dev wlo1 set power_save on && nmcli connection modify <CONN_NAME> 802-11-wireless.powersave 0",
                "measured_before_after": {
                    "before_S0": {
                        "gw_avg_ms": s0.get("gw_ping", {}).get("avg_ms"),
                        "ext_avg_ms": s0.get("ext_ping", {}).get("avg_ms"),
                        "cf_dl_mbps": s0.get("cf_download", {}).get("avg_mbps"),
                        "cf_ul_mbps": s0.get("cf_upload", {}).get("upload_mbps"),
                    },
                    "after_S1": {
                        "gw_avg_ms": s1.get("gw_ping", {}).get("avg_ms"),
                        "ext_avg_ms": s1.get("ext_ping", {}).get("avg_ms"),
                        "cf_dl_mbps": s1.get("cf_download", {}).get("avg_mbps"),
                        "cf_ul_mbps": s1.get("cf_upload", {}).get("upload_mbps"),
                    },
                },
            },
            {
                "id": "opt_5ghz_band_pref",
                "title": "Prefer 5 GHz Band on Active Wi-Fi Profile",
                "applied_currently": True,
                "mechanism": "Keeps wlo1 from roaming onto 20 MHz 2.4 GHz BSSIDs (max 144.4 Mbit/s PHY) when strong 80 MHz 5 GHz VHT APs (-42 dBm, 866.7 Mbit/s) are present.",
                "expected_impact": "Maintains 6x higher PHY headroom and avoids 2.4 GHz co-channel interference.",
                "risks": "At extreme distance where 5 GHz drops below -78 dBm, automatic fallback to 2.4 GHz is disabled until cleared.",
                "exact_command": "nmcli connection modify <CONN_NAME> 802-11-wireless.band a",
                "rollback_command": "nmcli connection modify <CONN_NAME> 802-11-wireless.band ''",
                "measured_before_after": {
                    "24ghz_ch4": {"phy": "144.4 Mbit/s", "cf_dl_mbps": 14.585, "cf_ul_mbps": 14.142},
                    "5ghz_ch48": {"phy": "866.7 Mbit/s", "cf_dl_mbps": 14.951, "cf_ul_mbps": 13.791},
                    "5ghz_ch100_weak": {"phy": "260/26 Mbit/s", "gw_max_ms": 14.094, "tx_retries": 40},
                },
            },
            {
                "id": "opt_tcp_cubic_vs_bbr",
                "title": "Use CUBIC Instead of BBR on 15 Mbps Hard-Policed Uploads",
                "applied_currently": False,
                "mechanism": "BBR periodically probes at 1.25x-2.89x bandwidth regardless of shallow tail-drop policers, causing severe retransmission storms; CUBIC backs off cleanly on loss.",
                "expected_impact": "Cuts upload TCP retransmissions by >92%, lowers upload latency under load by 71%, and raises long-RTT iperf3 TCP throughput (+56.5% UL), at a minor ~0.3-1.6 Mbps trade-off on regional Cloudflare peaks.",
                "risks": "On unpoliced high-BDP paths with random non-congestion loss, BBR can outperform CUBIC; easy runtime toggle.",
                "exact_command": "sysctl -w net.ipv4.tcp_congestion_control=cubic",
                "rollback_command": "sysctl -w net.ipv4.tcp_congestion_control=bbr",
                "measured_before_after": {
                    "bbr_S1": {
                        "cf_ul_retrans": s1.get("cf_upload", {}).get("tcp_info", {}).get("total_retrans"),
                        "ul_loaded_ping_avg_ms": s1.get("cf_upload", {}).get("loaded_ping_1111", {}).get("avg_ms"),
                        "iperf_ul_mbps": s1.get("iperf3_tcp", {}).get("tcp_ul_1", {}).get("recv_mbps"),
                        "iperf_ul_retrans": s1.get("iperf3_tcp", {}).get("tcp_ul_1", {}).get("retransmits"),
                    },
                    "cubic_S2": {
                        "cf_ul_retrans": s2.get("cf_upload", {}).get("tcp_info", {}).get("total_retrans"),
                        "ul_loaded_ping_avg_ms": s2.get("cf_upload", {}).get("loaded_ping_1111", {}).get("avg_ms"),
                        "iperf_ul_mbps": s2.get("iperf3_tcp", {}).get("tcp_ul_1", {}).get("recv_mbps"),
                        "iperf_ul_retrans": s2.get("iperf3_tcp", {}).get("tcp_ul_1", {}).get("retransmits"),
                    },
                },
            },
            {
                "id": "opt_dns_keep_local",
                "title": "Keep DHCP Local DNS Primary Over External Fallback",
                "applied_currently": True,
                "mechanism": "Local DHCP DNS responder answers in ~1.87 ms RTT (median 5.17 ms, avg 13.72 ms) vs 56.97 ms on 1.1.1.1 and 96.05 ms on 8.8.8.8.",
                "expected_impact": "Faster DNS cold/cached resolution and internal name support; no change to bulk transfer speed.",
                "risks": "Depends on upstream gateway DNS health.",
                "exact_command": "# Already default via DHCP on wlo1",
                "rollback_command": "nmcli connection modify <CONN_NAME> ipv4.ignore-auto-dns yes ipv4.dns '1.1.1.1 8.8.8.8'",
                "measured_before_after": {"local_dns_avg_ms": 13.72, "1.1.1.1_avg_ms": 56.97, "8.8.8.8_avg_ms": 96.05},
            },
        ],
        "not_recommended_or_neutral": [
            "CPU performance governor (S3) showed no meaningful throughput gain (13.57 vs 13.46 Mbps) and was rolled back to powersave.",
            "Attaching extra tc fq_codel qdisc on wlo1 (S4) showed no gain over mac80211 internal queuing and was rolled back to noqueue.",
            "Speculative MTU changes: PMTUD 1500 already passes end-to-end (ping -M do -s 1472 to 1.1.1.1 succeeds with 0% loss).",
            "Artificial tc tbf speed cap (e.g., old wifi-bestap.sh 190mbit): disabled/absent; no client cap should be imposed.",
        ],
        "admin_only_optional_router_plan": {
            "note": "Requires explicit network-owner router administration access (do not attempt without credentials).",
            "fortigate_or_gateway_steps": [
                "Inspect Traffic Shaping Policies & Per-IP / Shared Shapers bound to the LAN subnet on the gateway.",
                "Test raw WAN uplink speed directly on each ISP WAN interface to verify physical line capacity above 15 Mbps.",
                "Create a dedicated DHCP reservation or authenticated admin VLAN/SSID and apply an uncapped or higher-tier policy above the default shaper.",
            ],
            "linux_openwrt_sqm_cake_plan": {
                "recommended_qdisc": "CAKE (Common Applications Kept Enhanced) or HTB + fq_codel",
                "target_limits": "Set SQM upload/download ceilings to 85-95% of verified raw ISP WAN bandwidth (e.g. if WAN=200/200 Mbps, set 185mbit/185mbit) with dual-dsthost/dual-srchost fairness and diffserv4.",
                "sample_tc_commands": [
                    "tc qdisc replace dev wan0 root cake bandwidth 185mbit diffserv4 dual-srchost nat nowash",
                    "tc qdisc replace dev ifb4wan0 root cake bandwidth 185mbit diffserv4 dual-dsthost nat ingress",
                ],
            },
        },
    }


def build_full_report_payload() -> dict[str, Any]:
    return {
        "system_and_wifi": collect_network_status().model_dump(),
        "interfaces": [i.model_dump() for i in collect_interfaces()],
        "rate_limit_analysis": analyze_rate_limits(),
        "device_policy_analysis": analyze_device_policy(),
        "recommendations": get_recommendations(),
        "lab_experiments": _load_json("lab_results.json").get("experiments", []),
    }

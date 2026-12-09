# Wi-Fi Bandwidth Investigation, Rate-Limit Analysis & Optimization Suite

**Author:** Mehul Khanna ([`MrMehulKhanna`](https://github.com/MrMehulKhanna))  
**Platform:** Arch Linux (`x86_64`, Linux `7.3.4-arch1-2`, Intel CNVi Wi-Fi `8086:51f1`, `iwlwifi`)

A Linux wireless network diagnostics framework, controlled `ip netns` + `mac80211_hwsim` rate-limiting laboratory, and localhost-only FastAPI + Plotly telemetry dashboard designed to separate physical Wi-Fi radio capacity from upstream traffic shaping, benchmark client-side TCP/power-management optimizations without imposing artificial rate ceilings, and verify policy enforcement behaviors in isolation.

---

## Architecture

```mermaid
flowchart LR
    NIC["wlo1 (iwlwifi / nl80211)"] --> COL["app/collectors.py<br/>(iw, nmcli, ip, ss, wpa_cli, iperf3, curl)"]
    COL --> API["app/main.py<br/>FastAPI + WebSocket (127.0.0.1:8788)"]
    API --> DB["app/storage.py<br/>SQLite (data/telemetry.db)"]
    API --> ANA["app/analysis.py<br/>Cap & Policy Forensics"]
    API --> UI["app/templates/dashboard.html<br/>Bundled Plotly.js Live Dashboard"]
    SCRIPTS["scripts/*.py + lab/controlled_lab.py"] --> DATA["data/*.json & *.csv"]
    DATA --> ANA
```

---

## Research Goals & Verified Findings

| Area | Classification | Key Measured Evidence |
|---|---|---|
| **Upstream Token-Bucket Shaper** | **Confirmed** | Stepped `iperf3` UDP delivers **`15.06 Mbps`** download across France, Ukraine, and Los Angeles (`23.9%–50.9%` loss at `20M/35M` offered load) and **`14.35–15.53 Mbps`** upload; `curl` download bursts to **`56.27 Mbps`** (`0.40s`, `1.93 MB`) then clamps to **`13.4–14.5 Mbps`**. |
| **Upstream Gateway Shaping Ahead of Multi-WAN Split** | **Strongly indicated** | Outbound sessions alternate across two distinct upstream ISPs, yet `1`/`4`/`8` parallel TCP streams (`13.94` / `13.62` / `13.42 Mbps`) and concurrent dual-destination downloads (`13.47 Mbps`) share one aggregate ceiling. |
| **Client / Wi-Fi PHY / Band Bottleneck** | **Not detected** | `wlo1` negotiates **`866.7 Mbit/s`** (`2x2` VHT MCS 9, 80 MHz, `-40 dBm`, `0%` gateway loss); `5 GHz Ch 48` (`14.95 Mbps`), `2.4 GHz Ch 4` (`14.59 Mbps`), and `5 GHz Ch 100` (`14.54 Mbps`) all converge on the same ceiling; local `nftables` is empty and `wlo1` qdisc is `noqueue`. |
| **Client-Side Tuning (`power_save off`, `CUBIC` vs. `BBR`)** | **Confirmed** | Disabling 802.11 power save reduced idle gateway RTT (`2.09 -> 1.90 ms`) and `1.1.1.1` idle RTT (`26.55 -> 9.82 ms`). Switching `BBR -> CUBIC` cut upload TCP retransmissions **`-92.5%`** (`990 -> 74`), lowered upload loaded latency **`-71.5%`** (`41.54 -> 11.82 ms`), and raised long-RTT `iperf3` upload **`+56.5%`** (`5.41 -> 8.46 Mbps`). |
| **Per-Device vs. Subnet-Wide Enforcement** | **Requires admin access** | Single authorized host tested with permanent hardware MAC; unauthenticated router DHCP/client tables are not exposed by the gateway. |

Detailed methodology, time-series burst waveforms, controlled namespace experiment tables, and router-side SQM (`CAKE` / `fq_codel`) recommendations are recorded in [`reports/FINAL_RESEARCH_REPORT.md`](reports/FINAL_RESEARCH_REPORT.md).

---

## Controlled Laboratory Highlights (`lab/controlled_lab.py`)

Executed completely inside isolated Linux network namespaces (`lab_srv`, `lab_rtr`, `lab_cli1`, `lab_cli2`) using `tc` (`tbf`, `htb`, `netem`) and virtual 802.11 radios (`mac80211_hwsim`):

* **Global vs. Per-Device Caps**: Verified shared `20 Mbps` bucket splitting (`15.37 + 6.55 = 21.92 Mbps`) vs. isolated HTB per-IP enforcement (`14.33 Mbps` vs. `38.27 Mbps`).
* **QoS Priority Differentiation**: High-priority class (`23.76 Mbps`) vs. low-priority class (`10.22 Mbps`) under contention.
* **Simulated Wireless Conditions**: 2.4 GHz HT20 (`66.74 Mbps`), 5 GHz VHT80 (`429.84 Mbps`), weak signal/jitter (`7.34 Mbps`), and congested airtime (`17.82 Mbps`).
* **Policy-Robustness Verification**: Confirmed hardened per-IP HTB caps resist `-P 4` TCP (`13.98 Mbps`) and `35M` UDP (`14.58 Mbps`, `31.84%` dropped), while demonstrating why trusting client DSCP markings (`0xb8` -> `95.40 Mbps`) or shaping single `/32` IPs without VLAN/L2 coverage (`95.41 Mbps`) causes configuration leaks.

---

## Project Layout

```text
wifi-research/
├── README.md                              # Project documentation, security scope, and API reference
├── requirements.txt                       # Python package requirements
├── run_dashboard.sh                       # Launches FastAPI dashboard strictly on 127.0.0.1:8788
├── audit.log                              # Timestamped execution & configuration change log
├── app/
│   ├── __init__.py
│   ├── main.py                            # FastAPI routes, /ws/telemetry WebSocket, bundled Plotly.js
│   ├── models.py                          # Pydantic v2 schemas for telemetry, tests, and forensics
│   ├── collectors.py                      # Uncapped iw, nmcli, ip, ss, wpa_cli, ping, curl, iperf3 runners
│   ├── storage.py                         # Async SQLite persistence (data/telemetry.db)
│   ├── analysis.py                        # Rate-limit classification, MAC policy checks, recommendations
│   └── templates/
│       └── dashboard.html                 # Interactive Plotly & WebSocket dashboard
├── scripts/
│   ├── baseline_suite.py                  # Idle/loaded ping, DNS, mtr, HTTP scaling, speedtest-cli
│   ├── deep_cap_investigation.py          # Multi-WAN egress diversity, TCP_INFO profiler, protocol checks
│   ├── cap_verification.py                # Stepped iperf3 UDP cliff sweep & DNS breakdown
│   ├── band_and_burst_probe.py            # 200ms download burst profile & 2.4 GHz vs 5 GHz BSSID matrix
│   └── optimization_benchmarks.py         # 5-state controlled before/after client optimization suite
├── lab/
│   └── controlled_lab.py                  # Isolated ip netns + tc + mac80211_hwsim laboratory suite
├── data/
│   ├── baseline_results.json              # Baseline measurements JSON
│   ├── baseline_summary.csv               # Baseline summary CSV
│   ├── deep_cap_investigation.json        # Multi-WAN, protocol, concurrent destination, TCP_INFO data
│   ├── cap_verification.json              # Stepped UDP & TCP iperf3 cap verification JSON
│   ├── band_and_burst.json                # 200ms burst samples & BSSID/band comparison JSON
│   ├── optimization_benchmarks.json       # 5-state before/after client optimization measurements
│   ├── optimization_comparison.csv        # Summary CSV of optimization states S0..S4
│   ├── lab_results.json                   # Controlled namespace lab raw JSON
│   └── lab_summary.csv                    # Controlled namespace lab summary CSV
├── reports/
│   └── FINAL_RESEARCH_REPORT.md           # Full technical research report and verdicts
└── tests/
    └── test_api.py                        # Offline-safe pytest integration tests (REST, iperf3, WS)
```

---

## FastAPI Endpoints (`127.0.0.1:8788`)

| Method & Path | Description |
|---|---|
| `GET /` | Interactive Plotly & WebSocket diagnostic dashboard |
| `GET /api/network/status` | Active NetworkManager state, gateway, DNS, TCP CC, `tc` cap status, Wi-Fi link |
| `GET /api/network/interfaces` | Interface inventory, active vs. permanent MAC, LAA bit, MTUs, qdiscs, counters |
| `GET /api/network/wifi` | Live `iw`/`wpa_cli` PHY rate, MCS/NSS, signal/noise/SNR, retries, BSS utilization |
| `GET /api/network/metrics` | Live RX/TX throughput, gateway/external RTT, jitter, loss, TCP retransmissions |
| `GET /api/metrics/series` | Historical live metric samples from SQLite |
| `POST /api/tests/speed` | Trigger uncapped HTTP/HTTPS single- or multi-stream speed test |
| `POST /api/tests/iperf` | Trigger `iperf3` TCP/UDP test against a specified or public server |
| `GET /api/tests/history` | Stored speed and `iperf3` test history from SQLite |
| `GET /api/analysis/rate-limit` | Evidence-backed rate-limit classifications and burst waveform |
| `GET /api/analysis/device-policy` | MAC identity, randomization mode, DHCP metadata, and policy exposure check |
| `GET /api/analysis/recommendations` | Client-side optimization recommendations with exact commands and rollbacks |
| `GET /api/analysis/report` | Consolidated JSON report payload |
| `WS /ws/telemetry` | Live WebSocket stream pushing interface & RTT telemetry every 2 seconds |

---

## Setup & Usage

### 1. System Packages (Arch Linux)
```bash
sudo pacman -S --needed iw ethtool usbutils iperf3 mtr tcpdump uvicorn python-plotly python-websockets python-aiosqlite
```

### 2. Python Requirements
```bash
pip install -r requirements.txt
```

### 3. Run the Local Dashboard
```bash
./run_dashboard.sh
# Visit http://127.0.0.1:8788/
```

### 4. Run Tests & Diagnostic Suites
```bash
# Run integration tests (deterministic local HTTP + iperf3 + WebSocket)
pytest -v tests/test_api.py

# Run measurement & diagnostic suites
python3 scripts/baseline_suite.py
python3 scripts/deep_cap_investigation.py
python3 scripts/cap_verification.py
python3 scripts/band_and_burst_probe.py
python3 scripts/optimization_benchmarks.py

# Run isolated namespace laboratory (requires root / CAP_NET_ADMIN; cleans up all namespaces on exit)
sudo python3 lab/controlled_lab.py
```

---

## Security, Privacy & Authorization Scope

* **Localhost-Only Binding**: The FastAPI server binds exclusively to `127.0.0.1:8788` by default (`--host 127.0.0.1`) and must not be exposed on LAN interfaces without explicit review.
* **No Shell Injection / Untrusted Execution**: System diagnostic wrappers invoke parameterized subprocess argument arrays without `shell=True`.
* **Zero Policy Evasion**: All production measurements were performed strictly from an authorized client interface without MAC spoofing, credential guessing, exploit probing, or unauthorized router access.
* **Telemetry Privacy Notice**: Public-facing summary documentation redacts personal client MAC addresses and ISP public IPs; raw measurement artifacts inside `data/`, `reports/FINAL_RESEARCH_REPORT.md`, and `audit.log` capture local network metadata and should remain in a **private** repository unless explicitly scrubbed before public release.
* **Runtime Hygiene**: `.gitignore` excludes `data/telemetry.db`, `.venv/`, `.pytest_cache/`, `__pycache__/`, and temporary scratch artifacts.

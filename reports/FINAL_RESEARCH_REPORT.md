# Wi-Fi Bandwidth Investigation, Rate-Limit Analysis & Performance Optimization Report

**Author**: Mehul Khanna (`MrMehulKhanna`)  
**Date / Time**: 2026-12-09 (20:08–20:50 +05:30)  
**Host**: `mk` (`MKOS Linux`, Arch-based, Linux `7.3.4-arch1-2 x86_64`)  
**Target Interface & SSID**: `wlo1` (`00:00:5e:00:53:01`) on `TARGET_WIFI` (BSSID `00:00:5e:00:53:a1`, 5 GHz Ch 48)  
**Audit Trail**: [`audit.log`](../audit.log)

---

## 1. Local System and Wi-Fi Hardware Analysis

* **OS & Kernel**: `Linux mk 7.3.4-arch1-2 #1 SMP PREEMPT_DYNAMIC x86_64`, `MKOS Linux (unofficial, based on Arch)`, `VERSION_ID="2026.09"`.
* **Wireless Interface & Chipset**: `wlo1` (altnames `wlp0s20f3`, `wlx2c33583f2974`), `Intel Corporation Raptor Lake PCH CNVi WiFi [8086:51f1]` (rev `01`), subsystem `[8086:0094]`, Bluetooth companion `8087:0033 Intel Corp. AX211 Bluetooth`.
* **Driver & Firmware**: `iwlwifi` (`7.3.4-arch1-2`), firmware `89.b20dcd1f.0 so-a0-gf-a0-89.uc`.
* **Wired / Other Interfaces**: `enp44s0` (`Realtek RTL8111/8168/8211/8411`, `r8169`, `DOWN`/no-carrier). Earlier USB interface `enp0s20f0u3` (`10.0.20.10/24`) was disconnected by `20:11`.
* **RFKill & Regulatory Domain**: Both `phy0` (WLAN) and `hci0` (Bluetooth) unblocked. Global regdom `00`; `phy#0 (self-managed)` active country `DE` (inherited from AP Country IE `DE`), AP-advertised TX power limit `23 dBm` (`wlo1` txpower `22.00 dBm`).
* **Initial Baseline Link State (Before Optimizations)**:
  * Connected to `TARGET_WIFI` (`00:00:5e:00:53:a1`), `WPA2-PSK` CCMP, Wi-Fi 5 (`802.11ac`, `2x2 MIMO`), `5240 MHz` (Ch 48, `80 MHz`, `center1: 5210 MHz`).
  * Signal: `-40` to `-45 dBm` (`SNR 52 dB`, noise `-92 dBm`, `/proc/net/wireless` quality `66/70`, `nmcli` signal `100%`).
  * Negotiated PHY Rate: `866.7 Mbit/s` TX and `866.7 Mbit/s` RX (`VHT-MCS 9 80MHz short GI VHT-NSS 2`, kernel expected throughput `679.54`–`695.35 Mbps`).
  * AP BSS Load IE: `2–3` stations, channel utilization `22.4%–25.9%`.
  * Power Management: `iw dev wlo1 get power_save` reported **`Power save: on`** (`NL80211_ATTR_PS_STATE = 1`, `iwlmvm power_scheme = 2`, `iwlwifi power_save = N`, `uapsd_disable = 3`).
  * Existing Local Network Settings Observed: `/etc/sysctl.d/99-net-fast.conf` sets `fq` + `bbr` + 16 MB buffers + `tcp_mtu_probing=1` + `tcp_slow_start_after_idle=0`. `tc qdisc show dev wlo1` was `noqueue`; `nftables`/`iptables` had empty `ACCEPT` chains; no VPN tunnel was active.
* **IP, Gateway & DNS**:
  * IPv4: `10.0.10.100/20` (DHCP lease `3600s` from `10.0.0.1`, mask `255.255.240.0`, DHCP Option 224 = `REDACTED_GW_SERIAL`).
  * Default Gateway: `10.0.0.1` (ARP `00:00:5e:00:53:fe`, `REACHABLE`, metric `600`).
  * IPv6: ULA `fd00::100/64` + link-local only (no IPv6 default route).
  * DNS: `systemd-resolved` stub (`127.0.0.53`), link `wlo1` DNS `10.0.0.53` (active) and `8.8.8.8`.

---

## 2. Baseline Bandwidth & Latency Measurements (Before Any Changes)

Recorded in [`baseline_results.json`](../data/baseline_results.json) and [`baseline_summary.csv`](../data/baseline_summary.csv):

| Metric | Target / Condition | Baseline Measured Result | Notes |
|---|---|---|---|
| **Idle Ping (GW)** | `10.0.0.1` (30 pkts) | `min 1.46 / avg 2.26 / max 3.55 / mdev 0.58 ms` | `0%` loss, IPDV jitter `0.66 ms` |
| **Idle Ping (Ext)** | `1.1.1.1` (30 pkts) | `min 8.70 / avg 10.80 / max 15.43 / mdev 2.21 ms` | `0%` loss, IPDV jitter `1.89 ms` |
| **Idle Ping (Google)** | `8.8.8.8` (30 pkts) | `min 13.14 / avg 15.15 / max 19.30 / mdev 1.50 ms` | `0%` loss, IPDV jitter `1.31 ms` |
| **MTU / PMTUD** | `ping -M do -s 1472` | `0%` loss to `10.0.0.1` & `1.1.1.1` | Full `1500` B MTU verified |
| **DNS (Valid Domains)** | `10.0.0.53` / `1.1.1.1` / `8.8.8.8` | `13.72 ms` / `56.97 ms` / `96.05 ms` avg | `0` errors on valid domains; `10.0.0.53` ping `1.87 ms` |
| **Cloudflare HTTP (:80)** | 1 stream (8s) | `14.496 Mbps` DL | `ttfb 0.067 s` |
| **Cloudflare HTTPS (:443)** | 1 / 4 / 8 parallel streams | `13.938` / `13.618` / `13.419 Mbps` total | `0.00%–0.06%` TCP retransmissions |
| **Cloudflare Upload** | `POST /__up` (10 MB / 20 MB) | `13.99` / `15.885 Mbps` | `10s TCP_INFO`: `15.184 Mbps`, `2,499` BBR retrans |
| **Loaded Latency (DL)** | `10.0.0.1` / `1.1.1.1` | GW `2.33 ms` (`0%` loss); `1.1.1.1` `26.72 ms` avg, `197.89 ms` max (`0%` loss) | Wi-Fi hop unaffected (`+0.07 ms`); upstream queues |
| **Loaded Latency (UL)** | `10.0.0.1` / `1.1.1.1` | GW `3.00 ms` (`2.5%` loss); `1.1.1.1` `13.38 ms` avg, **`12.5%` loss** | Low RTT + high loss = shallow hard policer |
| **`speedtest-cli` (x3)** | Regional-City-1 `44714` (`ISP-A`) | `5.804 / 5.755 / 8.256 Mbps` DL, `7.60 / 13.744 / 4.856 Mbps` UL | Server-limited vs regional Regional-Test-Server `6.72–8.21` DL |
| **Wi-Fi Stability** | Over 4m baseline suite | `tx_retries`: `33 -> 41` (`+8`), `tx_failed=0`, `beacon_loss=0` | `866.7 Mbit/s` PHY constant |

---

## 3. Deep Multi-Layer Network & Bandwidth Cap Investigation

Datasets: [`deep_cap_investigation.json`](../data/deep_cap_investigation.json), [`cap_verification.json`](../data/cap_verification.json), [`band_and_burst.json`](../data/band_and_burst.json).

### Multi-Layer Findings
1. **Wireless Physical Layer**: `wlo1` operates at peak 802.11ac `866.7 Mbit/s` (`2x2` VHT MCS 9, 80 MHz, Short GI, `-40..-44 dBm`, `52 dB` SNR). Switching radios/bands on the same network proved complete invariance against Wi-Fi PHY rate:
   * **5 GHz Ch 48 (`00:00:5e:00:53:a1`, `866.7 Mbit/s` PHY)**: `14.951 Mbps` DL / `13.791 Mbps` UL (`gw avg 2.05 ms`, `0` retries).
   * **2.4 GHz Ch 4 (`00:00:5e:00:53:a2`, `144.4 Mbit/s` PHY, 0 stations)**: `14.585 Mbps` DL / `14.142 Mbps` UL (`gw avg 1.88 ms`, `3` retries).
   * **5 GHz Ch 100 (`00:00:5e:00:53:a3`, `-67 dBm`, `260/26 Mbit/s` PHY)**: `14.535 Mbps` DL / `13.244 Mbps` UL (`gw avg 4.55 ms`, `max 14.09 ms`, `40` retries).
2. **Link & Network Layer (Multi-WAN Discovery)**:
   * `12` sequential HTTPS connections to `1.1.1.1/cdn-cgi/trace` alternated between two distinct public ISP IP addresses (both hitting Cloudflare `DEL`): **`203.0.113.11` (ISP-A)** and **`198.51.100.22` (ISP-B)**.
   * `mtr` also observed Hop 2 shifting between `198.51.100.1` and `203.0.113.1`.
   * Concurrent multi-destination downloads (`speed.cloudflare.com` alone `14.617 Mbps`, `geo.mirror.pkgbuild.com` alone `12.975 Mbps`) yielded **`8.897 + 4.571 = 13.468 Mbps` total** when run simultaneously.
3. **Token-Bucket Burst & Stepped `iperf3` UDP Proof**:
   * **200ms Download Burst Profile**: `curl` peaked at **`56.269 Mbps` at `t=0.40s`** (`1.93 MB` transferred), averaged `24.27 Mbps` in the first `1.0s`, then dropped at `t=0.67s` (`4.82 Mbps`) and clamped to **`12.959 Mbps` steady-state (`14.151 Mbps` 10s avg)**.
   * **`iperf3` Stepped UDP Sweep** (immune to TCP congestion backoff):
     * `udp_dl_10m` (`iperf3.moji.fr`, France): sent `10.00 Mbps` -> delivered **`9.677 Mbps`** (`3.57%` loss, `0.55 ms` jitter).
     * `udp_dl_20m` (`iperf.astra.in.ua`, Ukraine): sent `20.00 Mbps` -> delivered **`15.059 Mbps`** (`[15.085, 15.056, 15.067, 15.056, 15.029]`, `23.86%` loss).
     * `udp_dl_35m` (`la.speedtest.clouvider.net`, Los Angeles): sent `35.00 Mbps` -> delivered **`15.063 Mbps`** (`[15.069, 15.070, 15.059, 15.060, 15.059]`, `50.91%` loss).
     * `udp_ul_10m` (`lon.speedtest.clouvider.net`): sent `10.00 Mbps` -> delivered **`9.543 Mbps`** (`0%` loss).
     * `udp_ul_20m` (`iperf3.moji.fr`): sent `20.00 Mbps` -> delivered **`14.353 Mbps`** (`25.17%` loss).
     * `udp_ul_35m` (`iperf3.moji.fr`): sent `35.00 Mbps` -> delivered **`15.527 Mbps`** (`54.15%` loss).
4. **Transport & Application Layer**:
   * **Protocol comparison**: HTTP/1.1 `:80` (`12.231 Mbps`), HTTPS `:443` (`13.488 Mbps`), and `iperf3` UDP (`15.06 Mbps`) all converge to the same `~13–15 Mbps` envelope (`http3-only` on `speed.cloudflare.com` failed connect `rc=7`, while `cloudflare-quic.com` completed HTTP/3 over UDP/443).
   * **BBR vs. Policer Retransmission Storm**: On upload (`POST /__up`), `BBR` probes jumped to `51–57 Mbps`, triggering `2,499` retransmits in 10s (`~19%` segment retransmission rate) and `98.7 ms` RTT spikes. On high-RTT European `iperf3` TCP paths, `BBR` dropped to `0.52–6.82 Mbps` DL / `5.41–5.58 Mbps` UL (`1,086–2,674` retransmits).
   * **Background Desktop Traffic**: `ss -tnap` confirmed active desktop browser and background client applications (`chrome` and user client connections) generate intermittent `~3–5 Mbps` background bursts on `wlo1`.

---

## 4. Evidence Classification & Bottleneck Attribution

| Suspected Bottleneck / Mechanism | Classification | Supporting Evidence |
|---|---|---|
| **Symmetric ~15.0 Mbps upstream token-bucket shaper / policer** | **Confirmed by direct measurement** | `15.06 Mbps` UDP delivery across France/Ukraine/LA at 20M/35M offered load; `56.27 Mbps` (`1.93 MB`) initial burst then `13–14.5 Mbps` plateau; 1/4/8 streams & concurrent destinations sum to `13.4–13.9 Mbps`. |
| **Gateway/WLC-side shaping (`10.0.0.1`, `REDACTED_GW_SERIAL`) before multi-WAN split** | **Strongly indicated** | Egress alternates across two distinct ISPs (`ISP-A` & `ISP-B`), yet 8-stream and dual-destination traffic still share one `~13.5–15.0 Mbps` ceiling, and historical BSSID logs on the host recorded `14 Mbit/s` across all 5 APs. |
| **BBR + shallow policer retransmission interaction** | **Confirmed by direct measurement** | `BBR` produced `903–990` Cloudflare UL retransmits (`2,674` on `iperf3` UL); switching to `CUBIC` cut UL retransmissions by `>92%` (`74` / `151`). |
| **Per-device/MAC vs. Router/SSID-wide 15 Mbps policy** | **Cannot determine without administrator access** | Single authorized host available; no router admin credentials or unauthenticated DHCP/client table exposed. |
| **ISP-level single-circuit ceiling above/below 15 Mbps** | **Possible but unverified** | Regional `speedtest-cli` hit `6.7–8.2 Mbps` on Regional-Test-Server servers, while Cloudflare/OVH/iperf3 UDP hit `15.06 Mbps`; raw WAN circuit rates require gateway-side testing. |
| **Client-side `tc`/`nftables`/VPN throttling or Wi-Fi PHY/band/signal limit** | **Not detected** | `noqueue` qdisc, empty `nftables`/`iptables`, no VPN tunnel, `866.7 Mbit/s` PHY, `0%` gateway loss, band-invariant `~14.5–15.0 Mbps`. |

---

## 5. MAC Identity & Device Policy Assessment

* **Active MAC**: `00:00:5e:00:53:01` (`permaddr 00:00:5e:00:53:01`, locally administered bit = `0`, universally administered).
* **Randomization Behavior**: NetworkManager profile `TARGET_WIFI` uses `mac-address-randomization: default` (randomized to `02:00:00:00:00:99` only while disconnected/scanning; uses permanent hardware MAC upon association and sends `dhcp_client_identifier = 01:00:00:5e:00:53:01`). MAC was never altered during tests.
* **Router Client Table Exposure**: `10.0.0.1` HTTP/HTTPS management headers returned empty; no DHCP lease or client table is exposed without admin access. DHCP option `224` identifies `REDACTED_GW_SERIAL`.
* **Device Policy Conclusion**: Whether `10.0.0.1` applies the `~15 Mbps` cap per-MAC/per-IP or globally across the `TARGET_WIFI` VLAN/SSID **cannot be determined without a second authorized client device or administrator access**.

---

## 6. Legitimate Client-Side Optimizations & Before/After Benchmarks

Measured across 5 controlled states in [`optimization_benchmarks.json`](../data/optimization_benchmarks.json) and [`optimization_comparison.csv`](../data/optimization_comparison.csv):

| State | Configuration | GW RTT Avg / p95 (ms) | `1.1.1.1` Idle Avg (ms) | CF DL Avg / Max (Mbps) | CF UL (Mbps) | CF UL Retrans | UL Ping Loss / Avg | `iperf3` DL / UL (Mbps) | `iperf3` UL Retrans |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **`S0` (Baseline)** | `power_save on`, `bbr`, `powersave`, `noqueue` | `2.09 / 3.11` | `26.55` | `13.56 / 14.27` | `15.55` | `903` | `33.3% / 14.06 ms` | `6.82 / 5.41` | `2,674` |
| **`S1` (PS Off)** | `power_save off`, `bbr`, `powersave`, `noqueue` | **`1.90 / 2.65`** | **`9.82`** | **`13.82 / 14.65`** | **`16.12`** | `990` | `20.0% / 41.54 ms` | `0.52 / 5.58` | `1,086` |
| **`S2` (PS Off + CUBIC)** | `power_save off`, `cubic`, `powersave`, `noqueue` | `1.97 / 3.49` | `12.22` | `13.46 / 14.17` | `14.48` | **`74`** | `23.3% / 11.82 ms` | **`12.06 / 8.46`** | **`151`** |
| **`S3` (+ CPU Perf)** | `power_save off`, `cubic`, `performance`, `noqueue` | `25.98 / 53.20` | `11.35` | `13.57 / 14.45` | `14.32` | `73` | `26.7% / 10.04 ms` | `11.53 / 7.78` | `137` |
| **`S4` (+ fq_codel)** | `power_save off`, `cubic`, `performance`, `fq_codel` | `1.73 / 2.82` | `11.11` | `13.61 / 14.54` | `14.42` | `83` | `26.7% / 23.75 ms` | `5.77 / 7.16` | `68` |

### Evaluated Recommendations (Mechanism, Risks, Commands, Rollbacks)

1. **Disable Wi-Fi Power Save (`Applied & Persisted`)**
   * *Mechanism*: Eliminates 802.11 PSM radio sleep/TIM wakeups between beacons.
   * *Measured Gain*: Gateway RTT dropped `-9.3%` (`2.09 -> 1.90 ms`, `p95 3.11 -> 2.65 ms`), external idle RTT improved `26.55 -> 9.82 ms`, CF download `+1.9%` (`13.56 -> 13.82 Mbps`), CF upload `+3.6%` (`15.55 -> 16.12 Mbps`), DL retransmissions `-93.4%` (`243 -> 16`). Final post-persistence check (`task-192`) measured **`14.87 Mbps` DL**, `0%` packet loss.
   * *Risk*: Slight battery draw increase (`~0.2–0.5W`).
   * *Command*: `iw dev wlo1 set power_save off && nmcli connection modify TARGET_WIFI 802-11-wireless.powersave 2`
   * *Rollback*: `iw dev wlo1 set power_save on && nmcli connection modify TARGET_WIFI 802-11-wireless.powersave 0`

2. **Prefer 5 GHz Band (`Applied & Persisted`)**
   * *Mechanism*: Prevents roaming to 20 MHz 2.4 GHz (`144.4 Mbit/s` PHY) while preserving automatic 5 GHz BSSID roaming (avoiding `-67 dBm` weak APs that showed `40` retries and `14.09 ms` max gateway RTT).
   * *Risk*: Won't fall back to 2.4 GHz at extreme range unless cleared.
   * *Command*: `nmcli connection modify TARGET_WIFI 802-11-wireless.band a`
   * *Rollback*: `nmcli connection modify TARGET_WIFI 802-11-wireless.band ""`

3. **CUBIC vs. BBR on Policed 15 Mbps Uploads (`Optional Trade-off`)**
   * *Mechanism*: `BBR` probes past the 15 Mbps policer causing retransmission storms (`903–990` on CF UL, `2,674` on `iperf3` UL); `CUBIC` backs off cleanly on loss.
   * *Measured Effect*: `CUBIC` cut CF UL retransmissions **`-92.5%`** (`990 -> 74`), cut upload loaded latency **`-71.5%`** (`41.54 -> 11.82 ms`), and boosted long-RTT `iperf3` TCP UL **`+56.5%`** (`5.41 -> 8.46 Mbps`) and DL (`6.82 -> 12.06 Mbps`). `BBR` in `/etc/sysctl.d/99-net-fast.conf` was left intact by default because it yielded slightly higher local Cloudflare peak (`16.12 vs 14.48 Mbps` UL).
   * *Command*: `sysctl -w net.ipv4.tcp_congestion_control=cubic` | *Rollback*: `sysctl -w net.ipv4.tcp_congestion_control=bbr`

4. **Rolled Back / Not Recommended**: CPU `performance` governor (`S3`), extra `tc fq_codel` on `wlo1` (`S4`), DNS change (`10.0.0.53` at `13.72 ms` already beats `1.1.1.1` / `8.8.8.8`), and MTU changes (1500 PMTUD already clean) were verified neutral/unnecessary and rolled back.

---

## 7. Isolated Controlled Laboratory & Policy-Robustness Results

Executed completely inside isolated `ip netns` (`lab_srv`, `lab_rtr`, `lab_cli1`, `lab_cli2`) with `tc` and `mac80211_hwsim` ([`lab_results.json`](../data/lab_results.json), [`lab_summary.csv`](../data/lab_summary.csv)):

| Experiment | Expected (Mbps) | Measured (Mbps) | Client Identifiability |
|---|---:|---:|---|
| `1_unrestricted_wired_veth` | Uncapped | `86,582.01` | Uncapped `veth` baseline |
| `2a_global_cap_20m_solo` | `20.0` | `18.87` | Indistinguishable from per-device without 2nd client |
| `2b_global_cap_20m_concurrent_2cli` | `10.0` ea | `15.37 + 6.55 = 21.92` | Requires 2nd client or router counters |
| `3_per_device_cap_15m_vs_40m` | `15.0 / 40.0` | `14.33 / 38.27` | Requires 2nd client or router counters |
| `4_qos_priority_high_vs_low` | `25.0` prio1 | `23.76` vs `10.22` | Identifiable by multi-port/DSCP differential |
| `5a_wireless_hwsim_24ghz_ht20` | `70.0` | `66.74` | Observable via `iw` PHY/rate |
| `5b_wireless_hwsim_5ghz_vht80` | `450.0` | `429.84` | Observable via `iw` PHY/rate |
| `5c_wireless_weak_signal_8m_jitter` | `8.0` | `7.34` | Observable via RSSI/MCS/retries/jitter |
| `5d_wireless_congested_airtime` | `20.0` | `17.82` | Observable via BSS util & jitter |
| `6a/6b_packet_loss_3pct_40ms` | `100.0` | `84.91` (1s) / `88.75` (4s) | Loss + retransmissions visible |
| `10D_hardened_15m_vs_4stream_tcp` | `15.0` | **`13.98`** | Robust: multi-stream TCP stays clamped |
| `10D_hardened_15m_vs_35m_udp` | `15.0` | **`14.58`** (`31.84%` loss) | Robust: UDP excess dropped cleanly |
| `10D_weak_dscp_trust_normal` vs `ef` | `15.0` | `14.33` vs **`95.40`** | Weakness: trusting client DSCP `0xb8` leaks to 100M class |
| `10D_weak_single_ip_filter_alias` | `15.0` | **`95.41`** | Weakness: `/32`-only IP filter without VLAN/L2 leaks alias IP |

---

## 8. Cap Removal Feasibility & Administrator Configuration Plan

* **Cap Removal Feasibility**:
  * **Client-side (`power_save off`, `band a`, `CUBIC`)**: Implemented/verified locally; improves Wi-Fi latency and TCP stability (`>92%` fewer retransmits) but **cannot** lift the `~15 Mbps` upstream shaper.
  * **Upstream `~15 Mbps` Shaper (`10.0.0.1` / WLC / ISP)**: Removal requires **authorized router/controller administrator access** (or ISP plan change if physical WAN lines are capped at 15 Mbps). Without credentials, client-side removal is **not technically or legitimately possible**.
* **Additional Evidence Available With Router Admin Access**: Firewall traffic-shaping rules & hit counters on `10.0.0.1` (`REDACTED_GW_SERIAL`), per-WAN interface throughput (`ISP-A` vs `ISP-B` raw links), Ruckus WLC per-SSID/per-client rate profiles, and router DHCP/NAT table.
* **Separate Optional Plan for an Owner-Administered Router (Do Not Execute Without Access/Approval)**:
  1. Inspect active traffic-shaper policies on the gateway/firewall (`10.0.0.0/20`) and measure raw WAN speeds directly from the router to confirm physical `ISP-A`/`ISP-B` headroom.
  2. Replace hard tail-drop 15 Mbps policers with **SQM (`CAKE` or `HTB + fq_codel`)** tuned to `85–95%` of verified WAN capacity (e.g., `cake bandwidth <rate>mbit diffserv4 dual-dsthost/dual-srchost nat`) so bufferbloat and upload packet loss drop to near zero.
  3. For per-device / admin tiering, bind authorized admin MACs via static DHCP + firewall/VLAN segmentation (preferably a dedicated **WPA3/802.1X Admin SSID/VLAN**) rather than trusting client DSCP or unauthenticated IP filters.

---

## 9. Summary Research Verdicts

1. **Is a speed cap present?** **YES** — Confirmed by direct measurement (`~15.0 Mbps` symmetric steady-state ceiling with a `~1.9 MB` initial token-bucket burst peaking at `56.27 Mbps`).
2. **Can its enforcement mechanism be identified?** **PARTIALLY** — Identified as an upstream token-bucket shaper/policer sitting above the Wi-Fi AP/band layer and (strongly indicated) ahead of the multi-WAN ISP split on `10.0.0.1` (`REDACTED_GW_SERIAL`). Exact per-device vs. subnet rule requires admin access.
3. **Can it be removed using client-side configuration?** **NO** — Verified across `power_save off`, `BBR` vs `CUBIC`, CPU governor, `fq_codel`, 2.4 GHz vs 5 GHz, and 1/4/8 streams.
4. **Does removal require router administration?** **YES** (strongly indicated, since both ISP-A and ISP-B WAN paths hit the identical 15 Mbps envelope).
5. **Does removal require an ISP-side change?** **POSSIBLE / UNVERIFIED** — Depends on whether the raw `ISP-A` and `ISP-B` circuits behind `10.0.0.1` are provisioned above 15 Mbps (requires router-side measurement).
6. **Has the measured throughput actually increased?** **MARGINAL ON LOCAL CDN / YES ON LONG-RTT TCP & STABILITY** — Disabling `power_save` raised Cloudflare DL/UL averages slightly (`13.56 -> 13.82 Mbps` DL, `15.55 -> 16.12 Mbps` UL; post-persistence `14.87 Mbps` DL), lowered idle GW latency (`2.09 -> 1.90 ms`) and `1.1.1.1` latency (`26.55 -> 9.82 ms`). Switching to `CUBIC` increased long-RTT `iperf3` TCP UL **`+56.5%`** (`5.41 -> 8.46 Mbps`) and DL (`6.82 -> 12.06 Mbps`) while cutting upload retransmissions **`>92%`**. The upstream `~15 Mbps` cap itself was **not** removed.
7. **What is the remaining technical limitation?** The **upstream `~15.0 Mbps` symmetric bandwidth policy** (plus occasional `3–5 Mbps` background traffic from running desktop applications).

---

## 10. Technical Limitations, Uncertainty & Recommended Next Experiments

* **Remaining Uncertainty**: Cannot isolate per-MAC/per-IP vs. SSID/VLAN-wide enforcement or measure raw per-ISP WAN capacity without a second authorized client device and gateway admin access.
* **Recommended Next Experiments**:
  1. Benchmark a second authorized device simultaneously on `TARGET_WIFI` (`iperf3`/Cloudflare) to determine if total throughput splits (`7.5 + 7.5 = 15 Mbps`, router/SSID-wide) or stays `15 + 15 = 30 Mbps` (per-device cap).
  2. Repeat `baseline_suite.py` at off-peak hours (e.g., `03:00`) via the FastAPI scheduler/history DB to test time-of-day variance.
  3. With router owner access, test WAN speed directly from `10.0.0.1` and replace the tail-drop policer with `CAKE` SQM.

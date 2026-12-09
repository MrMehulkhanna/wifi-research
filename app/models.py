"""Pydantic schemas for network telemetry, active benchmarks, and rate-limit diagnostics."""

from __future__ import annotations

from typing import Any, Optional
from pydantic import BaseModel, Field


class InterfaceInfo(BaseModel):
    name: str
    operstate: str
    mac: str
    permaddr: Optional[str] = None
    is_locally_administered: bool = False
    mtu: int
    ipv4: list[str] = Field(default_factory=list)
    ipv6: list[str] = Field(default_factory=list)
    qdisc: Optional[str] = None
    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_packets: int = 0
    tx_packets: int = 0
    tx_dropped: int = 0


class WifiStatus(BaseModel):
    interface: str
    connected: bool
    ssid: Optional[str] = None
    bssid: Optional[str] = None
    freq_mhz: Optional[float] = None
    channel: Optional[int] = None
    channel_width_mhz: Optional[int] = None
    signal_dbm: Optional[int] = None
    signal_avg_dbm: Optional[int] = None
    noise_dbm: Optional[int] = None
    snr_db: Optional[int] = None
    rx_bitrate_mbps: Optional[float] = None
    tx_bitrate_mbps: Optional[float] = None
    expected_throughput_mbps: Optional[float] = None
    mcs_info: Optional[str] = None
    power_save: Optional[str] = None
    tx_retries: Optional[int] = None
    tx_failed: Optional[int] = None
    beacon_loss: Optional[int] = None
    bss_stations: Optional[int] = None
    bss_channel_util_pct: Optional[float] = None
    regdom: Optional[str] = None


class NetworkStatus(BaseModel):
    timestamp: str
    nm_state: str
    connectivity: str
    active_connection: Optional[str] = None
    default_gateway: Optional[str] = None
    gateway_mac: Optional[str] = None
    dns_servers: list[str] = Field(default_factory=list)
    tcp_congestion_control: Optional[str] = None
    local_tc_cap_detected: bool = False
    wifi: WifiStatus


class NetworkMetrics(BaseModel):
    timestamp: str
    gateway_rtt_ms: Optional[float] = None
    gateway_jitter_ms: Optional[float] = None
    gateway_loss_pct: Optional[float] = None
    external_rtt_ms: Optional[float] = None
    external_jitter_ms: Optional[float] = None
    external_loss_pct: Optional[float] = None
    live_rx_mbps: float = 0.0
    live_tx_mbps: float = 0.0
    tcp_retrans_segs: int = 0
    tcp_out_segs: int = 0
    signal_dbm: Optional[int] = None
    tx_bitrate_mbps: Optional[float] = None
    rx_bitrate_mbps: Optional[float] = None


class SpeedTestRequest(BaseModel):
    endpoint_url: str = Field(
        default="https://speed.cloudflare.com/__down?bytes=50000000",
        description="Uncapped HTTP/HTTPS download test endpoint",
    )
    upload_url: str = Field(default="https://speed.cloudflare.com/__up")
    duration_s: int = Field(default=8, ge=2, le=30)
    parallel_streams: int = Field(default=1, ge=1, le=8)
    measure_upload: bool = True


class IperfRequest(BaseModel):
    host: Optional[str] = Field(default=None, description="Optional explicit iperf3 server hostname/IP")
    port: int = Field(default=5201, ge=1, le=65535)
    duration_s: int = Field(default=6, ge=2, le=20)
    parallel: int = Field(default=1, ge=1, le=8)
    reverse: bool = Field(default=True, description="True = download (-R), False = upload")
    udp: bool = False
    udp_bitrate: Optional[str] = Field(
        default=None,
        description="UDP target rate only when udp=True (e.g. '35M'); never imposes TCP caps.",
    )


class TestHistoryEntry(BaseModel):
    id: Optional[int] = None
    timestamp: str
    test_type: str
    target: str
    download_mbps: Optional[float] = None
    upload_mbps: Optional[float] = None
    rtt_ms: Optional[float] = None
    jitter_ms: Optional[float] = None
    loss_pct: Optional[float] = None
    tcp_retrans: Optional[int] = None
    wifi_signal_dbm: Optional[int] = None
    phy_rate_mbps: Optional[float] = None
    details: dict[str, Any] = Field(default_factory=dict)

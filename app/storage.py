"""Async SQLite persistence for network test history and live telemetry samples."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import aiosqlite

from .models import NetworkMetrics, TestHistoryEntry

DATA_DIR = Path("/home/mk/wifi-research/data")
DB_PATH = DATA_DIR / "telemetry.db"


async def init_db() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS test_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                test_type TEXT NOT NULL,
                target TEXT NOT NULL,
                download_mbps REAL,
                upload_mbps REAL,
                rtt_ms REAL,
                jitter_ms REAL,
                loss_pct REAL,
                tcp_retrans INTEGER,
                wifi_signal_dbm INTEGER,
                phy_rate_mbps REAL,
                details_json TEXT NOT NULL
            )
            """
        )
        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS metric_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                gateway_rtt_ms REAL,
                gateway_jitter_ms REAL,
                gateway_loss_pct REAL,
                external_rtt_ms REAL,
                external_loss_pct REAL,
                live_rx_mbps REAL,
                live_tx_mbps REAL,
                signal_dbm INTEGER,
                tx_bitrate_mbps REAL
            )
            """
        )
        await db.commit()
        cur = await db.execute("SELECT COUNT(*) FROM test_history")
        row = await cur.fetchone()
        if row and row[0] == 0:
            await _seed_measured_history(db)


async def _seed_measured_history(db: aiosqlite.Connection) -> None:
    """Seed SQLite exclusively from real measured diagnostic JSON files."""
    entries: list[TestHistoryEntry] = []

    b_file = DATA_DIR / "baseline_results.json"
    if b_file.exists():
        b = json.loads(b_file.read_text(encoding="utf-8"))
        ts = b.get("started_at", "")
        wifi_b = b.get("wifi_before", {})
        sig = wifi_b.get("signal_dbm")
        phy = wifi_b.get("tx_bitrate_mbps")
        for s in b.get("stream_scaling", []):
            entries.append(
                TestHistoryEntry(
                    timestamp=ts,
                    test_type=f"baseline_curl_{s['streams']}stream",
                    target=s["url"],
                    download_mbps=s["aggregate_mbps"],
                    tcp_retrans=s["tcp_delta"]["retrans_segs"],
                    wifi_signal_dbm=sig,
                    phy_rate_mbps=phy,
                    details=s["tcp_delta"],
                )
            )
        for st in b.get("speedtest_cli", []):
            if "download_mbps" in st:
                entries.append(
                    TestHistoryEntry(
                        timestamp=st.get("timestamp") or ts,
                        test_type="baseline_speedtest_cli",
                        target=f"{st.get('server_sponsor')} ({st.get('server_id')})",
                        download_mbps=st.get("download_mbps"),
                        upload_mbps=st.get("upload_mbps"),
                        wifi_signal_dbm=sig,
                        phy_rate_mbps=phy,
                        details={"client_ip": st.get("client_ip"), "isp": st.get("client_isp")},
                    )
                )

    c_file = DATA_DIR / "cap_verification.json"
    if c_file.exists():
        c = json.loads(c_file.read_text(encoding="utf-8"))
        ts = c.get("timestamp", "")
        for name, item in c.get("iperf3", {}).items():
            if "error" in item:
                continue
            is_dl = "_dl_" in name
            entries.append(
                TestHistoryEntry(
                    timestamp=ts,
                    test_type=f"baseline_iperf3_{name}",
                    target=item.get("host", "unknown"),
                    download_mbps=item.get("recv_mbps") if is_dl else None,
                    upload_mbps=item.get("recv_mbps") if not is_dl else None,
                    jitter_ms=item.get("jitter_ms"),
                    loss_pct=item.get("lost_percent"),
                    tcp_retrans=item.get("retransmits"),
                    details={"intervals_mbps": item.get("intervals_mbps")},
                )
            )

    o_file = DATA_DIR / "optimization_benchmarks.json"
    if o_file.exists():
        o = json.loads(o_file.read_text(encoding="utf-8"))
        ts = o.get("timestamp", "")
        for st in o.get("states", []):
            cfg = st.get("config", {})
            entries.append(
                TestHistoryEntry(
                    timestamp=ts,
                    test_type=f"opt_{st['state']}",
                    target="speed.cloudflare.com",
                    download_mbps=st["cf_download"]["avg_mbps"],
                    upload_mbps=st["cf_upload"]["upload_mbps"],
                    rtt_ms=st["gw_ping"]["avg_ms"],
                    jitter_ms=st["gw_ping"]["mdev_ms"],
                    loss_pct=st["cf_upload"]["loaded_ping_1111"]["loss_pct"],
                    tcp_retrans=st["cf_upload"]["tcp_info"].get("total_retrans"),
                    wifi_signal_dbm=cfg.get("signal_dbm"),
                    phy_rate_mbps=cfg.get("tx_mbps"),
                    details={"power_save": cfg.get("power_save"), "tcp_cc": cfg.get("tcp_cc")},
                )
            )

    for e in entries:
        await db.execute(
            """
            INSERT INTO test_history
            (timestamp, test_type, target, download_mbps, upload_mbps, rtt_ms, jitter_ms, loss_pct, tcp_retrans, wifi_signal_dbm, phy_rate_mbps, details_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                e.timestamp,
                e.test_type,
                e.target,
                e.download_mbps,
                e.upload_mbps,
                e.rtt_ms,
                e.jitter_ms,
                e.loss_pct,
                e.tcp_retrans,
                e.wifi_signal_dbm,
                e.phy_rate_mbps,
                json.dumps(e.details),
            ),
        )
    await db.commit()


async def insert_test_result(entry: dict[str, Any]) -> int:
    async with aiosqlite.connect(DB_PATH) as db:
        cur = await db.execute(
            """
            INSERT INTO test_history
            (timestamp, test_type, target, download_mbps, upload_mbps, rtt_ms, jitter_ms, loss_pct, tcp_retrans, wifi_signal_dbm, phy_rate_mbps, details_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry["timestamp"],
                entry["test_type"],
                entry["target"],
                entry.get("download_mbps"),
                entry.get("upload_mbps"),
                entry.get("rtt_ms"),
                entry.get("jitter_ms"),
                entry.get("loss_pct"),
                entry.get("tcp_retrans"),
                entry.get("wifi_signal_dbm"),
                entry.get("phy_rate_mbps"),
                json.dumps(entry.get("details", {})),
            ),
        )
        await db.commit()
        return cur.lastrowid or 0


async def get_test_history(limit: int = 100) -> list[TestHistoryEntry]:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute(
            "SELECT * FROM test_history ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        rows = await cur.fetchall()
        return [
            TestHistoryEntry(
                id=r["id"],
                timestamp=r["timestamp"],
                test_type=r["test_type"],
                target=r["target"],
                download_mbps=r["download_mbps"],
                upload_mbps=r["upload_mbps"],
                rtt_ms=r["rtt_ms"],
                jitter_ms=r["jitter_ms"],
                loss_pct=r["loss_pct"],
                tcp_retrans=r["tcp_retrans"],
                wifi_signal_dbm=r["wifi_signal_dbm"],
                phy_rate_mbps=r["phy_rate_mbps"],
                details=json.loads(r["details_json"] or "{}"),
            )
            for r in rows
        ]


async def insert_metric_sample(m: NetworkMetrics) -> None:
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            """
            INSERT INTO metric_samples
            (timestamp, gateway_rtt_ms, gateway_jitter_ms, gateway_loss_pct, external_rtt_ms, external_loss_pct, live_rx_mbps, live_tx_mbps, signal_dbm, tx_bitrate_mbps)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                m.timestamp,
                m.gateway_rtt_ms,
                m.gateway_jitter_ms,
                m.gateway_loss_pct,
                m.external_rtt_ms,
                m.external_loss_pct,
                m.live_rx_mbps,
                m.live_tx_mbps,
                m.signal_dbm,
                m.tx_bitrate_mbps,
            ),
        )
        await db.commit()


async def get_metric_samples(limit: int = 60) -> list[dict[str, Any]]:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute("SELECT * FROM metric_samples ORDER BY id DESC LIMIT ?", (limit,))
        rows = [dict(r) for r in await cur.fetchall()]
        rows.reverse()
        return rows

"""Integration tests for FastAPI endpoints, SQLite seeding, and WebSocket telemetry."""

from __future__ import annotations

import http.server
import subprocess
import sys
import threading
import time
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, "/home/mk/wifi-research")
from app.main import app  # noqa: E402


def test_dashboard_and_plotly_static() -> None:
    with TestClient(app) as client:
        r_html = client.get("/")
        assert r_html.status_code == 200
        assert "Wi-Fi Bandwidth Investigation" in r_html.text
        assert "/static/plotly.min.js" in r_html.text

        r_js = client.get("/static/plotly.min.js")
        assert r_js.status_code == 200
        assert len(r_js.content) > 100000


def test_all_network_and_analysis_get_endpoints() -> None:
    with TestClient(app) as client:
        r_status = client.get("/api/network/status")
        assert r_status.status_code == 200
        st = r_status.json()
        assert st["local_tc_cap_detected"] is False
        assert st["wifi"]["interface"] == "wlo1"

        r_if = client.get("/api/network/interfaces")
        assert r_if.status_code == 200
        names = [x["name"] for x in r_if.json()]
        assert "wlo1" in names

        r_wifi = client.get("/api/network/wifi")
        assert r_wifi.status_code == 200
        assert r_wifi.json()["connected"] is True

        r_met = client.get("/api/network/metrics?with_ping=false")
        assert r_met.status_code == 200
        assert "live_rx_mbps" in r_met.json()

        r_hist = client.get("/api/tests/history?limit=50")
        assert r_hist.status_code == 200
        assert len(r_hist.json()) >= 5

        r_rl = client.get("/api/analysis/rate-limit")
        assert r_rl.status_code == 200
        assert r_rl.json()["speed_cap_detected"] is True

        r_dp = client.get("/api/analysis/device-policy")
        assert r_dp.status_code == 200
        wlo1_iface = next(x for x in r_if.json() if x["name"] == "wlo1")
        assert r_dp.json()["current_mac"] == wlo1_iface["mac"]

        r_rec = client.get("/api/analysis/recommendations")
        assert r_rec.status_code == 200
        assert len(r_rec.json()["client_side_recommendations"]) >= 3

        r_rep = client.get("/api/analysis/report")
        assert r_rep.status_code == 200
        assert len(r_rep.json()["lab_experiments"]) >= 10


class _PayloadHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        payload = b"0" * (16 * 1024 * 1024)
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def test_post_speed_and_local_iperf_and_websocket() -> None:
    # Start isolated local iperf3 + HTTP test servers on 127.0.0.1 for deterministic offline testing
    srv = subprocess.Popen(["iperf3", "-s", "-p", "15201", "-1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _PayloadHandler)
    http_port = httpd.server_address[1]
    t_http = threading.Thread(target=httpd.serve_forever, daemon=True)
    t_http.start()
    time.sleep(0.3)
    try:
        with TestClient(app) as client:
            r_ipf = client.post(
                "/api/tests/iperf",
                json={"host": "127.0.0.1", "port": 15201, "duration_s": 2, "parallel": 1, "reverse": True},
            )
            assert r_ipf.status_code == 200
            ipf = r_ipf.json()
            assert ipf["test_type"] == "iperf3_tcp"
            assert ipf["download_mbps"] > 100.0  # confirms no artificial client speed cap!

            r_spd = client.post(
                "/api/tests/speed",
                json={
                    "endpoint_url": f"http://127.0.0.1:{http_port}/payload.bin",
                    "duration_s": 3,
                    "parallel_streams": 1,
                    "measure_upload": False,
                },
            )
            assert r_spd.status_code == 200
            spd = r_spd.json()
            assert spd["test_type"] == "curl_speed"
            assert spd["download_mbps"] > 100.0
            assert spd["details"]["http_codes"] == ["200"]

            with client.websocket_connect("/ws/telemetry") as ws:
                msg = ws.receive_json()
                assert "live_rx_mbps" in msg
                assert "signal_dbm" in msg
    finally:
        httpd.shutdown()
        httpd.server_close()
        srv.terminate()
        srv.wait(timeout=5)

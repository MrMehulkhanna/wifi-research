"""FastAPI backend and WebSocket telemetry server for Wi-Fi diagnostics & rate-limit forensics.

Binds strictly to 127.0.0.1 by default. Imposes zero artificial client-side bandwidth caps.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import plotly
import uvicorn
from fastapi import FastAPI, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse

from .analysis import (
    analyze_device_policy,
    analyze_rate_limits,
    build_full_report_payload,
    get_recommendations,
)
from .collectors import (
    collect_interfaces,
    collect_metrics,
    collect_network_status,
    collect_wifi_status,
    execute_iperf_test,
    execute_speed_test,
)
from .models import (
    InterfaceInfo,
    IperfRequest,
    NetworkMetrics,
    NetworkStatus,
    SpeedTestRequest,
    TestHistoryEntry,
    WifiStatus,
)
from .storage import (
    get_metric_samples,
    get_test_history,
    init_db,
    insert_metric_sample,
    insert_test_result,
)

APP_DIR = Path(__file__).resolve().parent
TEMPLATE_PATH = APP_DIR / "templates" / "dashboard.html"
PLOTLY_JS_PATH = Path(plotly.__file__).resolve().parent / "package_data" / "plotly.min.js"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await init_db()
    yield


app = FastAPI(
    title="Wi-Fi Bandwidth & Rate-Limit Research Platform",
    version="1.0.0",
    lifespan=lifespan,
)


@app.get("/", response_class=HTMLResponse)
async def dashboard() -> HTMLResponse:
    return HTMLResponse(TEMPLATE_PATH.read_text(encoding="utf-8"))


@app.get("/static/plotly.min.js")
async def serve_plotly_js() -> FileResponse:
    return FileResponse(PLOTLY_JS_PATH, media_type="application/javascript")


@app.get("/api/network/status", response_model=NetworkStatus)
async def api_network_status() -> NetworkStatus:
    return await asyncio.to_thread(collect_network_status)


@app.get("/api/network/interfaces", response_model=list[InterfaceInfo])
async def api_network_interfaces() -> list[InterfaceInfo]:
    return await asyncio.to_thread(collect_interfaces)


@app.get("/api/network/wifi", response_model=WifiStatus)
async def api_network_wifi() -> WifiStatus:
    return await asyncio.to_thread(collect_wifi_status)


@app.get("/api/network/metrics", response_model=NetworkMetrics)
async def api_network_metrics(with_ping: bool = Query(default=True)) -> NetworkMetrics:
    metrics = await asyncio.to_thread(collect_metrics, "wlo1", with_ping)
    await insert_metric_sample(metrics)
    return metrics


@app.get("/api/metrics/series")
async def api_metrics_series(limit: int = Query(default=60, ge=1, le=500)) -> list[dict[str, Any]]:
    return await get_metric_samples(limit)


@app.post("/api/tests/speed", response_model=TestHistoryEntry)
async def api_run_speed_test(req: SpeedTestRequest) -> TestHistoryEntry:
    result = await asyncio.to_thread(
        execute_speed_test,
        req.endpoint_url,
        req.upload_url,
        req.duration_s,
        req.parallel_streams,
        req.measure_upload,
    )
    row_id = await insert_test_result(result)
    return TestHistoryEntry(id=row_id, **result)


@app.post("/api/tests/iperf", response_model=TestHistoryEntry)
async def api_run_iperf_test(req: IperfRequest) -> TestHistoryEntry:
    result = await asyncio.to_thread(
        execute_iperf_test,
        req.host,
        req.port,
        req.duration_s,
        req.parallel,
        req.reverse,
        req.udp,
        req.udp_bitrate,
    )
    row_id = await insert_test_result(result)
    return TestHistoryEntry(id=row_id, **result)


@app.get("/api/tests/history", response_model=list[TestHistoryEntry])
async def api_test_history(limit: int = Query(default=100, ge=1, le=500)) -> list[TestHistoryEntry]:
    return await get_test_history(limit)


@app.get("/api/analysis/rate-limit")
async def api_analysis_rate_limit() -> dict[str, Any]:
    return await asyncio.to_thread(analyze_rate_limits)


@app.get("/api/analysis/device-policy")
async def api_analysis_device_policy() -> dict[str, Any]:
    return await asyncio.to_thread(analyze_device_policy)


@app.get("/api/analysis/recommendations")
async def api_analysis_recommendations() -> dict[str, Any]:
    return await asyncio.to_thread(get_recommendations)


@app.get("/api/analysis/report")
async def api_analysis_report() -> dict[str, Any]:
    return await asyncio.to_thread(build_full_report_payload)


@app.websocket("/ws/telemetry")
async def ws_telemetry(websocket: WebSocket) -> None:
    await websocket.accept()
    tick = 0
    try:
        while True:
            # Ping every 3rd tick (~6s) to keep idle probe load minimal
            metrics = await asyncio.to_thread(collect_metrics, "wlo1", (tick % 3 == 0))
            if tick % 3 == 0:
                await insert_metric_sample(metrics)
            await websocket.send_json(metrics.model_dump())
            tick += 1
            await asyncio.sleep(2.0)
    except WebSocketDisconnect:
        return


def main() -> None:
    uvicorn.run("app.main:app", host="127.0.0.1", port=8788, reload=False)


if __name__ == "__main__":
    main()

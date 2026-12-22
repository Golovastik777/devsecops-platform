"""Prometheus metrics.

Served on a separate port (METRICS_PORT, 9100 in the image) so /metrics is never reachable
through the public ingress; the NetworkPolicy lets only the monitoring namespace scrape it.
"""
from __future__ import annotations

import threading

from prometheus_client import Counter, Histogram, start_http_server

# Label names must not repeat the target labels of the Prometheus Operator (see the test): Prometheus
# renames a clashing "endpoint" to "exported_endpoint", and queries by the original name find nothing.
REQUESTS = Counter("kb_assistant_requests", "HTTP requests", ["route", "method", "status"])
LATENCY = Histogram(
    "kb_assistant_request_duration_seconds",
    "Request latency",
    ["route"],
    buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10),
)
GUARDRAIL = Counter("kb_assistant_guardrail_events", "Guardrail decisions", ["layer", "action"])
RATE_LIMITED = Counter("kb_assistant_rate_limited", "Requests rejected by the rate limiter")

# Known series exist with the value 0 from the start. Otherwise a series is born with its first event
# already counted, and rate()/increase() never see that event: the prompt-leak alert would miss the
# first leak in every pod.
LATENCY.labels(route="/api/v1/ask")
for _status in ("200", "400", "429", "500"):
    REQUESTS.labels(route="/api/v1/ask", method="POST", status=_status)
for _layer, _action in (("input", "block"), ("retrieval", "sanitize"), ("output", "block"), ("output", "redact")):
    GUARDRAIL.labels(layer=_layer, action=_action)

# Unknown paths (scanners, typos) collapse into one label value so they cannot blow up cardinality.
KNOWN_ROUTES = {"/", "/healthz", "/api/v1/ask"}

_lock = threading.Lock()
_started_port: int | None = None


def route_label(path: str) -> str:
    return path if path in KNOWN_ROUTES else "other"


def start_metrics_server(port: int) -> None:
    global _started_port
    with _lock:
        if _started_port is None:
            start_http_server(port)
            _started_port = port

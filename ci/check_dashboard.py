#!/usr/bin/env python3
"""Check a provisioned Grafana dashboard the way a user sees it: run the query of every panel
through Grafana and require data. Also require the guardrail events in Loki, which proves the
whole log path: app stdout -> Vector -> Loki -> Grafana. Standard library only."""
import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request

BLOCKED_EVENTS = '{namespace="kb-assistant", container="app"} | json | event="guardrail_block"'


class Grafana:
    def __init__(self, url: str, password: str, user: str = "admin"):
        self.url = url.rstrip("/")
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.headers = {"Authorization": f"Basic {token}", "Content-Type": "application/json"}

    def call(self, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(self.url + path, data=data, headers=self.headers)
        with urllib.request.urlopen(request, timeout=15) as response:  # nosemgrep: dynamic-urllib-use-detected
            return json.load(response)

    def query(self, target: dict, minutes: int = 15) -> list[dict]:
        """Data frames for one panel target."""
        query = {"queryType": "range", "range": True, "intervalMs": 15000, "maxDataPoints": 200, "maxLines": 100} | target
        ref = query["refId"]
        reply = self.call("/api/ds/query", {"from": f"now-{minutes}m", "to": "now", "queries": [query]})
        result = reply["results"][ref]
        if result.get("error"):
            raise RuntimeError(result["error"])
        return result.get("frames", [])


def rows(frames: list[dict]) -> int:
    """Rows with a usable value: Prometheus answers NaN or null when there is nothing to show."""
    count = 0
    for frame in frames:
        columns = frame.get("data", {}).get("values", [])
        if len(columns) > 1:
            count += sum(value is not None and value == value for value in columns[1])
    return count


def panel_targets(dashboard: dict) -> list[tuple[str, dict]]:
    return [(panel["title"], target) for panel in dashboard["panels"] for target in panel.get("targets", [])]


def wait_rows(grafana: Grafana, target: dict, minimum: int, deadline: float) -> tuple[int, str]:
    while True:
        try:
            found, error = rows(grafana.query(target)), ""
        except (urllib.error.URLError, RuntimeError, KeyError) as exc:
            found, error = 0, str(exc)
        if found >= minimum or time.monotonic() > deadline:
            return found, error
        time.sleep(3)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True)
    parser.add_argument("--uid", required=True)
    parser.add_argument("--min-blocked", type=int, default=1, help="guardrail_block events expected in Loki")
    parser.add_argument("--timeout", type=int, default=150, help="seconds for all checks together")
    args = parser.parse_args()
    grafana = Grafana(args.url, os.environ["GRAFANA_PASSWORD"])
    deadline = time.monotonic() + args.timeout

    dashboard = None
    while dashboard is None:
        try:
            dashboard = grafana.call(f"/api/dashboards/uid/{args.uid}")["dashboard"]
        except urllib.error.URLError as exc:  # HTTPError 404 until the sidecar has loaded the ConfigMap
            if time.monotonic() > deadline:
                print(f"FAIL: dashboard {args.uid} is not provisioned: {exc}")
                return 1
            time.sleep(3)
    print(f"ok: dashboard '{dashboard['title']}' is provisioned, {len(dashboard['panels'])} panels")

    failed = False
    loki = {"refId": "A", "datasource": {"type": "loki", "uid": "loki"}, "expr": BLOCKED_EVENTS}
    checks = [(title, target, 1) for title, target in panel_targets(dashboard)]
    checks.append(("guardrail_block events in Loki", loki, args.min_blocked))
    for title, target, minimum in checks:
        found, error = wait_rows(grafana, target, minimum, deadline)
        ok = found >= minimum
        failed |= not ok
        print(f"{'ok' if ok else 'FAIL'}: {title} [{target['refId']}]: {found} rows{' - ' + error if error else ''}")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())

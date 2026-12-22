import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_dashboard import panel_targets, rows  # noqa: E402

CHART = Path(__file__).resolve().parents[2] / "deploy/helm/kb-assistant"


def frame(*columns):
    return {"data": {"values": list(columns)}}


def test_rows_ignores_null_nan_and_empty_frames():
    assert rows([frame([1, 2, 3], [0, None, float("nan")])]) == 1
    assert rows([frame([], []), frame([1]), {}]) == 0


def test_every_panel_has_a_query_on_a_provisioned_datasource():
    dashboard = json.loads((CHART / "files/dashboard.json").read_text())
    targets = panel_targets(dashboard)
    assert {title for title, _ in targets} == {panel["title"] for panel in dashboard["panels"]}
    assert {target["datasource"]["uid"] for _, target in targets} == {"prometheus", "loki"}
    assert len({panel["id"] for panel in dashboard["panels"]}) == len(dashboard["panels"])

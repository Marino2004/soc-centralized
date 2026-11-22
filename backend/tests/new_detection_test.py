import json
from datetime import date
from pathlib import Path

from src.services.daily_action_plan_service import DailyActionPlanService
from src.services.live_action_plan_service import LiveActionPlanService
from src.utils.new_detection import filter_new_today, parse_ts

DAY = date(2026, 11, 22)


def _bucket(cve, agent, detected_at):
    vuln = {"severity": "High"}
    if detected_at:
        vuln["detected_at"] = detected_at
    return {
        "key": {"cve": cve, "agent": agent},
        "details": {"hits": {"hits": [{"_source": {"agent": {"name": f"srv-{agent}"}, "data": {"vulnerability": vuln}}}]}},
    }


INVENTORY = [
    _bucket("CVE-OLD", "001", "2026-11-20T08:00:00.000Z"),
    _bucket("CVE-YESTERDAY", "001", "2026-11-21T23:59:59.000Z"),
    _bucket("CVE-TODAY-1", "001", "2026-11-22T00:00:00.000Z"),
    _bucket("CVE-TODAY-2", "002", "2026-11-22T14:30:00.000Z"),
    _bucket("CVE-TOMORROW", "002", "2026-11-23T00:00:00.000Z"),
    _bucket("CVE-NODATE", "003", None),
]


class FakeCollector:
    def __init__(self, buckets):
        self.buckets = buckets

    def get_vulnerabilities_by_agent(self, indices, page_size=1000):
        return json.loads(json.dumps(self.buckets))


def _service(cls, buckets):
    svc = cls.__new__(cls)
    svc._collector = FakeCollector(buckets)
    svc._source = svc.source = "states"
    svc._index_pattern = "x-{date}"
    return svc


def test_parse_ts_variants():
    assert parse_ts("2026-11-22T10:00:00Z").hour == 10
    assert parse_ts("2026-11-22T10:00:00.123Z") is not None
    assert parse_ts("n'importe quoi") is None
    assert parse_ts(None) is None


def test_filter_keeps_only_today_in_utc(monkeypatch):
    monkeypatch.delenv("DAILY_TZ", raising=False)
    kept, undated = filter_new_today(INVENTORY, DAY)
    assert [b["key"]["cve"] for b in kept] == ["CVE-TODAY-1", "CVE-TODAY-2"]
    assert undated == 1


def test_filter_uses_configured_timezone(monkeypatch):
    # Antananarivo = UTC+3 : « le 22 » commence le 21 à 21:00 UTC
    monkeypatch.setenv("DAILY_TZ", "Indian/Antananarivo")
    kept, _ = filter_new_today(INVENTORY, DAY)
    assert [b["key"]["cve"] for b in kept] == ["CVE-YESTERDAY", "CVE-TODAY-1", "CVE-TODAY-2"]


def test_unknown_timezone_falls_back_to_utc(monkeypatch):
    monkeypatch.setenv("DAILY_TZ", "Mars/Olympus")
    kept, _ = filter_new_today(INVENTORY, DAY)
    assert len(kept) == 2


def test_daily_json_only_new_and_full_inventory_kept_for_db(monkeypatch, tmp_path: Path):
    monkeypatch.delenv("DAILY_TZ", raising=False)
    monkeypatch.delenv("WAZUH_DAILY_NEW_ONLY", raising=False)
    svc = _service(DailyActionPlanService, INVENTORY)
    out, full = tmp_path / "data.json", tmp_path / "full.json"
    svc.generate_data_json(DAY, output_path=out, full_output_path=full)

    published = json.loads(out.read_text())
    assert published["meta"]["new_only"] is True
    assert published["meta"]["inventory_total"] == 6
    assert published["meta"]["total_buckets"] == 2
    assert len(published["aggregations"]["vulnerabilities_by_agent"]["buckets"]) == 2

    inventory = json.loads(full.read_text())
    assert len(inventory["aggregations"]["vulnerabilities_by_agent"]["buckets"]) == 6


def test_daily_json_full_snapshot_when_disabled(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("WAZUH_DAILY_NEW_ONLY", "false")
    svc = _service(DailyActionPlanService, INVENTORY)
    out = tmp_path / "data.json"
    svc.generate_data_json(DAY, output_path=out, full_output_path=tmp_path / "full.json")
    published = json.loads(out.read_text())
    assert published["meta"]["total_buckets"] == 6
    assert "new_only" not in published["meta"]
    assert not (tmp_path / "full.json").exists()


def test_live_only_adds_new_of_the_day(monkeypatch):
    monkeypatch.delenv("DAILY_TZ", raising=False)
    monkeypatch.delenv("WAZUH_DAILY_NEW_ONLY", raising=False)
    svc = _service(LiveActionPlanService, INVENTORY)
    payload = {"meta": {}, "aggregations": {"vulnerabilities_by_agent": {"buckets": [INVENTORY[2]]}}}
    new, _ = svc.detect_new(payload, DAY, indices_override=["x"])
    assert [b["key"]["cve"] for b in new] == ["CVE-TODAY-2"]

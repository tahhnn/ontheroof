"""Test engine tuong quan bang du lieu gia - khong can Indexer that.

Chay:  python -m pytest correlation/tests -q
Hoac:  python correlation/tests/test_engine.py
"""

from __future__ import annotations

import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from siem_correlator.engine import CorrelationEngine, build_filter  # noqa: E402
from siem_correlator.rules import load_rules  # noqa: E402

RULES_DIR = os.path.join(os.path.dirname(__file__), "..", "rules")


class FakeIndexer:
    """Tra ve ket qua agg dung theo thu tu cac lan search duoc goi."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.bodies = []

    def search(self, index, body):
        self.bodies.append(body)
        return self.responses.pop(0)


def _terms(buckets):
    return {"aggregations": {"keys": {"buckets": buckets}}}


def test_load_rules():
    rules = load_rules(RULES_DIR)
    assert rules, "phai nap duoc it nhat 1 rule"
    ids = {r.id for r in rules}
    assert "brute_force_then_success" in ids
    print(f"[OK] nap {len(rules)} rule")


def test_build_filter_range_suffix():
    clauses = build_filter({"rule.level__gte": 10, "rule.id": ["100110", "100111"]})
    assert {"range": {"rule.level": {"gte": 10}}} in clauses
    assert {"terms": {"rule.id": ["100110", "100111"]}} in clauses
    print("[OK] build_filter dich dung range va terms")


def test_threshold():
    rules = {r.id: r for r in load_rules(RULES_DIR)}
    rule = rules["mass_data_export_by_user"]
    empty_hits = {"hits": {"hits": []}}
    fake = FakeIndexer(
        [
            _terms(
                [
                    {"key": "nvhung", "doc_count": 7, "sample": empty_hits},
                    {"key": "ketoan1", "doc_count": 6, "sample": empty_hits},
                ]
            )
        ]
    )
    engine = CorrelationEngine(fake, "wazuh-alerts-*")
    findings = engine.run(rule, now=datetime(2026, 8, 25, 12, 0, tzinfo=timezone.utc))
    assert len(findings) == 2
    assert findings[0].key == "nvhung"
    assert "7 lan" in findings[0].to_document()["summary"]
    # min_doc_count phai duoc day xuong query, khong loc o phia client
    assert fake.bodies[0]["aggs"]["keys"]["terms"]["min_doc_count"] == 5
    print("[OK] threshold sinh finding va day min_doc_count xuong Indexer")


def test_distinct_respects_cardinality():
    rules = {r.id: r for r in load_rules(RULES_DIR)}
    rule = rules["impossible_travel"]  # min_cardinality = 3
    fake = FakeIndexer(
        [
            _terms(
                [
                    {
                        "key": "nvhung",
                        "doc_count": 5,
                        "values": {"buckets": [{"key": "10.0.0.1"}, {"key": "10.0.0.2"}, {"key": "1.2.3.4"}]},
                    },
                    {
                        "key": "ketoan1",
                        "doc_count": 4,
                        "values": {"buckets": [{"key": "10.0.0.9"}, {"key": "10.0.0.8"}]},
                    },
                ]
            )
        ]
    )
    engine = CorrelationEngine(fake, "wazuh-alerts-*")
    findings = engine.run(rule)
    assert [f.key for f in findings] == ["nvhung"], "ketoan1 chi co 2 IP nen phai bi loai"
    print("[OK] distinct ton trong min_cardinality")


def test_sequence_order():
    rules = {r.id: r for r in load_rules(RULES_DIR)}
    rule = rules["brute_force_then_success"]  # 2 stage, join theo data.srcip

    def bucket(key, first_ms, last_ms, count=1):
        return {
            "key": key,
            "doc_count": count,
            "first_seen": {"value": first_ms},
            "last_seen": {"value": last_ms},
        }

    t0 = 1_756_000_000_000
    fake = FakeIndexer(
        [
            # stage 1: do mat khau
            _terms([bucket("1.2.3.4", t0, t0 + 60_000, 9), bucket("5.6.7.8", t0 + 500_000, t0 + 600_000, 9)]),
            # stage 2: dang nhap thanh cong (5.6.7.8 thanh cong TRUOC khi do -> phai loai)
            _terms([bucket("1.2.3.4", t0 + 90_000, t0 + 90_000), bucket("5.6.7.8", t0, t0)]),
        ]
    )
    engine = CorrelationEngine(fake, "wazuh-alerts-*")
    findings = engine.run(rule)
    assert [f.key for f in findings] == ["1.2.3.4"]
    doc = findings[0].to_document()
    assert doc["severity"] == "critical"
    assert len(doc["evidence"]["stages"]) == 2
    print("[OK] sequence chi giu chuoi dung thu tu thoi gian")


def test_doc_id_stable():
    rules = {r.id: r for r in load_rules(RULES_DIR)}
    rule = rules["mass_data_export_by_user"]
    empty_hits = {"hits": {"hits": []}}
    now = datetime(2026, 8, 25, 12, 0, tzinfo=timezone.utc)
    ids = []
    for _ in range(2):
        fake = FakeIndexer([_terms([{"key": "nvhung", "doc_count": 7, "sample": empty_hits}])])
        ids.append(CorrelationEngine(fake, "wazuh-alerts-*").run(rule, now=now)[0].doc_id)
    assert ids[0] == ids[1], "chay lai cung cua so phai ra cung _id de khong nhan ban alert"
    print("[OK] doc_id tat dinh")


def test_doc_id_stable_across_bucket_boundary():
    """Hai lan quet nam hai ben moc chia o (06:00Z) van phai ra cung _id.

    Tai hien bug that: su kien luc 05:36Z, quet luc 05:59Z va 06:05Z tung sinh
    2 alert brute_force_then_success cho cung IP 198.51.100.9.
    """
    rules = {r.id: r for r in load_rules(RULES_DIR)}
    rule = rules["brute_force_then_success"]  # window 1800 -> o doi luc :00 va :30

    def bucket(key, first_ms, last_ms, count=1):
        return {
            "key": key,
            "doc_count": count,
            "first_seen": {"value": first_ms},
            "last_seen": {"value": last_ms},
        }

    fail_ms = int(datetime(2026, 9, 30, 5, 36, 4, tzinfo=timezone.utc).timestamp() * 1000)
    ok_ms = fail_ms + 16_000
    ids = []
    for now in (
        datetime(2026, 9, 30, 5, 59, 20, tzinfo=timezone.utc),
        datetime(2026, 9, 30, 6, 5, 21, tzinfo=timezone.utc),
    ):
        fake = FakeIndexer(
            [
                _terms([bucket("198.51.100.9", fail_ms, fail_ms + 14_000, 2)]),
                _terms([bucket("198.51.100.9", ok_ms, ok_ms)]),
            ]
        )
        finding = CorrelationEngine(fake, "wazuh-alerts-*").run(rule, now=now)[0]
        ids.append(finding.doc_id)
        assert finding.first_seen == datetime(2026, 9, 30, 5, 36, 4, tzinfo=timezone.utc)
    assert ids[0] == ids[1], "quet qua moc chia o khong duoc sinh alert moi cho cung vu tan cong"
    print("[OK] doc_id khong doi khi cua so truot qua moc chia o")


def test_threshold_first_seen_from_agg():
    rules = {r.id: r for r in load_rules(RULES_DIR)}
    rule = rules["mass_data_export_by_user"]
    first_ms = int(datetime(2026, 9, 30, 5, 36, 24, tzinfo=timezone.utc).timestamp() * 1000)
    fake = FakeIndexer(
        [
            _terms(
                [
                    {
                        "key": "nvhung",
                        "doc_count": 6,
                        "first_seen": {"value": first_ms},
                        "sample": {"hits": {"hits": []}},
                    }
                ]
            )
        ]
    )
    finding = CorrelationEngine(fake, "wazuh-alerts-*").run(rule)[0]
    assert "first_seen" in fake.bodies[0]["aggs"]["keys"]["aggs"]
    assert finding.to_document()["first_seen"] == "2026-09-30T05:36:24+00:00"
    print("[OK] threshold lay first_seen tu agg min @timestamp")


def test_dang_nhap_thanh_cong_gom_ca_ngoai_gio():
    """Rule con 100122/100123 (ngoai gio, cuoi tuan) thay alert cha 100110.

    Filter nao bat 'dang nhap thanh cong' bang 100110 thi phai bat ca 100122
    va 100123, neu khong chuoi chiem tai khoan ngoai gio se bi bo sot
    (FN do Recall ngay 18/10/2026 - Chu nhat).
    """
    filters = []
    for r in load_rules(RULES_DIR):
        filters.append((r.id, r.filter))
        filters.extend((f"{r.id}/{st.name}", st.filter) for st in r.stages)
    checked = 0
    for name, flt in filters:
        ids = flt.get("rule.id") or []
        if "100110" in ids:
            checked += 1
            missing = {"100122", "100123"} - set(ids)
            assert not missing, f"{name} thieu {sorted(missing)}"
    assert checked >= 4
    print(f"[OK] {checked} filter dang nhap thanh cong gom ca 100122/100123")


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    print("\nTat ca test da qua.")

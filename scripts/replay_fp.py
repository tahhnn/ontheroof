#!/usr/bin/env python3
"""Phat lai bo luat tuong quan HIEN TAI tren alert cu de do canh bao gia.

Correlator chi quet cua so [now - window, now]. Script nay goi cung engine nhung
dat "now" lui dan theo tung buoc (mac dinh 60 giay = POLL_INTERVAL), tu --start toi
--end, roi gom finding theo _id tat dinh - dung nhu correlator se sinh ra neu bo luat
nay da chay trong khoang do. KHONG ghi gi vao Indexer.

Dung khi sua bo luat sau khi da do FP: phat lai tren cung cua so log nen de biet ban
sua co sinh canh bao gia moi khong, khong phai cho them 30 ngay.

    python scripts/replay_fp.py --start 2026-10-18T13:40:10Z --end 2026-11-18T04:01:59Z

Bien moi truong giong correlator: INDEXER_URL, INDEXER_USERNAME, INDEXER_PASSWORD.
"""

from __future__ import annotations

import argparse
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "correlation"))

from siem_correlator.engine import CorrelationEngine  # noqa: E402
from siem_correlator.indexer import IndexerClient  # noqa: E402
from siem_correlator.rules import load_rules  # noqa: E402


def _dt(s: str) -> datetime:
    d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def replay_rule(engine: CorrelationEngine, rule, start: datetime, end: datetime, step: int):
    found = {}
    t = start + timedelta(seconds=rule.window)   # cua so dau tien nam tron trong khoang do
    while t <= end:
        for f in engine.run(rule, now=t):
            found.setdefault(f.doc_id, f)
        t += timedelta(seconds=step)
    return rule.id, list(found.values())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--start", required=True)
    ap.add_argument("--end", required=True)
    ap.add_argument("--step", type=int, default=60, help="giay giua hai lan quet (mac dinh 60)")
    ap.add_argument("--rules", default=os.path.join(os.path.dirname(__file__), "..", "correlation", "rules"))
    ap.add_argument("--index", default=os.getenv("ALERTS_INDEX", "wazuh-alerts-*"))
    args = ap.parse_args()

    start, end = _dt(args.start), _dt(args.end)
    client = IndexerClient(
        os.getenv("INDEXER_URL", "https://127.0.0.1:9200").rstrip("/"),
        os.getenv("INDEXER_USERNAME", "admin"),
        os.getenv("INDEXER_PASSWORD", ""),
        verify=False,
    )
    engine = CorrelationEngine(client, args.index)
    rules = load_rules(args.rules)
    hours = (end - start).total_seconds() / 3600
    print(f"Phat lai {len(rules)} luat tren {start.isoformat()} -> {end.isoformat()} "
          f"({hours:.2f} gio), buoc {args.step}s")

    with ThreadPoolExecutor(max_workers=len(rules)) as pool:
        results = list(pool.map(lambda r: replay_rule(engine, r, start, end, args.step), rules))

    total = 0
    for rule_id, findings in results:
        total += len(findings)
        print(f"  {rule_id:32s} {len(findings)}")
        for f in sorted(findings, key=lambda x: x.anchor):
            print(f"      {f.anchor.isoformat()}  {f.key}  ({f.count} su kien)")
    print(f"\nTong finding: {total} trong {hours:.2f} gio")
    print(f"Dung cho buoc 3:  --fp {total} --hours {hours:.2f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

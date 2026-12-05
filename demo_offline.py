#!/usr/bin/env python3
"""
Security AI Platform - Offline Demo (Zero-ELK / Zero-LLM)
示範如何在沒有 Elasticsearch 與 LLM API 的環境下，
直接讀取本地 JSONL 事件並使用 RiskScorer 產出威脅風險報告。
"""

import json
from datetime import datetime
from pathlib import Path
import pandas as pd

from fusion.risk_scorer import RiskScorer


BASE_DIR = Path(__file__).resolve().parent
SAMPLE_DATA = BASE_DIR / "data" / "risk_training_cache.jsonl"
REPORT_DIR = BASE_DIR / "reports"


def load_sample_events(path: Path) -> pd.DataFrame:
    """載入本地 JSONL 範例事件並正規化成 RiskScorer 所需欄位。"""
    rows = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            feat = item.get("features", {})
            src = item.get("source_event", {})
            rows.append(
                {
                    "timestamp": item.get("timestamp", ""),
                    "srcip": src.get("srcip", "0.0.0.0"),
                    "source": src.get("source", "unknown"),
                    "attack_name": src.get("attack_name", "Unknown"),
                    "ensemble_anomaly_score": min(1.0, feat.get("payload_entropy", 0.0) / 8.0),
                    "xgboost_prob": min(1.0, item.get("score", 0.0) / 100.0),
                    "sequence_risk": min(1.0, feat.get("rate_spike", 0.0) / 100.0),
                    "ip_reputation_score": min(1.0, feat.get("ti_score", 0.0) / 100.0),
                    "deviation_score": feat.get("time_concentration", 0.0) / 10.0,
                }
            )
    return pd.DataFrame(rows)


def main() -> None:
    if not SAMPLE_DATA.exists():
        raise FileNotFoundError(f"Sample data not found: {SAMPLE_DATA}")

    df = load_sample_events(SAMPLE_DATA)
    scorer = RiskScorer()
    scored = scorer.fuse_scores(df)

    level_counts = scored["risk_level"].value_counts().to_dict()
    top_events = scored.sort_values("risk_score", ascending=False).head(10)

    print("=== Security AI Platform - Offline Demo ===")
    print(f"Loaded events : {len(scored)}")
    print(f"Risk summary  : {level_counts}")
    print("\nTop 5 highest-risk events:")
    for _, row in top_events.head(5).iterrows():
        print(
            f"  [{row['risk_level'].upper():8s}] score={row['risk_score']:.3f} "
            f"src={row['srcip']:15s} attack={row['attack_name']}"
        )

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    report_path = REPORT_DIR / "demo_threat_report.md"
    lines = [
        "# Security AI Platform - Offline Demo Report",
        "",
        f"- **Generated At**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **Input Source**: `{SAMPLE_DATA.name}` ({len(scored)} events, Zero-ELK / Zero-LLM)",
        f"- **Risk Distribution**: `{level_counts}`",
        "",
        "## Top 10 Risk Events",
        "",
        "| Risk Level | Score | Source IP | Source | Attack Name |",
        "|---|---:|---|---|---|",
    ]
    for _, row in top_events.iterrows():
        lines.append(
            f"| {row['risk_level'].upper()} | {row['risk_score']:.3f} | "
            f"`{row['srcip']}` | {row['source']} | {row['attack_name']} |"
        )
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nDemo report written to: {report_path}")


if __name__ == "__main__":
    main()

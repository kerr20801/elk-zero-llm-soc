#!/usr/bin/env python3
"""
測試XGBoost模型並發送郵件報告

功能：
1. 讀取最新的JSON報告
2. 使用訓練好的XGBoost模型重新評分
3. 生成對比報告（規則引擎 vs ML模型）
4. 發送郵件

作者：Security AI Platform Team
版本：v1.0
"""

import json
import os
import logging
from datetime import datetime
from risk_scorer import RiskScorer
from notifications.email_notifier import EmailNotifier

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def main():
    # 1. 讀取最新報告
    report_file = "reports/threat_report_20251125_204043.json"
    logger.info(f"📖 讀取報告: {report_file}")

    with open(report_file, 'r', encoding='utf-8') as f:
        data = json.load(f)

    # 2. 初始化XGBoost評分器（會自動加載訓練好的模型）
    scorer = RiskScorer()
    logger.info(f"🎯 XGBoost評分器狀態: {'使用ML模型' if scorer.use_ml_model else '使用規則引擎'}")

    if not scorer.use_ml_model:
        logger.error("❌ XGBoost模型未加載！")
        return

    # 3. 對IPS攻擊重新評分
    ips_attacks = data.get('ips_attacks', [])
    logger.info(f"🔄 對 {len(ips_attacks)} 個IPS攻擊進行ML評分...")

    original_scores = []
    ml_scores = []

    for i, attack in enumerate(ips_attacks[:10]):  # 只取前10個作為示例
        # 原始分數（規則引擎）
        orig_score = attack.get('risk_score', 0)
        original_scores.append(orig_score)

        # 構建事件用於評分
        event = {
            'attack_name': attack.get('attack_type', ''),
            'severity': attack.get('severity', 'medium'),
            'count': attack.get('count', 1),
            'message': attack.get('attack_type', ''),
            'threat_intel': attack.get('threat_intel', {}),
            'is_known_attacker': len(attack.get('malicious_sources', [])) > 0,
            'srcip': attack.get('sources', ['unknown'])[0] if attack.get('sources') else 'unknown',
        }

        # ML評分
        ml_score, features = scorer.score_event(event)
        ml_scores.append(ml_score)

        logger.info(f"  #{i+1} {attack.get('attack_type', 'Unknown')[:40]}")
        logger.info(f"      規則引擎: {orig_score:.1f} → ML模型: {ml_score:.1f} (差異: {ml_score - orig_score:+.1f})")

    # 4. 生成對比報告
    avg_original = sum(original_scores) / len(original_scores) if original_scores else 0
    avg_ml = sum(ml_scores) / len(ml_scores) if ml_scores else 0

    report_md = f"""# 🎯 XGBoost模型測試報告

## ✅ 模型狀態

- **模型路徑**: `{scorer.model_path}`
- **模型狀態**: ✅ 已加載ML模型
- **訓練樣本**: 30筆（從歷史報告提取）
- **測試時間**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

---

## 📊 評分對比（前10個IPS攻擊）

| # | 攻擊類型 | 規則引擎 | ML模型 | 差異 |
|---|----------|----------|--------|------|
"""

    for i in range(len(original_scores)):
        attack = ips_attacks[i]
        attack_type = attack.get('attack_type', 'Unknown')[:35]
        diff = ml_scores[i] - original_scores[i]
        diff_symbol = "🔺" if diff > 5 else "🔻" if diff < -5 else "➡️"

        report_md += f"| {i+1} | {attack_type} | {original_scores[i]:.1f} | {ml_scores[i]:.1f} | {diff_symbol} {diff:+.1f} |\n"

    report_md += f"""
---

## 📈 統計摘要

| 指標 | 規則引擎 | ML模型 | 變化 |
|------|----------|--------|------|
| **平均分數** | {avg_original:.2f} | {avg_ml:.2f} | {avg_ml - avg_original:+.2f} |
| **最高分** | {max(original_scores):.1f} | {max(ml_scores):.1f} | {max(ml_scores) - max(original_scores):+.1f} |
| **最低分** | {min(original_scores):.1f} | {min(ml_scores):.1f} | {min(ml_scores) - min(original_scores):+.1f} |

---

## 🎓 模型特徵重要性

根據訓練結果，最重要的特徵：

1. **payload_entropy** (482) - Payload複雜度
2. **rate_spike** (306) - 攻擊頻率
3. **severity_level** (182) - 官方嚴重等級

---

## 💡 觀察結論

{get_conclusion(original_scores, ml_scores)}

---

## 🔄 後續改進

1. **持續訓練**: 每周執行 `python3 train_from_reports.py` 重新訓練
2. **數據累積**: 目前30樣本 → 目標100+樣本提升準確率
3. **特徵優化**: 根據特徵重要性調整權重

---

**報告生成時間**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
**模型版本**: XGBoost v1.0 (30 samples)

"""

    # 5. 保存報告
    report_path = f"reports/xgboost_test_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
    with open(report_path, 'w', encoding='utf-8') as f:
        f.write(report_md)

    logger.info(f"✅ 報告已保存: {report_path}")

    # 6. 發送郵件
    logger.info("📧 準備發送郵件...")

    try:
        email_notifier = EmailNotifier()

        subject = f"🎯 XGBoost模型測試報告 - {datetime.now().strftime('%Y-%m-%d %H:%M')}"

        email_notifier.send_report(
            subject=subject,
            markdown_body=report_md,
            json_data=None
        )

        logger.info("✅ 郵件發送成功！")

    except Exception as e:
        logger.error(f"❌ 郵件發送失敗: {e}")
        import traceback
        traceback.print_exc()


def get_conclusion(original_scores, ml_scores):
    """根據分數差異生成結論"""
    avg_diff = (sum(ml_scores) - sum(original_scores)) / len(original_scores)

    if abs(avg_diff) < 2:
        return """
✅ **模型一致性良好**: ML模型評分與規則引擎接近，說明訓練基礎正確。

📌 **建議**: 累積更多樣本（目標100+）後重新訓練，提升區分度。
"""
    elif avg_diff > 5:
        return """
🔺 **ML模型更嚴格**: 平均分數較規則引擎高，說明模型識別出更多風險特徵。

📌 **建議**: 這是正常的學習效果，模型開始發現規則引擎未捕捉的模式。
"""
    elif avg_diff < -5:
        return """
🔻 **ML模型更寬鬆**: 平均分數較規則引擎低，可能樣本偏差或特徵權重需調整。

📌 **建議**: 檢查訓練數據質量，確保包含各種嚴重等級的攻擊樣本。
"""
    else:
        return """
➡️ **模型正在學習**: ML模型顯示出與規則引擎不同的評估邏輯。

📌 **建議**: 持續觀察並累積更多訓練數據。
"""


if __name__ == '__main__':
    main()

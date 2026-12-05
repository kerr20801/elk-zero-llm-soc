#!/usr/bin/env python3
"""
Isolation Forest 異常檢測器

用途：檢測 XGBoost 無法識別的新型攻擊
- 無需標籤數據
- 專門找異常（0-day、APT 新手法）
- 互補 XGBoost

原理：
正常攻擊（常見掃描）容易被分類 → 需要多次切割
異常攻擊（0-day、APT）    → 很快就被隔離

結合使用：
XGBoost: 這個攻擊有多危險（基於歷史）
IsolationForest: 這個攻擊有多異常（從未見過）
"""

import json
import numpy as np
from datetime import datetime
from pathlib import Path
from collections import defaultdict

try:
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False
    print("⚠️  scikit-learn 未安裝")

class AnomalyDetector:
    """異常攻擊檢測器"""

    def __init__(self):
        self.model = None
        self.scaler = StandardScaler()
        self.feature_names = []

    def extract_features(self, attack_data):
        """
        提取異常檢測特徵

        重點：找「不尋常」的特徵組合
        """
        features = []

        # 1. 基本統計特徵
        features.append(attack_data.get('count', 0))  # 攻擊次數
        features.append(len(attack_data.get('sources', [])))  # 來源 IP 數
        features.append(len(attack_data.get('targets', [])))  # 目標 IP 數

        # 2. 比率特徵（異常模式）
        sources = attack_data.get('sources', [])
        targets = attack_data.get('targets', [])
        count = max(1, attack_data.get('count', 1))

        # 攻擊密度（同一 IP 攻擊多個目標？）
        if sources:
            features.append(len(targets) / len(sources))  # 目標/來源比
        else:
            features.append(0)

        # 攻擊頻率（同一目標被多次攻擊？）
        if targets:
            features.append(count / len(targets))  # 次數/目標比
        else:
            features.append(0)

        # 3. 惡意 IP 比例（異常：無已知惡意 IP 但攻擊激烈？）
        malicious = len(attack_data.get('malicious_sources', []))
        if sources:
            features.append(malicious / len(sources))
        else:
            features.append(0)

        # 4. URL 特徵（如果有）
        sample_events = attack_data.get('sample_events', [])
        if sample_events:
            # URL 長度平均
            urls = [e.get('url', '') for e in sample_events if e.get('url')]
            if urls:
                avg_url_len = np.mean([len(u) for u in urls])
                features.append(avg_url_len)
            else:
                features.append(0)

            # URL 唯一性（都是同一 URL？還是每次不同？）
            unique_urls = len(set(urls))
            if urls:
                features.append(unique_urls / len(urls))
            else:
                features.append(0)
        else:
            features.append(0)
            features.append(0)

        # 5. 攻擊動作分布（異常：攻擊都沒被 drop？）
        if sample_events:
            dropped = sum(1 for e in sample_events if e.get('action') == 'dropped')
            features.append(dropped / len(sample_events))
        else:
            features.append(1.0)  # 預設都被 drop

        # 6. 端口特徵
        if sample_events:
            ports = [e.get('dst_port') for e in sample_events if e.get('dst_port')]
            if ports:
                unique_ports = len(set(ports))
                features.append(unique_ports)  # 攻擊多個端口？
            else:
                features.append(0)
        else:
            features.append(0)

        # 7. 攻擊類型名稱特徵（罕見的攻擊類型）
        attack_type = attack_data.get('attack_type', '').lower()

        # 關鍵字計數（複雜攻擊通常名稱很長）
        features.append(len(attack_type.split('.')))

        # 是否包含特殊關鍵字
        special_keywords = ['unknown', 'generic', 'zero', 'custom', 'new']
        has_special = sum(1 for kw in special_keywords if kw in attack_type)
        features.append(has_special)

        return features

    def train(self, attacks_list):
        """訓練異常檢測模型"""
        if not HAS_SKLEARN:
            print("❌ 需要安裝 scikit-learn")
            return False

        print(f"\n🤖 訓練 Isolation Forest 異常檢測器...")
        print(f"樣本數: {len(attacks_list)}")

        # 提取特徵
        X = []
        for attack in attacks_list:
            features = self.extract_features(attack)
            X.append(features)

        X = np.array(X)

        # 標準化
        X_scaled = self.scaler.fit_transform(X)

        # 訓練 Isolation Forest
        # contamination: 預期異常比例（預設 10%）
        self.model = IsolationForest(
            contamination=0.1,  # 預期 10% 是異常
            random_state=42,
            n_estimators=100
        )

        self.model.fit(X_scaled)

        print(f"✅ 訓練完成")
        return True

    def detect_anomalies(self, attacks_list):
        """
        檢測異常

        Returns:
            List of (attack, anomaly_score, is_anomaly)
            anomaly_score: 越負越異常（-1 到 1）
            is_anomaly: True/False
        """
        if not self.model:
            print("❌ 模型未訓練")
            return []

        results = []

        for attack in attacks_list:
            features = self.extract_features(attack)
            X = np.array([features])
            X_scaled = self.scaler.transform(X)

            # 異常分數（負數 = 異常）
            anomaly_score = self.model.score_samples(X_scaled)[0]

            # 預測（-1 = 異常, 1 = 正常）
            prediction = self.model.predict(X_scaled)[0]
            is_anomaly = (prediction == -1)

            results.append({
                'attack': attack,
                'anomaly_score': anomaly_score,
                'is_anomaly': is_anomaly,
                'anomaly_level': self._classify_anomaly(anomaly_score)
            })

        # 按異常分數排序（最異常的在前）
        results.sort(key=lambda x: x['anomaly_score'])

        return results

    def _classify_anomaly(self, score):
        """分類異常等級"""
        if score < -0.3:
            return '🔴 極度異常'
        elif score < -0.1:
            return '🟠 高度異常'
        elif score < 0:
            return '🟡 輕度異常'
        else:
            return '🟢 正常'

    def _generate_combined_matrix(self, detection_results):
        """生成 Isolation Forest + XGBoost 聯合評分矩陣"""

        # 分成 4 象限
        q1_critical = []  # 異常 + 高風險 → 🚨 極度危險
        q2_high_risk = []  # 正常 + 高風險 → ⚠️ 已知高危
        q3_suspicious = []  # 異常 + 低風險 → 🔍 可疑新型
        q4_normal = []  # 正常 + 低風險 → ✅ 正常

        for result in detection_results:
            attack = result['attack']
            is_anomaly = result['is_anomaly']
            anomaly_score = result['anomaly_score']
            xgb_score = attack.get('risk_score', 0)  # XGBoost 評分

            # 檢查是否為 200 OK 成功攻擊
            has_200_ok = self._check_200_ok(attack)

            item = {
                'attack_type': attack.get('attack_type', 'Unknown'),
                'anomaly_score': anomaly_score,
                'xgb_score': xgb_score,
                'count': attack.get('count', 0),
                'has_200_ok': has_200_ok,
                'sources': len(attack.get('sources', [])),
                'targets': len(attack.get('targets', []))
            }

            # 分類到 4 象限
            if is_anomaly and xgb_score >= 60:
                q1_critical.append(item)
            elif not is_anomaly and xgb_score >= 60:
                q2_high_risk.append(item)
            elif is_anomaly and xgb_score < 60:
                q3_suspicious.append(item)
            else:
                q4_normal.append(item)

        # 生成報告
        matrix = f"""
### 🚨 Q1: 異常 + 高風險（需立即處理）

**{len(q1_critical)} 個攻擊** - 異常模式 + XGBoost 高評分 = **極度危險**

"""
        if q1_critical:
            # 按 XGBoost 分數排序
            q1_critical.sort(key=lambda x: x['xgb_score'], reverse=True)
            for i, item in enumerate(q1_critical[:5], 1):
                status_flag = "⚠️ **200 OK 成功！**" if item['has_200_ok'] else ""
                matrix += f"{i}. **{item['attack_type'][:50]}** {status_flag}\n"
                matrix += f"   - Anomaly: {item['anomaly_score']:.3f}, XGBoost: {item['xgb_score']:.0f}/100\n"
                matrix += f"   - 次數: {item['count']}, 來源: {item['sources']} IP\n\n"
        else:
            matrix += "✅ 無極度危險攻擊\n\n"

        matrix += f"""
### ⚠️ Q2: 正常 + 高風險（已知威脅）

**{len(q2_high_risk)} 個攻擊** - 符合已知模式 + XGBoost 識別為高風險

"""
        if q2_high_risk:
            q2_high_risk.sort(key=lambda x: x['xgb_score'], reverse=True)
            for i, item in enumerate(q2_high_risk[:3], 1):
                matrix += f"{i}. {item['attack_type'][:50]}\n"
                matrix += f"   - XGBoost: {item['xgb_score']:.0f}/100, 次數: {item['count']}\n\n"
        else:
            matrix += "✅ 無高風險已知攻擊\n\n"

        matrix += f"""
### 🔍 Q3: 異常 + 低風險（新型工具/掃描）

**{len(q3_suspicious)} 個攻擊** - 異常模式但評分不高（可能是新掃描工具）

"""
        if q3_suspicious:
            matrix += f"檢測到 {len(q3_suspicious)} 個異常但低風險的攻擊模式\n\n"
        else:
            matrix += "✅ 無此類攻擊\n\n"

        matrix += f"""
### ✅ Q4: 正常 + 低風險

**{len(q4_normal)} 個攻擊** - 正常模式 + 低風險評分

"""

        # 特別標註 200 OK 攻擊
        all_200_ok = [item for item in q1_critical + q2_high_risk + q3_suspicious + q4_normal if item['has_200_ok']]
        if all_200_ok:
            matrix += f"\n### ⚠️ 特別警示：200 OK 成功攻擊\n\n"
            matrix += f"檢測到 **{len(all_200_ok)} 個** 200 OK 響應（攻擊可能成功）:\n\n"
            for item in all_200_ok[:5]:
                matrix += f"- {item['attack_type'][:50]}\n"
                matrix += f"  Anomaly: {item['anomaly_score']:.3f}, XGBoost: {item['xgb_score']:.0f}/100\n\n"

        return matrix

    def _check_200_ok(self, attack):
        """檢查是否有 200 OK 響應"""
        sample_events = attack.get('sample_events', [])
        for event in sample_events:
            # 檢查 HTTP 狀態碼
            if event.get('status_code') == 200 or event.get('http_status') == 200:
                return True
            # 檢查 action 不是 dropped（成功通過）
            if event.get('action') not in ['dropped', 'deny', 'blocked']:
                # 如果有 URL，可能是 web 攻擊成功
                if event.get('url'):
                    return True
        return False

    def generate_report(self, detection_results):
        """生成異常檢測報告（整合 XGBoost 評分）"""
        anomalies = [r for r in detection_results if r['is_anomaly']]

        report = f"""# 🔍 Isolation Forest + XGBoost 聯合分析報告

**生成時間**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

## 📊 檢測統計

| 指標 | 數值 |
|------|------|
| 總攻擊類型數 | {len(detection_results)} |
| 檢測到異常 | {len(anomalies)} ({len(anomalies)/len(detection_results)*100:.1f}%) |
| 正常攻擊 | {len(detection_results) - len(anomalies)} ({(len(detection_results) - len(anomalies))/len(detection_results)*100:.1f}%) |

---

## 🎯 聯合評分矩陣（Isolation Forest + XGBoost）

{self._generate_combined_matrix(detection_results)}

---

## 🔴 檢測到的異常攻擊

"""

        if anomalies:
            report += f"**發現 {len(anomalies)} 個異常攻擊模式！**\n\n"
            report += "這些攻擊與常規模式不同，可能是：\n"
            report += "- 🆕 新型 0-day 攻擊\n"
            report += "- 🎯 針對性 APT 攻擊\n"
            report += "- 🔧 攻擊者改變手法\n\n"

            for i, result in enumerate(anomalies[:10], 1):
                attack = result['attack']
                score = result['anomaly_score']
                level = result['anomaly_level']

                report += f"""
### {i}. {level} {attack.get('attack_type', 'Unknown')[:60]}

| 屬性 | 值 |
|------|-----|
| **異常分數** | {score:.3f} (越負越異常) |
| **異常等級** | {level} |
| **攻擊次數** | {attack.get('count', 0)} |
| **來源 IP 數** | {len(attack.get('sources', []))} |
| **目標 IP 數** | {len(attack.get('targets', []))} |
| **已知惡意 IP** | {len(attack.get('malicious_sources', []))} |

**為什麼異常？**
"""
                # 分析為什麼異常
                reasons = self._analyze_why_anomaly(attack, score)
                for reason in reasons:
                    report += f"- {reason}\n"

                report += "\n"

            if len(anomalies) > 10:
                report += f"\n... 還有 {len(anomalies) - 10} 個異常攻擊\n"

        else:
            report += "✅ 未檢測到顯著異常，所有攻擊都符合已知模式\n\n"

        report += "\n---\n\n"

        # 使用建議
        report += "## 💡 使用建議\n\n"
        report += "根據聯合評分矩陣優先處理：\n\n"
        report += "1. **🚨 Q1（異常 + 高風險）** - 需立即處理，可能是新型 APT 或 0-day\n"
        report += "2. **⚠️ Q2（正常 + 高風險）** - 已知高危攻擊，按常規流程處理\n"
        report += "3. **🔍 Q3（異常 + 低風險）** - 新工具/掃描，觀察即可\n"
        report += "4. **✅ Q4（正常 + 低風險）** - 正常流量\n\n"

        report += "**特別注意**：\n"
        report += "- 200 OK 響應表示攻擊可能成功，需優先處理\n"
        report += "- 異常分數越負表示越不尋常，結合 XGBoost 高分即為最高威脅\n\n"

        report += "---\n\n"
        report += f"**報告生成時間**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        report += "**Security AI Platform Team**\n"

        return report

    def _analyze_why_anomaly(self, attack, score):
        """分析為什麼這個攻擊異常"""
        reasons = []

        # 攻擊次數異常
        count = attack.get('count', 0)
        if count > 100:
            reasons.append(f"攻擊次數異常多 ({count} 次)")
        elif count < 5:
            reasons.append(f"攻擊次數異常少 ({count} 次)")

        # IP 數量異常
        sources = len(attack.get('sources', []))
        targets = len(attack.get('targets', []))

        if sources > 10:
            reasons.append(f"來源 IP 數量異常多 ({sources} 個)")
        if targets > 10:
            reasons.append(f"攻擊目標異常多 ({targets} 個)")

        # 無已知惡意 IP 但攻擊激烈
        malicious = len(attack.get('malicious_sources', []))
        if count > 50 and malicious == 0:
            reasons.append("無已知惡意 IP 但攻擊激烈（可能是新攻擊者）")

        # 攻擊類型罕見
        attack_type = attack.get('attack_type', '').lower()
        if 'unknown' in attack_type or 'generic' in attack_type:
            reasons.append("攻擊類型罕見或未知")

        if not reasons:
            reasons.append("攻擊模式與歷史數據顯著不同")

        return reasons

def main():
    """主程序"""
    import sys

    if len(sys.argv) < 2:
        print("用法: python3 isolation_forest_detector.py <json_file>")
        sys.exit(1)

    json_file = sys.argv[1]

    # 載入數據
    print(f"📖 讀取報告: {json_file}")
    with open(json_file, 'r', encoding='utf-8') as f:
        data = json.load(f)

    ips_attacks = data.get('ips_attacks', [])

    if len(ips_attacks) < 10:
        print("⚠️  數據太少，需要至少 10 個攻擊類型")
        sys.exit(1)

    # 訓練並檢測
    detector = AnomalyDetector()

    if detector.train(ips_attacks):
        results = detector.detect_anomalies(ips_attacks)

        # 生成報告
        report = detector.generate_report(results)

        # 保存
        output_file = json_file.replace('.json', '_anomaly.md')
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(report)

        print(f"\n✅ 異常檢測報告已保存: {output_file}")

        # 統計
        anomalies = [r for r in results if r['is_anomaly']]
        print(f"📊 檢測到 {len(anomalies)} 個異常 ({len(anomalies)/len(results)*100:.1f}%)")

if __name__ == '__main__':
    main()

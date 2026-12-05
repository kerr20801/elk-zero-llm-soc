#!/usr/bin/env python3
"""
智能威脅優先級分析器

目標：從 90% 的攻擊雜訊中，精準篩選出最關鍵的 1% 給專業人員審查

分級標準：
- Tier 1 (90%): AI 自動處理 - 常規掃描、已知模式
- Tier 2 (7%):  AI 監控 - 中等風險，不緊急
- Tier 3 (3%):  需要專業審查 - 高度可疑
- Tier 4 (1%):  極度緊急 - 立即需要專家深入分析

評分維度：
1. 攻擊複雜度（多階段、攻擊鏈）
2. 目標價值（高價值資產）
3. 攻擊者能力（APT 特徵）
4. 異常程度（偏離常規）
5. 潛在影響（可能造成的損害）
6. 時序模式（偵察→攻擊演進）
"""

import json
import sys
from datetime import datetime
from collections import defaultdict, Counter
from pathlib import Path

class IntelligentThreatPrioritizer:
    """智能威脅優先級分析器"""

    def __init__(self):
        # 高價值資產定義（可根據實際環境調整）
        self.high_value_assets = {
            '192.0.2.10',  # Web 伺服器 #1
            '192.0.2.10',  # 重要伺服器
            # 可以從配置文件讀取
        }

        # APT 特徵關鍵字
        self.apt_indicators = [
            'lateral.movement',
            'privilege.escalation',
            'credential.dump',
            'persistence',
            'exfiltration',
            'command.and.control',
            'zero.day'
        ]

    def load_report(self, json_file):
        """載入威脅報告"""
        with open(json_file, 'r', encoding='utf-8') as f:
            return json.load(f)

    def calculate_threat_score(self, attack_data, context) -> dict:
        """
        計算威脅評分（0-100）

        返回：
        {
            'total_score': 85,
            'tier': 4,  # 1-4
            'reasons': ['多階段攻擊鏈', '目標高價值資產'],
            'severity': 'CRITICAL'
        }
        """
        score = 0
        reasons = []
        details = {}

        # === 1. 攻擊複雜度評分 (0-25) ===
        complexity_score = 0

        # 是否為攻擊鏈
        if attack_data.get('attack_chain'):
            complexity_score += 15
            reasons.append('🔗 檢測到多階段攻擊鏈')

        # 攻擊類型嚴重程度
        severity = attack_data.get('severity', 'unknown').lower()
        if severity == 'critical':
            complexity_score += 10
            reasons.append('🔴 Critical 級別攻擊')
        elif severity == 'high':
            complexity_score += 5

        details['complexity_score'] = complexity_score
        score += complexity_score

        # === 2. 目標價值評分 (0-20) ===
        target_score = 0
        targets = attack_data.get('targets', [])

        # 是否攻擊高價值資產
        high_value_targets = [t for t in targets if t in self.high_value_assets]
        if high_value_targets:
            target_score += 15
            reasons.append(f'🎯 攻擊高價值資產: {", ".join(high_value_targets[:2])}')

        # 多目標攻擊
        if len(targets) >= 5:
            target_score += 5
            reasons.append(f'🌐 大範圍攻擊（{len(targets)} 個目標）')

        details['target_score'] = target_score
        score += target_score

        # === 3. 攻擊者能力評分 (0-25) ===
        attacker_score = 0

        attack_type = attack_data.get('attack_type', '').lower()

        # APT 特徵檢測
        apt_matches = [ind for ind in self.apt_indicators if ind in attack_type]
        if apt_matches:
            attacker_score += 20
            reasons.append(f'⚠️  APT 特徵: {", ".join(apt_matches[:2])}')

        # RCE、Command Injection 等高危攻擊
        high_impact_keywords = ['remote.code.execution', 'rce', 'command.injection',
                                'sql.injection', 'xxe', 'deserialization']
        if any(keyword in attack_type for keyword in high_impact_keywords):
            attacker_score += 10
            reasons.append('💀 高危攻擊類型（RCE/Injection）')

        # 0-day 可能性（未知攻擊簽名）
        if 'unknown' in attack_type or 'generic' in attack_type:
            attacker_score += 5
            reasons.append('🆕 可能的 0-day 或未知攻擊')

        details['attacker_score'] = attacker_score
        score += attacker_score

        # === 4. 異常程度評分 (0-15) ===
        anomaly_score = 0

        # ML 風險評分高
        risk_score = attack_data.get('risk_score', 0)
        if risk_score >= 80:
            anomaly_score += 10
            reasons.append(f'📊 ML 評分極高 ({risk_score:.1f}/100)')
        elif risk_score >= 60:
            anomaly_score += 5

        # 攻擊次數異常多
        count = attack_data.get('count', 0)
        if count >= 100:
            anomaly_score += 5
            reasons.append(f'🔥 攻擊次數異常 ({count} 次)')

        details['anomaly_score'] = anomaly_score
        score += anomaly_score

        # === 5. 潛在影響評分 (0-15) ===
        impact_score = 0

        # 已知惡意 IP
        malicious_count = len(attack_data.get('malicious_sources', []))
        if malicious_count > 0:
            impact_score += 10
            reasons.append(f'🚨 {malicious_count} 個已知惡意 IP')

        # 攻擊成功（action 不是 dropped）
        sample_events = attack_data.get('sample_events', [])
        if sample_events:
            non_dropped = [e for e in sample_events if e.get('action') != 'dropped']
            if non_dropped:
                impact_score += 5
                reasons.append('⚠️  部分攻擊未被阻擋')

        details['impact_score'] = impact_score
        score += impact_score

        # === 總分與分級 ===
        total_score = min(100, score)

        # 分級
        if total_score >= 80:
            tier = 4  # Top 1% - 極度緊急
            tier_name = "🚨 TIER 4 - 極度緊急（立即需要專家分析）"
        elif total_score >= 60:
            tier = 3  # Top 3% - 需要專業審查
            tier_name = "⚠️  TIER 3 - 需要專業審查"
        elif total_score >= 40:
            tier = 2  # Top 10% - AI 監控
            tier_name = "🟡 TIER 2 - AI 監控"
        else:
            tier = 1  # 其餘 90% - AI 自動處理
            tier_name = "🟢 TIER 1 - AI 自動處理"

        return {
            'total_score': total_score,
            'tier': tier,
            'tier_name': tier_name,
            'reasons': reasons,
            'details': details,
            'severity': severity.upper()
        }

    def analyze_threats(self, report_data):
        """分析所有威脅並分級"""
        ips_attacks = report_data.get('ips_attacks', [])
        attack_chains = report_data.get('attack_chains', [])

        # 上下文（用於評分）
        context = {
            'total_attacks': len(ips_attacks),
            'attack_chains': attack_chains
        }

        # 評分所有攻擊
        scored_attacks = []
        for attack in ips_attacks:
            # 標記是否為攻擊鏈
            attack['attack_chain'] = any(
                chain.get('source_ip') in attack.get('sources', [])
                for chain in attack_chains
            )

            threat_score = self.calculate_threat_score(attack, context)
            scored_attacks.append({
                'attack': attack,
                'score': threat_score
            })

        # 按分數排序
        scored_attacks.sort(key=lambda x: x['score']['total_score'], reverse=True)

        # 統計各 Tier
        tier_stats = Counter([sa['score']['tier'] for sa in scored_attacks])

        return {
            'scored_attacks': scored_attacks,
            'tier_stats': tier_stats,
            'total_count': len(scored_attacks)
        }

    def generate_priority_report(self, analysis_result):
        """生成優先級報告"""
        scored_attacks = analysis_result['scored_attacks']
        tier_stats = analysis_result['tier_stats']
        total = analysis_result['total_count']

        report = f"""# 🎯 智能威脅優先級分析報告

**生成時間**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
**分析範圍**: 過去 24 小時

---

## 📊 威脅分級統計

**Charles 的目標**: 從 90% 雜訊中找出最關鍵的 1% 給專家看

| Tier | 等級 | 數量 | 百分比 | 處理方式 |
|------|------|------|--------|----------|
| 🚨 **Tier 4** | 極度緊急 | {tier_stats.get(4, 0)} | {(tier_stats.get(4, 0)/total*100 if total > 0 else 0):.1f}% | **立即需要專家深入分析** |
| ⚠️  Tier 3 | 需要專業審查 | {tier_stats.get(3, 0)} | {(tier_stats.get(3, 0)/total*100 if total > 0 else 0):.1f}% | 專業人員審查 |
| 🟡 Tier 2 | AI 監控 | {tier_stats.get(2, 0)} | {(tier_stats.get(2, 0)/total*100 if total > 0 else 0):.1f}% | AI 持續監控 |
| 🟢 Tier 1 | AI 自動處理 | {tier_stats.get(1, 0)} | {(tier_stats.get(1, 0)/total*100 if total > 0 else 0):.1f}% | 自動化防禦 |

**總計**: {total} 種攻擊類型

---

## 🚨 Tier 4: 極度緊急（立即需要專家分析）

"""

        # Tier 4 攻擊（Top 1%）
        tier4_attacks = [sa for sa in scored_attacks if sa['score']['tier'] == 4]

        if tier4_attacks:
            report += f"**發現 {len(tier4_attacks)} 個極度危險的威脅，需要立即專家介入！**\n\n"

            for i, sa in enumerate(tier4_attacks, 1):
                attack = sa['attack']
                score_info = sa['score']

                report += f"""
### {i}. {attack.get('attack_type', 'Unknown')[:60]}

**威脅評分**: {score_info['total_score']}/100 ({score_info['tier_name']})

| 屬性 | 值 |
|------|-----|
| **官方嚴重程度** | {score_info['severity']} |
| **ML 風險評分** | {attack.get('risk_score', 0):.1f}/100 |
| **攻擊次數** | {attack.get('count', 0)} |
| **來源 IP 數** | {len(attack.get('sources', []))} |
| **目標 IP 數** | {len(attack.get('targets', []))} |
| **已知惡意 IP** | {len(attack.get('malicious_sources', []))} |

**❗ 為什麼需要專家看：**

"""
                for reason in score_info['reasons']:
                    report += f"- {reason}\n"

                # 評分細節
                report += f"\n**評分細節**:\n"
                details = score_info['details']
                report += f"- 攻擊複雜度: {details.get('complexity_score', 0)}/25\n"
                report += f"- 目標價值: {details.get('target_score', 0)}/20\n"
                report += f"- 攻擊者能力: {details.get('attacker_score', 0)}/25\n"
                report += f"- 異常程度: {details.get('anomaly_score', 0)}/15\n"
                report += f"- 潛在影響: {details.get('impact_score', 0)}/15\n"

                # 攻擊來源
                sources = attack.get('sources', [])[:5]
                if sources:
                    report += f"\n**攻擊來源**: {', '.join(sources)}\n"

                # 攻擊目標
                targets = attack.get('targets', [])[:5]
                if targets:
                    report += f"\n**攻擊目標**: {', '.join(targets)}\n"

                report += "\n"
        else:
            report += "✅ 本次分析未發現 Tier 4 極度緊急威脅\n\n"

        report += "---\n\n"

        # Tier 3 攻擊（需要專業審查）
        tier3_attacks = [sa for sa in scored_attacks if sa['score']['tier'] == 3]

        if tier3_attacks:
            report += f"## ⚠️  Tier 3: 需要專業審查（{len(tier3_attacks)} 個）\n\n"
            report += "以下威脅建議由專業人員審查（非緊急但需要關注）：\n\n"

            for i, sa in enumerate(tier3_attacks[:5], 1):
                attack = sa['attack']
                score_info = sa['score']
                report += f"{i}. **{attack.get('attack_type', 'Unknown')[:50]}** "
                report += f"(評分: {score_info['total_score']}/100)\n"
                report += f"   - 原因: {', '.join(score_info['reasons'][:2])}\n"

            if len(tier3_attacks) > 5:
                report += f"\n... 還有 {len(tier3_attacks) - 5} 個 Tier 3 威脅\n"

            report += "\n---\n\n"

        # Tier 2 攻擊（AI 監控 - 需要注意）
        tier2_attacks = [sa for sa in scored_attacks if sa['score']['tier'] == 2]

        if tier2_attacks:
            report += f"## 🟡 Tier 2: AI 監控（{len(tier2_attacks)} 個 - 需要注意）\n\n"
            report += "以下威脅由 AI 持續監控，**有一定風險需要留意**：\n\n"

            for i, sa in enumerate(tier2_attacks[:10], 1):  # 顯示最多 10 個
                attack = sa['attack']
                score_info = sa['score']

                # 檢查是否有特殊標記
                warnings = []
                if attack.get('risk_score', 0) >= 50:
                    warnings.append("⚠️ XGBoost 中等風險")
                if len(attack.get('sources', [])) > 5:
                    warnings.append(f"📍 {len(attack.get('sources', []))} 個來源 IP")
                if attack.get('count', 0) > 20:
                    warnings.append(f"🔁 攻擊 {attack.get('count', 0)} 次")

                warning_str = " ".join(warnings) if warnings else ""

                report += f"{i}. **{attack.get('attack_type', 'Unknown')[:50]}** {warning_str}\n"
                report += f"   - 評分: {score_info['total_score']}/100\n"
                report += f"   - 次數: {attack.get('count', 0)} 次, "
                report += f"來源: {len(attack.get('sources', []))} IP, "
                report += f"目標: {len(attack.get('targets', []))} IP\n"

                # 顯示主要原因
                if score_info['reasons']:
                    report += f"   - 原因: {score_info['reasons'][0]}\n"

                report += "\n"

            if len(tier2_attacks) > 10:
                report += f"... 還有 {len(tier2_attacks) - 10} 個 Tier 2 威脅\n\n"

            report += "**💡 處理建議**: 這些攻擊雖由 AI 自動防禦，但建議定期檢查是否有異常模式\n\n"
            report += "---\n\n"

        # 總結
        report += "## 💡 專家行動建議\n\n"

        if tier4_attacks:
            report += "### 🔴 立即行動（Tier 4）\n\n"
            report += f"1. **深入調查** - {len(tier4_attacks)} 個極度危險威脅需要立即專家分析\n"
            report += "2. **事件響應** - 啟動事件響應流程\n"
            report += "3. **威脅狩獵** - 在環境中搜尋類似的攻擊特徵\n"
            report += "4. **隔離措施** - 考慮隔離受影響的資產\n\n"

        if tier3_attacks:
            report += "### 🟠 優先處理（Tier 3）\n\n"
            report += f"1. **審查日誌** - {len(tier3_attacks)} 個威脅需要專業審查\n"
            report += "2. **更新規則** - 根據發現更新檢測規則\n"
            report += "3. **監控追蹤** - 持續監控這些威脅的發展\n\n"

        report += "### 📊 AI 自動處理\n\n"
        report += f"- Tier 1-2: {tier_stats.get(1, 0) + tier_stats.get(2, 0)} 個威脅由 AI 自動處理和監控\n"
        report += "- 節省專家時間: 專注於最關鍵的 "
        report += f"{tier_stats.get(4, 0) + tier_stats.get(3, 0)} 個威脅"
        report += f"（{((tier_stats.get(4, 0) + tier_stats.get(3, 0))/total*100 if total > 0 else 0):.1f}%）\n\n"

        report += "---\n\n"
        report += f"**報告生成時間**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        report += "**Security AI Platform Team**\n"
        report += "\n💡 *這份報告專為 Charles 的需求設計：讓 AI 從 90% 雜訊中精準找出最關鍵的 1% 給專家*\n"

        return report

    def run(self, json_file):
        """執行完整分析"""
        print("\n" + "="*60)
        print("🎯 智能威脅優先級分析器")
        print("="*60)
        print(f"目標：從 90% 雜訊中找出最關鍵的 1% 給專家")
        print("="*60 + "\n")

        # 載入報告
        print(f"📖 讀取報告: {json_file}")
        report_data = self.load_report(json_file)

        # 分析威脅
        print("🔍 分析威脅並評分...")
        analysis_result = self.analyze_threats(report_data)

        # 生成報告
        print("📝 生成優先級報告...")
        report = self.generate_priority_report(analysis_result)

        # 保存報告
        output_file = json_file.replace('.json', '_priority.md')
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(report)

        print(f"✅ 優先級報告已保存: {output_file}")

        # 統計
        tier_stats = analysis_result['tier_stats']
        total = analysis_result['total_count']

        print(f"\n📊 威脅分級統計:")
        print(f"  🚨 Tier 4 (極度緊急): {tier_stats.get(4, 0)} ({tier_stats.get(4, 0)/total*100:.1f}%)")
        print(f"  ⚠️  Tier 3 (需審查):    {tier_stats.get(3, 0)} ({tier_stats.get(3, 0)/total*100:.1f}%)")
        print(f"  🟡 Tier 2 (監控):      {tier_stats.get(2, 0)} ({tier_stats.get(2, 0)/total*100:.1f}%)")
        print(f"  🟢 Tier 1 (自動處理):  {tier_stats.get(1, 0)} ({tier_stats.get(1, 0)/total*100:.1f}%)")

        print("\n" + "="*60)

        return output_file

def main():
    """主程序"""
    if len(sys.argv) < 2:
        print("用法: python3 intelligent_threat_prioritizer.py <json_file>")
        sys.exit(1)

    json_file = sys.argv[1]
    prioritizer = IntelligentThreatPrioritizer()
    prioritizer.run(json_file)

if __name__ == '__main__':
    main()

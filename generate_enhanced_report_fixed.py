#!/usr/bin/env python3
"""
增強版威脅報告生成器 - 修復版

讀取 JSON 數據，生成包含豐富統計表格和完整內容的 Markdown 報告
"""

import json
import sys
from datetime import datetime
from collections import defaultdict, Counter

def load_json_report(json_file):
    """載入 JSON 報告"""
    with open(json_file, 'r', encoding='utf-8') as f:
        return json.load(f)

def generate_enhanced_report(data):
    """生成增強版報告"""

    now = datetime.now()
    ips_attacks = data.get('ips_attacks', [])
    vpn_anomalies = data.get('vpn_anomalies', [])
    nginx_attacks = data.get('nginx_attacks', [])
    auditbeat_anomalies = data.get('auditbeat_anomalies', [])

    report = f"""# 🛡️ 威脅分析報告 - 增強版

**生成時間**: {now.strftime('%Y-%m-%d %H:%M:%S')}
**分析範圍**: 過去 24 小時
**報告類型**: XGBoost 風險評分 + 深度統計分析

---

## 📊 風險評分總覽

"""

    # 1. 基礎統計
    if ips_attacks:
        scores = [a.get('risk_score', 0) for a in ips_attacks]
        levels = [a.get('risk_level', 'Unknown') for a in ips_attacks]

        avg_score = sum(scores) / len(scores)
        max_score = max(scores)
        min_score = min(scores)

        level_counts = Counter(levels)

        report += f"""
| 指標 | 數值 |
|------|------|
| 總攻擊類型 | {len(ips_attacks)} 種 |
| 平均風險分數 | {avg_score:.1f} / 100 |
| 最高風險分數 | {max_score:.1f} / 100 |
| 最低風險分數 | {min_score:.1f} / 100 |
| Critical 等級 | {level_counts.get('Critical', 0)} 個 |
| High 等級 | {level_counts.get('High', 0)} 個 |
| Medium 等級 | {level_counts.get('Medium', 0)} 個 |
| Low 等級 | {level_counts.get('Low', 0)} 個 |

"""

    # 2. TOP 10 高風險攻擊
    report += "\n## 🔥 TOP 10 高風險攻擊\n\n"

    sorted_attacks = sorted(ips_attacks, key=lambda x: x.get('risk_score', 0), reverse=True)[:10]

    report += "| 排名 | 攻擊類型 | 風險分數 | 風險等級 | 攻擊次數 | 來源 IP 數 |\n"
    report += "|------|---------|---------|----------|----------|-----------|\n"

    for idx, attack in enumerate(sorted_attacks, 1):
        attack_type = attack.get('attack_type', 'Unknown')[:40]
        risk_score = attack.get('risk_score', 0)
        risk_level = attack.get('risk_level', 'Unknown')
        count = attack.get('count', 0)
        sources = len(attack.get('sources', []))

        report += f"| {idx} | {attack_type} | {risk_score:.1f}/100 | {risk_level} | {count} | {sources} |\n"

    # 3. 按來源 IP 統計
    report += "\n## 🌐 TOP 10 危險來源 IP\n\n"

    ip_stats = defaultdict(lambda: {'count': 0, 'total_score': 0, 'attack_types': set()})

    for attack in ips_attacks:
        risk_score = attack.get('risk_score', 0)
        for ip in attack.get('sources', []):
            ip_stats[ip]['count'] += attack.get('count', 1)
            ip_stats[ip]['total_score'] += risk_score * attack.get('count', 1)
            ip_stats[ip]['attack_types'].add(attack.get('attack_type', 'Unknown'))

    # 計算平均分數並排序
    ip_rankings = []
    for ip, stats in ip_stats.items():
        avg_score = stats['total_score'] / stats['count'] if stats['count'] > 0 else 0
        ip_rankings.append({
            'ip': ip,
            'avg_score': avg_score,
            'total_attacks': stats['count'],
            'attack_types': len(stats['attack_types'])
        })

    ip_rankings.sort(key=lambda x: x['avg_score'], reverse=True)

    report += "| 排名 | 來源 IP | 平均風險分數 | 總攻擊次數 | 攻擊類型數 |\n"
    report += "|------|---------|-------------|-----------|-----------||\n"

    for idx, ip_info in enumerate(ip_rankings[:10], 1):
        report += f"| {idx} | `{ip_info['ip']}` | {ip_info['avg_score']:.1f}/100 | {ip_info['total_attacks']} | {ip_info['attack_types']} 種 |\n"

    # 4. 按目標資產統計
    report += "\n## 🎯 TOP 10 被攻擊目標\n\n"

    target_stats = defaultdict(lambda: {'count': 0, 'max_score': 0, 'attack_types': set()})

    for attack in ips_attacks:
        risk_score = attack.get('risk_score', 0)
        for target in attack.get('targets', []):
            target_stats[target]['count'] += attack.get('count', 1)
            target_stats[target]['max_score'] = max(target_stats[target]['max_score'], risk_score)
            target_stats[target]['attack_types'].add(attack.get('attack_type', 'Unknown'))

    target_rankings = []
    for target, stats in target_stats.items():
        target_rankings.append({
            'target': target,
            'max_score': stats['max_score'],
            'total_attacks': stats['count'],
            'attack_types': len(stats['attack_types'])
        })

    target_rankings.sort(key=lambda x: (x['max_score'], x['total_attacks']), reverse=True)

    report += "| 排名 | 目標 IP | 最高風險分數 | 總攻擊次數 | 攻擊類型數 |\n"
    report += "|------|---------|-------------|-----------|-----------||\n"

    for idx, target_info in enumerate(target_rankings[:10], 1):
        report += f"| {idx} | `{target_info['target']}` | {target_info['max_score']:.1f}/100 | {target_info['total_attacks']} | {target_info['attack_types']} 種 |\n"

    # 5. 風險分數分布
    report += "\n## 📈 風險分數分布\n\n"

    # 分成 5 個區間
    score_ranges = {
        '80-100 (Critical)': 0,
        '60-79 (High)': 0,
        '40-59 (Medium)': 0,
        '20-39 (Low)': 0,
        '0-19 (Info)': 0
    }

    for attack in ips_attacks:
        score = attack.get('risk_score', 0)
        if score >= 80:
            score_ranges['80-100 (Critical)'] += 1
        elif score >= 60:
            score_ranges['60-79 (High)'] += 1
        elif score >= 40:
            score_ranges['40-59 (Medium)'] += 1
        elif score >= 20:
            score_ranges['20-39 (Low)'] += 1
        else:
            score_ranges['0-19 (Info)'] += 1

    report += "| 分數區間 | 攻擊類型數 | 百分比 |\n"
    report += "|---------|-----------|--------|\n"

    total = len(ips_attacks)
    for range_name, count in score_ranges.items():
        percentage = (count / total * 100) if total > 0 else 0
        bar = '█' * int(percentage / 5)
        report += f"| {range_name} | {count} | {percentage:.1f}% {bar} |\n"

    # 6. 攻擊嚴重性 vs 風險分數對比
    report += "\n## ⚖️ FortiGate 嚴重性 vs XGBoost 風險分數\n\n"
    report += "*揭示哪些 'Critical' 攻擊實際風險較低*\n\n"

    severity_score_map = defaultdict(list)
    for attack in ips_attacks:
        severity = attack.get('severity', 'unknown').upper()
        score = attack.get('risk_score', 0)
        severity_score_map[severity].append(score)

    report += "| FortiGate 嚴重性 | 攻擊數 | 平均風險分數 | 最高分數 | 最低分數 |\n"
    report += "|-----------------|--------|-------------|---------|---------||\n"

    for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
        if severity in severity_score_map:
            scores = severity_score_map[severity]
            report += f"| {severity} | {len(scores)} | {sum(scores)/len(scores):.1f}/100 | {max(scores):.1f} | {min(scores):.1f} |\n"

    # 7. VPN 登入異常
    if vpn_anomalies:
        report += "\n## 🔐 VPN 登入異常\n\n"
        report += f"發現 {len(vpn_anomalies)} 個異常 VPN 登入行為\n\n"
        report += "| 用戶 | 異常原因 | 登入來源 | 次數 |\n"
        report += "|------|---------|---------|------|\n"
        for anomaly in vpn_anomalies[:10]:
            user = anomaly.get('user', 'Unknown')
            reason = anomaly.get('reason', '')
            source = ', '.join(anomaly.get('source_ips', [])[:3])
            count = anomaly.get('count', 0)
            report += f"| {user} | {reason} | {source} | {count} |\n"
    else:
        report += "\n## 🔐 VPN 登入異常\n\n"
        report += "✅ 未發現異常 VPN 登入行為\n"

    # 8. NGINX Web 攻擊
    if nginx_attacks and isinstance(nginx_attacks, dict):
        attacks_dict = nginx_attacks.get('attacks', {})
        total_attacks = sum(len(v) for v in attacks_dict.values() if isinstance(v, list))

        if total_attacks > 0:
            report += "\n## 🌐 NGINX Web 攻擊\n\n"
            report += f"發現 {total_attacks} 個 Web 攻擊\n\n"
            report += "| 攻擊類型 | 來源 IP | 目標 URL | 狀態碼 |\n"
            report += "|---------|---------|---------|------|\n"

            count = 0
            for attack_type, attack_list in attacks_dict.items():
                if isinstance(attack_list, list):
                    for attack in attack_list[:5]:
                        source = attack.get('source_ip', 'Unknown')
                        url = attack.get('url', '')[:50]
                        status = attack.get('status_code', 'N/A')
                        report += f"| {attack_type} | `{source}` | {url} | {status} |\n"
                        count += 1
                        if count >= 10:
                            break
                if count >= 10:
                    break
        else:
            report += "\n## 🌐 NGINX Web 攻擊\n\n"
            report += "✅ 未發現 Web 攻擊\n"
    else:
        report += "\n## 🌐 NGINX Web 攻擊\n\n"
        report += "✅ 未發現 Web 攻擊\n"

    # 9. Auditbeat 可疑執行
    if auditbeat_anomalies:
        report += "\n## 🔨 Auditbeat 可疑執行\n\n"
        report += f"發現 {len(auditbeat_anomalies)} 個可疑執行\n\n"
        report += "| 主機 | 命令 | 用戶 | 次數 |\n"
        report += "|------|------|------|------|\n"
        for anomaly in auditbeat_anomalies[:10]:
            host = anomaly.get('host', 'Unknown')
            cmd = anomaly.get('command', '')[:40]
            user = anomaly.get('user', 'Unknown')
            count = anomaly.get('count', 0)
            report += f"| {host} | `{cmd}` | {user} | {count} |\n"
    else:
        report += "\n## 🔨 Auditbeat 可疑執行\n\n"
        report += "✅ 未發現可疑執行行為\n"

    # 10. 安全建議
    report += "\n## 💡 安全建議\n\n"

    # 根據風險分數生成建議
    if ips_attacks:
        critical_count = sum(1 for a in ips_attacks if a.get('risk_score', 0) >= 80)
        high_count = sum(1 for a in ips_attacks if a.get('risk_score', 0) >= 60)

        if critical_count > 0:
            report += f"### 🔴 緊急建議\n\n"
            report += f"- 發現 {critical_count} 個高危風險攻擊（風險分數 ≥ 80），建議立即調查\n"
            report += "- 檢查相關目標系統是否已被入侵\n"
            report += "- 加強相關資產的監控和防護\n\n"

        if high_count > 0:
            report += f"### 🟡 重要建議\n\n"
            report += f"- 發現 {high_count} 個高風險攻擊（風險分數 ≥ 60），建議優先處理\n"
            report += "- 審查防火牆規則和 IPS 簽名\n"
            report += "- 更新受影響系統的安全補丁\n\n"

    # APT 相關建議
    report += "### 🎯 針對性攻擊防護\n\n"
    report += "- 定期審查來自同一來源的多種攻擊模式，可能是 APT 攻擊\n"
    report += "- 對高風險來源 IP 考慮實施封鎖或限流\n"
    report += "- 加強對內部資產的橫向移動監控\n\n"

    # 通用建議
    report += "### 📋 一般建議\n\n"
    report += "- 確保所有系統和應用程序保持最新版本\n"
    report += "- 啟用多因素認證（MFA）增強帳號安全\n"
    report += "- 定期進行安全意識培訓\n"
    report += "- 實施最小權限原則\n"
    report += "- 定期備份重要數據並測試恢復流程\n"

    # 11. 詳細攻擊列表（所有攻擊）
    report += "\n## 📋 完整攻擊列表\n\n"

    for idx, attack in enumerate(sorted_attacks, 1):
        attack_type = attack.get('attack_type', 'Unknown')
        risk_score = attack.get('risk_score', 0)
        risk_level = attack.get('risk_level', 'Unknown')
        severity = attack.get('severity', 'unknown').upper()
        count = attack.get('count', 0)
        sources = attack.get('sources', [])
        targets = attack.get('targets', [])

        report += f"\n### {idx}. {attack_type}\n\n"
        report += f"- **FortiGate 嚴重性**: {severity}\n"
        report += f"- **XGBoost 風險分數**: {risk_score:.1f}/100 ({risk_level})\n"
        report += f"- **攻擊次數**: {count}\n"
        report += f"- **來源 IP**: {', '.join(sources[:5])}{'...' if len(sources) > 5 else ''}\n"
        report += f"- **目標資產**: {', '.join(targets[:5])}{'...' if len(targets) > 5 else ''}\n"

        # 顯示風險特徵
        features = attack.get('risk_features', {})
        if features:
            top_features = sorted(features.items(), key=lambda x: x[1], reverse=True)[:3]
            report += f"- **關鍵風險特徵**: "
            report += ", ".join([f"{k}={v:.1f}" for k, v in top_features])
            report += "\n"

    return report

def main():
    if len(sys.argv) < 2:
        print("使用方式: python3 generate_enhanced_report_fixed.py <json_file>")
        sys.exit(1)

    json_file = sys.argv[1]

    # 載入數據
    print(f"📖 讀取: {json_file}")
    data = load_json_report(json_file)

    # 生成報告
    print("📝 生成增強版報告...")
    report = generate_enhanced_report(data)

    # 保存
    output_file = json_file.replace('.json', '_enhanced.md')
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(report)

    print(f"✅ 報告已保存: {output_file}")
    print(f"📊 包含的內容:")
    print("   1. 風險評分總覽")
    print("   2. TOP 10 高風險攻擊")
    print("   3. TOP 10 危險來源 IP")
    print("   4. TOP 10 被攻擊目標")
    print("   5. 風險分數分布")
    print("   6. FortiGate 嚴重性 vs XGBoost 風險分數")
    print("   7. VPN 登入異常")
    print("   8. NGINX Web 攻擊")
    print("   9. Auditbeat 可疑執行")
    print("   10. 安全建議")
    print("   11. 完整攻擊列表")

if __name__ == '__main__':
    main()

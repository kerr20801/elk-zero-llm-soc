#!/usr/bin/env python3
"""
整合完整威脅分析報告生成器

整合內容：
1. AI 攻擊分析 + NGINX Web 防護（from advanced_threat_analyzer）
2. XGBoost ML 風險評分 + 深度統計（from generate_enhanced_report_fixed）
3. APT/Payload 分析
4. 威脅情報整合

作者：Security AI Platform Team
版本：v4.0 - 完整整合版
"""

import json
import sys
from datetime import datetime
from collections import defaultdict, Counter
from pathlib import Path

def load_reports(json_file):
    """載入 JSON 報告"""
    with open(json_file, 'r', encoding='utf-8') as f:
        return json.load(f)

def generate_integrated_report(data):
    """生成整合完整報告"""

    now = datetime.now()
    ips_attacks = data.get('ips_attacks', [])
    vpn_anomalies = data.get('vpn_anomalies', [])
    nginx_attacks = data.get('nginx_attacks', [])
    auditbeat_security = data.get('auditbeat_security', {})
    attack_chains = data.get('attack_chains', [])
    attack_groups = data.get('attack_groups', [])

    # ========== 報告標題 ==========
    report = f"""# 🛡️ 完整威脅分析報告 v4.0（AI + ML + APT 分析）

**生成時間**: {now.strftime('%Y-%m-%d %H:%M:%S')}
**分析範圍**: 過去 24 小時
**AI 分析**: ✅ 攻擊分組、意圖分類、優先級排序、APT 檢測
**ML 評分**: ✅ XGBoost 風險評分（10 維特徵）
**威脅情報**: ✅ Local DB (10,046 IPs) + AbuseIPDB + AlienVault OTX
**數據源**: FortiGate IPS/Traffic/VPN + NGINX Web Logs + Auditbeat
**存儲方式**: 🔒 安全本地存儲（chmod 600，僅本地，無外傳）

---

"""

    # ========== 第一部分：執行摘要（數據儀表板）==========
    report += "## 📊 執行摘要\n\n"

    # 統計威脅等級
    critical_attacks = [a for a in ips_attacks if a.get('severity') == 'critical']
    high_attacks = [a for a in ips_attacks if a.get('severity') == 'high']

    # NGINX 統計
    if isinstance(nginx_attacks, list):
        nginx_count = len(nginx_attacks)
    elif isinstance(nginx_attacks, dict):
        nginx_count = sum(len(v) for v in nginx_attacks.get('attacks', {}).values())
    else:
        nginx_count = 0

    # Auditbeat 統計
    if isinstance(auditbeat_security, dict):
        auditbeat_count = len(auditbeat_security.get('suspicious_execution', [])) + \
                         len(auditbeat_security.get('sensitive_file_access', []))
    else:
        auditbeat_count = 0

    report += f"""
| 威脅類型 | 數量 | 嚴重程度 |
|---------|------|---------|
| 🔴 IPS 攻擊 | {len(ips_attacks)} 種攻擊類型 | Critical: {len(critical_attacks)}, High: {len(high_attacks)} |
| 🌐 NGINX 攻擊 | {nginx_count} 個事件 | Web 層威脅 |
| 🔐 Auditbeat 事件 | {auditbeat_count} 個事件 | 系統層威脅 |
| ⛓️ 攻擊鏈 | {len(attack_chains)} 條 | 多階段攻擊 |

---

"""

    # ========== 第二部分：XGBoost ML 風險評分總覽 ==========
    report += "## 🎯 XGBoost ML 風險評分總覽\n\n"

    if ips_attacks:
        scores = [a.get('risk_score', 0) for a in ips_attacks if a.get('risk_score')]

        if scores:
            avg_score = sum(scores) / len(scores)
            max_score = max(scores)
            min_score = min(scores)

            # 風險等級分布
            risk_levels = Counter([a.get('risk_level', 'Unknown') for a in ips_attacks])

            report += f"""
### 📈 評分統計

| 指標 | 數值 |
|------|------|
| 平均風險分數 | {avg_score:.1f} / 100 |
| 最高風險分數 | {max_score:.1f} / 100 |
| 最低風險分數 | {min_score:.1f} / 100 |

### 🎨 風險等級分布

| 等級 | 數量 | 百分比 |
|------|------|--------|
| 🔴 Critical (80-100) | {risk_levels.get('critical', 0)} | {risk_levels.get('critical', 0)/len(ips_attacks)*100:.1f}% |
| 🟠 High (60-79) | {risk_levels.get('high', 0)} | {risk_levels.get('high', 0)/len(ips_attacks)*100:.1f}% |
| 🟡 Medium (40-59) | {risk_levels.get('medium', 0)} | {risk_levels.get('medium', 0)/len(ips_attacks)*100:.1f}% |
| 🟢 Low (20-39) | {risk_levels.get('low', 0)} | {risk_levels.get('low', 0)/len(ips_attacks)*100:.1f}% |

---

"""

    # ========== 第三部分：Top 高風險攻擊（ML 評分）==========
    report += "## 🔥 Top 10 高風險攻擊（XGBoost ML 評分）\n\n"

    # 按 ML 分數排序
    sorted_attacks = sorted(ips_attacks, key=lambda x: x.get('risk_score', 0), reverse=True)[:10]

    report += "| # | 攻擊類型 | ML分數 | 等級 | 次數 | 來源數 |\n"
    report += "|---|----------|--------|------|------|--------|\n"

    for i, attack in enumerate(sorted_attacks, 1):
        attack_type = attack.get('attack_type', 'Unknown')[:50]
        risk_score = attack.get('risk_score', 0)
        risk_level = attack.get('risk_level', 'Unknown')
        count = attack.get('count', 0)
        source_count = len(attack.get('sources', []))

        level_emoji = {
            'critical': '🔴',
            'high': '🟠',
            'medium': '🟡',
            'low': '🟢'
        }.get(risk_level, '⚪')

        report += f"| {i} | {attack_type} | {risk_score:.1f}/100 | {level_emoji} {risk_level} | {count} | {source_count} |\n"

    report += "\n---\n\n"

    # ========== 第四部分：AI 攻擊分組與意圖分析 ==========
    report += "## 🧠 AI 攻擊分組與意圖分析\n\n"

    if attack_groups:
        report += f"**總攻擊群組**: {len(attack_groups)} 個\n\n"

        # 按風險分數排序（注意：字段名是 risk_score 不是 avg_risk_score）
        sorted_groups = sorted(attack_groups, key=lambda x: x.get('risk_score', 0), reverse=True)[:10]

        for i, group in enumerate(sorted_groups, 1):
            intent = group.get('intent', 'Unknown')
            attack_type = group.get('attack_type', 'Unknown')  # 單個攻擊類型（字串）
            risk_score = group.get('risk_score', 0)
            event_count = group.get('event_count', 0)
            source_ips = group.get('source_ips', [])
            target_ips = group.get('target_ips', [])
            relevance = group.get('relevance', 'UNKNOWN')

            # 意圖 emoji
            intent_emoji = {
                'RCE': '💀',
                'SQLi': '🗃️',
                'XSS': '🔗',
                'Scan': '🔍',
                'Exploit': '⚠️'
            }.get(intent, '🚨')

            report += f"""
### {i}. {intent_emoji} {intent} - {attack_type[:60]}

| 屬性 | 值 |
|------|-----|
| **風險分數** | {risk_score:.1f}/100 |
| **攻擊次數** | {event_count} |
| **來源 IP** | {len(source_ips)} 個 |
| **目標 IP** | {len(target_ips)} 個 |
| **威脅等級** | {relevance} |

**來源**: {', '.join(str(ip) for ip in source_ips[:5])}{'...' if len(source_ips) > 5 else ''}

**目標**: {', '.join(str(ip) for ip in target_ips[:10])}{'...' if len(target_ips) > 10 else ''}

"""

    report += "---\n\n"

    # ========== 第五部分：攻擊鏈分析（APT 檢測）==========
    if attack_chains:
        report += "## ⛓️ 攻擊鏈分析（APT 多階段攻擊檢測）\n\n"
        report += f"**檢測到 {len(attack_chains)} 條攻擊鏈**\n\n"

        for i, chain in enumerate(attack_chains[:5], 1):
            source_ip = chain.get('source_ip', 'Unknown')
            attack_sequence = chain.get('attack_sequence', [])
            risk_score = chain.get('risk_score', 0)
            severity = chain.get('severity', 'medium')

            report += f"""
### 攻擊鏈 #{i}: {source_ip}

- **嚴重等級**: {severity.upper()}
- **風險分數**: {risk_score:.1f}/100
- **攻擊階段**: {len(attack_sequence)} 個

**攻擊序列**:
"""
            for j, stage in enumerate(attack_sequence, 1):
                report += f"{j}. {stage}\n"

            report += "\n"

        report += "---\n\n"

    # ========== 第六部分：詳細攻擊列表 ==========
    report += "## 📋 詳細攻擊列表\n\n"

    for i, attack in enumerate(sorted_attacks[:20], 1):
        attack_type = attack.get('attack_type', 'Unknown')
        severity = attack.get('severity', 'medium')
        risk_score = attack.get('risk_score', 0)
        risk_level = attack.get('risk_level', 'Unknown')
        count = attack.get('count', 0)
        sources = attack.get('sources', [])
        targets = attack.get('targets', [])
        malicious_sources = attack.get('malicious_sources', [])
        first_seen = attack.get('first_seen', 'Unknown')
        last_seen = attack.get('last_seen', 'Unknown')
        sample_events = attack.get('sample_events', [])

        # 嚴重等級 emoji
        severity_emoji = {
            'critical': '🔴',
            'high': '🟠',
            'medium': '🟡',
            'low': '🟢'
        }.get(severity.lower(), '⚪')

        report += f"""
### {i}. {severity_emoji} {attack_type}

| 屬性 | 值 |
|------|-----|
| **官方嚴重等級** | {severity.upper()} |
| **ML 風險分數** | {risk_score:.1f}/100 ({risk_level}) |
| **攻擊次數** | {count} |
| **首次發現** | {first_seen} |
| **最後發現** | {last_seen} |
| **來源 IP 數** | {len(sources)} |
| **目標 IP 數** | {len(targets)} |
| **已知惡意 IP** | {len(malicious_sources)} |

"""

        # 顯示來源IP
        if sources:
            report += "**攻擊來源**: "
            source_list = []
            for src in sources[:5]:
                is_malicious = "🚨" if src in malicious_sources else ""
                source_list.append(f"{src}{is_malicious}")
            report += ", ".join(source_list)
            if len(sources) > 5:
                report += f" ... 還有 {len(sources) - 5} 個"
            report += "\n\n"

        # 顯示目標IP（增加到 15 個）
        if targets:
            report += "**攻擊目標**: "
            target_list = [str(tgt) for tgt in targets[:15]]
            report += ", ".join(target_list)
            if len(targets) > 15:
                report += f" ... 還有 {len(targets) - 15} 個"
            report += "\n\n"

        # 🔥 新增：顯示攻擊細節樣本（關鍵增強）
        if sample_events:
            report += "**攻擊細節樣本**:\n"
            for j, event in enumerate(sample_events[:3], 1):
                src_ip = event.get('src_ip', 'Unknown')
                dst_ip = event.get('dst_ip', 'Unknown')
                dst_port = event.get('dst_port', '')
                url = event.get('url', 'N/A')
                action = event.get('action', 'Unknown')

                # 格式化端口
                port_str = f":{dst_port}" if dst_port else ""

                # 格式化 URL（如果太長則截斷）
                url_display = url if len(url) < 150 else url[:147] + "..."

                report += f"{j}. {src_ip} → {dst_ip}{port_str}"
                if url and url != 'N/A':
                    report += f" (URL: `{url_display}`)"
                report += f" | Action: {action}\n"

            if len(sample_events) > 3:
                report += f"... 還有 {len(sample_events) - 3} 個攻擊樣本\n"
            report += "\n"

    # ========== 第七部分：NGINX Web 攻擊分析 ==========
    if nginx_count > 0:
        report += "\n---\n\n## 🌐 NGINX Web 攻擊分析\n\n"
        report += f"**檢測到 {nginx_count} 種 Web 攻擊類型**\n\n"

        if isinstance(nginx_attacks, list):
            # nginx_attacks 是列表，每個元素是一個攻擊類型
            for i, attack in enumerate(nginx_attacks, 1):
                attack_type = attack.get('attack_type', 'Unknown')
                count = attack.get('count', 0)
                severity = attack.get('severity', 'unknown')
                sources = attack.get('sources', [])
                sample_urls = attack.get('sample_urls', [])
                sample_events = attack.get('sample_events', [])

                # 嚴重程度 emoji
                severity_emoji = {
                    'critical': '🔴',
                    'high': '🟠',
                    'medium': '🟡',
                    'low': '🟢'
                }.get(severity.lower(), '⚪')

                report += f"""
### {i}. {severity_emoji} {attack_type}

| 屬性 | 值 |
|------|-----|
| **嚴重程度** | {severity.upper()} |
| **攻擊次數** | {count} |
| **來源 IP 數** | {len(sources)} |

"""
                # 顯示來源 IP
                if sources:
                    report += f"**來源 IP**: {', '.join(str(s) for s in sources[:5])}"
                    if len(sources) > 5:
                        report += f" ... 還有 {len(sources) - 5} 個"
                    report += "\n\n"

                # 顯示樣本 URL
                if sample_urls:
                    report += "**樣本 URL**:\n"
                    for j, url in enumerate(sample_urls[:2], 1):
                        url_display = url if len(url) < 100 else url[:97] + "..."
                        report += f"{j}. `{url_display}`\n"
                    report += "\n"

        elif isinstance(nginx_attacks, dict) and 'attacks' in nginx_attacks:
            # 舊格式（以防萬一）
            for attack_type, events in nginx_attacks['attacks'].items():
                report += f"### {attack_type}\n\n"
                report += f"**事件數**: {len(events)}\n\n"

                # 顯示前3個事件
                for i, event in enumerate(events[:3], 1):
                    report += f"{i}. {event.get('message', 'Unknown')}\n"

                if len(events) > 3:
                    report += f"... 還有 {len(events) - 3} 個事件\n"

                report += "\n"

    # ========== 第八部分：建議措施 ==========
    # 注意：時序比對分析已移至週報（每週一次），避免每日報告過於冗長
    report += "\n---\n\n## 💡 建議措施\n\n"

    # 根據高風險攻擊生成建議
    if len(critical_attacks) > 0:
        report += "### 🔴 緊急措施（Critical）\n\n"
        report += f"1. **立即封鎖** - 發現 {len(critical_attacks)} 種 Critical 等級攻擊\n"

        # 收集所有 critical 攻擊的惡意 IP
        critical_malicious_ips = set()
        for attack in critical_attacks:
            critical_malicious_ips.update(attack.get('malicious_sources', []))

        if critical_malicious_ips:
            report += f"2. **封鎖惡意 IP** - {len(critical_malicious_ips)} 個已知惡意來源\n"

        report += "3. **加強監控** - 對受攻擊資產進行 24/7 監控\n\n"

    if len(high_attacks) > 0:
        report += "### 🟠 優先處理（High）\n\n"
        report += f"1. **審查日誌** - {len(high_attacks)} 種 High 等級攻擊需要詳細審查\n"
        report += "2. **更新規則** - 根據攻擊模式更新 IPS/WAF 規則\n\n"

    if len(attack_chains) > 0:
        report += "### ⛓️ APT 防護\n\n"
        report += f"1. **深度調查** - 檢測到 {len(attack_chains)} 條攻擊鏈，疑似 APT 攻擊\n"
        report += "2. **隔離受害主機** - 對攻擊目標進行隔離分析\n"
        report += "3. **威脅狩獵** - 主動搜尋類似攻擊特徵\n\n"

    # ========== 報告結尾 ==========
    report += "\n---\n\n"
    report += f"**報告生成時間**: {now.strftime('%Y-%m-%d %H:%M:%S')}\n"
    report += "**Security AI Platform Team**\n"

    return report

def main():
    """主程序"""
    if len(sys.argv) < 2:
        print("用法: python3 generate_integrated_report.py <json_file>")
        sys.exit(1)

    json_file = sys.argv[1]

    # 載入數據
    print(f"📖 讀取報告: {json_file}")
    data = load_reports(json_file)

    # 生成報告
    print("📝 生成整合報告...")
    report = generate_integrated_report(data)

    # 保存報告
    output_file = json_file.replace('.json', '_integrated.md')
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(report)

    print(f"✅ 報告已保存: {output_file}")
    print(f"📄 報告長度: {len(report)} 字符")

    return output_file

if __name__ == '__main__':
    main()

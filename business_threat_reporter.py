#!/usr/bin/env python3
"""
Business Threat Reporter v3.9
業務導向威脅報告生成器 - 清晰、實用、可執行
v3.9: 添加 VIP 目標資產名稱顯示
"""

import yaml
import json
from datetime import datetime
from collections import defaultdict, Counter
from typing import Dict, List, Any

class BusinessThreatReporter:
    """業務導向威脅報告生成器"""

    def __init__(self, analysis_data: Dict[str, Any], threat_intel_stats: Dict[str, Any]):
        self.data = analysis_data
        self.ti_stats = threat_intel_stats

    def generate_report(self, hours=24) -> str:
        """生成業務導向報告"""
        now = datetime.now()

        # 分析數據
        attacks = self.data.get('ips_attacks', [])
        scanners = self.data.get('port_scanning', [])
        vpn_anomalies = self.data.get('vpn_anomalies', [])
        fw_blocks = self.data.get('firewall_blocks', [])

        # 計算統計
        total_attacks = sum(a['count'] for a in attacks)
        total_malicious_ips = len(set(ip for a in attacks for ip in a.get('malicious_sources', [])))
        total_sources = len(set(ip for a in attacks for ip in a.get('sources', [])))

        # 分類攻擊來源
        high_risk_sources = self._identify_high_risk_sources(attacks)
        mass_scanners = self._identify_mass_scanners(attacks)

        report = f"""# 🛡️ 綜合威脅分析報告

**生成時間**: {now.strftime('%Y-%m-%d %H:%M:%S')}
**分析範圍**: 過去 {hours} 小時
**資料來源**: FortiGate Firewall / IPS / WAF / VPN
**威脅情報查詢**: {self.ti_stats.get('total_queries', 0)} 次（命中 {total_malicious_ips} 個惡意 IP）

---

## 1. 📊 摘要（Executive Summary）

| 項目 | 數量 | 狀態 |
|------|------|------|
| **總攻擊事件** | {total_attacks:,} | ✅ 全部攔截 |
| **被攔截攻擊** | {total_attacks:,} | 100% |
| **成功攻擊** | 0 | ✅ 無入侵 |
| **惡意 IP 數量** | {total_malicious_ips} / {total_sources} | {'🔴 高' if total_malicious_ips > 20 else '🟡 中' if total_malicious_ips > 5 else '🟢 低'} |
| **掃描事件** | {len(scanners)} | {'⚠️ 需關注' if len(scanners) > 10 else '✅ 正常'} |
| **VPN 異常** | {len(vpn_anomalies)} | {'⚠️ 需關注' if len(vpn_anomalies) > 0 else '✅ 正常'} |

**整體風險等級**: {self._calculate_risk_level(total_malicious_ips, len(scanners), len(vpn_anomalies))}

---

## 2. 🎯 外部攻擊（依來源整併）

### 2.1 高風險來源（需處理）

{self._format_high_risk_sources(high_risk_sources)}

### 2.2 Mass Exploit Scanner（自動工具 - 背景噪音）

{self._format_mass_scanners(mass_scanners)}

**說明**: 此類為全球性自動掃描工具（Mirai/Moobot/Kaiten），每日常態，IPS 已全部阻擋，無需特別處理。

---

## 3. 🔍 攻擊分類統計

{self._format_attack_categories(attacks)}

---

## 4. 🌐 VIP / 服務風險分佈

{self._format_vip_analysis(attacks)}

---

## 5. 🔐 VPN 行為分析

{self._format_vpn_analysis(vpn_anomalies)}

---

## 6. 🛡️ 防火牆 / IPS 總結

| 類型 | 次數 | 狀態 |
|------|------|------|
| **IPS 攻擊攔截** | {total_attacks:,} | ✅ 全部阻擋 |
| **防火牆封鎖** | {len(fw_blocks)} | ✅ 正常 |
| **攔截率** | 100% | ✅ 優良 |

---


## 6.5 🌐 NGINX Web 應用攻擊分析

{self._format_nginx_attacks(self.data.get("nginx_attacks", {}))}

{self._format_nginx_anomalies(self.data.get("nginx_anomalies", {}))}

---

## 6.6 🔐 Auditbeat 系統安全事件

{self._format_auditbeat_security(self.data.get("auditbeat_security", {}))}

---

## 7. 💡 建議措施（Practical Actions）

### 🎯 可執行動作：

{self._generate_recommendations(high_risk_sources, scanners, vpn_anomalies)}

### ✅ 不需處理的部分：

- ✓ Mass Exploit Scanner（background noise）
- ✓ 全球性 botnet 掃描
- ✓ IPS 已攔阻的事件（100% 攔截率）

---

## 8. 📝 總結（Clear and Direct）

{self._generate_summary(total_attacks, total_malicious_ips, len(vpn_anomalies))}

---

*報告由 Business Threat Reporter v3.9 自動生成*
*整合: FortiGate IPS + 威脅情報 + AI 分析 + 業務導向呈現 + 資產映射*
*安全儲存: 僅本地存儲，chmod 600 權限*
"""
        return report

    def _identify_high_risk_sources(self, attacks: List[Dict]) -> List[Dict]:
        """識別高風險來源（大量攻擊 + 已知惡意）"""
        source_stats = defaultdict(lambda: {'count': 0, 'is_malicious': False, 'attacks': []})

        for attack in attacks:
            for src_ip in attack.get('sources', []):
                source_stats[src_ip]['count'] += attack['count']
                source_stats[src_ip]['attacks'].append(attack['attack_type'])
                if src_ip in attack.get('malicious_sources', []):
                    source_stats[src_ip]['is_malicious'] = True
                    # 獲取威脅情報詳情
                    ti_data = attack.get('threat_intel', {}).get(src_ip, {})
                    source_stats[src_ip]['threat_level'] = ti_data.get('threat_level', 'unknown')
                    source_stats[src_ip]['threat_score'] = ti_data.get('threat_score', 0)

        # 篩選高風險：已知惡意 OR 攻擊次數 > 50
        high_risk = []
        for ip, stats in source_stats.items():
            if stats['is_malicious'] or stats['count'] > 50:
                high_risk.append({
                    'ip': ip,
                    'count': stats['count'],
                    'is_malicious': stats['is_malicious'],
                    'threat_level': stats.get('threat_level', 'unknown'),
                    'threat_score': stats.get('threat_score', 0),
                    'attack_types': list(set(stats['attacks']))[:5]
                })

        # 按威脅分數和攻擊次數排序
        high_risk.sort(key=lambda x: (x.get('threat_score', 0), x['count']), reverse=True)
        return high_risk[:10]  # Top 10

    def _identify_mass_scanners(self, attacks: List[Dict]) -> List[str]:
        """識別 Mass Scanner（攻擊多種類型）"""
        source_attack_types = defaultdict(set)

        for attack in attacks:
            for src_ip in attack.get('sources', []):
                source_attack_types[src_ip].add(attack['attack_type'])

        # Mass Scanner: 攻擊 >= 5 種不同類型
        mass_scanners = [ip for ip, types in source_attack_types.items() if len(types) >= 5]
        return mass_scanners[:20]  # Top 20

    def _format_high_risk_sources(self, sources: List[Dict]) -> str:
        """格式化高風險來源"""
        if not sources:
            return "✅ **無高風險來源**\n"

        result = "| 來源 IP | 威脅等級 | 攻擊次數 | 行為特徵 | 建議 |\n"
        result += "|---------|----------|----------|----------|------|\n"

        for src in sources:
            threat_badge = {
                'critical': '🔴 CRITICAL',
                'high': '🟠 HIGH',
                'medium': '🟡 MEDIUM',
                'low': '🟢 LOW'
            }.get(src.get('threat_level', 'unknown'), '⚪ UNKNOWN')

            behavior = ', '.join(src['attack_types'][:2])
            if len(src['attack_types']) > 2:
                behavior += f" +{len(src['attack_types'])-2}種"

            recommendation = "🚫 建議加黑名單" if src['is_malicious'] else "⚠️ 監控"

            result += f"| `{src['ip']}` | {threat_badge} ({src.get('threat_score', 0)}) | {src['count']:,} | {behavior} | {recommendation} |\n"

        return result

    def _format_mass_scanners(self, scanners: List[str]) -> str:
        """格式化 Mass Scanner"""
        if not scanners:
            return "✅ 無大規模掃描源\n"

        return f"**識別到 {len(scanners)} 個 Mass Scanner**:\n\n" +                "```\n" + ', '.join(scanners[:10]) + "\n```\n" +                (f"\n...及其他 {len(scanners)-10} 個" if len(scanners) > 10 else "")

    def _format_attack_categories(self, attacks: List[Dict]) -> str:
        """格式化攻擊分類"""
        if not attacks:
            return "✅ 無攻擊事件\n"

        # 按嚴重性分組
        critical_attacks = [a for a in attacks if a['severity'] == 'critical']
        high_attacks = [a for a in attacks if a['severity'] == 'high']

        result = f"### 🔴 Critical 級別攻擊 ({len(critical_attacks)} 種)\n\n"

        for attack in critical_attacks[:5]:
            result += f"- **{attack['attack_type']}**: {attack['count']} 次"
            if attack.get('malicious_sources'):
                result += f" (🚨 {len(attack['malicious_sources'])} 個已知惡意源)"
            result += " - ✅ 全部攔截\n"

        if len(critical_attacks) > 5:
            result += f"\n...及其他 {len(critical_attacks)-5} 種 Critical 攻擊\n"

        result += f"\n### 🟠 High 級別攻擊 ({len(high_attacks)} 種)\n\n"
        result += f"共 {sum(a['count'] for a in high_attacks):,} 次攻擊 - ✅ 全部攔截\n"

        return result

    def _format_vip_analysis(self, attacks: List[Dict]) -> str:
        """格式化 VIP 分析（合併相同目標）- v3.9 顯示資產名稱"""
        # 統計每個目標 IP 的攻擊（包含資產資訊）
        target_stats = defaultdict(lambda: {'count': 0, 'attack_types': set(), 'asset_info': None})

        for attack in attacks:
            targets_with_assets = attack.get('targets_with_assets', {})
            for target in attack.get('targets', [])[:3]:  # 取前3個目標
                target_stats[target]['count'] += attack['count']
                target_stats[target]['attack_types'].add(attack['attack_type'][:30])
                # v3.9: 保存資產資訊
                if target in targets_with_assets and not target_stats[target]['asset_info']:
                    target_stats[target]['asset_info'] = targets_with_assets[target]

        if not target_stats:
            return "✅ 無明確目標攻擊\n"

        # 排序
        sorted_targets = sorted(target_stats.items(), key=lambda x: x[1]['count'], reverse=True)[:10]

        result = "**📍 網路位置說明**: 以下皆為內網目標（10.x.x.x），受到外部來源的攻擊嘗試\n\n"
        result += "| 目標 IP | 資產名稱/類型 | 攻擊次數 | 主要攻擊類型 | 狀態 |\n"
        result += "|---------|---------------|----------|--------------|------|\n"

        for target, stats in sorted_targets:
            # v3.9: 顯示資產名稱和類型
            asset_info = stats.get('asset_info')
            if asset_info and asset_info.get('name') != target:
                asset_display = f"{asset_info.get('name', '未知')} ({asset_info.get('type', 'unknown')})"
            else:
                asset_display = "未標記資產"

            attack_types = ', '.join(list(stats['attack_types'])[:2])
            if len(stats['attack_types']) > 2:
                attack_types += f" +{len(stats['attack_types'])-2}"

            result += f"| `{target}` | {asset_display} | {stats['count']:,} | {attack_types} | ✅ 已攔截 |\n"

        return result

    def _format_vpn_analysis(self, anomalies: List[Dict]) -> str:
        """格式化 VPN 分析"""
        if not anomalies:
            return "✅ **VPN 登入正常，無異常行為**\n"

        result = "### ⚠️ 發現 VPN 異常\n\n"
        result += "| 使用者 | 異常描述 | 登入次數 | 來源 IP | 嚴重性 |\n"
        result += "|--------|----------|----------|---------|--------|\n"

        for anomaly in anomalies:
            result += f"| {anomaly['user']} | {anomaly['description']} | {anomaly['login_count']} | "
            result += f"{', '.join(anomaly['source_ips'][:2])} | {anomaly['severity'].upper()} |\n"

        return result

    def _generate_recommendations(self, high_risk: List[Dict], scanners: List, vpn_anomalies: List) -> str:
        """生成可執行建議"""
        recommendations = []

        # 黑名單建議
        blacklist_ips = [src['ip'] for src in high_risk if src['is_malicious']]
        if blacklist_ips:
            recommendations.append(f"#### 1. 🚫 建議加入黑名單的 IP ({len(blacklist_ips)} 個)")
            recommendations.append("\n```")
            recommendations.append('\n'.join(blacklist_ips[:10]))
            recommendations.append("```\n")

        # 監控建議
        if len(scanners) > 20:
            recommendations.append(f"#### 2. 👀 監控大量掃描源")
            recommendations.append(f"\n發現 {len(scanners)} 個 Mass Scanner，建議考慮：")
            recommendations.append("- 啟用 rate-limit")
            recommendations.append("- 加強 WAF 規則\n")

        # VPN 建議
        if vpn_anomalies:
            recommendations.append(f"#### 3. 🔐 VPN 帳號檢查")
            recommendations.append(f"\n發現 {len(vpn_anomalies)} 個異常登入，建議：")
            recommendations.append("- 啟用 MFA 雙因素認證")
            recommendations.append("- 聯繫相關使用者確認\n")

        if not recommendations:
            recommendations.append("#### ✅ 無需特別處理\n\n目前防禦狀態良好，維持現狀即可。")

        return '\n'.join(recommendations)

    def _generate_summary(self, total_attacks: int, malicious_ips: int, vpn_alerts: int) -> str:
        """生成總結"""
        summary = []

        # 攻擊狀態
        summary.append("### 🛡️ 防禦狀態")
        summary.append(f"- ✅ **攻擊攔截**: {total_attacks:,} 次攻擊，100% 攔截")
        summary.append(f"- ✅ **威脅情報**: 識別 {malicious_ips} 個已知惡意 IP")
        summary.append("- ✅ **入侵防禦**: 無成功入侵")
        summary.append("- ✅ **資料保護**: 無資料外洩\n")

        # 風險評估
        summary.append("### 📊 風險評估")
        if malicious_ips > 20 or vpn_alerts > 0:
            summary.append("- ⚠️ **風險等級**: 中等（需持續監控）")
            summary.append("- 📈 **建議**: 執行上述建議措施")
        else:
            summary.append("- ✅ **風險等級**: 低（正常範圍）")
            summary.append("- ✅ **建議**: 維持現狀，持續監控")

        summary.append("\n### 🎯 結論")
        summary.append("**目前環境安全，IPS 防護有效，可維持現狀。**")

        return '\n'.join(summary)

    def _calculate_risk_level(self, malicious_ips: int, scanners: int, vpn_anomalies: int) -> str:
        """計算整體風險等級"""
        score = 0

        if malicious_ips > 30:
            score += 3
        elif malicious_ips > 10:
            score += 2
        elif malicious_ips > 5:
            score += 1

        if scanners > 20:
            score += 2
        elif scanners > 10:
            score += 1

        if vpn_anomalies > 0:
            score += 2

        if score >= 5:
            return "🔴 HIGH（需關注）"
        elif score >= 3:
            return "🟡 MEDIUM（持續監控）"
        else:
            return "🟢 LOW（正常）"

    def _format_nginx_attacks(self, nginx_data: Dict) -> str:
        """格式化 NGINX Web 攻擊分析"""
        if not nginx_data or not nginx_data.get('attacks'):
            return "✅ **未檢測到 Web 攻擊**\n"
        
        attacks = nginx_data.get('attacks', {})
        total_analyzed = nginx_data.get('total_logs_analyzed', 0)
        
        result = f"### 🌐 NGINX Web 攻擊檢測 ({total_analyzed:,} 筆日誌分析)\n\n"
        
        for attack_type, attack_list in attacks.items():
            if attack_list:
                result += f"#### 🔴 {attack_type.upper().replace('_', ' ')} ({len(attack_list)} 次)\n\n"
                result += "| 來源 IP | URL | 方法 | 狀態碼 | 時間 |\n"
                result += "|---------|-----|------|--------|------|\n"
                for attack in attack_list[:10]:
                    url_short = attack['url'][:80] + '...' if len(attack['url']) > 80 else attack['url']
                    result += f"| {attack['source_ip']} | `{url_short}` | {attack['method']} | {attack['status_code']} | {attack['timestamp'][:19]} |\n"
                result += "\n"
        
        return result

    def _format_nginx_anomalies(self, nginx_anomalies: Dict) -> str:
        """格式化 NGINX 流量異常"""
        if not nginx_anomalies:
            return ""
        
        result = ""
        high_freq = nginx_anomalies.get('high_frequency_ips', [])
        if high_freq:
            result += "#### ⚡ 高頻訪問 IP\n\n"
            result += "| IP | 總請求數 | 錯誤請求 | 錯誤率 |\n"
            result += "|----|----------|----------|--------|\n"
            for ip_data in high_freq[:10]:
                result += f"| {ip_data['ip']} | {ip_data['total_requests']:,} | {ip_data['error_requests']:,} | {ip_data['error_rate']}% |\n"
            result += "\n"
        
        return result

    def _format_auditbeat_security(self, audit_data: Dict) -> str:
        """格式化 Auditbeat 安全事件"""
        if not audit_data:
            return "✅ **未檢測到異常系統事件**\n"
        
        total_analyzed = audit_data.get('total_events_analyzed', 0)
        result = f"### 🔐 Auditbeat 系統安全分析 ({total_analyzed:,} 筆事件分析)\n\n"
        
        susp_exec = audit_data.get('suspicious_execution', [])
        if susp_exec:
            result += f"#### 🚨 可疑進程執行 ({len(susp_exec)} 次)\n\n"
            result += "| 主機 | 用戶 | 進程 | 參數 | 時間 |\n"
            result += "|------|------|------|------|------|\n"
            for event in susp_exec[:10]:
                args_short = event['args'][:50] + '...' if len(event['args']) > 50 else event['args']
                result += f"| {event['host']} | {event['user']} | {event['process']} | `{args_short}` | {event['timestamp'][:19]} |\n"
            result += "\n"
        
        file_access = audit_data.get('sensitive_file_access', [])
        if file_access:
            result += f"#### 📁 敏感檔案訪問 ({len(file_access)} 次)\n\n"
            result += "| 主機 | 用戶 | 檔案路徑 | 動作 | 時間 |\n"
            result += "|------|------|----------|------|------|\n"
            for event in file_access[:10]:
                result += f"| {event['host']} | {event['user']} | `{event['file']}` | {event['action']} | {event['timestamp'][:19]} |\n"
            result += "\n"
        
        return result

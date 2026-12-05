#!/usr/bin/env python3
"""
添加高級威脅分析到增強報告
"""

import json
import re
from collections import defaultdict

def analyze_apt_and_success(data):
    """分析 APT 和攻擊成功跡象"""

    ips_attacks = data.get('ips_attacks', [])

    # 1. 攻擊成功的跡象
    success_indicators = []

    for attack in ips_attacks:
        attack_type = attack.get('attack_type', '')
        # 檢查 sample_events 中的 action
        samples = attack.get('sample_events', [])
        for sample in samples:
            action = sample.get('action', '').lower()
            if action in ['accept', 'allow', 'permitted']:
                success_indicators.append({
                    'type': attack_type,
                    'action': action,
                    'risk_score': attack.get('risk_score', 0),
                    'source': sample.get('src_ip', ''),
                    'target': sample.get('dst_ip', '')
                })

    # 2. APT 跡象（同一來源多種攻擊類型）
    apt_candidates = {}
    ip_attack_types = defaultdict(set)
    ip_duration = defaultdict(lambda: {'first': None, 'last': None})

    for attack in ips_attacks:
        attack_type = attack.get('attack_type', '')
        first_seen = attack.get('first_seen', '')
        last_seen = attack.get('last_seen', '')

        for ip in attack.get('sources', []):
            ip_attack_types[ip].add(attack_type)

            # 追踪時間跨度
            if ip_duration[ip]['first'] is None or first_seen < ip_duration[ip]['first']:
                ip_duration[ip]['first'] = first_seen
            if ip_duration[ip]['last'] is None or last_seen > ip_duration[ip]['last']:
                ip_duration[ip]['last'] = last_seen

    # 找出多樣性攻擊的 IP（APT 特徵）
    for ip, attack_types in ip_attack_types.items():
        if len(attack_types) >= 5:  # 5種以上攻擊類型
            apt_candidates[ip] = {
                'attack_types': list(attack_types),
                'diversity': len(attack_types),
                'first_seen': ip_duration[ip]['first'],
                'last_seen': ip_duration[ip]['last']
            }

    return success_indicators, apt_candidates

def analyze_http_payloads(data):
    """分析 HTTP Payload 和盲掃行為"""

    ips_attacks = data.get('ips_attacks', [])

    payload_analysis = {
        'path_traversal': [],
        'sqli_attempts': [],
        'rce_attempts': [],
        'scanner_behaviors': [],
    }

    # 從 IPS 攻擊中提取 payload
    for attack in ips_attacks:
        attack_type = attack.get('attack_type', '')
        samples = attack.get('sample_events', [])

        for sample in samples:
            url = sample.get('url', '')
            src_ip = sample.get('src_ip', '')
            dst_ip = sample.get('dst_ip', '')

            if url:
                # 路徑遍歷
                if '../' in url or '..\\' in url:
                    payload_analysis['path_traversal'].append({
                        'url': url[:200],
                        'source': src_ip,
                        'target': dst_ip,
                        'attack_type': attack_type
                    })

                # SQL 注入
                if any(x in url.lower() for x in ['select', 'union', 'drop', 'insert', "'", '1=1', 'or 1=1']):
                    payload_analysis['sqli_attempts'].append({
                        'url': url[:200],
                        'source': src_ip,
                        'attack_type': attack_type
                    })

                # RCE 嘗試
                if any(x in url.lower() for x in ['system(', 'exec(', 'eval(', 'passthru', 'shell_exec', 'wget', 'curl', '$(', '`']):
                    payload_analysis['rce_attempts'].append({
                        'url': url[:200],
                        'source': src_ip,
                        'attack_type': attack_type
                    })

                # 掃描器行為（常見掃描路徑）
                scanner_paths = ['/admin', '/phpmyadmin', '/wp-admin', '/.env', '/.git', '/config', '/backup', '/db', '/.aws']
                if any(path in url.lower() for path in scanner_paths):
                    payload_analysis['scanner_behaviors'].append({
                        'url': url[:200],
                        'source': src_ip,
                        'pattern': 'common_path_scan'
                    })

    return payload_analysis

def analyze_targeted_attacks(data):
    """分析針對性攻擊"""

    ips_attacks = data.get('ips_attacks', [])

    targeted = {
        'brute_force_with_keywords': [],
        'tech_stack_targeting': [],
        'known_attacker_patterns': []
    }

    # 公司名稱/關鍵字（實際使用時應該從配置讀取）
    company_keywords = ['https://chat.example.com', 'team', 'admin', 'user', 'test', 'root', 'demo']

    for attack in ips_attacks:
        attack_type = attack.get('attack_type', '').lower()
        samples = attack.get('sample_events', [])

        # 1.1 Brute-force 含公司名稱
        if any(x in attack_type for x in ['brute', 'login', 'auth', 'credential']):
            for sample in samples:
                url = sample.get('url', '').lower()
                for keyword in company_keywords:
                    if keyword in url:
                        targeted['brute_force_with_keywords'].append({
                            'attack_type': attack.get('attack_type'),
                            'keyword': keyword,
                            'url': sample.get('url', '')[:200],
                            'source': sample.get('src_ip', ''),
                            'target': sample.get('dst_ip', '')
                        })
                        break

        # 1.2 針對特定技術棧
        tech_patterns = {
            'nginx': ['nginx', 'fcgi', 'uwsgi'],
            'ruby': ['ruby', 'rails', 'rack', 'gem'],
            'php': ['php', 'phpunit', 'composer'],
            'java': ['java', 'jsp', 'spring', 'struts'],
            'python': ['python', 'django', 'flask', 'wsgi'],
            'nodejs': ['node', 'npm', 'express']
        }

        for tech, patterns in tech_patterns.items():
            if any(p in attack_type.lower() for p in patterns):
                for sample in samples:
                    url = sample.get('url', '')
                    if url:
                        targeted['tech_stack_targeting'].append({
                            'tech_stack': tech,
                            'attack_type': attack.get('attack_type'),
                            'payload': url[:200],
                            'source': sample.get('src_ip', ''),
                            'target': sample.get('dst_ip', '')
                        })
                        break

        # 1.3 已知攻擊者特徵
        threat_intel = attack.get('threat_intel', {})
        malicious_sources = attack.get('malicious_sources', [])

        if malicious_sources:
            for ip in malicious_sources:
                ti_data = threat_intel.get(ip, {})
                targeted['known_attacker_patterns'].append({
                    'source_ip': ip,
                    'attack_type': attack.get('attack_type'),
                    'threat_level': ti_data.get('threat_level', 'unknown'),
                    'threat_score': ti_data.get('threat_score', 0),
                    'tags': ti_data.get('tags', []),
                    'targets': attack.get('targets', [])[:3]
                })

    return targeted

def generate_advanced_section(data):
    """生成高級分析章節"""

    report = "\n\n---\n\n"
    report += "# 🔍 高級威脅分析\n\n"

    # 1. APT 和攻擊成功分析
    success_indicators, apt_candidates = analyze_apt_and_success(data)

    report += "## 🚨 APT 威脅和攻擊成功跡象\n\n"

    if apt_candidates:
        report += "### 🎯 疑似 APT 攻擊來源\n\n"
        report += "*同一來源使用多種攻擊技術，顯示專業攻擊者特徵*\n\n"
        report += "| 排名 | 來源 IP | 攻擊類型數 | 時間跨度 | 攻擊類型 |\n"
        report += "|------|---------|-----------|---------|----------|\n"

        sorted_apt = sorted(apt_candidates.items(), key=lambda x: x[1]['diversity'], reverse=True)
        for idx, (ip, info) in enumerate(sorted_apt[:10], 1):
            attack_types_str = ', '.join(info['attack_types'][:3])
            if len(info['attack_types']) > 3:
                attack_types_str += f" ...等{info['diversity']}種"
            first = info['first_seen'][:10] if info['first_seen'] else 'N/A'
            last = info['last_seen'][:10] if info['last_seen'] else 'N/A'
            report += f"| {idx} | `{ip}` | {info['diversity']} 種 | {first} ~ {last} | {attack_types_str} |\n"
        report += "\n"
    else:
        report += "✅ 未發現明顯的 APT 攻擊跡象\n\n"

    if success_indicators:
        report += "### ⚠️ 可能成功的攻擊\n\n"
        report += "*Action 為 accept/allow 的攻擊，可能已突破防護*\n\n"
        report += "| 攻擊類型 | 動作 | 風險分數 | 來源 | 目標 |\n"
        report += "|---------|------|---------|------|------|\n"

        for ind in success_indicators[:10]:
            report += f"| {ind['type'][:40]} | **{ind['action']}** | {ind['risk_score']:.1f}/100 | `{ind['source']}` | {ind['target']} |\n"
        report += "\n"
    else:
        report += "✅ 所有攻擊均被阻擋 (action: dropped/blocked)\n\n"

    # 2. HTTP Payload 分析
    payload_analysis = analyze_http_payloads(data)

    report += "## 🌐 HTTP Payload 深度分析\n\n"
    report += "*攻擊者正在試探的漏洞和技術*\n\n"

    # Path Traversal
    if payload_analysis['path_traversal']:
        report += "### 📂 路徑遍歷嘗試\n\n"
        report += "| 來源 IP | 目標 | Payload 片段 |\n"
        report += "|---------|------|-------------|\n"
        for p in payload_analysis['path_traversal'][:5]:
            report += f"| `{p['source']}` | {p['target']} | `{p['url'][:80]}...` |\n"
        report += f"\n共 {len(payload_analysis['path_traversal'])} 次嘗試\n\n"

    # SQL Injection
    if payload_analysis['sqli_attempts']:
        report += "### 💉 SQL 注入嘗試\n\n"
        report += "| 來源 IP | Payload 片段 |\n"
        report += "|---------|-------------|\n"
        for p in payload_analysis['sqli_attempts'][:5]:
            report += f"| `{p['source']}` | `{p['url'][:80]}...` |\n"
        report += f"\n共 {len(payload_analysis['sqli_attempts'])} 次嘗試\n\n"

    # RCE Attempts
    if payload_analysis['rce_attempts']:
        report += "### 💻 遠程命令執行嘗試\n\n"
        report += "| 來源 IP | Payload 片段 |\n"
        report += "|---------|-------------|\n"
        for p in payload_analysis['rce_attempts'][:5]:
            report += f"| `{p['source']}` | `{p['url'][:80]}...` |\n"
        report += f"\n共 {len(payload_analysis['rce_attempts'])} 次嘗試\n\n"

    # Scanner Behaviors
    if payload_analysis['scanner_behaviors']:
        report += "### 🔍 掃描器行為（盲掃）\n\n"
        report += "| 來源 IP | 掃描路徑 |\n"
        report += "|---------|----------|\n"
        scanner_ips = {}
        for p in payload_analysis['scanner_behaviors']:
            ip = p['source']
            if ip not in scanner_ips:
                scanner_ips[ip] = []
            scanner_ips[ip].append(p['url'])

        for ip, urls in list(scanner_ips.items())[:10]:
            paths = ', '.join(set([u.split('?')[0][:30] for u in urls[:3]]))
            report += f"| `{ip}` | {paths}... |\n"
        report += f"\n共發現 {len(scanner_ips)} 個掃描器 IP\n\n"

    # 3. 針對性攻擊分析
    targeted = analyze_targeted_attacks(data)

    report += "## 🎯 針對性攻擊特徵\n\n"

    # 1.1 Brute-force 含關鍵字
    if targeted['brute_force_with_keywords']:
        report += "### 🔑 Brute-force 含公司/關鍵字\n\n"
        report += "*攻擊者已知內部信息，非盲目攻擊*\n\n"
        report += "| 來源 IP | 關鍵字 | 目標 | Payload |\n"
        report += "|---------|--------|------|----------|\n"
        for t in targeted['brute_force_with_keywords'][:10]:
            report += f"| `{t['source']}` | **{t['keyword']}** | {t['target']} | `{t['url'][:60]}...` |\n"
        report += f"\n⚠️ 發現 {len(targeted['brute_force_with_keywords'])} 次含關鍵字的認證攻擊\n\n"
    else:
        report += "### 🔑 Brute-force 分析\n\n✅ 未發現含公司名稱的針對性暴力破解\n\n"

    # 1.2 技術棧針對
    if targeted['tech_stack_targeting']:
        report += "### 🛠️ 針對特定技術棧的攻擊\n\n"
        report += "| 目標技術 | 攻擊類型 | 來源 IP | Payload 片段 |\n"
        report += "|---------|---------|---------|-------------|\n"

        tech_counts = defaultdict(int)
        for t in targeted['tech_stack_targeting']:
            tech_counts[t['tech_stack']] += 1

        for t in targeted['tech_stack_targeting'][:10]:
            report += f"| **{t['tech_stack'].upper()}** | {t['attack_type'][:30]} | `{t['source']}` | `{t['payload'][:50]}...` |\n"

        report += "\n**技術棧分布**:\n"
        for tech, count in sorted(tech_counts.items(), key=lambda x: x[1], reverse=True):
            report += f"- {tech.upper()}: {count} 次攻擊\n"
        report += "\n"
    else:
        report += "### 🛠️ 技術棧針對\n\n✅ 未發現明顯的技術棧針對性攻擊\n\n"

    # 1.3 已知攻擊者
    if targeted['known_attacker_patterns']:
        report += "### 🚩 已知惡意攻擊者\n\n"
        report += "*威脅情報確認的惡意來源*\n\n"
        report += "| 來源 IP | 威脅等級 | 威脅分數 | 攻擊類型 | 標籤 |\n"
        report += "|---------|---------|---------|---------|------|\n"

        for t in targeted['known_attacker_patterns'][:10]:
            tags_str = ', '.join(t['tags'][:3]) if t['tags'] else 'N/A'
            report += f"| `{t['source_ip']}` | **{t['threat_level']}** | {t['threat_score']}/100 | {t['attack_type'][:30]} | {tags_str} |\n"
        report += f"\n⚠️ 共 {len(targeted['known_attacker_patterns'])} 個已知惡意 IP\n\n"
    else:
        report += "### 🚩 威脅情報\n\n✅ 未匹配到已知惡意攻擊者（威脅情報可能已禁用）\n\n"

    return report

# 主程序
if __name__ == '__main__':
    import sys

    if len(sys.argv) < 3:
        print("使用: python3 add_advanced_analysis.py <enhanced_report.md> <json_file>")
        sys.exit(1)

    enhanced_report_file = sys.argv[1]
    json_file = sys.argv[2]

    # 讀取 JSON
    with open(json_file, 'r', encoding='utf-8') as f:
        data = json.load(f)

    # 讀取現有報告
    with open(enhanced_report_file, 'r', encoding='utf-8') as f:
        existing_report = f.read()

    # 生成高級分析
    advanced_section = generate_advanced_section(data)

    # 附加到報告
    final_report = existing_report + advanced_section

    # 保存
    output_file = enhanced_report_file.replace('_enhanced.md', '_enhanced_v2.md')
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(final_report)

    print(f"✅ 已添加高級威脅分析")
    print(f"✅ 報告已保存: {output_file}")
    print(f"\n新增分析:")
    print("  1. APT 威脅和攻擊成功跡象")
    print("  2. HTTP Payload 深度分析（路徑遍歷/SQL注入/RCE/掃描器）")
    print("  3. 針對性攻擊特徵（關鍵字/技術棧/已知攻擊者）")

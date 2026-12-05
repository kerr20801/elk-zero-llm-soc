#!/usr/bin/env python3
"""從 JSON 報告生成數據儀表板摘要"""
import json
import sys
import glob

# 找到最新報告
reports = sorted(glob.glob('reports/threat_report_*.json'))
if not reports:
    print('❌ 找不到報告')
    sys.exit(1)

latest = reports[-1]
print(f'📊 讀取報告: {latest}\n')

with open(latest, 'r') as f:
    data = json.load(f)

# 統計數據
ips_count = len(data.get('ips_attacks', []))
critical = sum(1 for a in data.get('ips_attacks', []) if a.get('severity') == 'critical')
high = sum(1 for a in data.get('ips_attacks', []) if a.get('severity') == 'high')

nginx = data.get('nginx_attacks', {})
nginx_count = sum(len(v) for v in nginx.get('attacks', {}).values())

audit = data.get('auditbeat_security', {})
audit_count = len(audit.get('suspicious_execution', [])) + len(audit.get('sensitive_file_access', []))

vpn_count = len(data.get('vpn_anomalies', []))
scan_count = len(data.get('port_scanning', []))

# 受影響資產
targets = set()
for attack in data.get('ips_attacks', []):
    targets.update(attack.get('targets', []))

print('='*60)
print(' '*20 + '數據儀表板')
print('='*60)
print(f'{'威脅類型':<20} {'數量':<15} {'嚴重程度':<25}')
print('-'*60)
print(f'🔴 IPS 攻擊{'':<13} {ips_count} 種攻擊類型{'':<2} Critical: {critical}, High: {high}')
print(f'🌐 NGINX 攻擊{'':<12} {nginx_count} 個事件{'':<7} Web 層威脅')
print(f'🔐 Auditbeat 事件{'':<9} {audit_count} 個事件{'':<7} 系統層威脅')
print(f'🔍 掃描行為{'':<14} {scan_count} 個掃描器{'':<6} 偵查活動')
print(f'🔐 VPN 異常{'':<14} {vpn_count} 個異常{'':<8} 登入異常')
print('='*60)
print(f'\n受影響資產: {len(targets)} 個 IP')
print(f'數據來源: FortiGate (3台) + NGINX + Auditbeat\n')

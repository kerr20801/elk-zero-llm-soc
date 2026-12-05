#!/usr/bin/env python3
import sys
import os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from advanced_threat_analyzer import AdvancedThreatAnalyzer

# 初始化（傳遞配置檔案路徑）
analyzer = AdvancedThreatAnalyzer('config/security_ai_config.yaml')

print('🔍 分析 IPS 攻擊（過去 24 小時）...')
ips_attacks = analyzer.analyze_ips_attacks(hours=24)
print(f'✅ 找到 {len(ips_attacks)} 種攻擊類型')

print('📝 生成報告...')
data = {
    'ips_attacks': ips_attacks,
    'vpn_anomalies': [],
    'nginx_attacks': [],
    'auditbeat_anomalies': []
}

report_file, json_file = analyzer.generate_reports(data)
print(f'✅ 報告已生成:')
print(f'  MD: {report_file}')
print(f'  JSON: {json_file}')

#!/usr/bin/env python3
"""
簡單完整的威脅分析報告生成器（使用XGBoost ML）

直接從IPS數據生成完整報告
"""

import sys
import os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import json
import subprocess
from datetime import datetime
from advanced_threat_analyzer import AdvancedThreatAnalyzer

# 初始化並獲取IPS數據
print('🚀 初始化分析器（XGBoost ML已啟用）...')
analyzer = AdvancedThreatAnalyzer('config/security_ai_config.yaml')

print('🔍 分析過去24小時IPS攻擊...')
ips_attacks = analyzer.analyze_ips_attacks(hours=24)
print(f'✅ 找到 {len(ips_attacks)} 種攻擊類型')

# 使用XGBoost ML模型對IPS攻擊進行評分
print('🎯 使用XGBoost ML模型評分...')
from risk_scorer import RiskScorer
scorer = RiskScorer()

if scorer.use_ml_model:
    print('  ✓ ML模型已加載')
else:
    print('  ⚠  使用規則引擎（模型未加載）')

for attack in ips_attacks:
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

    # XGBoost評分
    risk_score, features = scorer.score_event(event)

    # 添加到attack中
    attack['risk_score'] = risk_score
    attack['risk_features'] = features
    attack['risk_level'] = scorer._score_to_level(risk_score)

print(f'✅ 完成 {len(ips_attacks)} 個攻擊的ML評分')

# 準備數據
data = {
    'ips_attacks': ips_attacks,
    'timestamp': datetime.now().isoformat(),
    'analysis_period_hours': 24
}

# 生成JSON
timestamp_str = datetime.now().strftime('%Y%m%d_%H%M%S')
json_file = f'reports/threat_report_{timestamp_str}.json'

print(f'📦 生成JSON: {json_file}')
with open(json_file, 'w', encoding='utf-8') as f:
    json.dump(data, f, ensure_ascii=False, indent=2)

# 使用generate_enhanced_report_fixed.py生成MD
print(f'📝 生成Markdown報告...')
result = subprocess.run(
    ['python3', 'generate_enhanced_report_fixed.py', json_file],
    capture_output=True,
    text=True
)

if result.returncode != 0:
    print(f'❌ MD生成失敗: {result.stderr}')
    sys.exit(1)

# MD文件名（實際生成的是_enhanced.md，不是_enhanced_v2.md）
md_file = json_file.replace('.json', '_enhanced.md')
print(f'✅ Markdown: {md_file}')

# 確認MD文件存在
import os
if not os.path.exists(md_file):
    print(f'⚠️  MD文件不存在，嘗試尋找...')
    # 嘗試其他可能的檔名
    for suffix in ['_enhanced_v2.md', '_enhanced.md', '.md']:
        alt_md = json_file.replace('.json', suffix)
        if os.path.exists(alt_md):
            md_file = alt_md
            print(f'✅ 找到MD文件: {md_file}')
            break

# 發送郵件
print(f'📧 發送郵件...')
print(f'  MD: {md_file}')
print(f'  JSON: {json_file}')
mail_result = subprocess.run(
    ['python3', 'send_report_email_v2.py', md_file, json_file],
    capture_output=True,
    text=True
)

if mail_result.returncode == 0:
    print('✅ 郵件發送成功！')
    print(mail_result.stdout)
else:
    print(f'❌ 郵件發送失敗: {mail_result.stderr}')

print('=' * 70)
print('🎉 完成！')
print(f'  MD報告: {md_file}')
print(f'  JSON數據: {json_file}')
print('=' * 70)

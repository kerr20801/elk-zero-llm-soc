#!/usr/bin/env python3
from analyzers.nginx_analyzer import NginxAnalyzer
import json
from datetime import datetime

print('=' * 80)
print('🛡️  Security AI Platform - NGINX Log Analysis')
print('=' * 80)
print(f'Time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')
print('AI Model: Isolation Forest + Risk Scorer')
print('=' * 80)

# 創建分析器並運行 AI 檢測
analyzer = NginxAnalyzer()

print('\n📊 Step 1: Fetching logs from Elasticsearch...')
print('   Time window: Last 6 hours')
print('   Index: nginx-logs-*')

# 運行分析
results = analyzer.analyze(time_window_minutes=360, analysis_mode='ai')

# 顯示結果
stats = results.get('statistics', {})
threats = results.get('threats_detected', [])

print(f'\n✅ Fetched {stats.get("total_events", 0):,} events')

print('\n🤖 Step 2: Running AI detection...')
print('   Model: Isolation Forest')
print('   Features: request patterns, status codes, response sizes, etc.')

print(f'\n🎯 Step 3: Results')
print('=' * 80)
print(f'Total Threats Detected: {len(threats)}')

if threats:
    # 按風險等級分類
    by_level = {}
    for t in threats:
        level = t.get('risk_level', 'unknown')
        by_level[level] = by_level.get(level, 0) + 1
    
    print(f'\nBy Risk Level:')
    for level in ['critical', 'high', 'medium', 'low']:
        if level in by_level:
            print(f'   🔴 {level.upper()}: {by_level[level]}') if level == 'critical' else                   print(f'   🟠 {level.upper()}: {by_level[level]}') if level == 'high' else                   print(f'   🟡 {level.upper()}: {by_level[level]}') if level == 'medium' else                   print(f'   🟢 {level.upper()}: {by_level[level]}')
    
    # 顯示 Top 15 威脅
    print(f'\n⚠️  Top 15 Threats:\n')
    for i, threat in enumerate(threats[:15], 1):
        emoji = '🔴' if threat.get('risk_level') == 'critical' else                 '🟠' if threat.get('risk_level') == 'high' else                 '🟡' if threat.get('risk_level') == 'medium' else '🟢'
        
        print(f"{i}. {emoji} [{threat.get('risk_level', 'unknown').upper()}] ")
        print(f"   IP: {threat.get('ip', 'N/A')}")
        print(f"   Risk Score: {threat.get('risk_score', 0):.2f}")
        print(f"   Reason: {threat.get('reason', 'N/A')}")
        print()
    
    # 保存詳細報告
    report_file = f"reports/ai_analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(report_file, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    print(f"\n📄 Full report saved to: {report_file}")
    
else:
    print('\n✅ No threats detected in this time window.')
    print('   The AI model did not find any anomalous behavior patterns.')

print('\n' + '=' * 80)
print('Analysis complete!')
print('=' * 80)


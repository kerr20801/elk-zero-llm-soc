#!/usr/bin/env python3
'''
創建簡報格式的 AI 威脅分析報告
'''
import json
from datetime import datetime

# 讀取最新的報告數據
with open('reports/AI_Threat_Report_20251120_134809.json') as f:
    data = json.load(f)

timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
output_file = f'reports/AI_Threat_Presentation_{timestamp}.md'

report = []

# 標題頁
report.append('# 🛡️ AI 資安威脅分析報告')
report.append('')
report.append('## Security AI Platform - Threat Detection Report')
report.append('')
report.append(f'**報告生成時間**: {datetime.now().strftime("%Y年%m月%d日 %H:%M:%S")}')
report.append('')
report.append(f'**分析技術**: AI 機器學習 - Isolation Forest 異常檢測')
report.append('')
report.append('---')
report.append('')

# 執行摘要
report.append('# 📊 執行摘要 (Executive Summary)')
report.append('')

total_events = sum(src.get('statistics', {}).get('total_events', 0) for src in data.values())
total_threats = sum(len(src.get('threats_detected', [])) for src in data.values())

report.append('## 分析規模')
report.append('')
report.append(f'- 📥 **分析事件總數**: {total_events:,} 筆')
report.append(f'- 🎯 **檢測威脅總數**: {total_threats} 個')
report.append(f'- 📡 **分析日誌源**: {len(data)} 個')
report.append(f'- ⏰ **分析時間範圍**: 最近 24 小時')
report.append('')

# 各日誌源統計
report.append('## 日誌源統計')
report.append('')
report.append('| 日誌源 | 事件數 | 威脅數 |')
report.append('|--------|--------|--------|')

for source_name, source_data in data.items():
    events = source_data.get('statistics', {}).get('total_events', 0)
    threats = len(source_data.get('threats_detected', []))
    report.append(f'| {source_name} | {events:,} | {threats} |')

report.append('')
report.append('---')
report.append('')

# Fortinet 威脅分析（最多）
fortinet_data = data.get('Fortinet', {})
fortinet_threats = fortinet_data.get('threats_detected', [])

if fortinet_threats:
    report.append('# 🔥 Fortinet 防火牆 - AI 威脅檢測')
    report.append('')
    report.append(f'**檢測到 {len(fortinet_threats)} 個異常行為**')
    report.append('')
    
    # 按嚴重性分類
    severity_count = {}
    for threat in fortinet_threats:
        severity = threat.get('severity', 'unknown')
        severity_count[severity] = severity_count.get(severity, 0) + 1
    
    report.append('## 威脅等級分布')
    report.append('')
    emoji_map = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🟢'}
    for severity in ['critical', 'high', 'medium', 'low']:
        if severity in severity_count:
            emoji = emoji_map.get(severity, '⚪')
            report.append(f'- {emoji} **{severity.upper()}**: {severity_count[severity]} 個')
    report.append('')
    
    # Top 20 威脅
    report.append('## ⚠️ Top 20 高風險來源 IP')
    report.append('')
    
    # 按事件數排序
    fortinet_threats.sort(key=lambda x: x.get('event_count', 0), reverse=True)
    
    for i, threat in enumerate(fortinet_threats[:20], 1):
        severity = threat.get('severity', 'unknown')
        emoji = emoji_map.get(severity, '⚪')
        
        report.append(f'### {i}. {emoji} [{severity.upper()}] {threat.get("source_ip", "N/A")}')
        report.append('')
        report.append(f'- **事件數量**: {threat.get("event_count", 0):,}')
        report.append(f'- **威脅類型**: {threat.get("type", "unknown")}')
        report.append(f'- **AI 判斷**: {threat.get("description", "N/A")}')
        report.append(f'- **建議措施**: {threat.get("recommendation", "N/A")}')
        report.append('')
    
    report.append('---')
    report.append('')

# NGINX 分析
nginx_data = data.get('NGINX', {})
nginx_threats = nginx_data.get('threats_detected', [])

report.append('# 🌐 NGINX Web 服務器分析')
report.append('')
report.append(f'**分析事件數**: {nginx_data.get("statistics", {}).get("total_events", 0):,}')
report.append(f'**檢測威脅數**: {len(nginx_threats)}')
report.append('')

if len(nginx_threats) == 0:
    report.append('✅ **AI 分析結果**: 未檢測到異常行為模式')
    report.append('')
    report.append('NGINX 日誌中沒有發現明顯的攻擊行為或異常訪問模式。')
else:
    report.append('⚠️ **檢測到異常行為**')
    for threat in nginx_threats[:10]:
        report.append(f'- {threat.get("description", "N/A")}')

report.append('')
report.append('---')
report.append('')

# Auditbeat 系統審計
audit_data = data.get('Auditbeat', {})
audit_threats = audit_data.get('threats_detected', [])

report.append('# 🔒 Auditbeat 系統審計分析')
report.append('')
report.append(f'**分析事件數**: {audit_data.get("statistics", {}).get("total_events", 0):,}')
report.append(f'**檢測威脅數**: {len(audit_threats)}')
report.append('')

if len(audit_threats) == 0:
    report.append('✅ **AI 分析結果**: 系統行為正常')
    report.append('')
    report.append('系統審計日誌中沒有發現可疑的進程活動或文件訪問。')
else:
    report.append('⚠️ **檢測到異常行為**')

report.append('')
report.append('---')
report.append('')

# Fail2ban 分析
fail2ban_data = data.get('Fail2ban', {})
fail2ban_threats = fail2ban_data.get('threats_detected', [])

report.append('# 🚫 Fail2ban 封鎖記錄分析')
report.append('')
report.append(f'**分析事件數**: {fail2ban_data.get("statistics", {}).get("total_events", 0):,}')
report.append(f'**檢測威脅數**: {len(fail2ban_threats)}')
report.append('')

if len(fail2ban_threats) == 0:
    report.append('✅ **AI 分析結果**: 封鎖機制運作正常')

report.append('')
report.append('---')
report.append('')

# AI 技術說明
report.append('# 🤖 AI 技術說明')
report.append('')

report.append('## Isolation Forest 異常檢測')
report.append('')
report.append('本系統採用 **Isolation Forest** 機器學習演算法進行威脅檢測：')
report.append('')

report.append('### 工作原理')
report.append('')
report.append('1. **特徵提取**: 從日誌中提取行為特徵')
report.append('   - 請求頻率')
report.append('   - 錯誤率')
report.append('   - 訪問模式')
report.append('   - 時間分布')
report.append('')

report.append('2. **異常檢測**: AI 模型識別異常行為')
report.append('   - 偏離正常基線的行為')
report.append('   - 0-day 未知威脅')
report.append('   - 複雜攻擊模式')
report.append('')

report.append('3. **風險評估**: 多維度風險評分')
report.append('   - 事件頻率')
report.append('   - 行為異常度')
report.append('   - 歷史記錄')
report.append('')

report.append('### 檢測能力')
report.append('')
report.append('✅ **傳統攻擊**')
report.append('- SQL Injection')
report.append('- XSS 跨站腳本')
report.append('- Path Traversal')
report.append('- Brute Force 爆破')
report.append('')

report.append('✅ **進階威脅**')
report.append('- 異常流量模式')
report.append('- Bot 自動化攻擊')
report.append('- 0-day 未知威脅')
report.append('- APT 進階持續威脅')
report.append('')

report.append('---')
report.append('')

# 結論與建議
report.append('# 📝 結論與建議')
report.append('')

report.append('## 主要發現')
report.append('')
report.append(f'1. **高頻率活動**: Fortinet 檢測到 {len(fortinet_threats)} 個高頻率來源 IP')
report.append(f'2. **Web 服務安全**: NGINX 服務器目前運作正常')
report.append(f'3. **系統完整性**: Auditbeat 未發現系統層面的異常')
report.append('')

report.append('## 建議措施')
report.append('')
report.append('### 🔴 立即處理 (HIGH/CRITICAL)')
if any(t.get('severity') in ['high', 'critical'] for t in fortinet_threats):
    report.append('- 檢查並封鎖高風險來源 IP')
    report.append('- 分析攻擊模式並更新防火牆規則')
    report.append('- 監控相關系統是否受到影響')
else:
    report.append('- 目前沒有需要立即處理的高危威脅')

report.append('')

report.append('### 🟡 持續監控')
report.append('- 保持 AI 威脅檢測系統運作')
report.append('- 定期審查分析報告')
report.append('- 更新威脅情報數據庫')
report.append('')

report.append('---')
report.append('')
report.append(f'**報告結束** - 生成於 {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')

# 寫入文件
with open(output_file, 'w', encoding='utf-8') as f:
    f.write('\n'.join(report))

print(f'✅ Presentation report created: {output_file}')
print(f'\nYou can view it with:')
print(f'  cat {output_file}')
print(f'\nOr download it to present!')


#!/usr/bin/env python3
'''
AI 威脅分析報告生成器
自動分析多個日誌源並生成完整報告
'''
import yaml
import json
from datetime import datetime
from analyzers.nginx_analyzer import NginxAnalyzer
from analyzers.fortinet_analyzer import FortinetAnalyzer
from analyzers.fail2ban_analyzer import Fail2banAnalyzer
from analyzers.auditbeat_analyzer import AuditbeatAnalyzer
from notifications.telegram_notifier import TelegramNotifier

def generate_markdown_report(all_results, output_file):
    '''生成 Markdown 報告'''
    
    report = []
    report.append('# 🛡️ AI 威脅分析報告')
    report.append('')
    report.append(f'**生成時間**: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')
    report.append('')
    report.append('---')
    report.append('')
    
    # 執行摘要
    report.append('## 📊 執行摘要')
    report.append('')
    
    total_events = sum(r['statistics'].get('total_events', 0) for r in all_results.values())
    total_threats = sum(len(r['threats_detected']) for r in all_results.values())
    
    report.append(f'- **分析事件總數**: {total_events:,}')
    report.append(f'- **AI 檢測威脅數**: {total_threats}')
    report.append(f'- **分析日誌源**: {len(all_results)} 個')
    report.append(f'- **AI 模型**: Isolation Forest 異常檢測')
    report.append('')
    
    # 風險等級統計
    all_threats = []
    for source_results in all_results.values():
        all_threats.extend(source_results['threats_detected'])
    
    if all_threats:
        risk_counts = {}
        for threat in all_threats:
            level = threat.get('risk_level', 'unknown')
            risk_counts[level] = risk_counts.get(level, 0) + 1
        
        report.append('### 🎯 威脅等級分布')
        report.append('')
        for level in ['critical', 'high', 'medium', 'low']:
            if level in risk_counts:
                emoji = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🟢'}[level]
                report.append(f'- {emoji} **{level.upper()}**: {risk_counts[level]}')
        report.append('')
    
    report.append('---')
    report.append('')
    
    # 各日誌源詳細分析
    for source_name, results in all_results.items():
        report.append(f'## 📡 {source_name} 分析結果')
        report.append('')
        
        stats = results['statistics']
        threats = results['threats_detected']
        
        report.append(f'- **分析事件數**: {stats.get("total_events", 0):,}')
        report.append(f'- **檢測威脅數**: {len(threats)}')
        report.append(f'- **時間範圍**: {results["time_window"]}')
        report.append('')
        
        if threats:
            report.append(f'### ⚠️ Top 10 威脅')
            report.append('')
            
            for i, threat in enumerate(threats[:10], 1):
                emoji = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🟢'}.get(
                    threat.get('risk_level', 'unknown'), '⚪'
                )
                
                report.append(f'#### {i}. {emoji} [{threat.get("risk_level", "unknown").upper()}] {threat.get("ip", "N/A")}')
                report.append('')
                report.append(f'- **風險分數**: {threat.get("risk_score", 0):.2f}/100')
                report.append(f'- **原因**: {threat.get("reason", "N/A")}')
                
                if 'behaviors' in threat and threat['behaviors']:
                    report.append(f'- **檢測行為**:')
                    for behavior in threat['behaviors'][:5]:
                        report.append(f'  - {behavior}')
                
                report.append('')
        else:
            report.append('✅ **未檢測到威脅**')
            report.append('')
        
        report.append('---')
        report.append('')
    
    # AI 技術說明
    report.append('## 🤖 AI 技術說明')
    report.append('')
    report.append('### Isolation Forest 異常檢測')
    report.append('')
    report.append('本系統使用 **Isolation Forest** 機器學習模型進行異常檢測：')
    report.append('')
    report.append('1. **特徵工程**: 從日誌中提取行為特徵（請求頻率、錯誤率、路徑多樣性等）')
    report.append('2. **異常檢測**: AI 模型識別偏離正常行為的異常模式')
    report.append('3. **風險評分**: 多因素風險計算，產生 0-100 分的風險分數')
    report.append('4. **威脅分級**: 自動分類為 CRITICAL、HIGH、MEDIUM、LOW')
    report.append('5. **自動告警**: Critical/High 級別自動發送 Telegram 通知')
    report.append('')
    report.append('### 檢測能力')
    report.append('')
    report.append('- ✅ SQL Injection 攻擊')
    report.append('- ✅ XSS 跨站腳本攻擊')
    report.append('- ✅ Path Traversal 路徑遍歷')
    report.append('- ✅ 高頻率掃描/爆破')
    report.append('- ✅ 異常流量模式')
    report.append('- ✅ Bot 自動化攻擊')
    report.append('- ✅ 未知的 0-day 異常行為')
    report.append('')
    
    # 寫入檔案
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write('\n'.join(report))
    
    return output_file

def main():
    print('='*80)
    print('🛡️  AI Security Threat Analysis Report Generator')
    print('='*80)
    print(f'Time: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}\n')
    
    # 載入配置
    with open('config/security_ai_config.yaml') as f:
        config = yaml.safe_load(f)
    
    # 初始化 Telegram 通知器
    tg_config = config['telegram']
    notifier = TelegramNotifier(
        bot_token=tg_config['bot_token'],
        chat_id=tg_config['chat_id'],
        enabled=tg_config['enabled']
    )
    
    # 分析器列表
    analyzers = {
        'NGINX': NginxAnalyzer(),
        'Fortinet': FortinetAnalyzer(),
        'Fail2ban': Fail2banAnalyzer(),
        'Auditbeat': AuditbeatAnalyzer()
    }
    
    # 分析時間範圍（24 小時）
    time_window = 1440
    
    all_results = {}
    all_threats = []
    
    print('Starting multi-source AI analysis...\n')
    
    for source_name, analyzer in analyzers.items():
        print(f'Analyzing {source_name}...')
        try:
            results = analyzer.analyze(time_window_minutes=time_window, analysis_mode='ai')
            all_results[source_name] = results
            
            events = results['statistics'].get('total_events', 0)
            threats = len(results['threats_detected'])
            
            print(f'  Events: {events:,}')
            print(f'  Threats: {threats}')
            
            # 收集所有威脅
            for threat in results['threats_detected']:
                threat['source'] = source_name
                all_threats.append(threat)
            
            print()
        except Exception as e:
            print(f'  Error: {str(e)[:100]}\n')
    
    # 排序威脅（按風險分數）
    all_threats.sort(key=lambda x: x.get('risk_score', 0), reverse=True)
    
    # 發送 Telegram 通知（Top 5 Critical/High）
    print('\nSending Telegram alerts for critical threats...\n')
    telegram_sent = 0
    
    for threat in all_threats[:5]:
        if threat.get('risk_level') in ['critical', 'high']:
            if notifier.send_threat_alert(threat):
                print(f"Sent: [{threat['source']}] {threat.get('ip')} - {threat.get('risk_level').upper()}")
                telegram_sent += 1
    
    print(f'\nTelegram alerts sent: {telegram_sent}\n')
    
    # 生成報告
    print('Generating report...\n')
    
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    report_file = f'reports/AI_Threat_Report_{timestamp}.md'
    
    generate_markdown_report(all_results, report_file)
    
    # 保存 JSON 報告
    json_file = f'reports/AI_Threat_Report_{timestamp}.json'
    with open(json_file, 'w', encoding='utf-8') as f:
        json.dump(all_results, f, indent=2, ensure_ascii=False)
    
    print('='*80)
    print('Report Generated Successfully!')
    print('='*80)
    print(f'\nMarkdown Report: {report_file}')
    print(f'JSON Data: {json_file}')
    print(f'\nTotal Events Analyzed: {sum(r["statistics"].get("total_events", 0) for r in all_results.values()):,}')
    print(f'Total Threats Detected: {len(all_threats)}')
    print('='*80)

if __name__ == '__main__':
    main()


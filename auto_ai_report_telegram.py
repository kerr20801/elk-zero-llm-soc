#!/usr/bin/env python3
'''
🤖 完全自動化 AI 威脅分析 + PDF 報告 + Telegram 發送
一鍵完成：AI 分析 → 生成 PDF → 發送到 Telegram
'''
import yaml
import json
import sys
from datetime import datetime
from analyzers.nginx_analyzer import NginxAnalyzer
from analyzers.fortinet_analyzer import FortinetAnalyzer
from analyzers.fail2ban_analyzer import Fail2banAnalyzer
from analyzers.auditbeat_analyzer import AuditbeatAnalyzer
from notifications.telegram_notifier import TelegramNotifier
from notifications.pdf_generator import PDFReportGenerator

def main():
    print('='*80)
    print('🤖 AI 威脅分析自動化系統')
    print('='*80)
    print(f'啟動時間: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')
    print()
    
    # 載入配置
    print('[1/6] 載入配置...')
    with open('config/security_ai_config.yaml') as f:
        config = yaml.safe_load(f)
    
    tg_config = config['telegram']
    print(f'      Telegram: {"已啟用" if tg_config["enabled"] else "未啟用"}')
    print()
    
    # 初始化
    print('[2/6] 初始化組件...')
    notifier = TelegramNotifier(
        bot_token=tg_config['bot_token'],
        chat_id=tg_config['chat_id'],
        enabled=tg_config['enabled']
    )
    pdf_generator = PDFReportGenerator()
    print('      ✅ Telegram 通知器')
    print('      ✅ PDF 生成器')
    print()
    
    # AI 分析
    print('[3/6] 執行 AI 威脅分析...')
    analyzers = {
        'NGINX': NginxAnalyzer(),
        'Fortinet': FortinetAnalyzer(),
        'Fail2ban': Fail2banAnalyzer(),
        'Auditbeat': AuditbeatAnalyzer()
    }
    
    time_window = 1440  # 24 小時
    all_results = {}
    all_threats = []
    
    for source_name, analyzer in analyzers.items():
        try:
            print(f'      分析 {source_name}...', end=' ')
            results = analyzer.analyze(time_window_minutes=time_window, analysis_mode='ai')
            all_results[source_name] = results
            
            events = results['statistics'].get('total_events', 0)
            threats = len(results['threats_detected'])
            
            print(f'{events:,} 事件, {threats} 威脅')
            
            for threat in results['threats_detected']:
                threat['source'] = source_name
                all_threats.append(threat)
                
        except Exception as e:
            print(f'錯誤: {str(e)[:50]}')
    
    print()
    
    # 統計
    total_events = sum(r['statistics'].get('total_events', 0) for r in all_results.values())
    total_threats = len(all_threats)
    
    print(f'      📊 總計: {total_events:,} 事件, {total_threats} 威脅')
    print()
    
    # 生成 JSON 報告
    print('[4/6] 生成數據報告...')
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    json_file = f'reports/AI_Report_{timestamp}.json'
    
    with open(json_file, 'w', encoding='utf-8') as f:
        json.dump(all_results, f, indent=2, ensure_ascii=False)
    
    print(f'      ✅ {json_file}')
    print()
    
    # 生成 PDF 報告
    print('[5/6] 生成 PDF 報告...')
    pdf_file = f'reports/AI_Threat_Report_{timestamp}.pdf'
    
    if pdf_generator.generate_pdf(all_results, pdf_file):
        print(f'      ✅ {pdf_file}')
    else:
        print(f'      ❌ PDF 生成失敗')
        sys.exit(1)
    
    print()
    
    # 發送到 Telegram
    print('[6/6] 發送 PDF 到 Telegram...')
    
    if notifier.enabled:
        # 發送摘要訊息
        summary_msg = f'''
📊 **AI 威脅分析報告已生成**

**分析規模**
• 事件總數: {total_events:,}
• 威脅總數: {total_threats}
• 日誌源: {len(all_results)}
• 時間範圍: 24小時

**Fortinet 防火牆**
• 威脅: {len(all_results.get("Fortinet", {}).get("threats_detected", []))} 個

**其他服務**
• NGINX: {len(all_results.get("NGINX", {}).get("threats_detected", []))} 個威脅
• Auditbeat: {len(all_results.get("Auditbeat", {}).get("threats_detected", []))} 個威脅

📄 完整報告請見下方 PDF 文件
        '''
        
        notifier.send_message(summary_msg.strip())
        
        # 發送 PDF
        caption = f'🛡️ AI 威脅分析報告 - {datetime.now().strftime("%Y-%m-%d %H:%M")}'
        
        if notifier.send_document(pdf_file, caption):
            print(f'      ✅ PDF 已發送到 Telegram')
        else:
            print(f'      ❌ PDF 發送失敗')
    else:
        print('      ⚠️  Telegram 未啟用')
    
    print()
    print('='*80)
    print('✅ 自動化流程完成！')
    print('='*80)
    print()
    print(f'生成文件:')
    print(f'  • JSON: {json_file}')
    print(f'  • PDF:  {pdf_file}')
    print()
    
    # 顯示 Top 5 威脅
    if all_threats:
        all_threats.sort(key=lambda x: x.get('event_count', x.get('risk_score', 0)), reverse=True)
        print('Top 5 威脅:')
        for i, threat in enumerate(all_threats[:5], 1):
            ip = threat.get('source_ip', threat.get('ip', 'N/A'))
            count = threat.get('event_count', 'N/A')
            print(f'  {i}. [{threat["source"]}] {ip} - {count} 事件')
        print()

if __name__ == '__main__':
    main()


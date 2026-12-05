#!/usr/bin/env python3
'''
深度威脅分析 - 整合 Fortinet + NetFlow + 行為分析
'''
import yaml
import json
from datetime import datetime, timedelta
from elasticsearch import Elasticsearch
from notifications.telegram_notifier import TelegramNotifier
from collections import Counter, defaultdict

class DeepThreatAnalyzer:
    '''深度威脅分析器 - 整合多數據源'''
    
    def __init__(self, config_path='config/security_ai_config.yaml'):
        with open(config_path) as f:
            self.config = yaml.safe_load(f)
        
        es_config = self.config['elasticsearch']
        self.es = Elasticsearch(
            es_config['hosts'],
            basic_auth=(es_config['username'], es_config['password']),
            verify_certs=False,
            ssl_show_warn=False
        )
    
    def analyze_ip_behavior(self, ip, hours=24):
        '''深入分析單個 IP 的行為'''
        
        now = datetime.now()
        start_time = now - timedelta(hours=hours)
        
        analysis = {
            'ip': ip,
            'fortinet_events': 0,
            'netflow_sessions': 0,
            'protocols': Counter(),
            'dst_ports': Counter(),
            'dst_ips': Counter(),
            'total_bytes': 0,
            'total_packets': 0,
            'attack_indicators': []
        }
        
        # 1. Fortinet 數據
        fort_query = {
            'query': {
                'bool': {
                    'must': [
                        {'term': {'srcip.keyword': ip}},
                        {'range': {'@timestamp': {
                            'gte': start_time.isoformat(),
                            'lte': now.isoformat()
                        }}}
                    ]
                }
            },
            'size': 1000,
            'sort': [{'@timestamp': 'desc'}]
        }
        
        try:
            fort_result = self.es.search(index='fortinet401f-*', body=fort_query)
            analysis['fortinet_events'] = fort_result['hits']['total']['value']
            
            for hit in fort_result['hits']['hits']:
                src = hit['_source']
                
                # 協議統計
                proto = src.get('proto', 'unknown')
                analysis['protocols'][proto] += 1
                
                # 目標端口統計
                dstport = src.get('dstport', 'unknown')
                analysis['dst_ports'][dstport] += 1
                
                # 目標 IP 統計  
                dstip = src.get('dstip', 'unknown')
                analysis['dst_ips'][dstip] += 1
                
                # 流量統計
                analysis['total_bytes'] += src.get('sentbyte', 0) + src.get('rcvdbyte', 0)
        
        except Exception as e:
            print(f'Fortinet query error: {str(e)[:100]}')
        
        # 2. NetFlow 數據
        nf_query = {
            'query': {
                'bool': {
                    'must': [
                        {'term': {'netflow.ipv4_src_addr.keyword': ip}},
                        {'range': {'@timestamp': {
                            'gte': start_time.isoformat(),
                            'lte': now.isoformat()
                        }}}
                    ]
                }
            },
            'size': 1000
        }
        
        try:
            nf_result = self.es.search(index='netflow-*', body=nf_query)
            analysis['netflow_sessions'] = nf_result['hits']['total']['value']
            
            for hit in nf_result['hits']['hits']:
                nf = hit['_source'].get('netflow', {})
                analysis['total_bytes'] += nf.get('in_bytes', 0) + nf.get('out_bytes', 0)
                analysis['total_packets'] += nf.get('in_pkts', 0) + nf.get('out_pkts', 0)
        
        except Exception as e:
            print(f'NetFlow query error: {str(e)[:100]}')
        
        # 3. 攻擊指標判斷
        self._identify_attack_patterns(analysis)
        
        return analysis
    
    def _identify_attack_patterns(self, analysis):
        '''識別攻擊模式'''
        
        # 端口掃描
        unique_ports = len(analysis['dst_ports'])
        if unique_ports > 50:
            analysis['attack_indicators'].append(f'端口掃描 - 訪問 {unique_ports} 個不同端口')
        
        # 目標 IP 掃描
        unique_ips = len(analysis['dst_ips'])
        if unique_ips > 30:
            analysis['attack_indicators'].append(f'IP 掃描 - 訪問 {unique_ips} 個不同 IP')
        
        # 高頻率攻擊
        if analysis['fortinet_events'] > 100000:
            analysis['attack_indicators'].append(f'高頻率活動 - {analysis["fortinet_events"]:,} 次')
        
        # 異常端口
        common_attack_ports = ['22', '23', '3389', '445', '3306', '5432', '1433']
        attacked_ports = [p for p in analysis['dst_ports'].keys() if p in common_attack_ports]
        if attacked_ports:
            analysis['attack_indicators'].append(f'可疑端口訪問 - {", ".join(attacked_ports)}')
    
    def generate_report(self, top_ips):
        '''生成深度分析報告'''
        
        report = []
        
        # 標題
        report.append('# 🔍 深度威脅分析報告\n')
        report.append(f'**報告時間**: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')
        report.append(f'**分析技術**: Fortinet + NetFlow + 行為分析\n')
        report.append('---\n')
        
        # 威脅總覽
        report.append('## 📊 威脅總覽\n')
        report.append(f'- 🎯 **分析 IP 數**: {len(top_ips)}')
        report.append(f'- ⏰ **時間範圍**: 最近 24 小時')
        report.append(f'- 📡 **數據源**: Fortinet + NetFlow\n')
        report.append('---\n')
        
        # 逐個分析 Top IP
        for i, (ip, event_count) in enumerate(top_ips, 1):
            report.append(f'### {i}. 🎯 {ip}\n')
            
            # 深度分析
            analysis = self.analyze_ip_behavior(ip)
            
            report.append('**基本統計**')
            report.append(f'- Fortinet 事件: {analysis["fortinet_events"]:,}')
            report.append(f'- NetFlow 會話: {analysis["netflow_sessions"]:,}')
            report.append(f'- 總流量: {analysis["total_bytes"] / 1024 / 1024:.2f} MB')
            report.append(f'- 總封包: {analysis["total_packets"]:,}\n')
            
            report.append('**行為特徵**')
            
            # 協議分布
            if analysis['protocols']:
                proto_str = ', '.join([f'{p}({c})' for p, c in analysis['protocols'].most_common(5)])
                report.append(f'- 協議: {proto_str}')
            
            # 目標端口
            if analysis['dst_ports']:
                port_str = ', '.join([f'{p}({c})' for p, c in analysis['dst_ports'].most_common(10)])
                report.append(f'- 目標端口: {port_str}')
            
            # 目標 IP
            unique_ips = len(analysis['dst_ips'])
            report.append(f'- 目標 IP 數: {unique_ips}\n')
            
            # 攻擊指標
            if analysis['attack_indicators']:
                report.append('**⚠️ 攻擊指標**')
                for indicator in analysis['attack_indicators']:
                    report.append(f'- 🔴 {indicator}')
                report.append('')
            
            report.append('**建議措施**')
            if len(analysis['attack_indicators']) >= 3:
                report.append('- 🚨 **高度可疑** - 建議立即封鎖')
                report.append('- 深入調查攻擊目的和影響範圍')
            elif len(analysis['attack_indicators']) >= 1:
                report.append('- ⚠️ **需要關注** - 持續監控')
                report.append('- 分析是否為合法掃描工具')
            else:
                report.append('- ℹ️ 高頻率但未檢測到明顯攻擊模式')
                report.append('- 可能是正常業務流量，建議確認')
            
            report.append('\n---\n')
        
        # 分析限制說明
        report.append('## 💡 當前分析能力與限制\n')
        report.append('### ✅ 已實現')
        report.append('- Fortinet 防火牆日誌分析')
        report.append('- NetFlow 流量數據分析')
        report.append('- 協議、端口、目標 IP 統計')
        report.append('- 基礎攻擊模式識別\n')
        
        report.append('### ⚠️ 當前限制')
        report.append('1. **缺少 Payload 分析**')
        report.append('   - Fortinet 日誌沒有 HTTP/應用層內容')
        report.append('   - 無法看到實際的 SQL injection 語句、XSS payload 等')
        report.append('   - 建議：需要整合 NGINX 詳細日誌或部署 WAF')
        report.append('')
        report.append('2. **缺少應用層分析**')
        report.append('   - 只有網路層(IP/Port)資訊')
        report.append('   - 無法識別具體的攻擊類型（SQL/XSS/XXE 等）')
        report.append('   - 建議：整合 ModSecurity 日誌或部署 IDS/IPS')
        report.append('')
        report.append('3. **缺少威脅情報**')
        report.append('   - 沒有查詢 IP 信譽')
        report.append('   - 建議：整合 VirusTotal, AbuseIPDB, AlienVault OTX')
        report.append('')
        report.append('4. **缺少攻擊鏈還原**')
        report.append('   - 無法重建完整攻擊過程')
        report.append('   - 建議：增加時間序列分析和行為關聯\n')
        
        report.append('### 🚀 改進建議')
        report.append('1. **部署 WAF** - 獲取應用層攻擊細節')
        report.append('2. **整合 IDS/IPS** - 檢測具體攻擊類型')
        report.append('3. **威脅情報平台** - IP 信譽、已知攻擊來源')
        report.append('4. **SIEM 整合** - 多維度關聯分析')
        report.append('5. **機器學習增強** - 更精準的異常檢測\n')
        
        report.append('---\n')
        report.append(f'**報告生成**: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')
        
        return '\n'.join(report)

def main():
    print('='*80)
    print('🔍 深度威脅分析系統')
    print('='*80)
    print(f'啟動時間: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}\n')
    
    # 初始化
    analyzer = DeepThreatAnalyzer()
    
    # 載入配置
    with open('config/security_ai_config.yaml') as f:
        config = yaml.safe_load(f)
    
    tg_config = config['telegram']
    notifier = TelegramNotifier(
        bot_token=tg_config['bot_token'],
        chat_id=tg_config['chat_id'],
        enabled=tg_config['enabled']
    )
    
    # 獲取 Top IP（從之前的報告）
    with open('reports/AI_Report_20251120_135747.json') as f:
        data = json.load(f)
    
    fortinet_threats = data['Fortinet']['threats_detected']
    fortinet_threats.sort(key=lambda x: x.get('event_count', 0), reverse=True)
    
    top_ips = [(t['source_ip'], t['event_count']) for t in fortinet_threats[:10]]
    
    print(f'分析 Top {len(top_ips)} 個威脅 IP...\n')
    
    # 生成深度分析報告
    report = analyzer.generate_report(top_ips)
    
    # 保存報告
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    report_file = f'reports/Deep_Analysis_{timestamp}.md'
    
    with open(report_file, 'w', encoding='utf-8') as f:
        f.write(report)
    
    print(f'✅ 報告已生成: {report_file}\n')
    
    # 發送到 Telegram
    if notifier.enabled:
        # 先發送摘要
        summary = f'''
🔍 **深度威脅分析報告已完成**

**分析規模**
• 分析 IP: {len(top_ips)} 個
• 數據源: Fortinet + NetFlow
• 時間範圍: 24 小時

**分析維度**
✅ Fortinet 防火牆事件
✅ NetFlow 流量數據
✅ 協議/端口/目標分析
✅ 攻擊模式識別

📄 詳細報告見下方 Markdown 文件
        '''
        
        notifier.send_message(summary.strip())
        
        # 發送 Markdown 文件
        if notifier.send_document(report_file, '深度威脅分析報告'):
            print('✅ 報告已發送到 Telegram\n')
        else:
            print('❌ Telegram 發送失敗\n')
    
    print('='*80)
    print('✅ 分析完成！')
    print('='*80)

if __name__ == '__main__':
    main()


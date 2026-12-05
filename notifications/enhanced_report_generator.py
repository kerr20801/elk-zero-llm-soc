#!/usr/bin/env python3
'''
增強版報告生成器 - 深入分析攻擊手法
'''
import json
from datetime import datetime
from collections import Counter

class EnhancedReportGenerator:
    '''生成深入分析的 Markdown 報告'''
    
    def analyze_attack_patterns(self, fortinet_threats):
        '''分析具體攻擊模式'''
        # 這裡需要實際從 Elasticsearch 獲取詳細日誌
        # 目前只是示例結構
        patterns = {
            'sql_injection': [],
            'xss': [],
            'path_traversal': [],
            'brute_force': [],
            'port_scan': [],
            'ddos': []
        }
        
        return patterns
    
    def get_payload_samples(self, ip, es_client):
        '''獲取實際攻擊 payload 樣本'''
        # 從 ES 查詢該 IP 的實際請求內容
        return []
    
    def generate_enhanced_markdown(self, data: dict, flow_data: dict = None) -> str:
        '''生成增強版 Markdown 報告'''
        
        report = []
        
        # 標題
        report.append('# 🛡️ AI 深度威脅分析報告')
        report.append('')
        report.append(f'**報告時間**: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')
        report.append(f'**分析技術**: AI 機器學習 + 行為分析 + 流量分析')
        report.append('')
        report.append('---')
        report.append('')
        
        # 執行摘要
        total_events = sum(src.get('statistics', {}).get('total_events', 0) for src in data.values())
        total_threats = sum(len(src.get('threats_detected', [])) for src in data.values())
        
        report.append('## 📊 威脅態勢總覽')
        report.append('')
        report.append(f'- 🔍 **分析事件**: {total_events:,} 筆')
        report.append(f'- ⚠️ **異常行為**: {total_threats} 個')
        report.append(f'- ⏰ **時間範圍**: 最近 24 小時')
        report.append('')
        
        # Fortinet 深度分析
        fortinet_data = data.get('Fortinet', {})
        fortinet_threats = fortinet_data.get('threats_detected', [])
        
        if fortinet_threats:
            report.append('---')
            report.append('')
            report.append('## 🔥 Fortinet 防火牆 - 深度威脅分析')
            report.append('')
            
            # 攻擊類型統計
            report.append('### 攻擊類型分布')
            report.append('')
            report.append('| 攻擊類型 | 數量 | 風險等級 |')
            report.append('|---------|------|---------|')
            report.append('| 高頻率掃描/爆破 | {} | 🟠 HIGH |'.format(len(fortinet_threats)))
            report.append('| 端口掃描 | 待分析 | 🟡 MEDIUM |')
            report.append('| DDoS 攻擊 | 待分析 | 🔴 CRITICAL |')
            report.append('')
            
            # Top 10 詳細分析
            fortinet_threats.sort(key=lambda x: x.get('event_count', 0), reverse=True)
            
            report.append('### ⚠️ Top 10 威脅詳細分析')
            report.append('')
            
            for i, threat in enumerate(fortinet_threats[:10], 1):
                ip = threat.get('source_ip', 'N/A')
                count = threat.get('event_count', 0)
                
                report.append(f'#### {i}. 🎯 {ip}')
                report.append('')
                report.append('**基本資訊**')
                report.append(f'- 事件數量: {count:,}')
                report.append(f'- 威脅等級: {threat.get("severity", "unknown").upper()}')
                report.append(f'- 檢測時間: 最近 24 小時')
                report.append('')
                
                report.append('**AI 判斷**')
                report.append(f'- {threat.get("description", "高頻率異常行為")}')
                report.append('')
                
                report.append('**攻擊特徵**')
                # 這裡需要實際分析
                report.append('- ⚠️ 高頻率訪問 - 疑似掃描或爆破')
                report.append('- 📍 需要進一步分析具體攻擊手法')
                report.append('- 🔍 建議：查看詳細日誌分析 payload')
                report.append('')
                
                report.append('**建議措施**')
                report.append(f'- {threat.get("recommendation", "檢查並考慮封鎖")}')
                report.append('- 查看該 IP 的詳細請求內容')
                report.append('- 分析目標端口和服務')
                report.append('')
        
        # FLOW 數據分析（如果有）
        if flow_data:
            report.append('---')
            report.append('')
            report.append('## 🌊 NetFlow 流量分析')
            report.append('')
            report.append('### 異常流量模式')
            report.append('')
            report.append('- 大流量傳輸: 待整合')
            report.append('- 異常端口通訊: 待整合')
            report.append('- 非工作時間流量: 待整合')
            report.append('')
        
        # 系統建議
        report.append('---')
        report.append('')
        report.append('## 💡 深度分析建議')
        report.append('')
        report.append('### 當前限制')
        report.append('')
        report.append('⚠️ **目前的分析還不夠深入，建議改進：**')
        report.append('')
        report.append('1. **缺少 Payload 分析**')
        report.append('   - 目前只看到 IP 和數量')
        report.append('   - 需要分析實際的請求內容')
        report.append('   - 建議：提取 HTTP 請求、SQL 語句等')
        report.append('')
        report.append('2. **缺少攻擊手法識別**')
        report.append('   - 無法判斷是 SQL Injection、XSS 還是其他攻擊')
        report.append('   - 建議：分析請求中的惡意模式')
        report.append('')
        report.append('3. **缺少流量分析 (FLOW)**')
        report.append('   - 沒有 NetFlow/sFlow 數據')
        report.append('   - 建議：整合流量數據分析異常模式')
        report.append('')
        report.append('4. **缺少威脅情報關聯**')
        report.append('   - 沒有查詢 IP 信譽')
        report.append('   - 建議：整合 VirusTotal、AbuseIPDB 等')
        report.append('')
        
        report.append('### 改進方向')
        report.append('')
        report.append('✅ **建議增強功能：**')
        report.append('')
        report.append('1. **深度日誌分析**')
        report.append('   - 提取並分析 HTTP headers、URI、payload')
        report.append('   - 識別具體攻擊模式（SQL injection patterns、XSS payloads）')
        report.append('')
        report.append('2. **整合 FLOW 數據**')
        report.append('   - 分析流量大小、方向、端口')
        report.append('   - 檢測異常流量模式')
        report.append('')
        report.append('3. **攻擊鏈分析**')
        report.append('   - 關聯不同階段的攻擊行為')
        report.append('   - 重建攻擊時間線')
        report.append('')
        report.append('4. **威脅情報整合**')
        report.append('   - IP 信譽查詢')
        report.append('   - 已知惡意 IP 資料庫')
        report.append('')
        
        report.append('---')
        report.append('')
        report.append(f'**報告生成時間**: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}')
        
        return '\n'.join(report)


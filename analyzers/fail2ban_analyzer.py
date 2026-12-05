#!/usr/bin/env python3
"""
Security AI Platform - Fail2ban Analyzer
Fail2ban 封鎖紀錄專屬分析器
"""

from datetime import datetime, timedelta
from typing import Dict, List, Any
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from analyzers.base_analyzer import BaseAnalyzer


class Fail2banAnalyzer(BaseAnalyzer):
    """Fail2ban 封鎖紀錄分析器"""

    def __init__(self, config_path='config/security_ai_config.yaml'):
        super().__init__(config_path)
        self.index_pattern = "fail2banlog-*"
        self.log_source_name = "Fail2ban 封鎖紀錄"

    def analyze(self, time_window_minutes: int = 60, analysis_mode: str = 'rules') -> Dict[str, Any]:
        """執行 Fail2ban 日誌分析"""
        self.logger.info(f"🔍 開始分析 Fail2ban 紀錄 (最近 {time_window_minutes} 分鐘)...")

        now = datetime.now()
        start_time = now - timedelta(minutes=time_window_minutes)

        base_query = self.get_base_query(time_window_minutes)

        results = {
            'log_source': self.log_source_name,
            'time_window': f'{time_window_minutes} minutes',
            'start_time': start_time.isoformat(),
            'end_time': now.isoformat(),
            'threats_detected': [],
            'statistics': {},
            'summary': {}
        }

        # 1. 被封鎖 IP 分析
        self.logger.info("  🚫 分析被封鎖的 IP...")
        banned_threats = self._analyze_banned_ips(base_query)
        results['threats_detected'].extend(banned_threats)

        # 2. 封鎖模式分析
        self.logger.info("  📊 分析封鎖模式...")
        pattern_threats = self._analyze_ban_patterns(base_query)
        results['threats_detected'].extend(pattern_threats)

        # 統計
        results['statistics'] = self.get_statistics(base_query)
        results['summary'] = {
            'total_threats': len(results['threats_detected']),
            'high_severity': len([t for t in results['threats_detected'] if t['severity'] == 'high']),
            'medium_severity': len([t for t in results['threats_detected'] if t['severity'] == 'medium']),
            'low_severity': len([t for t in results['threats_detected'] if t['severity'] == 'low'])
        }

        self.logger.info(f"✅ 分析完成，檢測到 {results['summary']['total_threats']} 個威脅")

        return results

    def _analyze_banned_ips(self, base_query: Dict) -> List[Dict]:
        """分析被封鎖的 IP"""
        threats = []

        try:
            # 查詢 "Ban" 事件
            ban_query = {
                "bool": {
                    "must": [
                        base_query,
                        {"match": {"message": "Ban"}}
                    ]
                }
            }

            # 統計被封鎖的 IP
            agg_query = {
                "size": 0,
                "query": ban_query,
                "aggs": {
                    "banned_ips": {
                        "terms": {
                            "field": "ip.keyword",
                            "size": 100
                        }
                    }
                }
            }

            result = self.es.search(
                index=self.index_pattern,
                body=agg_query
            )

            for bucket in result.get('aggregations', {}).get('banned_ips', {}).get('buckets', []):
                ip = bucket['key']
                count = bucket['doc_count']

                severity = 'low'
                if count >= 10:
                    severity = 'medium'
                if count >= 50:
                    severity = 'high'

                threats.append({
                    'type': 'banned_ip',
                    'severity': severity,
                    'banned_ip': ip,
                    'ban_count': count,
                    'description': f'IP {ip} 被 Fail2ban 封鎖了 {count} 次',
                    'recommendation': '持續封鎖該 IP 並調查攻擊來源'
                })

        except Exception as e:
            self.logger.error(f"被封鎖 IP 分析失敗: {e}")

        return threats

    def _analyze_ban_patterns(self, base_query: Dict) -> List[Dict]:
        """分析封鎖模式"""
        threats = []

        try:
            # 統計封鎖事件總數
            count_result = self.es.count(
                index=self.index_pattern,
                body={"query": base_query}
            )

            total_bans = count_result['count']

            if total_bans > 100:
                threats.append({
                    'type': 'high_ban_activity',
                    'severity': 'medium',
                    'total_bans': total_bans,
                    'description': f'時間窗口內共有 {total_bans} 次封鎖事件',
                    'recommendation': '異常高的封鎖活動，可能正遭受大規模攻擊'
                })

        except Exception as e:
            self.logger.error(f"封鎖模式分析失敗: {e}")

        return threats

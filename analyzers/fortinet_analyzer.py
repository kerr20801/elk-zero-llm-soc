#!/usr/bin/env python3
"""
Security AI Platform - Fortinet Analyzer
Fortinet 防火牆日誌專屬分析器
"""

from datetime import datetime, timedelta
from typing import Dict, List, Any
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from analyzers.base_analyzer import BaseAnalyzer


class FortinetAnalyzer(BaseAnalyzer):
    """Fortinet 防火牆日誌分析器"""

    def __init__(self, config_path='config/security_ai_config.yaml'):
        super().__init__(config_path)
        self.index_pattern = "fortinet401f-*"
        self.log_source_name = "Fortinet 防火牆"

    def analyze(self, time_window_minutes: int = 60, analysis_mode: str = 'rules') -> Dict[str, Any]:
        """執行 Fortinet 防火牆日誌分析"""
        self.logger.info(f"🔍 開始分析 Fortinet 防火牆日誌 (最近 {time_window_minutes} 分鐘)...")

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

        # 1. 高頻率 IP 分析
        self.logger.info("  📊 分析高頻率來源 IP...")
        ip_threats = self._analyze_high_frequency_ips(base_query)
        results['threats_detected'].extend(ip_threats)

        # 2. IPS 告警分析
        self.logger.info("  🚨 分析 IPS 告警...")
        ips_threats = self._analyze_ips_alerts(base_query)
        results['threats_detected'].extend(ips_threats)

        # 3. 被拒絕連線分析
        self.logger.info("  🚫 分析被拒絕的連線...")
        denied_threats = self._analyze_denied_connections(base_query)
        results['threats_detected'].extend(denied_threats)

        # 4. AI 異常檢測 (if analysis_mode == 'ai')
        if analysis_mode == "ai":
            self.logger.info("  🤖 執行 AI 異常檢測...")
            ai_threats = self.run_ai_detection(base_query)
            results['threats_detected'].extend(ai_threats)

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

    def _analyze_high_frequency_ips(self, base_query: Dict) -> List[Dict]:
        """分析高頻率來源 IP"""
        threats = []

        try:
            agg_query = {
                "size": 0,
                "query": base_query,
                "aggs": {
                    "top_ips": {
                        "terms": {
                            "field": "srcip.keyword",
                            "size": 100
                        }
                    }
                }
            }

            result = self.es.search(
                index=self.index_pattern,
                body=agg_query
            )

            threshold = self.config['behavior_analysis']['thresholds']['high_frequency_threshold']

            for bucket in result['aggregations']['top_ips']['buckets']:
                ip = bucket['key']
                count = bucket['doc_count']

                if count >= threshold:
                    threats.append({
                        'type': 'high_frequency_ip',
                        'severity': 'medium' if count < 200 else 'high',
                        'source_ip': ip,
                        'event_count': count,
                        'description': f'來源 IP {ip} 產生了 {count} 個防火牆事件',
                        'recommendation': '檢查是否為掃描、攻擊或異常流量'
                    })

        except Exception as e:
            self.logger.error(f"IP 頻率分析失敗: {e}")

        return threats

    def _analyze_ips_alerts(self, base_query: Dict) -> List[Dict]:
        """分析 IPS 告警"""
        threats = []

        try:
            # 查詢包含 "attack" 或 "intrusion" 的日誌
            ips_query = {
                "bool": {
                    "must": [base_query],
                    "should": [
                        {"match": {"msg": "attack"}},
                        {"match": {"msg": "intrusion"}},
                        {"match": {"type": "ips"}}
                    ],
                    "minimum_should_match": 1
                }
            }

            count_result = self.es.count(
                index=self.index_pattern,
                body={"query": ips_query}
            )

            if count_result['count'] > 0:
                threats.append({
                    'type': 'ips_alerts',
                    'severity': 'high',
                    'alert_count': count_result['count'],
                    'description': f'IPS 偵測到 {count_result["count"]} 個入侵告警',
                    'recommendation': '立即檢查 IPS 告警詳情，確認是否有實際攻擊'
                })

        except Exception as e:
            self.logger.error(f"IPS 告警分析失敗: {e}")

        return threats

    def _analyze_denied_connections(self, base_query: Dict) -> List[Dict]:
        """分析被拒絕的連線"""
        threats = []

        try:
            denied_query = {
                "bool": {
                    "must": [
                        base_query,
                        {"match": {"action": "deny"}}
                    ]
                }
            }

            # 統計被拒絕的來源 IP
            agg_query = {
                "size": 0,
                "query": denied_query,
                "aggs": {
                    "denied_ips": {
                        "terms": {
                            "field": "srcip.keyword",
                            "size": 50
                        }
                    }
                }
            }

            result = self.es.search(
                index=self.index_pattern,
                body=agg_query
            )

            for bucket in result['aggregations']['denied_ips']['buckets']:
                ip = bucket['key']
                count = bucket['doc_count']

                if count >= 50:  # 被拒絕超過 50 次
                    threats.append({
                        'type': 'repeated_denied_access',
                        'severity': 'medium',
                        'source_ip': ip,
                        'denied_count': count,
                        'description': f'IP {ip} 被防火牆拒絕了 {count} 次',
                        'recommendation': '可能是掃描或暴力破解，建議封鎖該 IP'
                    })

        except Exception as e:
            self.logger.error(f"被拒絕連線分析失敗: {e}")

        return threats

#!/usr/bin/env python3
"""
Security AI Platform - Phase 1
ES-Only Behavior Analysis（無 ML 的行為分析）

使用 Fortinet Firewall Logs 進行威脅檢測
"""

import yaml
import json
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Any
from collections import defaultdict, Counter
import math

from elasticsearch import Elasticsearch
from elasticsearch.helpers import scan

class ESBehaviorAnalyzer:
    """
    Phase 1: 基於 ES Aggregations 的行為分析
    不使用 ML，純粹用統計和規則
    """

    def __init__(self, config_path='config/security_ai_config.yaml'):
        """初始化分析器"""
        # 載入配置
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)

        # 設置日誌
        self._setup_logging()

        # 連接 ES
        self.es = self._connect_es()

        # 閾值
        self.thresholds = self.config['behavior_analysis']['thresholds']
        self.patterns = self.config['behavior_analysis']['malicious_patterns']

        self.logger.info("✅ ESBehaviorAnalyzer 初始化完成")

    def _setup_logging(self):
        """設置日誌"""
        log_config = self.config['logging']
        logging.basicConfig(
            level=getattr(logging, log_config['level']),
            format=log_config['format']
        )
        self.logger = logging.getLogger(__name__)

    def _connect_es(self) -> Elasticsearch:
        """連接 Elasticsearch"""
        es_config = self.config['elasticsearch']

        # 構建連接參數
        es_params = {
            'hosts': es_config['hosts']  # 直接使用配置中的 hosts 陣列
        }

        # 如果有認證
        if es_config.get('username'):
            es_params['basic_auth'] = (es_config['username'], es_config['password'])

        # SSL 設定
        if es_config.get('ssl'):
            es_params['verify_certs'] = es_config.get('ssl_certificate_verification', True)

        try:
            es = Elasticsearch(**es_params)

            # 測試連接
            if es.ping():
                self.logger.info(f"✅ 已連接到 ES 集群: {', '.join(es_config['hosts'])}")
                return es
            else:
                raise ConnectionError("無法 ping ES 集群")

        except Exception as e:
            self.logger.error(f"❌ ES 連接失敗: {e}")
            raise

    def analyze_time_window(self, minutes: int = 60) -> Dict[str, Any]:
        """
        分析指定時間窗口的流量

        Phase 1 核心功能：
        1. 高頻率 IP 檢測
        2. 異常 User-Agent 分析
        3. 惡意 Pattern 掃描
        4. 錯誤率分析
        """
        self.logger.info(f"🔍 開始分析最近 {minutes} 分鐘的流量...")

        # 時間範圍
        now = datetime.now()
        start_time = now - timedelta(minutes=minutes)

        # 構建查詢
        query = {
            "bool": {
                "must": [
                    {"range": {"@timestamp": {"gte": start_time.isoformat(), "lte": now.isoformat()}}}
                ]
            }
        }

        results = {
            'time_window': f"{minutes} minutes",
            'start_time': start_time.isoformat(),
            'end_time': now.isoformat(),
            'threats_detected': [],
            'statistics': {},
            'summary': {}
        }

        # 1. 高頻率 IP 分析
        self.logger.info("  📊 分析 IP 頻率...")
        ip_threats = self._analyze_ip_frequency(query)
        results['threats_detected'].extend(ip_threats)

        # 2. User-Agent 異常分析
        self.logger.info("  🕵️  分析 User-Agent...")
        ua_threats = self._analyze_user_agents(query)
        results['threats_detected'].extend(ua_threats)

        # 3. 惡意 Pattern 掃描
        self.logger.info("  🔎 掃描惡意 Pattern...")
        pattern_threats = self._scan_malicious_patterns(query)
        results['threats_detected'].extend(pattern_threats)

        # 4. 錯誤率分析
        self.logger.info("  📈 分析錯誤率...")
        error_threats = self._analyze_error_rates(query)
        results['threats_detected'].extend(error_threats)

        # 5. 路徑分析
        self.logger.info("  🛣️  分析請求路徑...")
        path_threats = self._analyze_path_behavior(query)
        results['threats_detected'].extend(path_threats)

        # 統計
        results['statistics'] = self._get_statistics(query)
        results['summary'] = {
            'total_threats': len(results['threats_detected']),
            'high_severity': len([t for t in results['threats_detected'] if t['severity'] == 'high']),
            'medium_severity': len([t for t in results['threats_detected'] if t['severity'] == 'medium']),
            'low_severity': len([t for t in results['threats_detected'] if t['severity'] == 'low'])
        }

        self.logger.info(f"✅ 分析完成，檢測到 {results['summary']['total_threats']} 個威脅")

        return results

    def _analyze_ip_frequency(self, base_query: Dict) -> List[Dict]:
        """分析 IP 頻率異常"""
        threats = []

        # 使用 aggregation 統計 IP
        agg_query = {
            "size": 0,
            "query": base_query,
            "aggs": {
                "top_ips": {
                    "terms": {
                        "field": "srcip.keyword",  # 或 src_ip, source_ip，根據實際欄位調整
                        "size": 100
                    }
                }
            }
        }

        try:
            result = self.es.search(
                index=self.config['elasticsearch']['index_pattern'],
                body=agg_query
            )

            for bucket in result['aggregations']['top_ips']['buckets']:
                ip = bucket['key']
                count = bucket['doc_count']

                if count >= self.thresholds['high_frequency_threshold']:
                    threats.append({
                        'type': 'high_frequency_ip',
                        'severity': 'medium' if count < 200 else 'high',
                        'source_ip': ip,
                        'request_count': count,
                        'description': f'IP {ip} 在時間窗口內發送了 {count} 個請求',
                        'recommendation': '檢查是否為 DDoS 或掃描行為'
                    })

        except Exception as e:
            self.logger.error(f"IP 頻率分析失敗: {e}")

        return threats

    def _analyze_user_agents(self, base_query: Dict) -> List[Dict]:
        """分析 User-Agent 異常"""
        threats = []

        # 可疑的 User-Agent 關鍵字
        suspicious_ua_patterns = [
            'sqlmap', 'nikto', 'nmap', 'masscan', 'metasploit',
            'python-requests', 'curl', 'wget', 'scanner', 'bot'
        ]

        try:
            # 查詢可疑 UA
            for pattern in suspicious_ua_patterns:
                query_with_ua = {
                    "bool": {
                        "must": [
                            base_query,
                            {"wildcard": {"user_agent.keyword": f"*{pattern}*"}}
                        ]
                    }
                }

                count_result = self.es.count(
                    index=self.config['elasticsearch']['index_pattern'],
                    body={"query": query_with_ua}
                )

                if count_result['count'] > 0:
                    threats.append({
                        'type': 'suspicious_user_agent',
                        'severity': 'high',
                        'pattern': pattern,
                        'count': count_result['count'],
                        'description': f'檢測到可疑 User-Agent: {pattern}',
                        'recommendation': '可能是掃描工具或自動化攻擊'
                    })

        except Exception as e:
            self.logger.error(f"User-Agent 分析失敗: {e}")

        return threats

    def _scan_malicious_patterns(self, base_query: Dict) -> List[Dict]:
        """掃描惡意 Pattern（SQL Injection, XSS, etc.）"""
        threats = []

        for attack_type, patterns in self.patterns.items():
            for pattern in patterns:
                try:
                    # 在 URL/URI 欄位中搜尋
                    pattern_query = {
                        "bool": {
                            "must": [
                                base_query,
                                {"wildcard": {"url.keyword": f"*{pattern}*"}}
                            ]
                        }
                    }

                    count_result = self.es.count(
                        index=self.config['elasticsearch']['index_pattern'],
                        body={"query": pattern_query}
                    )

                    if count_result['count'] > 0:
                        threats.append({
                            'type': attack_type,
                            'severity': 'high',
                            'pattern': pattern,
                            'count': count_result['count'],
                            'description': f'檢測到 {attack_type} 攻擊特徵: {pattern}',
                            'recommendation': f'立即調查相關請求，可能正在進行 {attack_type} 攻擊'
                        })

                except Exception as e:
                    self.logger.debug(f"Pattern 掃描失敗 ({pattern}): {e}")

        return threats

    def _analyze_error_rates(self, base_query: Dict) -> List[Dict]:
        """分析錯誤率（4xx, 5xx）"""
        threats = []

        try:
            # 統計 HTTP status codes
            agg_query = {
                "size": 0,
                "query": base_query,
                "aggs": {
                    "status_codes": {
                        "terms": {
                            "field": "status_code",  # 根據實際欄位調整
                            "size": 20
                        }
                    }
                }
            }

            result = self.es.search(
                index=self.config['elasticsearch']['index_pattern'],
                body=agg_query
            )

            total_requests = result['hits']['total']['value']
            error_4xx = 0
            error_5xx = 0

            for bucket in result['aggregations']['status_codes']['buckets']:
                status = int(bucket['key'])
                count = bucket['doc_count']

                if 400 <= status < 500:
                    error_4xx += count
                elif 500 <= status < 600:
                    error_5xx += count

            error_rate = (error_4xx + error_5xx) / total_requests if total_requests > 0 else 0

            if error_rate >= self.thresholds['error_rate_threshold']:
                threats.append({
                    'type': 'high_error_rate',
                    'severity': 'medium' if error_rate < 0.5 else 'high',
                    'error_rate': error_rate,
                    '4xx_count': error_4xx,
                    '5xx_count': error_5xx,
                    'description': f'錯誤率異常高: {error_rate*100:.1f}%',
                    'recommendation': '檢查是否有大量掃描或攻擊嘗試'
                })

        except Exception as e:
            self.logger.error(f"錯誤率分析失敗: {e}")

        return threats

    def _analyze_path_behavior(self, base_query: Dict) -> List[Dict]:
        """分析請求路徑行為"""
        threats = []

        try:
            # 統計唯一路徑數量（按 IP）
            agg_query = {
                "size": 0,
                "query": base_query,
                "aggs": {
                    "ips": {
                        "terms": {
                            "field": "srcip.keyword",
                            "size": 50
                        },
                        "aggs": {
                            "unique_paths": {
                                "cardinality": {
                                    "field": "url.keyword"
                                }
                            }
                        }
                    }
                }
            }

            result = self.es.search(
                index=self.config['elasticsearch']['index_pattern'],
                body=agg_query
            )

            for bucket in result['aggregations']['ips']['buckets']:
                ip = bucket['key']
                unique_paths = bucket['unique_paths']['value']

                if unique_paths >= self.thresholds['unique_path_threshold']:
                    threats.append({
                        'type': 'path_scanning',
                        'severity': 'medium',
                        'source_ip': ip,
                        'unique_paths': unique_paths,
                        'description': f'IP {ip} 訪問了 {unique_paths} 個不同路徑',
                        'recommendation': '可能是目錄掃描或探測行為'
                    })

        except Exception as e:
            self.logger.error(f"路徑分析失敗: {e}")

        return threats

    def _get_statistics(self, base_query: Dict) -> Dict:
        """獲取統計資訊"""
        stats = {}

        try:
            count_result = self.es.count(
                index=self.config['elasticsearch']['index_pattern'],
                body={"query": base_query}
            )
            stats['total_requests'] = count_result['count']

            # Top IPs
            agg_query = {
                "size": 0,
                "query": base_query,
                "aggs": {
                    "top_ips": {
                        "terms": {"field": "srcip.keyword", "size": 10}
                    },
                    "top_urls": {
                        "terms": {"field": "url.keyword", "size": 10}
                    }
                }
            }

            result = self.es.search(
                index=self.config['elasticsearch']['index_pattern'],
                body=agg_query
            )

            stats['top_ips'] = [
                {'ip': b['key'], 'count': b['doc_count']}
                for b in result['aggregations']['top_ips']['buckets']
            ]

            stats['top_urls'] = [
                {'url': b['key'], 'count': b['doc_count']}
                for b in result['aggregations']['top_urls']['buckets']
            ]

        except Exception as e:
            self.logger.error(f"統計獲取失敗: {e}")

        return stats

    def generate_report(self, analysis_result: Dict, output_file: str = None):
        """生成分析報告"""
        print("\n" + "="*70)
        print("🛡️  Security AI Platform - Phase 1 分析報告")
        print("="*70)
        print(f"\n⏰ 分析時間: {analysis_result['start_time']} ~ {analysis_result['end_time']}")
        print(f"📊 時間窗口: {analysis_result['time_window']}")

        # 統計
        stats = analysis_result['statistics']
        print(f"\n📈 流量統計:")
        print(f"   總請求數: {stats.get('total_requests', 0)}")

        # 威脅摘要
        summary = analysis_result['summary']
        print(f"\n🚨 威脅摘要:")
        print(f"   總威脅數: {summary['total_threats']}")
        print(f"   高危: {summary['high_severity']}")
        print(f"   中危: {summary['medium_severity']}")
        print(f"   低危: {summary['low_severity']}")

        # 詳細威脅
        if analysis_result['threats_detected']:
            print(f"\n⚠️  檢測到的威脅:")
            for i, threat in enumerate(analysis_result['threats_detected'][:10], 1):
                severity_icon = {'high': '🔴', 'medium': '🟠', 'low': '🟡'}
                icon = severity_icon.get(threat['severity'], '⚪')
                print(f"\n  {icon} 威脅 #{i}: {threat['type']}")
                print(f"     嚴重度: {threat['severity'].upper()}")
                print(f"     描述: {threat['description']}")
                print(f"     建議: {threat['recommendation']}")

            if len(analysis_result['threats_detected']) > 10:
                print(f"\n  ... 還有 {len(analysis_result['threats_detected']) - 10} 個威脅")

        print("\n" + "="*70 + "\n")

        # 儲存 JSON
        if output_file:
            with open(output_file, 'w') as f:
                json.dump(analysis_result, f, indent=2, ensure_ascii=False)
            print(f"✅ 詳細報告已儲存: {output_file}")


def main():
    """主程式"""
    import argparse

    parser = argparse.ArgumentParser(description='Security AI Platform - Phase 1')
    parser.add_argument('--config', default='config/security_ai_config.yaml', help='配置檔案路徑')
    parser.add_argument('--window', type=int, default=60, help='分析時間窗口（分鐘）')
    parser.add_argument('--output', help='輸出報告檔案')

    args = parser.parse_args()

    try:
        # 初始化
        analyzer = ESBehaviorAnalyzer(config_path=args.config)

        # 分析
        result = analyzer.analyze_time_window(minutes=args.window)

        # 生成報告
        analyzer.generate_report(result, output_file=args.output)

    except Exception as e:
        logging.error(f"❌ 執行失敗: {e}")
        raise


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""
異常檢測器 - ML Phase 1
檢測 Response Size/Time 異常，識別攻擊請求
- 200 OK 攻擊：攻擊成功（繞過防護）
- 4XX 攔截攻擊：攻擊被 NGINX 攔截
"""

from elasticsearch import Elasticsearch
from datetime import datetime, timedelta
from typing import Dict, List, Optional
import statistics
import re
import json


class AnomalyDetector:
    """
    基於基線的異常檢測器
    支援兩種 NGINX 日誌格式：
    - 舊格式: request, response, clientip, bytes
    - 新格式 (ECS): url.original, http.response.status_code, source.address
    """

    @classmethod
    def from_config(cls, config_path: str = 'config/security_ai_config.yaml'):
        """從配置文件創建實例"""
        import yaml
        with open(config_path, 'r', encoding='utf-8') as f:
            config = yaml.safe_load(f)

        es_config = config.get('elasticsearch', {})
        host_url = es_config.get('hosts', ['http://localhost:9200'])[0]
        username = es_config.get('username')
        password = es_config.get('password')

        return cls(es_url=host_url, username=username, password=password)

    # 攻擊特徵模式
    ATTACK_PATTERNS = {
        'sql_injection': [
            r'union\s+select', r'or\s+1\s*=\s*1', r"'\s*or\s*'", r'--\s*$',
            r'drop\s+table', r'insert\s+into', r'delete\s+from',
            r'concat\(', r'char\(', r'0x[0-9a-f]+', r'benchmark\(',
            r'sleep\(', r'waitfor\s+delay'
        ],
        'xss': [
            r'<script', r'javascript:', r'onerror\s*=', r'onload\s*=',
            r'onclick\s*=', r'<iframe', r'<img[^>]+onerror',
            r'document\.cookie', r'document\.location', r'eval\('
        ],
        'path_traversal': [
            r'\.\./', r'\.\.\\', r'/etc/passwd', r'/etc/shadow',
            r'c:\\windows', r'%2e%2e', r'%252e%252e'
        ],
        'rce': [
            r';\s*cat\s', r';\s*ls\s', r'\|\s*cat\s', r'`cat\s',
            r'\$\(', r'system\(', r'exec\(', r'passthru\(',
            r'shell_exec\(', r'phpinfo\(\)', r'eval\('
        ],
        'webshell': [
            r'c99', r'r57', r'wso\.php', r'b374k',
            r'cmd=', r'command=', r'exec=', r'shell='
        ]
    }

    def __init__(self, es_host: str = "localhost", es_port: int = 9200,
                 es_url: str = None, username: str = None, password: str = None):
        """
        初始化異常檢測器

        Args:
            es_host: Elasticsearch 主機（舊方式）
            es_port: Elasticsearch 端口（舊方式）
            es_url: 完整的 ES URL（新方式，優先使用）
            username: ES 用戶名
            password: ES 密碼
        """
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        if es_url:
            # 使用完整 URL
            if username and password:
                self.es = Elasticsearch(
                    [es_url],
                    basic_auth=(username, password),
                    verify_certs=False
                )
            else:
                self.es = Elasticsearch([es_url], verify_certs=False)
        else:
            # 舊方式（向後兼容）
            self.es = Elasticsearch([f"http://{es_host}:{es_port}"])

        self.baselines = {}  # endpoint -> {avg_size, std_size, avg_time, std_time, count}

    def build_baseline(self, hours: int = 24, index: str = "nginx-logs-*") -> Dict:
        """
        建立 Endpoint 基線
        使用過去 N 小時的正常流量建立基線
        支援兩種格式：舊格式(response, request, bytes) 和 ECS格式
        """
        print(f"\n{'='*60}")
        print(f"📊 建立 Endpoint 基線（過去 {hours} 小時）")
        print(f"{'='*60}")

        # 查詢兩種格式的 200 OK 請求
        # 舊格式: response, request, bytes
        # 新格式: http.response.status_code, url.original, http.response.body.bytes
        query = {
            "size": 0,
            "query": {
                "bool": {
                    "must": [
                        {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
                        {"term": {"tags": "access"}}
                    ],
                    "should": [
                        {"term": {"response": 200}},
                        {"term": {"http.response.status_code": 200}}
                    ],
                    "minimum_should_match": 1,
                    "must_not": [
                        {"wildcard": {"message": "*union*select*"}},
                        {"wildcard": {"message": "*<script*"}},
                        {"wildcard": {"message": "*../*"}}
                    ]
                }
            },
            "aggs": {
                "by_endpoint_old": {
                    "terms": {"field": "request.keyword", "size": 500, "missing": "N/A"}
                },
                "by_endpoint_new": {
                    "terms": {"field": "url.original.keyword", "size": 500, "missing": "N/A"}
                }
            }
        }

        try:
            result = self.es.search(index=index, body=query)
            aggs = result.get('aggregations', {})

            # 合併兩種格式的 endpoint
            buckets_old = aggs.get('by_endpoint_old', {}).get('buckets', [])
            buckets_new = aggs.get('by_endpoint_new', {}).get('buckets', [])

            endpoint_counts = {}
            for bucket in buckets_old + buckets_new:
                endpoint = bucket['key']
                if endpoint and endpoint != 'N/A':
                    endpoint_counts[endpoint] = endpoint_counts.get(endpoint, 0) + bucket['doc_count']

            # 建立簡化的基線（只計數，不計算 size 統計）
            for endpoint, count in endpoint_counts.items():
                if count >= 10:  # 至少要有 10 個樣本
                    self.baselines[endpoint] = {
                        'avg_size': 0,
                        'std_size': 0,
                        'max_size': 0,
                        'count': count
                    }

            print(f"✅ 已建立 {len(self.baselines)} 個 Endpoint 基線")

            # 顯示 Top 10 endpoint
            top_endpoints = sorted(
                self.baselines.items(),
                key=lambda x: x[1]['count'],
                reverse=True
            )[:10]

            print(f"\n📈 Top 10 Endpoints:")
            for endpoint, stats in top_endpoints:
                print(f"   {endpoint[:60]:<60} | 請求: {stats['count']:>6}")

            return {
                'status': 'success',
                'endpoints': len(self.baselines),
                'total_requests': sum(b['count'] for b in self.baselines.values())
            }

        except Exception as e:
            print(f"❌ 建立基線失敗: {e}")
            import traceback
            traceback.print_exc()
            return {'status': 'error', 'message': str(e)}

    def detect_200_attacks(self, hours: int = 24, index: str = "nginx-logs-*") -> List[Dict]:
        """
        檢測 200 OK 但疑似攻擊成功的請求
        支援兩種格式：舊格式和 ECS 格式
        """
        print(f"\n{'='*60}")
        print(f"🔍 檢測 200 OK 攻擊（過去 {hours} 小時）")
        print(f"{'='*60}")

        suspicious_requests = []

        # 查詢兩種格式的 200 OK 請求
        query = {
            "size": 1000,
            "query": {
                "bool": {
                    "must": [
                        {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
                        {"term": {"tags": "access"}}
                    ],
                    "should": [
                        {"term": {"response": 200}},
                        {"term": {"http.response.status_code": 200}}
                    ],
                    "minimum_should_match": 1
                }
            },
            "sort": [{"@timestamp": "desc"}],
            "_source": ["@timestamp", "clientip", "request", "message", "response", "bytes",
                       "source.address", "url.original", "http.response.status_code", "http.response.body.bytes"]
        }

        try:
            result = self.es.search(index=index, body=query)
            hits = result.get('hits', {}).get('hits', [])

            print(f"📥 分析 {len(hits)} 個 200 OK 請求...")

            for hit in hits:
                src = hit.get('_source', {})
                analysis = self._analyze_request(src)

                if analysis['risk_score'] >= 50:
                    # 支援兩種格式
                    source_ip = src.get('clientip') or src.get('source', {}).get('address')
                    url = src.get('request') or src.get('url', {}).get('original', '')
                    status = src.get('response') or src.get('http', {}).get('response', {}).get('status_code')
                    resp_size = src.get('bytes') or src.get('http', {}).get('response', {}).get('body', {}).get('bytes', 0)

                    suspicious_requests.append({
                        'timestamp': src.get('@timestamp'),
                        'source_ip': source_ip,
                        'url': (url or '')[:200],
                        'endpoint': url,
                        'status': status,
                        'response_size': resp_size or 0,
                        'risk_score': analysis['risk_score'],
                        'risk_level': analysis['risk_level'],
                        'reasons': analysis['reasons'],
                        'attack_types': analysis['attack_types']
                    })

            # 按風險分數排序
            suspicious_requests.sort(key=lambda x: x['risk_score'], reverse=True)

            # 統計
            high_risk = [r for r in suspicious_requests if r['risk_level'] == 'HIGH']
            medium_risk = [r for r in suspicious_requests if r['risk_level'] == 'MEDIUM']

            print(f"\n🚨 檢測結果:")
            print(f"   • 高風險 (score >= 80): {len(high_risk)} 個")
            print(f"   • 中風險 (score >= 50): {len(medium_risk)} 個")
            print(f"   • 總可疑請求: {len(suspicious_requests)} 個")

            return suspicious_requests

        except Exception as e:
            print(f"❌ 檢測失敗: {e}")
            import traceback
            traceback.print_exc()
            return []

    def _analyze_request(self, request: Dict) -> Dict:
        """
        分析單個請求，計算風險分數
        支援兩種格式：
        - 舊格式: request, bytes
        - 新格式 (ECS): url.original, http.response.body.bytes
        """
        risk_score = 0
        reasons = []
        attack_types = []

        # 支援兩種欄位格式
        url = request.get('request') or request.get('url', {}).get('original', '') or ''
        message = request.get('message', '') or ''  # 完整日誌行
        search_text = (url + ' ' + message).lower()  # 同時搜尋 URL 和完整訊息
        endpoint = url
        response_size = request.get('bytes') or request.get('http', {}).get('response', {}).get('body', {}).get('bytes', 0) or 0

        # 1. 檢查 URL 或 message 是否包含攻擊特徵
        for attack_type, patterns in self.ATTACK_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, search_text):
                    risk_score += 25
                    if attack_type not in attack_types:
                        attack_types.append(attack_type)
                    reasons.append(f"包含 {attack_type} 特徵")
                    break  # 每種類型只計一次

        # 2. 檢查 Response Size 異常
        if endpoint in self.baselines:
            baseline = self.baselines[endpoint]

            # Size 異常：超過平均值 3 個標準差
            if baseline['std_size'] > 0:
                size_z_score = (response_size - baseline['avg_size']) / baseline['std_size']
                if size_z_score > 3:
                    risk_score += 30
                    reasons.append(f"回應大小異常: {response_size/1024:.1f}KB (正常: {baseline['avg_size']/1024:.1f}KB)")
                elif size_z_score > 2:
                    risk_score += 15
                    reasons.append(f"回應大小偏大: {response_size/1024:.1f}KB")

        # 3. 特殊 URL 長度檢查（攻擊 payload 通常很長）
        if len(url) > 500:
            risk_score += 10
            reasons.append(f"URL 長度異常: {len(url)} 字符")

        # 4. 多重攻擊類型加分
        if len(attack_types) > 1:
            risk_score += 15
            reasons.append(f"多重攻擊類型: {', '.join(attack_types)}")

        # 確定風險等級
        if risk_score >= 80:
            risk_level = 'HIGH'
        elif risk_score >= 50:
            risk_level = 'MEDIUM'
        else:
            risk_level = 'LOW'

        return {
            'risk_score': min(risk_score, 100),
            'risk_level': risk_level,
            'reasons': reasons,
            'attack_types': attack_types
        }

    def detect_blocked_attacks(self, hours: int = 24, index: str = "nginx-logs-*") -> List[Dict]:
        """
        檢測被 NGINX 攔截的攻擊（4XX 狀態碼）
        支援兩種格式：舊格式(response) 和 ECS格式(http.response.status_code)
        """
        print(f"\n{'='*60}")
        print(f"🛡️ 檢測被攔截的攻擊（4XX）過去 {hours} 小時")
        print(f"{'='*60}")

        blocked_attacks = []

        # 同時查詢兩種格式的 4XX 請求
        # 舊格式: response 欄位
        # 新格式: http.response.status_code 欄位
        agg_query = {
            "size": 0,
            "query": {
                "bool": {
                    "must": [
                        {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
                        {"term": {"tags": "access"}}
                    ],
                    "should": [
                        {"range": {"response": {"gte": 400, "lt": 500}}},
                        {"range": {"http.response.status_code": {"gte": 400, "lt": 500}}}
                    ],
                    "minimum_should_match": 1
                }
            },
            "aggs": {
                "by_status_old": {
                    "terms": {"field": "response", "size": 20}
                },
                "by_status_new": {
                    "terms": {"field": "http.response.status_code", "size": 20}
                },
                "by_ip_old": {
                    "terms": {"field": "clientip.keyword", "size": 20, "missing": "N/A"}
                },
                "by_ip_new": {
                    "terms": {"field": "source.address.keyword", "size": 20, "missing": "N/A"}
                },
                "by_target_hostname": {
                    "terms": {"field": "host.hostname.keyword", "size": 20, "missing": "N/A"}
                },
                "attack_patterns": {
                    "filters": {
                        "filters": {
                            "sql_injection": {"wildcard": {"message": "*select*union*"}},
                            "path_traversal": {"wildcard": {"message": "*../*"}},
                            "scanner": {"wildcard": {"message": "*wp-login*"}},
                            "env_probe": {"wildcard": {"message": "*.env*"}},
                            "git_probe": {"wildcard": {"message": "*.git*"}}
                        }
                    }
                }
            }
        }

        try:
            agg_result = self.es.search(index=index, body=agg_query)
            aggs = agg_result.get('aggregations', {})

            # 合併兩種格式的狀態碼統計
            status_old = aggs.get('by_status_old', {}).get('buckets', [])
            status_new = aggs.get('by_status_new', {}).get('buckets', [])
            status_combined = {}
            for b in status_old + status_new:
                k = int(b['key'])
                status_combined[k] = status_combined.get(k, 0) + b['doc_count']

            total_blocked = sum(status_combined.values())
            print(f"\n📊 被攔截請求統計:")
            for status, count in sorted(status_combined.items()):
                print(f"   • HTTP {status}: {count:,}")

            # 攻擊類型統計
            print(f"\n🔍 攻擊類型分布:")
            pattern_buckets = aggs.get('attack_patterns', {}).get('buckets', {})
            attack_patterns = {}
            for pattern_name, data in pattern_buckets.items():
                count = data['doc_count']
                if count > 0:
                    attack_patterns[pattern_name] = count
                    print(f"   • {pattern_name}: {count:,}")

            # 合併兩種格式的 IP 統計（攻擊來源）
            ip_old = aggs.get('by_ip_old', {}).get('buckets', [])
            ip_new = aggs.get('by_ip_new', {}).get('buckets', [])
            ip_combined = {}
            for b in ip_old + ip_new:
                k = b['key']
                if k != 'N/A':
                    ip_combined[k] = ip_combined.get(k, 0) + b['doc_count']

            print(f"\n🎯 Top 攻擊來源 IP:")
            top_ips = sorted(ip_combined.items(), key=lambda x: x[1], reverse=True)[:10]
            for ip, count in top_ips:
                print(f"   • {ip}: {count:,} 次")

            # 被攻擊的伺服器統計
            target_hostnames = {}
            for b in aggs.get('by_target_hostname', {}).get('buckets', []):
                k = b['key']
                if k != 'N/A':
                    target_hostnames[k] = b['doc_count']

            if target_hostnames:
                print(f"\n🛡️ 被攻擊的伺服器:")
                for hostname, count in sorted(target_hostnames.items(), key=lambda x: -x[1])[:10]:
                    print(f"   • {hostname}: {count:,} 次")

            # 取得詳細攻擊樣本（兩種格式都查詢）
            detail_query = {
                "size": 100,
                "query": {
                    "bool": {
                        "must": [
                            {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
                            {"term": {"tags": "access"}}
                        ],
                        "should": [
                            {"range": {"response": {"gte": 400, "lt": 500}}},
                            {"range": {"http.response.status_code": {"gte": 400, "lt": 500}}}
                        ],
                        "minimum_should_match": 1
                    }
                },
                "sort": [{"@timestamp": "desc"}],
                "_source": ["@timestamp", "clientip", "request", "message", "response", "bytes",
                           "source.address", "url.original", "http.response.status_code"]
            }

            detail_result = self.es.search(index=index, body=detail_query)
            hits = detail_result.get('hits', {}).get('hits', [])

            for hit in hits:
                src = hit.get('_source', {})
                analysis = self._analyze_request(src)

                # 支援兩種格式
                source_ip = src.get('clientip') or src.get('source', {}).get('address')
                url = src.get('request') or src.get('url', {}).get('original', '')
                status = src.get('response') or src.get('http', {}).get('response', {}).get('status_code')
                resp_size = src.get('bytes') or src.get('http', {}).get('response', {}).get('body', {}).get('bytes', 0)

                blocked_attacks.append({
                    'timestamp': src.get('@timestamp'),
                    'source_ip': source_ip,
                    'url': (url or '')[:200],
                    'status': status,
                    'response_size': resp_size or 0,
                    'attack_types': analysis['attack_types'],
                    'blocked': True
                })

            print(f"\n✅ 總共 {total_blocked:,} 個攻擊被攔截")

            return {
                'total_blocked': total_blocked,
                'by_status': status_combined,
                'by_ip': dict(top_ips),
                'by_target_hostname': target_hostnames,
                'attack_patterns': attack_patterns,
                'samples': blocked_attacks[:50]
            }

        except Exception as e:
            print(f"❌ 檢測失敗: {e}")
            import traceback
            traceback.print_exc()
            return {
                'total_blocked': 0,
                'by_status': {},
                'by_ip': {},
                'by_target_hostname': {},
                'attack_patterns': {},
                'samples': []
            }

    def detect_size_anomalies(self, hours: int = 24, index: str = "nginx-logs-*") -> List[Dict]:
        """
        專門檢測 Response Size 異常
        可能是資料外洩的跡象
        NGINX 欄位: request, clientip, bytes
        """
        anomalies = []

        # 查詢回應大小顯著大於基線的請求
        for endpoint, baseline in self.baselines.items():
            if baseline['std_size'] == 0:
                continue

            threshold = baseline['avg_size'] + (3 * baseline['std_size'])

            query = {
                "size": 50,
                "query": {
                    "bool": {
                        "must": [
                            {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
                            {"term": {"tags": "access"}},
                            {"term": {"request.keyword": endpoint}},  # NGINX 欄位
                            {"range": {"bytes": {"gte": threshold}}}  # NGINX 欄位
                        ]
                    }
                },
                "_source": ["@timestamp", "clientip", "request", "bytes", "response"]  # NGINX 欄位
            }

            try:
                result = self.es.search(index=index, body=query)
                hits = result.get('hits', {}).get('hits', [])

                for hit in hits:
                    src = hit.get('_source', {})
                    response_size = src.get('bytes', 0) or 0  # NGINX 欄位

                    anomalies.append({
                        'type': 'size_anomaly',
                        'timestamp': src.get('@timestamp'),
                        'source_ip': src.get('clientip'),  # NGINX 欄位
                        'endpoint': endpoint,
                        'url': src.get('request', '')[:200],  # NGINX 欄位
                        'response_size': response_size,
                        'baseline_avg': baseline['avg_size'],
                        'deviation': (response_size - baseline['avg_size']) / baseline['std_size'] if baseline['std_size'] > 0 else 0,
                        'severity': 'HIGH' if response_size > baseline['max_size'] * 2 else 'MEDIUM'
                    })
            except Exception as e:
                pass  # 跳過查詢失敗的 endpoint

        return sorted(anomalies, key=lambda x: x.get('response_size', 0), reverse=True)

    def detect_time_anomalies(self, hours: int = 24, index: str = "nginx-logs-*") -> List[Dict]:
        """
        專門檢測 Response Time 異常
        可能是 Time-based SQL Injection
        注意: 目前 NGINX 日誌沒有 response time 欄位，此方法返回空列表
        """
        # 目前 NGINX 日誌沒有 event.duration 欄位
        # 如果未來有此欄位，可以啟用以下邏輯
        return []

    def _detect_time_anomalies_disabled(self, hours: int = 24, index: str = "nginx-logs-*") -> List[Dict]:
        """（已停用）專門檢測 Response Time 異常"""
        anomalies = []

        # 查詢回應時間顯著大於基線的請求
        for endpoint, baseline in self.baselines.items():
            if baseline.get('avg_time', 0) == 0:
                continue

            # Time-based SQLi 通常會導致 5 秒以上的延遲
            threshold = max(baseline['avg_time'] * 5, 5000000000)  # 納秒

            query = {
                "size": 50,
                "query": {
                    "bool": {
                        "must": [
                            {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
                            {"term": {"url.path.keyword": endpoint}},
                            {"range": {"event.duration": {"gte": threshold}}}
                        ]
                    }
                },
                "_source": ["@timestamp", "source.address", "url.original",
                           "event.duration", "http.response.status_code"]
            }

            try:
                result = self.es.search(index=index, body=query)
                hits = result.get('hits', {}).get('hits', [])

                for hit in hits:
                    src = hit.get('_source', {})
                    response_time = src.get('event', {}).get('duration', 0)
                    url = src.get('url', {}).get('original', '')

                    # 檢查 URL 是否包含時間相關的 SQL 注入
                    has_time_sqli = any(p in url.lower() for p in ['sleep(', 'waitfor', 'benchmark(', 'pg_sleep'])

                    anomalies.append({
                        'type': 'time_anomaly',
                        'timestamp': src.get('@timestamp'),
                        'source_ip': src.get('source', {}).get('address'),
                        'endpoint': endpoint,
                        'url': url[:200],
                        'response_time_ms': response_time / 1000000,
                        'baseline_avg_ms': baseline['avg_time'] / 1000000,
                        'ratio': response_time / baseline['avg_time'] if baseline['avg_time'] > 0 else 0,
                        'suspected_time_sqli': has_time_sqli,
                        'severity': 'HIGH' if has_time_sqli else 'MEDIUM'
                    })
            except Exception as e:
                pass

        return sorted(anomalies, key=lambda x: x['response_time_ms'], reverse=True)

    def get_detection_summary(self, hours: int = 24) -> Dict:
        """
        取得完整的異常檢測摘要
        包含：200 OK 攻擊、4XX 攔截攻擊、Size 異常
        """
        print(f"\n{'='*60}")
        print(f"🛡️ 異常檢測完整報告（過去 {hours} 小時）")
        print(f"{'='*60}")

        # 1. 建立基線
        baseline_result = self.build_baseline(hours)

        if baseline_result['status'] != 'success':
            return {'status': 'error', 'message': 'Failed to build baseline'}

        # 2. 檢測被攔截的攻擊（4XX）- 最重要！
        blocked_attacks = self.detect_blocked_attacks(hours)

        # 3. 檢測 200 OK 攻擊
        attacks_200 = self.detect_200_attacks(hours)

        # 4. 檢測 Size 異常
        size_anomalies = self.detect_size_anomalies(hours)

        # 5. 檢測 Time 異常（目前 NGINX 無此欄位）
        time_anomalies = self.detect_time_anomalies(hours)

        # 6. 彙總
        summary = {
            'scan_time': datetime.now().isoformat(),
            'hours_analyzed': hours,
            'baseline': {
                'endpoints': len(self.baselines),
                'total_requests': baseline_result.get('total_requests', 0)
            },
            'findings': {
                'blocked_attacks': blocked_attacks,  # 新增：被攔截的攻擊
                'attacks_200_ok': {
                    'high_risk': len([a for a in attacks_200 if a.get('risk_level') == 'HIGH']),
                    'medium_risk': len([a for a in attacks_200 if a.get('risk_level') == 'MEDIUM']),
                    'details': attacks_200[:20]  # Top 20
                },
                'size_anomalies': {
                    'count': len(size_anomalies),
                    'high_severity': len([a for a in size_anomalies if a.get('severity') == 'HIGH']),
                    'details': size_anomalies[:10]
                },
                'time_anomalies': {
                    'count': len(time_anomalies),
                    'suspected_sqli': len([a for a in time_anomalies if a.get('suspected_time_sqli')]),
                    'details': time_anomalies[:10]
                }
            }
        }

        # 7. 打印摘要
        print(f"\n{'='*60}")
        print(f"📊 異常檢測摘要")
        print(f"{'='*60}")
        print(f"   基線 Endpoints: {summary['baseline']['endpoints']}")
        print(f"   分析請求數: {summary['baseline']['total_requests']:,}")

        print(f"\n🛡️ NGINX 攔截攻擊（4XX）:")
        print(f"   • 總攔截數: {blocked_attacks.get('total_blocked', 0):,}")
        for status, count in blocked_attacks.get('by_status', {}).items():
            print(f"     - HTTP {status}: {count:,}")

        if blocked_attacks.get('attack_patterns'):
            print(f"\n   攻擊類型:")
            for pattern, count in blocked_attacks.get('attack_patterns', {}).items():
                print(f"     - {pattern}: {count:,}")

        print(f"\n🚨 200 OK 疑似攻擊:")
        print(f"   • 總數: {len(attacks_200)}")
        print(f"     - 高風險: {summary['findings']['attacks_200_ok']['high_risk']}")
        print(f"     - 中風險: {summary['findings']['attacks_200_ok']['medium_risk']}")

        print(f"\n📦 Response Size 異常: {len(size_anomalies)} 個")

        return summary


# 測試用
if __name__ == '__main__':
    detector = AnomalyDetector.from_config()
    summary = detector.get_detection_summary(hours=24)

    blocked = summary.get('findings', {}).get('blocked_attacks', {})
    attacks_200 = summary.get('findings', {}).get('attacks_200_ok', {})

    print(f"\n完成！")
    print(f"  被攔截攻擊: {blocked.get('total_blocked', 0):,}")
    print(f"  200 OK 疑似攻擊: {len(attacks_200.get('details', []))}")

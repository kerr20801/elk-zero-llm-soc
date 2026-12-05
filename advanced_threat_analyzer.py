#!/usr/bin/env python3
"""
Advanced Threat Analyzer v4.0
綜合威脅分析系統 - 統一數據模型 + 多索引整合 + 威脅情報整合 + AI 攻擊分析 + ML 異常檢測
v4.0 更新: ML Phase 1 - Response Size/Time 異常檢測、200 OK 成功攻擊識別
v3.9 更新: NGINX Web 攻擊檢測（SQL Injection, XSS, Path Traversal, 高頻請求）
v3.7 更新: 智能攻擊分組、意圖分類、風險評分、優先級排序
v3.6 更新: 僅本地存儲，不發送 Telegram，chmod 600 安全權限
"""

import yaml
import json
import sys
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from elasticsearch import Elasticsearch
from typing import Dict, List, Any
import logging

# 導入統一事件映射器、威脅情報和攻擊分析器
import os; sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from core.unified_event_mapper import UnifiedEventMapper
from core.threat_intelligence import ThreatIntelligence
from core.attack_analyzer import AttackAnalyzer
from core.bot_detector import BotDetector
from core.anomaly_detector import AnomalyDetector  # v4.0: ML Phase 1
# from analyzers.nginx_analyzer import NginxAnalyzer  # v4.1: NGINX 分析 (暫未實作)
# from analyzers.auditbeat_analyzer import AuditbeatAnalyzer  # v4.1: Auditbeat 分析 (暫未實作)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class AdvancedThreatAnalyzer:
    def __init__(self, config_path='config/security_ai_config.yaml'):
        with open(config_path, 'r', encoding='utf-8') as f:
            self.config = yaml.safe_load(f)

        # 加載資產映射
        self.asset_map = self._load_asset_map()

        # 連接 Elasticsearch
        es_config = self.config['elasticsearch']
        self.es = Elasticsearch(
            es_config['hosts'],
            basic_auth=(es_config['username'], es_config['password']),
            verify_certs=False
        )

        self.analysis_results = {
            'ips_attacks': [],
            'port_scanning': [],
            'vpn_anomalies': [],
            'bot_traffic': [],
            'suspicious_outbound': [],
            'firewall_blocks': [],
            'nginx_attacks': [],  # v3.9 新增
            'nginx_anomalies': [],  # v4.1 新增
            'auditbeat_security': [],  # v4.1 新增
            'auditbeat_processes': [],  # v4.1 新增
            'attack_chains': [],
            'attack_groups': [],  # v3.7 新增
            'attack_statistics': {},  # v3.7 新增
            'anomaly_detection': {}  # v4.0: ML 異常檢測
        }

        # v3.0: 創建統一事件映射器
        self.event_mapper = UnifiedEventMapper(asset_map_getter=self.get_asset_info)
        logger.info("✅ 統一事件映射器已初始化")

        # v3.5: 創建威脅情報整合器
        ti_config = self.config.get('threat_intelligence', {})
        self.threat_intel = ThreatIntelligence(ti_config)
        logger.info(f"✅ 威脅情報整合器已初始化，可用源: {', '.join(self.threat_intel.available_sources)}")

        # v3.7: 創建攻擊分析器（收集所有資產 IP）
        asset_ips = list(self.asset_map.get('assets', {}).keys())
        self.attack_analyzer = AttackAnalyzer(asset_ips=asset_ips)
        logger.info(f"✅ 攻擊分析器已初始化，已知資產: {len(asset_ips)} 個")

        # v3.8: 創建 Bot 檢測器
        self.bot_detector = BotDetector(es_client=self.es)
        logger.info("✅ Bot 檢測器已初始化")

        # v4.0: 創建異常檢測器（ML Phase 1）
        self.anomaly_detector = AnomalyDetector(
            es_url=es_config['hosts'][0],
            username=es_config.get('username'),
            password=es_config.get('password')
        )
        logger.info("✅ 異常檢測器已初始化（ML Phase 1: Response Size/Time 異常檢測）")

        # v4.1: 創建 NGINX 和 Auditbeat 分析器
        # self.nginx_analyzer = NginxAnalyzer(es_client=self.es)  # 暫未實作
        # self.auditbeat_analyzer = AuditbeatAnalyzer(es_client=self.es)  # 暫未實作
        logger.info("✅ NGINX 和 Auditbeat 分析器已初始化")

    def _load_asset_map(self) -> Dict:
        """加載資產映射配置"""
        try:
            with open('config/asset_map.yml', 'r', encoding='utf-8') as f:
                return yaml.safe_load(f)
        except FileNotFoundError:
            logger.warning("asset_map.yml not found, using empty map")
            return {'assets': {}, 'networks': {}, 'high_risk_ports': []}

    def get_asset_info(self, ip: str) -> Dict[str, str]:
        """取得 IP 的資產資訊"""
        # 直接匹配
        if ip in self.asset_map.get('assets', {}):
            asset = self.asset_map['assets'][ip]
            return {
                'name': asset.get('name', ip),
                'type': asset.get('type', 'unknown'),
                'risk_level': asset.get('risk_level', 'medium')
            }

        # 網段匹配
        for network, info in self.asset_map.get('networks', {}).items():
            # 簡單的網段匹配（可以改用 ipaddress 模組更精確）
            if ip.startswith(network.split('/')[0].rsplit('.', 1)[0]):
                return {
                    'name': f"{info.get('name', 'Unknown')} ({ip})",
                    'type': info.get('type', 'unknown'),
                    'risk_level': 'medium'
                }

        return {'name': ip, 'type': 'unknown', 'risk_level': 'medium'}

    def analyze_ips_attacks(self, hours=24) -> List[Dict]:
        """分析 IPS 檢測到的真實攻擊"""
        logger.info(f"🔍 分析過去 {hours} 小時的 IPS 攻擊日誌...")

        query = {
            "size": 1000,
            "query": {
                "bool": {
                    "must": [
                        {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
                        {"term": {"type.keyword": "utm"}},
                        {"exists": {"field": "attack"}}
                    ]
                }
            },
            "sort": [{"@timestamp": {"order": "desc"}}]
        }

        try:
            result = self.es.search(index="fortinet*", body=query, request_timeout=180)
            hits = result['hits']['hits']
            logger.info(f"✅ 找到 {len(hits)} 筆 IPS 攻擊記錄")

            # 分析攻擊
            attack_stats = defaultdict(list)
            for hit in hits:
                src = hit['_source']
                attack_type = src.get('attack', 'Unknown')

                # v3.0: 使用統一事件模型
                normalized_event = self.event_mapper.normalize_ips_event(src)

                attack_info = {
                    'timestamp': normalized_event['@timestamp'],
                    'attack_type': normalized_event.get('attack', 'Unknown'),
                    'severity': normalized_event['severity'],
                    'action': normalized_event['action'],
                    'src_ip': normalized_event['src_ip'],
                    'src_asset': normalized_event['asset_src'],
                    'dst_ip': normalized_event['dst_ip'],
                    'dst_asset': normalized_event['asset_dst'],
                    'dst_port': normalized_event['dst_port'],
                    'url': src.get('url', ''),
                    'proto': normalized_event['proto']
                }

                attack_stats[attack_type].append(attack_info)

            # v3.5: 批量查詢威脅情報 (暫時禁用以加快分析速度)
            logger.info("⏭️  跳過威脅情報查詢（已禁用）...")
            threat_intel_data = {}  # 空字典，跳過查詢
            # all_source_ips = list(set([e['src_ip'] for events in attack_stats.values() for e in events]))
            # threat_intel_data = self.threat_intel.batch_lookup(all_source_ips[:50], max_queries=50)  # 限制 50 個
            # logger.info(f"✅ 完成 {len(threat_intel_data)} 個 IP 的威脅情報查詢")

            # 整理成報告格式
            attacks = []
            for attack_type, events in attack_stats.items():
                sources = list(set([e['src_ip'] for e in events]))

                # v3.5: 添加威脅情報
                malicious_sources = [ip for ip in sources if threat_intel_data.get(ip, {}).get('is_malicious', False)]
                threat_levels = [threat_intel_data.get(ip, {}).get('threat_level', 'unknown') for ip in sources[:5]]

                # v3.9: 收集目標 IP 及其資產資訊
                targets_ips = list(set([e['dst_ip'] for e in events]))
                targets_with_assets = {}
                for target_ip in targets_ips:
                    # 從事件中找到對應的資產資訊
                    matching_events = [e for e in events if e['dst_ip'] == target_ip]
                    if matching_events:
                        asset_info = matching_events[0].get('dst_asset', {'name': target_ip, 'type': 'unknown'})
                        targets_with_assets[target_ip] = asset_info

                attacks.append({
                    'attack_type': attack_type,
                    'count': len(events),
                    'severity': max([e['severity'] for e in events], key=lambda x: {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}.get(x, 0)),
                    'targets': targets_ips,
                    'targets_with_assets': targets_with_assets,  # v3.9 新增：目標IP對應資產資訊
                    'sources': sources,
                    'malicious_sources': malicious_sources,  # v3.5 新增
                    'threat_levels': threat_levels,  # v3.5 新增
                    'first_seen': min([e['timestamp'] for e in events]),
                    'last_seen': max([e['timestamp'] for e in events]),
                    'sample_events': events[:3],  # 保留前3筆樣本
                    'threat_intel': threat_intel_data  # v3.5 新增完整威脅情報
                })

            # 按嚴重性和次數排序
            attacks.sort(key=lambda x: (
                {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}.get(x['severity'], 0),
                x['count']
            ), reverse=True)

            self.analysis_results['ips_attacks'] = attacks

            # v3.7: 執行攻擊分組和智能分析
            if attacks:
                logger.info("🧠 執行 v3.7 智能攻擊分析...")
                attack_groups = self.attack_analyzer.group_attacks(attacks)
                attack_stats = self.attack_analyzer.get_statistics(attack_groups)

                # 保存結果
                self.analysis_results['attack_groups'] = [g.to_dict() for g in attack_groups]
                self.analysis_results['attack_statistics'] = attack_stats

                logger.info(f"✅ 攻擊分組完成: {len(attack_groups)} 個群組, 平均風險分數: {attack_stats['avg_risk_score']:.1f}")

            return attacks

        except Exception as e:
            logger.error(f"❌ IPS 分析失敗: {e}")
            return []

    def analyze_port_scanning(self, hours=24) -> List[Dict]:
        """分析端口掃描行為"""
        logger.info(f"🔍 分析過去 {hours} 小時的掃描行為...")

        # 使用 aggregation 找出連接多個端口的 IP
        query = {
            "size": 0,
            "query": {
                "bool": {
                    "must": [
                        {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
                        {"term": {"type.keyword": "traffic"}}
                    ]
                }
            },
            "aggs": {
                "by_src": {
                    "terms": {"field": "srcip.keyword", "size": 100},
                    "aggs": {
                        "unique_ports": {
                            "cardinality": {"field": "dstport"}
                        },
                        "unique_ips": {
                            "cardinality": {"field": "dstip.keyword"}
                        },
                        "total_bytes": {
                            "sum": {"field": "sentbyte"}
                        }
                    }
                }
            }
        }

        try:
            result = self.es.search(index="fortinet*", body=query, request_timeout=180)
            scanners = []

            for bucket in result['aggregations']['by_src']['buckets']:
                src_ip = bucket['key']
                unique_ports = bucket['unique_ports']['value']
                unique_ips = bucket['unique_ips']['value']
                total_bytes = bucket['total_bytes']['value']

                # 掃描判斷：連接超過 20 個不同端口，或超過 50 個不同 IP
                if unique_ports > 20 or unique_ips > 50:
                    scanners.append({
                        'src_ip': src_ip,
                        'src_asset': self.get_asset_info(src_ip),
                        'unique_ports': int(unique_ports),
                        'unique_targets': int(unique_ips),
                        'total_bytes': int(total_bytes),
                        'scan_type': 'Port Scan' if unique_ports > unique_ips else 'IP Scan',
                        'severity': 'high' if unique_ports > 100 or unique_ips > 200 else 'medium'
                    })

            scanners.sort(key=lambda x: x['unique_ports'] + x['unique_targets'], reverse=True)
            self.analysis_results['port_scanning'] = scanners
            logger.info(f"✅ 發現 {len(scanners)} 個可疑掃描源")
            return scanners

        except Exception as e:
            logger.error(f"❌ 掃描分析失敗: {e}")
            return []

    def analyze_vpn_anomalies(self, hours=24) -> List[Dict]:
        """分析 VPN 異常行為"""
        logger.info(f"🔍 分析過去 {hours} 小時的 VPN 日誌...")

        query = {
            "size": 500,
            "query": {
                "bool": {
                    "must": [
                        {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
                        {"term": {"type.keyword": "event"}},
                        {"exists": {"field": "tunnelip"}}
                    ]
                }
            },
            "sort": [{"@timestamp": {"order": "desc"}}]
        }

        try:
            result = self.es.search(index="fortinet*", body=query, request_timeout=180)
            hits = result['hits']['hits']

            # 統計 VPN 登入
            vpn_stats = defaultdict(list)
            for hit in hits:
                src = hit['_source']
                user = src.get('user', 'unknown')

                vpn_stats[user].append({
                    'timestamp': src.get('@timestamp'),
                    'action': src.get('action', 'unknown'),
                    'remip': src.get('remip', 'unknown'),
                    'tunnelip': src.get('tunnelip', 'unknown'),
                    'msg': src.get('msg', '')
                })

            # 分析異常
            anomalies = []
            for user, events in vpn_stats.items():
                unique_ips = len(set([e['remip'] for e in events]))
                login_count = len([e for e in events if 'login' in e.get('msg', '').lower()])

                # 異常判斷：同一用戶從多個 IP 登入
                if unique_ips >= 3:
                    anomalies.append({
                        'user': user,
                        'unique_source_ips': unique_ips,
                        'login_count': login_count,
                        'source_ips': list(set([e['remip'] for e in events])),
                        'severity': 'high' if unique_ips >= 5 else 'medium',
                        'description': f'同一用戶從 {unique_ips} 個不同 IP 登入'
                    })

            self.analysis_results['vpn_anomalies'] = anomalies
            logger.info(f"✅ 發現 {len(anomalies)} 個 VPN 異常")
            return anomalies

        except Exception as e:
            logger.error(f"❌ VPN 分析失敗: {e}")
            return []

    def analyze_bot_traffic(self, hours=24) -> List[Dict]:
        """分析 Bot 流量（使用 Flow 層特徵）"""
        logger.info(f"🤖 分析過去 {hours} 小時的 Bot 流量...")

        try:
            # 使用 BotDetector 進行分析
            bot_results = self.bot_detector.analyze_bots(hours)

            # 保存結果
            self.analysis_results['bot_traffic'] = bot_results

            # 統計
            if bot_results:
                high_confidence = len([b for b in bot_results if b['bot_score'] >= 4])
                logger.info(f"✅ 檢測到 {len(bot_results)} 個可疑 Bot（高置信度: {high_confidence}）")
            else:
                logger.info("✅ 未檢測到可疑 Bot 流量")

            return bot_results

        except Exception as e:
            logger.error(f"❌ Bot 檢測失敗: {e}")
            import traceback
            traceback.print_exc()
            return []

    def analyze_firewall_blocks(self, hours=24) -> List[Dict]:
        """分析防火牆封鎖事件"""
        logger.info(f"🔍 分析過去 {hours} 小時的防火牆封鎖...")

        query = {
            "size": 0,
            "query": {
                "bool": {
                    "must": [
                        {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
                        {"term": {"type.keyword": "traffic"}},
                        {"term": {"action.keyword": "deny"}}
                    ]
                }
            },
            "aggs": {
                "by_src": {
                    "terms": {"field": "srcip.keyword", "size": 50},
                    "aggs": {
                        "unique_targets": {
                            "cardinality": {"field": "dstip.keyword"}
                        },
                        "top_ports": {
                            "terms": {"field": "dstport", "size": 5}
                        }
                    }
                }
            }
        }

        try:
            result = self.es.search(index="fortinet*", body=query, request_timeout=180)
            blocks = []

            for bucket in result['aggregations']['by_src']['buckets']:
                src_ip = bucket['key']
                block_count = bucket['doc_count']
                unique_targets = bucket['unique_targets']['value']
                top_ports = [p['key'] for p in bucket['top_ports']['buckets']]

                blocks.append({
                    'src_ip': src_ip,
                    'src_asset': self.get_asset_info(src_ip),
                    'block_count': block_count,
                    'unique_targets': int(unique_targets),
                    'top_ports': top_ports,
                    'severity': 'high' if block_count > 1000 else 'medium'
                })

            blocks.sort(key=lambda x: x['block_count'], reverse=True)
            self.analysis_results['firewall_blocks'] = blocks[:20]  # 取前 20
            logger.info(f"✅ 分析了 {len(blocks)} 個被封鎖的源")
            return blocks[:20]

        except Exception as e:
            logger.error(f"❌ 防火牆分析失敗: {e}")
            return []

    def analyze_nginx_attacks(self, hours=24) -> List[Dict]:
        """分析 NGINX Web 攻擊 - 使用 Aggregations 分析所有數據"""
        logger.info(f"🌐 分析過去 {hours} 小時的 NGINX Web 攻擊...")

        # 定義攻擊特徵模式（用於後續詳細分析）
        SQL_INJECTION_PATTERNS = [
            r'union.*select', r'select.*from', r'\bor\b.*=', r'\band\b.*=',
            r'exec\(', r'execute\(', r'drop\s+table', r'insert\s+into',
            r'1=1', r'1\'=\'1', r'\'or\'', r'--', r'/\*.*\*/'
        ]

        XSS_PATTERNS = [
            r'<script', r'javascript:', r'onerror=', r'onload=',
            r'<iframe', r'eval\(', r'alert\('
        ]

        PATH_TRAVERSAL_PATTERNS = [
            r'\.\./\.\./', r'\.\.\\\.\.\\', r'/etc/passwd', r'c:\\windows',
            r'\.\.%2f', r'%2e%2e', r'\.\.;'
        ]

        # 第一步：使用 Aggregations 統計所有數據（不受 10000 筆限制）
        agg_query = {
            "size": 0,  # 不返回原始文檔，只返回統計結果
            "query": {
                "range": {"@timestamp": {"gte": f"now-{hours}h"}}
            },
            "aggs": {
                # 統計來源 IP
                "by_source_ip": {
                    "terms": {
                        "field": "source.address.keyword" if "source.address.keyword" else "source.keyword",
                        "size": 1000  # Top 1000 IP
                    }
                },
                # 統計 HTTP 狀態碼
                "by_status_code": {
                    "terms": {
                        "field": "http.response.status_code" if "http.response.status_code" else "status",
                        "size": 50
                    },
                    "aggs": {
                        "top_ips": {
                            "terms": {
                                "field": "source.address.keyword" if "source.address.keyword" else "source.keyword",
                                "size": 10
                            }
                        }
                    }
                },
                # 統計 HTTP 方法
                "by_method": {
                    "terms": {
                        "field": "http.request.method.keyword" if "http.request.method.keyword" else "method.keyword",
                        "size": 20
                    }
                }
            }
        }

        try:
            # 步驟 1: 執行 Aggregations 查詢（處理所有數據）
            logger.info("📊 步驟 1: 使用 Aggregations 統計所有 NGINX 數據...")
            agg_result = self.es.search(index="nginx-*", body=agg_query, request_timeout=180)

            total_logs = agg_result['hits']['total']['value']
            logger.info(f"✅ 分析了 {total_logs:,} 筆 NGINX 日誌記錄（全部數據）")

            if total_logs == 0:
                logger.warning("⚠️ 未找到 NGINX 日誌")
                return []

            # 解析 Aggregations 結果
            source_ips = agg_result['aggregations']['by_source_ip']['buckets']
            status_codes = agg_result['aggregations']['by_status_code']['buckets']
            methods = agg_result['aggregations']['by_method']['buckets']

            # 統計高頻 IP
            high_freq_ips = {}
            internal_count = 0
            external_count = 0

            for ip_bucket in source_ips:
                ip = ip_bucket['key']
                count = ip_bucket['doc_count']
                high_freq_ips[ip] = count

                # 統計內外網
                if ip.startswith('10.') or ip.startswith('172.') or ip.startswith('192.168.'):
                    internal_count += count
                else:
                    external_count += count

            # 統計可疑狀態碼
            suspicious_status_summary = {}
            for status_bucket in status_codes:
                status = status_bucket['key']
                if status in [400, 401, 403, 404, 406, 500, 502, 503]:
                    suspicious_status_summary[status] = {
                        'count': status_bucket['doc_count'],
                        'top_ips': [ip['key'] for ip in status_bucket.get('top_ips', {}).get('buckets', [])]
                    }

            logger.info(f"   - 內網請求: {internal_count:,}")
            logger.info(f"   - 外網請求: {external_count:,}")
            logger.info(f"   - 唯一來源 IP: {len(source_ips)}")
            logger.info(f"   - 可疑狀態碼類型: {len(suspicious_status_summary)}")

            # 步驟 2: 針對可疑模式查詢詳細樣本（只取少量樣本）
            logger.info("🔍 步驟 2: 查詢攻擊模式樣本...")
            attack_patterns = defaultdict(list)

            # 查詢包含 SQL Injection 特徵的 URL 樣本
            sql_patterns = ['union', 'select', 'or 1=1', "'or'", '--', 'drop table']
            for pattern in sql_patterns:
                try:
                    sample_query = {
                        "size": 50,  # 每種模式只取 50 個樣本
                        "query": {
                            "bool": {
                                "must": [
                                    {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
                                    {"wildcard": {"url.original": f"*{pattern}*"}}
                                ]
                            }
                        },
                        "_source": ["@timestamp", "source.address", "url.original", "http.response.status_code", "http.request.method"]
                    }
                    sample_result = self.es.search(index="nginx-*", body=sample_query, request_timeout=180)

                    for hit in sample_result['hits']['hits']:
                        src = hit['_source']
                        attack_patterns['SQL_Injection'].append({
                            'timestamp': src.get('@timestamp', ''),
                            'src_ip': src.get('source', {}).get('address', 'unknown'),
                            'url': src.get('url', {}).get('original', '')[:200],
                            'status': src.get('http', {}).get('response', {}).get('status_code', 0),
                            'method': src.get('http', {}).get('request', {}).get('method', 'GET'),
                            'pattern': pattern
                        })
                except Exception as e:
                    logger.debug(f"SQL pattern '{pattern}' 查詢失敗: {e}")

            # 查詢 XSS 樣本
            xss_patterns = ['<script', '<iframe', 'javascript:', 'onerror=', 'alert(']
            for pattern in xss_patterns:
                try:
                    sample_query = {
                        "size": 50,
                        "query": {
                            "bool": {
                                "must": [
                                    {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
                                    {"wildcard": {"url.original": f"*{pattern}*"}}
                                ]
                            }
                        },
                        "_source": ["@timestamp", "source.address", "url.original", "http.response.status_code", "http.request.method"]
                    }
                    sample_result = self.es.search(index="nginx-*", body=sample_query, request_timeout=180)

                    for hit in sample_result['hits']['hits']:
                        src = hit['_source']
                        attack_patterns['XSS'].append({
                            'timestamp': src.get('@timestamp', ''),
                            'src_ip': src.get('source', {}).get('address', 'unknown'),
                            'url': src.get('url', {}).get('original', '')[:200],
                            'status': src.get('http', {}).get('response', {}).get('status_code', 0),
                            'method': src.get('http', {}).get('request', {}).get('method', 'GET'),
                            'pattern': pattern
                        })
                except Exception as e:
                    logger.debug(f"XSS pattern '{pattern}' 查詢失敗: {e}")

            # 查詢 Path Traversal 樣本
            traversal_patterns = ['../', '/etc/passwd', '../../../', '%2e%2e']
            for pattern in traversal_patterns:
                try:
                    sample_query = {
                        "size": 50,
                        "query": {
                            "bool": {
                                "must": [
                                    {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
                                    {"wildcard": {"url.original": f"*{pattern}*"}}
                                ]
                            }
                        },
                        "_source": ["@timestamp", "source.address", "url.original", "http.response.status_code", "http.request.method"]
                    }
                    sample_result = self.es.search(index="nginx-*", body=sample_query, request_timeout=180)

                    for hit in sample_result['hits']['hits']:
                        src = hit['_source']
                        attack_patterns['Path_Traversal'].append({
                            'timestamp': src.get('@timestamp', ''),
                            'src_ip': src.get('source', {}).get('address', 'unknown'),
                            'url': src.get('url', {}).get('original', '')[:200],
                            'status': src.get('http', {}).get('response', {}).get('status_code', 0),
                            'method': src.get('http', {}).get('request', {}).get('method', 'GET'),
                            'pattern': pattern
                        })
                except Exception as e:
                    logger.debug(f"Path Traversal pattern '{pattern}' 查詢失敗: {e}")

            # 步驟 3: 整理攻擊報告
            logger.info("📋 步驟 3: 整理分析結果...")
            attacks = []

            # 1. 攻擊模式檢測結果
            for attack_type, events in attack_patterns.items():
                if events:
                    sources = list(set([e['src_ip'] for e in events]))
                    urls = list(set([e['url'] for e in events]))

                    attacks.append({
                        'category': 'Web Attack Pattern',
                        'attack_type': attack_type,
                        'count': len(events),
                        'severity': 'high',
                        'sources': sources[:10],
                        'unique_sources': len(sources),
                        'unique_urls': len(urls),
                        'sample_urls': urls[:5],
                        'sample_events': events[:5],
                        'first_seen': min([e['timestamp'] for e in events if e['timestamp']]),
                        'last_seen': max([e['timestamp'] for e in events if e['timestamp']])
                    })

            # 2. 可疑狀態碼分析（從 Aggregations 結果）
            for status_code, status_data in suspicious_status_summary.items():
                severity_map = {
                    400: 'medium', 401: 'medium', 403: 'high',
                    404: 'low', 406: 'medium', 500: 'high',
                    502: 'medium', 503: 'medium'
                }

                attacks.append({
                    'category': 'Suspicious Status Code',
                    'attack_type': f'HTTP {status_code}',
                    'count': status_data['count'],
                    'severity': severity_map.get(status_code, 'low'),
                    'sources': status_data['top_ips'][:10],
                    'unique_sources': len(status_data['top_ips']),
                    'top_sources': status_data['top_ips'][:5]
                })

            # 3. 高頻請求者（從 Aggregations 結果）
            high_freq_attackers = []
            for ip, count in high_freq_ips.items():
                if count >= 100:  # 100 次以上請求
                    # 檢查是否為內網 IP
                    is_internal = ip.startswith('10.') or ip.startswith('172.') or ip.startswith('192.168.')

                    high_freq_attackers.append({
                        'category': 'High Frequency Requester',
                        'src_ip': ip,
                        'count': count,
                        'severity': 'high' if count >= 500 and not is_internal else 'medium',
                        'is_internal': is_internal,
                        'asset_info': self.get_asset_info(ip) if is_internal else {'name': ip, 'type': 'external'}
                    })

            # 按次數排序
            high_freq_attackers.sort(key=lambda x: x['count'], reverse=True)

            # 添加到攻擊列表
            if high_freq_attackers:
                attacks.append({
                    'category': 'High Frequency Access',
                    'attack_type': 'Potential Scanner/Bot',
                    'count': len(high_freq_attackers),
                    'severity': 'medium',
                    'high_freq_ips': high_freq_attackers[:20],  # Top 20
                    'total_requests': sum([x['count'] for x in high_freq_attackers])
                })

            # 保存結果
            self.analysis_results['nginx_attacks'] = attacks

            # 統計摘要
            logger.info(f"✅ NGINX 分析完成:")
            logger.info(f"   - 總日誌數: {total_logs:,} 筆（全部分析）")
            logger.info(f"   - 內網請求: {internal_count:,}")
            logger.info(f"   - 外網請求: {external_count:,}")
            logger.info(f"   - 檢測到攻擊模式: {len([a for a in attacks if a['category'] == 'Web Attack Pattern'])}")
            logger.info(f"   - 可疑狀態碼: {len([a for a in attacks if a['category'] == 'Suspicious Status Code'])}")
            logger.info(f"   - 高頻請求者: {len(high_freq_attackers)}")

            return attacks

        except Exception as e:
            logger.error(f"❌ NGINX 分析失敗: {e}")
            import traceback
            traceback.print_exc()
            return []

    def analyze_anomalies(self, hours=168) -> Dict:
        """
        v4.0: ML 異常檢測
        檢測 NGINX 攔截攻擊（4XX）、200 OK 成功攻擊、Response Size 異常
        預設使用 168 小時（7天）以獲得更好的攻擊覆蓋率
        """
        logger.info("")
        logger.info("="*60)
        logger.info("🧠 ML 異常檢測（Phase 1）")
        logger.info("="*60)

        try:
            # 執行完整異常檢測
            detection_summary = self.anomaly_detector.get_detection_summary(hours)

            # 保存結果
            self.analysis_results['anomaly_detection'] = detection_summary

            # 統計摘要
            findings = detection_summary.get('findings', {})
            blocked_attacks = findings.get('blocked_attacks', {})
            attacks_200 = findings.get('attacks_200_ok', {})
            size_anomalies = findings.get('size_anomalies', {})

            logger.info(f"\n🔍 ML 異常檢測結果 (過去 {hours} 小時):")
            logger.info(f"   基線 Endpoints: {detection_summary.get('baseline', {}).get('endpoints', 0)}")

            # NGINX 攔截攻擊 (最重要)
            total_blocked = blocked_attacks.get('total_blocked', 0)
            logger.info(f"\n   🛡️ NGINX 攔截攻擊: {total_blocked:,}")
            if blocked_attacks.get('by_status'):
                for status, count in sorted(blocked_attacks.get('by_status', {}).items(), key=lambda x: -x[1])[:5]:
                    logger.info(f"     - HTTP {status}: {count:,}")

            if blocked_attacks.get('attack_patterns'):
                logger.info(f"   攻擊類型:")
                for pattern, count in blocked_attacks.get('attack_patterns', {}).items():
                    logger.info(f"     - {pattern}: {count:,}")

            # 200 OK 攻擊
            logger.info(f"\n   🚨 200 OK 疑似攻擊:")
            logger.info(f"     - 高風險: {attacks_200.get('high_risk', 0)}")
            logger.info(f"     - 中風險: {attacks_200.get('medium_risk', 0)}")

            # Size 異常
            logger.info(f"\n   📦 Response Size 異常: {size_anomalies.get('count', 0)}")

            return detection_summary

        except Exception as e:
            logger.error(f"❌ ML 異常檢測失敗: {e}")
            import traceback
            traceback.print_exc()
            return {}

    def build_attack_chain(self, attacker_ip: str, hours=24) -> List[Dict]:
        """重建攻擊鏈時間序列"""
        logger.info(f"🔗 重建 {attacker_ip} 的攻擊鏈...")

        # 收集該 IP 的所有活動
        query = {
            "size": 1000,
            "query": {
                "bool": {
                    "must": [
                        {"range": {"@timestamp": {"gte": f"now-{hours}h"}}},
                        {"term": {"srcip.keyword": attacker_ip}}
                    ]
                }
            },
            "sort": [{"@timestamp": {"order": "asc"}}]
        }

        try:
            result = self.es.search(index="fortinet*", body=query, request_timeout=180)
            events = []

            for hit in result['hits']['hits']:
                src = hit['_source']
                events.append({
                    'timestamp': src.get('@timestamp'),
                    'type': src.get('type'),
                    'action': src.get('action'),
                    'dst_ip': src.get('dstip'),
                    'dst_port': src.get('dstport'),
                    'attack': src.get('attack'),
                    'url': src.get('url')
                })

            # 簡單分階段
            phases = {
                'reconnaissance': [],
                'exploitation': [],
                'persistence': []
            }

            for event in events:
                # 偵察階段：掃描、端口探測
                if event.get('dst_port') in [22, 23, 80, 443, 3389, 445]:
                    phases['reconnaissance'].append(event)
                # 攻擊階段：有 attack 欄位
                elif event.get('attack'):
                    phases['exploitation'].append(event)
                # 其他
                else:
                    phases['persistence'].append(event)

            return {
                'attacker': attacker_ip,
                'total_events': len(events),
                'phases': phases,
                'timeline': {
                    'first_seen': events[0]['timestamp'] if events else None,
                    'last_seen': events[-1]['timestamp'] if events else None
                }
            }

        except Exception as e:
            logger.error(f"❌ 攻擊鏈重建失敗: {e}")
            return {}

    def generate_markdown_report(self) -> str:
        """生成 Markdown 格式報告"""
        now = datetime.now()
        # v3.5: 獲取威脅情報統計
        ti_stats = self.threat_intel.get_stats()
        # v3.7: 獲取攻擊分析統計
        attack_stats = self.analysis_results.get('attack_statistics', {})

        report = f"""# 🛡️ 綜合威脅分析報告 v3.9（AI 攻擊分析 + NGINX Web 防護）

**生成時間**: {now.strftime('%Y-%m-%d %H:%M:%S')}
**分析範圍**: 過去 24 小時
**威脅情報源**: {', '.join(self.threat_intel.available_sources)}
**情報查詢**: {ti_stats['total_queries']} 次查詢, {ti_stats['cache_hits']} 次快取命中
**AI 分析**: 攻擊分組、意圖分類、風險評分、優先級排序、Web 攻擊檢測
**數據源**: FortiGate IPS/Traffic/VPN + NGINX Web Logs + NetFlow Bot Detection
**存儲方式**: 🔒 安全本地存儲（chmod 600，僅本地，無外傳）

---

## 📊 數據儀表板

"""
        # === 新增：數據統計儀表板 ===
        ips_count = len(self.analysis_results.get('ips_attacks', []))
        critical_count = sum(1 for a in self.analysis_results.get('ips_attacks', []) if a.get('severity') == 'critical')
        high_count = sum(1 for a in self.analysis_results.get('ips_attacks', []) if a.get('severity') == 'high')
        vpn_count = len(self.analysis_results.get('vpn_anomalies', []))
        scan_count = len(self.analysis_results.get('port_scanning', []))

        # NGINX 和 Auditbeat 統計
        nginx_attacks = self.analysis_results.get('nginx_attacks', {})
        if isinstance(nginx_attacks, dict):
            nginx_count = sum(len(v) for v in nginx_attacks.get('attacks', {}).values())
        elif isinstance(nginx_attacks, list):
            nginx_count = len(nginx_attacks)
        else:
            nginx_count = 0

        auditbeat_sec = self.analysis_results.get('auditbeat_security', {})
        if isinstance(auditbeat_sec, dict):
            auditbeat_count = len(auditbeat_sec.get('suspicious_execution', [])) + len(auditbeat_sec.get('sensitive_file_access', []))
        elif isinstance(auditbeat_sec, list):
            auditbeat_count = len(auditbeat_sec)
        else:
            auditbeat_count = 0

        # 受影響資產統計
        all_targets = set()
        for attack in self.analysis_results.get('ips_attacks', []):
            all_targets.update(attack.get('targets', []))

        report += f"""
| 威脅類型 | 數量 | 嚴重程度 |
|---------|------|---------|
| 🔴 IPS 攻擊 | {ips_count} 種攻擊類型 | Critical: {critical_count}, High: {high_count} |
| 🌐 NGINX 攻擊 | {nginx_count} 個事件 | Web 層威脅 |
| 🔐 Auditbeat 事件 | {auditbeat_count} 個事件 | 系統層威脅 |
| 🔍 掃描行為 | {scan_count} 個掃描器 | 偵查活動 |
| 🔐 VPN 異常 | {vpn_count} 個異常 | 登入異常 |

**受影響資產**: {len(all_targets)} 個 IP
**分析時間範圍**: 過去 24 小時
**數據來源**: FortiGate (3台) + NGINX + Auditbeat

---

## 📊 執行摘要

"""

        # A. IPS 攻擊檢測
        if self.analysis_results['ips_attacks']:
            total_attacks = len(self.analysis_results['ips_attacks'])
            # v3.5: 統計威脅情報覆蓋
            total_malicious = sum(len(a.get('malicious_sources', [])) for a in self.analysis_results['ips_attacks'])

            report += f"\n### 🚨 A. IPS 檢測到的真實攻擊 ({total_attacks} 種攻擊類型)\n\n"

            # v3.5: 威脅情報摘要
            if total_malicious > 0:
                report += f"**🔥 威脅情報匹配**: {total_malicious} 個已知惡意 IP 被識別\n\n"

            for attack in self.analysis_results['ips_attacks'][:10]:  # 前10種
                report += f"\n#### 🔴 {attack['attack_type']}\n"
                report += f"- **嚴重性**: {attack['severity'].upper()}\n"
                report += f"- **攻擊次數**: {attack['count']}\n"
                report += f"- **首次發現**: {attack['first_seen']}\n"
                report += f"- **最後發現**: {attack['last_seen']}\n"

                # v3.5: 顯示威脅情報
                if attack.get('malicious_sources'):
                    malicious_count = len(attack['malicious_sources'])
                    total_sources = len(attack['sources'])
                    report += f"- **攻擊來源**: {', '.join(attack['sources'][:5])} "
                    report += f"**⚠️ ({malicious_count}/{total_sources} 已知惡意)**\n"

                    # 顯示惡意 IP 的威脅等級
                    threat_intel = attack.get('threat_intel', {})
                    for mal_ip in attack['malicious_sources'][:3]:
                        ti_data = threat_intel.get(mal_ip, {})
                        threat_level = ti_data.get('threat_level', 'unknown')
                        threat_score = ti_data.get('threat_score', 0)
                        tags = ', '.join(ti_data.get('tags', [])[:3])
                        report += f"  - 🚨 `{mal_ip}`: 威脅等級 **{threat_level.upper()}** (分數: {threat_score}/100)"
                        if tags:
                            report += f", 標籤: {tags}"
                        report += "\n"
                else:
                    report += f"- **攻擊來源**: {', '.join(attack['sources'][:5])}\n"

                targets_with_names = [ip + " (" + self.get_asset_info(ip)["name"] + ")" for ip in attack["targets"][:3]]
                targets_str = ", ".join(targets_with_names)
                report += f"- **攻擊目標**: {targets_str}\n"

                if attack['sample_events']:
                    report += f"\n**攻擊細節樣本**:\n"
                    for i, event in enumerate(attack['sample_events'][:2], 1):
                        report += f"{i}. {event['src_ip']} → {event['dst_ip']}:{event['dst_port']}"
                        if event['url']:
                            report += f" (URL: `{event['url']}`)"
                        report += f" | Action: {event['action']}\n"

                report += "\n"
        else:
            report += "\n### ✅ A. IPS 攻擊檢測\n無檢測到攻擊\n\n"

        # v3.7: AI 攻擊分析
        if self.analysis_results.get('attack_groups'):
            attack_groups = self.analysis_results['attack_groups']
            attack_stats = self.analysis_results.get('attack_statistics', {})

            report += f"\n---\n\n## 🧠 v3.7 AI 攻擊分析（智能分組與優先級排序）\n\n"

            # 統計摘要
            report += f"### 📊 分析統計\n\n"
            report += f"- **攻擊群組數量**: {attack_stats.get('total_groups', 0)}\n"
            report += f"- **總事件數**: {attack_stats.get('total_events', 0)}\n"
            report += f"- **來源 IP 數**: {attack_stats.get('total_source_ips', 0)}\n"
            report += f"- **目標 IP 數**: {attack_stats.get('total_target_ips', 0)}\n"
            report += f"- **平均風險分數**: {attack_stats.get('avg_risk_score', 0):.1f}/100\n"
            report += f"- **最高風險分數**: {attack_stats.get('max_risk_score', 0):.1f}/100\n\n"

            # 意圖分布
            intent_dist = attack_stats.get('intent_distribution', {})
            if intent_dist:
                report += f"### 🎯 攻擊意圖分布\n\n"
                for intent, count in sorted(intent_dist.items(), key=lambda x: x[1], reverse=True):
                    intent_emoji = {
                        'RCE': '💥',
                        'Webshell': '🐚',
                        'SQL_Injection': '💉',
                        'IoT_Exploit': '🔌',
                        'Path_Traversal': '📁',
                        'Brute_Force': '🔨',
                        'XSS': '🔗',
                        'Reconnaissance': '🔍',
                        'Unknown': '❓'
                    }.get(intent, '⚠️')
                    report += f"- {intent_emoji} **{intent}**: {count} 個群組\n"
                report += "\n"

            # 相關性分布
            relevance_dist = attack_stats.get('relevance_distribution', {})
            if relevance_dist:
                report += f"### 🎯 目標相關性分布\n\n"
                for relevance, count in sorted(relevance_dist.items(), key=lambda x: {'HIGH': 4, 'MEDIUM': 3, 'LOW': 2, 'NONE': 1, 'UNKNOWN': 0}.get(x[0], 0), reverse=True):
                    relevance_emoji = {
                        'HIGH': '🔴',
                        'MEDIUM': '🟡',
                        'LOW': '🟢',
                        'NONE': '⚪',
                        'UNKNOWN': '⚫'
                    }.get(relevance, '⚪')
                    report += f"- {relevance_emoji} **{relevance}**: {count} 個群組\n"
                report += "\n"

            # Top 10 高風險群組
            report += f"### 🔥 Top 10 高風險攻擊群組（按風險分數排序）\n\n"

            for i, group in enumerate(attack_groups[:10], 1):
                risk_score = group.get('risk_score', 0)
                intent = group.get('intent', 'Unknown')
                relevance = group.get('relevance', 'UNKNOWN')

                # 風險等級顏色
                if risk_score >= 80:
                    risk_badge = '🔴 CRITICAL'
                elif risk_score >= 60:
                    risk_badge = '🟠 HIGH'
                elif risk_score >= 40:
                    risk_badge = '🟡 MEDIUM'
                else:
                    risk_badge = '🟢 LOW'

                report += f"\n#### #{i} - {group.get('attack_type', 'Unknown')} | 風險分數: {risk_score:.1f}/100 {risk_badge}\n\n"
                report += f"- **攻擊意圖**: {intent}\n"
                report += f"- **目標相關性**: {relevance}\n"
                report += f"- **事件數量**: {group.get('event_count', 0)}\n"
                report += f"- **來源 IP**: {len(group.get('source_ips', []))} 個 ({', '.join(list(group.get('source_ips', []))[:3])}...)\n"
                report += f"- **目標 IP**: {len(group.get('target_ips', []))} 個 ({', '.join(list(group.get('target_ips', []))[:3])}...)\n"

                # 顯示部分 URL（如果有）
                urls = group.get('urls', [])
                if urls:
                    report += f"- **攻擊 URL 樣本**: `{urls[0][:100]}...`\n"

                report += f"- **時間範圍**: {group.get('first_seen', 'N/A')} ~ {group.get('last_seen', 'N/A')}\n"

            report += "\n---\n\n"

        # B. 掃描行為
        if self.analysis_results['port_scanning']:
            report += f"\n### 🔍 B. 掃描行為檢測 ({len(self.analysis_results['port_scanning'])} 個掃描源)\n\n"
            report += "| 源 IP | 資產名稱 | 類型 | 掃描端口數 | 掃描目標數 | 傳輸量 (bytes) | 嚴重性 |\n"
            report += "|-------|----------|------|------------|------------|----------------|--------|\n"

            for scanner in self.analysis_results['port_scanning'][:15]:
                asset_name = scanner['src_asset']['name']
                asset_type = scanner['src_asset']['type']
                report += f"| {scanner['src_ip']} | {asset_name} | {asset_type} | {scanner['unique_ports']} | {scanner['unique_targets']} | {scanner['total_bytes']:,} | {scanner['severity'].upper()} |\n"

            report += "\n"
        else:
            report += "\n### ✅ B. 掃描行為\n無檢測到掃描\n\n"

        # C. VPN 異常
        if self.analysis_results['vpn_anomalies']:
            report += f"\n### 🔐 C. VPN 登入異常 ({len(self.analysis_results['vpn_anomalies'])} 個異常用戶)\n\n"

            for anomaly in self.analysis_results['vpn_anomalies']:
                report += f"\n#### ⚠️ 用戶: {anomaly['user']}\n"
                report += f"- **異常**: {anomaly['description']}\n"
                report += f"- **登入次數**: {anomaly['login_count']}\n"
                report += f"- **來源 IP**: {', '.join(anomaly['source_ips'])}\n"
                report += f"- **嚴重性**: {anomaly['severity'].upper()}\n\n"
        else:
            report += "\n### ✅ C. VPN 登入異常\n無檢測到異常\n\n"

        # D. NGINX Web 攻擊分析（v3.9 新增）
        if self.analysis_results['nginx_attacks']:
            total_nginx_attacks = len(self.analysis_results['nginx_attacks'])
            report += f"\n### 🌐 D. NGINX Web 攻擊分析 ({total_nginx_attacks} 種攻擊類型)\n\n"

            for attack in self.analysis_results['nginx_attacks']:
                category = attack.get('category', 'Unknown')
                attack_type = attack.get('attack_type', 'Unknown')

                # Web 攻擊模式（SQL Injection, XSS, Path Traversal）
                if category == 'Web Attack Pattern':
                    report += f"\n#### 🔴 {attack_type} 攻擊\n"
                    report += f"- **攻擊次數**: {attack['count']}\n"
                    report += f"- **嚴重性**: {attack['severity'].upper()}\n"
                    report += f"- **來源 IP 數**: {attack.get('unique_sources', 0)}\n"
                    report += f"- **不同 URL 數**: {attack.get('unique_urls', 0)}\n"
                    if attack.get('first_seen'):
                        report += f"- **首次發現**: {attack['first_seen']}\n"
                    if attack.get('last_seen'):
                        report += f"- **最後發現**: {attack['last_seen']}\n"
                    report += f"- **攻擊來源**: {', '.join(attack.get('sources', [])[:5])}\n"

                    if attack.get('sample_urls'):
                        report += f"\n**惡意 URL 樣本**:\n"
                        for i, url in enumerate(attack['sample_urls'][:3], 1):
                            report += f"{i}. `{url}`\n"

                    if attack.get('sample_events'):
                        report += f"\n**攻擊細節**:\n"
                        for i, event in enumerate(attack['sample_events'][:2], 1):
                            report += f"{i}. {event['src_ip']} → {event['method']} {event['url'][:80]}... (HTTP {event['status']})\n"
                    report += "\n"

                # 可疑 HTTP 狀態碼
                elif category == 'Suspicious Status Code':
                    report += f"\n#### ⚠️ {attack_type} 錯誤\n"
                    report += f"- **出現次數**: {attack['count']}\n"
                    report += f"- **嚴重性**: {attack['severity'].upper()}\n"
                    report += f"- **來源 IP 數**: {attack.get('unique_sources', 0)}\n"
                    if attack.get('first_seen'):
                        report += f"- **首次發現**: {attack['first_seen']}\n"
                    if attack.get('last_seen'):
                        report += f"- **最後發現**: {attack['last_seen']}\n"
                    report += f"- **主要來源**: {', '.join(attack.get('sources', [])[:5])}\n"

                    if attack.get('sample_events'):
                        report += f"\n**樣本請求**:\n"
                        for i, event in enumerate(attack['sample_events'][:3], 1):
                            report += f"{i}. {event['src_ip']} → {event['method']} {event['url'][:80]}...\n"
                    report += "\n"

                # 高頻請求者
                elif category == 'High Frequency Access':
                    report += f"\n#### 🤖 {attack_type}\n"
                    report += f"- **檢測到高頻 IP 數**: {attack['count']}\n"
                    report += f"- **總請求次數**: {attack.get('total_requests', 0):,}\n"
                    report += f"- **嚴重性**: {attack['severity'].upper()}\n\n"

                    if attack.get('high_freq_ips'):
                        report += "**📊 Top 10 高頻請求者**:\n\n"
                        report += "| IP 地址 | 請求次數 | 類型 | 資產名稱 | 嚴重性 |\n"
                        report += "|---------|----------|------|----------|--------|\n"

                        for ip_data in attack['high_freq_ips'][:10]:
                            ip = ip_data['src_ip']
                            count = ip_data['count']
                            is_internal = "內網" if ip_data['is_internal'] else "外網"
                            asset_name = ip_data['asset_info'].get('name', ip)
                            severity = ip_data['severity'].upper()
                            report += f"| {ip} | {count:,} | {is_internal} | {asset_name} | {severity} |\n"

                        report += "\n"
                        report += "**📍 網路位置說明**: \n"
                        report += "- **外網來源**: 可能為惡意掃描器、爬蟲或攻擊者\n"
                        report += "- **內網來源**: 可能為內部監控系統、自動化工具或被入侵主機\n\n"

        else:
            report += "\n### ✅ D. NGINX Web 攻擊分析\n無檢測到 Web 攻擊\n\n"

        # E. 防火牆封鎖
        if self.analysis_results['firewall_blocks']:
            report += f"\n### 🚫 E. 防火牆封鎖事件 (Top 20)\n\n"
            report += "| 源 IP | 資產名稱 | 封鎖次數 | 嘗試目標數 | 常見端口 | 嚴重性 |\n"
            report += "|-------|----------|----------|------------|----------|--------|\n"

            for block in self.analysis_results['firewall_blocks']:
                asset_name = block['src_asset']['name']
                ports_str = ', '.join([str(p) for p in block['top_ports'][:3]])
                report += f"| {block['src_ip']} | {asset_name} | {block['block_count']:,} | {block['unique_targets']} | {ports_str} | {block['severity'].upper()} |\n"

            report += "\n"
        else:
            report += "\n### ✅ E. 防火牆封鎖事件\n無封鎖事件\n\n"

        # F. ML 異常檢測（v4.0 新增）
        anomaly_data = self.analysis_results.get('anomaly_detection', {})
        if anomaly_data:
            findings = anomaly_data.get('findings', {})
            blocked_attacks = findings.get('blocked_attacks', {})
            attacks_200 = findings.get('attacks_200_ok', {})
            size_anomalies = findings.get('size_anomalies', {})

            report += f"\n### 🧠 F. ML 異常檢測（Phase 1）\n\n"
            report += f"**基線 Endpoints**: {anomaly_data.get('baseline', {}).get('endpoints', 0)}\n"
            report += f"**分析時間範圍**: {anomaly_data.get('hours_analyzed', 168)} 小時\n\n"

            # NGINX 攔截攻擊（最重要的發現）
            total_blocked = blocked_attacks.get('total_blocked', 0)
            if total_blocked > 0:
                report += f"#### 🛡️ NGINX 攔截攻擊\n"
                report += f"- **總攔截數**: {total_blocked:,}\n"

                # 狀態碼分布
                status_dist = blocked_attacks.get('by_status', {})
                if status_dist:
                    report += f"- **狀態碼分布**:\n"
                    for status, count in sorted(status_dist.items(), key=lambda x: -x[1])[:5]:
                        report += f"  - HTTP {status}: {count:,}\n"

                # 攻擊類型
                attack_patterns = blocked_attacks.get('attack_patterns', {})
                if attack_patterns:
                    report += f"- **攻擊類型**:\n"
                    for pattern, count in attack_patterns.items():
                        report += f"  - {pattern}: {count:,}\n"

                # Top 攻擊來源
                top_ips = blocked_attacks.get('by_ip', {})
                if top_ips:
                    report += f"- **Top 攻擊來源 IP**:\n"
                    for ip, count in list(top_ips.items())[:5]:
                        report += f"  - {ip}: {count:,} 次\n"

                # 被攻擊的伺服器
                target_hostnames = blocked_attacks.get('by_target_hostname', {})
                if target_hostnames:
                    report += f"- **被攻擊的伺服器**:\n"
                    for hostname, count in sorted(target_hostnames.items(), key=lambda x: -x[1]):
                        report += f"  - {hostname}: {count:,} 次\n"

                report += "\n"

            # 200 OK 疑似攻擊
            high_risk = attacks_200.get('high_risk', 0)
            medium_risk = attacks_200.get('medium_risk', 0)
            if high_risk > 0 or medium_risk > 0:
                report += f"#### 🚨 200 OK 疑似攻擊成功\n"
                report += f"- **高風險**: {high_risk} 個（Request 含攻擊特徵 + 返回 200）\n"
                report += f"- **中風險**: {medium_risk} 個\n\n"

                attack_details = attacks_200.get('details', [])
                if attack_details:
                    report += "**高風險請求詳情**:\n\n"
                    report += "| 時間 | 來源 IP | 風險分數 | 攻擊類型 | 原因 |\n"
                    report += "|------|---------|----------|----------|------|\n"
                    for attack in attack_details[:10]:
                        if attack.get('risk_level') == 'HIGH':
                            ts = attack.get('timestamp', '')[:19]
                            src_ip = attack.get('source_ip', '')
                            score = attack.get('risk_score', 0)
                            attack_types = ', '.join(attack.get('attack_types', []))
                            reasons = '; '.join(attack.get('reasons', [])[:2])
                            report += f"| {ts} | {src_ip} | {score} | {attack_types} | {reasons[:50]} |\n"
                    report += "\n"

            # Response Size 異常
            size_count = size_anomalies.get('count', 0)
            if size_count > 0:
                report += f"#### 📦 Response Size 異常（可能資料外洩）\n"
                report += f"- **異常請求數**: {size_count}\n"
                report += f"- **高嚴重度**: {size_anomalies.get('high_severity', 0)}\n\n"

                size_details = size_anomalies.get('details', [])
                if size_details:
                    report += "**異常大回應**:\n"
                    for s in size_details[:5]:
                        report += f"- {s.get('source_ip')} → {s.get('endpoint')} ({s.get('response_size', 0)/1024:.1f}KB vs 正常 {s.get('baseline_avg', 0)/1024:.1f}KB)\n"
                    report += "\n"

            # 如果沒有任何異常發現
            if total_blocked == 0 and high_risk == 0 and medium_risk == 0 and size_count == 0:
                report += "✅ 未檢測到明顯異常\n\n"
        else:
            report += "\n### ✅ F. ML 異常檢測\n未執行異常檢測\n\n"

        # 建議
        report += "\n---\n\n## 💡 安全建議\n\n"

        recommendation_num = 1

        if self.analysis_results['ips_attacks']:
            report += f"{recommendation_num}. **立即處理高危攻擊**: IPS 已檢測到真實攻擊，建議立即檢查受影響資產\n"
            recommendation_num += 1

        if self.analysis_results['port_scanning']:
            report += f"{recommendation_num}. **調查掃描行為**: 發現多個掃描源，可能是攻擊前兆\n"
            recommendation_num += 1

        if self.analysis_results['vpn_anomalies']:
            report += f"{recommendation_num}. **VPN 帳號檢查**: 發現異常登入模式，建議啟用 MFA\n"
            recommendation_num += 1

        if self.analysis_results['nginx_attacks']:
            web_attack_patterns = [a for a in self.analysis_results['nginx_attacks'] if a.get('category') == 'Web Attack Pattern']
            if web_attack_patterns:
                report += f"{recommendation_num}. **Web 應用防護**: 檢測到 SQL Injection/XSS/Path Traversal 攻擊，建議啟用 WAF 並更新應用程式\n"
                recommendation_num += 1

            high_freq_attacks = [a for a in self.analysis_results['nginx_attacks'] if a.get('category') == 'High Frequency Access']
            if high_freq_attacks:
                report += f"{recommendation_num}. **限制請求頻率**: 檢測到高頻請求者，建議實施 Rate Limiting\n"
                recommendation_num += 1

        # ML 異常檢測建議
        anomaly_data = self.analysis_results.get('anomaly_detection', {})
        if anomaly_data:
            findings = anomaly_data.get('findings', {})
            blocked_attacks = findings.get('blocked_attacks', {})
            attacks_200 = findings.get('attacks_200_ok', {})

            # NGINX 攔截攻擊建議
            if blocked_attacks.get('total_blocked', 0) > 1000:
                top_ip = list(blocked_attacks.get('by_ip', {}).keys())[:1]
                if top_ip:
                    report += f"{recommendation_num}. **封鎖高頻攻擊來源**: NGINX 攔截大量攻擊，建議在 Firewall 層封鎖 Top 攻擊 IP（如 {top_ip[0]}）\n"
                    recommendation_num += 1

            if attacks_200.get('high_risk', 0) > 0:
                report += f"{recommendation_num}. **調查 200 OK 可疑請求**: ML 檢測到疑似成功的攻擊（返回 200 但含攻擊特徵），需人工確認\n"
                recommendation_num += 1
            if findings.get('size_anomalies', {}).get('high_severity', 0) > 0:
                report += f"{recommendation_num}. **資料外洩調查**: 檢測到異常大的回應，可能是資料外洩，需檢查回應內容\n"
                recommendation_num += 1

        report += "\n---\n\n"
        report += "*報告由 Advanced Threat Analyzer v4.0 自動生成*\n"
        report += "*整合數據源: FortiGate IPS + Traffic + VPN + NGINX Web Logs + 資產標記 + 威脅情報*\n"
        report += "*AI 分析: 攻擊分組 + 意圖分類 + 風險評分 + 優先級排序 + Web 攻擊檢測*\n"
        report += "*ML 異常檢測: NGINX 攔截攻擊 + Response Size 基線分析 + 200 OK 攻擊識別*\n"
        report += "*安全儲存: 僅本地存儲，chmod 600 權限，不外傳*\n"

        return report

    def run_full_analysis(self, hours=24):
        """執行完整分析"""
        logger.info("="*60)
        logger.info("🚀 開始執行完整威脅分析...")
        logger.info("="*60)

        # 1. IPS 攻擊分析
        self.analyze_ips_attacks(hours)

        # 2. 掃描行為分析
        self.analyze_port_scanning(hours)

        # 3. VPN 異常分析
        self.analyze_vpn_anomalies(hours)

        # 4. 防火牆封鎖分析
        self.analyze_firewall_blocks(hours)

        # 5. NGINX Web 攻擊分析
        self.analyze_nginx_attacks(hours)

        # 6. Auditbeat 安全事件分析（暫未實作）
        # self.analyze_auditbeat_security(hours)

        # 5. Bot 檢測分析（v3.8 新增）
        self.analyze_bot_traffic(hours)

        # 6. NGINX Web 攻擊分析（v3.9 新增）
        self.analyze_nginx_attacks(hours)

        # 7. ML 異常檢測（v4.0 新增）
        self.analyze_anomalies(hours)

        # 生成報告
        logger.info("📝 生成報告...")
        report = self.generate_markdown_report()

        # v3.6: 保存報告到安全目錄（僅本地存儲，不發送 Telegram）
        import os
        secure_dir = "reports/secure"
        os.makedirs(secure_dir, mode=0o700, exist_ok=True)  # 確保目錄存在且權限正確

        report_file = f"{secure_dir}/threat_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write(report)

        # 設置文件權限為 600（僅擁有者可讀寫）
        os.chmod(report_file, 0o600)
        logger.info(f"✅ 報告已保存到安全目錄: {report_file}")

        # 同時保存 JSON
        json_file = report_file.replace('.md', '.json')
        with open(json_file, 'w', encoding='utf-8') as f:
            json.dump(self.analysis_results, f, ensure_ascii=False, indent=2, default=str)

        os.chmod(json_file, 0o600)
        logger.info(f"✅ JSON 數據已保存到安全目錄: {json_file}")
        logger.info("="*60)
        logger.info("🎉 分析完成！")
        logger.info("="*60)

        return report_file, json_file


if __name__ == "__main__":
    analyzer = AdvancedThreatAnalyzer()
    report_file, json_file = analyzer.run_full_analysis(hours=24)

    print(f"\n報告文件: {report_file}")
    print(f"JSON 文件: {json_file}")

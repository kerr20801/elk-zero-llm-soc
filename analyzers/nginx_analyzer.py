#!/usr/bin/env python3
"""
NGINX Log Analyzer
"""

from datetime import datetime, timedelta
from collections import defaultdict
import logging

logger = logging.getLogger(__name__)

class NginxAnalyzer:
    def __init__(self, es_client):
        self.es = es_client
        self.attack_patterns = {
            'sql_injection': ['union', 'select', 'insert', 'update', 'delete', 'drop', 'or 1=1', 'concat('],
            'xss': ['<script', 'javascript:', 'onerror=', 'onload=', 'onclick=', 'eval(', 'alert('],
            'path_traversal': ['../', '..\\', '%2e%2e', 'etc/passwd', 'boot.ini'],
            'command_injection': [';cat ', '|cat ', ';ls ', '|ls ', ';wget ', '$(']
        }
        self.scanner_ua = ['sqlmap', 'nikto', 'nmap', 'masscan', 'nessus', 'burp', 'acunetix', 'w3af']

    def analyze_web_attacks(self, hours=24):
        time_from = datetime.utcnow() - timedelta(hours=hours)
        query = {
            "query": {"range": {"@timestamp": {"gte": time_from.isoformat()}}},
            "size": 10000,
            "_source": ["@timestamp", "source.address", "url.original", "http.request.method", "http.response.status_code", "user_agent.original"]
        }
        try:
            result = self.es.search(index="nginx-logs-*", body=query)
            logs = result['hits']['hits']
            attacks = defaultdict(list)
            scanner_ips = set()
            
            for log in logs:
                src = log['_source']
                source_ip = src.get('source', {}).get('address', 'unknown')
                url = src.get('url', {}).get('original', '')
                user_agent = src.get('user_agent', {}).get('original', '')
                method = src.get('http', {}).get('request', {}).get('method', '')
                status = src.get('http', {}).get('response', {}).get('status_code', 0)
                timestamp = src.get('@timestamp', '')
                
                url_lower = url.lower()
                ua_lower = user_agent.lower()
                
                for attack_type, patterns in self.attack_patterns.items():
                    for pattern in patterns:
                        if pattern.lower() in url_lower:
                            attacks[attack_type].append({'source_ip': source_ip, 'url': url, 'method': method, 'status_code': status, 'timestamp': timestamp, 'pattern': pattern})
                            break
                
                for scanner in self.scanner_ua:
                    if scanner.lower() in ua_lower:
                        scanner_ips.add(source_ip)
                        attacks['scanner_detected'].append({'source_ip': source_ip, 'scanner': scanner, 'user_agent': user_agent, 'url': url, 'timestamp': timestamp})
                        break
            
            return {'attacks': dict(attacks), 'scanner_ips': list(scanner_ips), 'total_logs_analyzed': len(logs)}
        except Exception as e:
            logger.error(f"Error analyzing NGINX logs: {e}")
            return {'attacks': {}, 'scanner_ips': [], 'total_logs_analyzed': 0}

    def analyze_traffic_anomalies(self, hours=24):
        time_from = datetime.utcnow() - timedelta(hours=hours)
        query = {
            "query": {"range": {"@timestamp": {"gte": time_from.isoformat()}}},
            "size": 0,
            "aggs": {"ips": {"terms": {"field": "source.address", "size": 100}, "aggs": {"errors": {"filter": {"range": {"http.response.status_code": {"gte": 400}}}}}}}
        }
        try:
            result = self.es.search(index="nginx-logs-*", body=query)
            high_freq_ips = []
            high_error_ips = []
            
            for bucket in result['aggregations']['ips']['buckets']:
                ip = bucket['key']
                total_requests = bucket['doc_count']
                error_requests = bucket['errors']['doc_count']
                error_rate = error_requests / total_requests if total_requests > 0 else 0
                
                if total_requests > 1000:
                    high_freq_ips.append({'ip': ip, 'total_requests': total_requests, 'error_requests': error_requests, 'error_rate': round(error_rate * 100, 2)})
                if error_rate > 0.3 and total_requests > 50:
                    high_error_ips.append({'ip': ip, 'total_requests': total_requests, 'error_requests': error_requests, 'error_rate': round(error_rate * 100, 2)})
            
            return {'high_frequency_ips': sorted(high_freq_ips, key=lambda x: x['total_requests'], reverse=True)[:20], 'high_error_rate_ips': sorted(high_error_ips, key=lambda x: x['error_rate'], reverse=True)[:20]}
        except Exception as e:
            logger.error(f"Error analyzing traffic anomalies: {e}")
            return {'high_frequency_ips': [], 'high_error_rate_ips': []}

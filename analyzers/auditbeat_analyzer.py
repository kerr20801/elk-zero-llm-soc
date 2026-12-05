#!/usr/bin/env python3
from datetime import datetime, timedelta
from collections import defaultdict
import logging
logger = logging.getLogger(__name__)

class AuditbeatAnalyzer:
    def __init__(self, es_client):
        self.es = es_client
        self.suspicious_processes = ['nc', 'netcat', 'ncat', 'socat', '/tmp/', 'wget', 'curl', 'python -c', 'bash -i', 'sh -i']
        self.sensitive_files = ['/etc/passwd', '/etc/shadow', '/etc/sudoers', '.ssh/', 'id_rsa']

    def analyze_security_events(self, hours=24):
        time_from = datetime.utcnow() - timedelta(hours=hours)
        query = {"query": {"range": {"@timestamp": {"gte": time_from.isoformat()}}}, "size": 5000, "_source": ["@timestamp", "user.name", "process.name", "process.args", "file.path", "event.action", "host.name"]}
        try:
            result = self.es.search(index="auditbeat-*", body=query)
            logs = result['hits']['hits']
            suspicious_exec, file_access, user_changes = [], [], []
            
            for log in logs:
                src = log['_source']
                timestamp, username, process_name, file_path, event_action, hostname = src.get('@timestamp', ''), src.get('user', {}).get('name', ''), src.get('process', {}).get('name', ''), src.get('file', {}).get('path', ''), src.get('event', {}).get('action', ''), src.get('host', {}).get('name', '')
                process_args = ' '.join(src.get('process', {}).get('args', [])) if isinstance(src.get('process', {}).get('args'), list) else ''
                
                for susp_proc in self.suspicious_processes:
                    if susp_proc in process_name or susp_proc in process_args:
                        suspicious_exec.append({'timestamp': timestamp, 'host': hostname, 'user': username, 'process': process_name, 'args': process_args[:200], 'pattern': susp_proc})
                        break
                
                for sens_file in self.sensitive_files:
                    if sens_file in file_path:
                        file_access.append({'timestamp': timestamp, 'host': hostname, 'user': username, 'file': file_path, 'action': event_action})
                        break
            
            return {'suspicious_execution': suspicious_exec[:50], 'sensitive_file_access': file_access[:50], 'user_changes': user_changes[:50], 'total_events_analyzed': len(logs)}
        except Exception as e:
            logger.error(f"Error analyzing Auditbeat: {e}")
            return {'suspicious_execution': [], 'sensitive_file_access': [], 'user_changes': [], 'total_events_analyzed': 0}

    def analyze_process_anomalies(self, hours=24):
        time_from = datetime.utcnow() - timedelta(hours=hours)
        query = {"query": {"range": {"@timestamp": {"gte": time_from.isoformat()}}}, "size": 0, "aggs": {"processes": {"terms": {"field": "process.name", "size": 30}}}}
        try:
            result = self.es.search(index="auditbeat-*", body=query)
            process_stats = [{'process': b['key'], 'count': b['doc_count']} for b in result['aggregations']['processes']['buckets']]
            return {'top_processes': sorted(process_stats, key=lambda x: x['count'], reverse=True)[:20]}
        except Exception as e:
            logger.error(f"Error analyzing process anomalies: {e}")
            return {'top_processes': []}

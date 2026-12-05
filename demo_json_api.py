#!/usr/bin/env python3
"""
簡單的威脅報告 API 服務
其他系統可以透過 HTTP 查詢威脅數據
"""

from flask import Flask, jsonify, request
import json
import glob
from datetime import datetime

app = Flask(__name__)

def get_latest_report():
    """取得最新報告"""
    reports = sorted(glob.glob('reports/threat_report_*.json'))
    if reports:
        with open(reports[-1], 'r') as f:
            return json.load(f)
    return None

@app.route('/api/status')
def status():
    """系統狀態"""
    return jsonify({
        'status': 'online',
        'service': 'Threat Analysis API',
        'version': '1.0'
    })

@app.route('/api/threats/summary')
def threats_summary():
    """威脅摘要"""
    data = get_latest_report()
    if not data:
        return jsonify({'error': 'No report available'}), 404
    
    return jsonify({
        'total_ips_attacks': len(data.get('ips_attacks', [])),
        'critical_attacks': sum(1 for a in data.get('ips_attacks', []) if a['severity'] == 'critical'),
        'vpn_anomalies': len(data.get('vpn_anomalies', [])),
        'nginx_attacks': sum(len(v) for v in data.get('nginx_attacks', {}).get('attacks', {}).values()),
        'auditbeat_events': len(data.get('auditbeat_security', {}).get('suspicious_execution', []))
    })

@app.route('/api/threats/critical')
def critical_threats():
    """只返回 critical 等級的威脅"""
    data = get_latest_report()
    if not data:
        return jsonify({'error': 'No report available'}), 404
    
    critical = [a for a in data.get('ips_attacks', []) if a['severity'] == 'critical']
    return jsonify(critical)

@app.route('/api/threats/by-ip/<ip>')
def threats_by_ip(ip):
    """查詢特定 IP 的攻擊"""
    data = get_latest_report()
    if not data:
        return jsonify({'error': 'No report available'}), 404
    
    attacks = [a for a in data.get('ips_attacks', []) if ip in a.get('sources', [])]
    return jsonify({
        'ip': ip,
        'attack_count': len(attacks),
        'attacks': attacks
    })

@app.route('/api/threats/nginx')
def nginx_threats():
    """NGINX Web 攻擊"""
    data = get_latest_report()
    if not data:
        return jsonify({'error': 'No report available'}), 404
    
    return jsonify(data.get('nginx_attacks', {}))

@app.route('/api/threats/auditbeat')
def auditbeat_threats():
    """Auditbeat 安全事件"""
    data = get_latest_report()
    if not data:
        return jsonify({'error': 'No report available'}), 404
    
    return jsonify(data.get('auditbeat_security', {}))

if __name__ == '__main__':
    print('🚀 威脅報告 API 服務啟動')
    print('📡 API 端點:')
    print('   GET /api/status              - 系統狀態')
    print('   GET /api/threats/summary     - 威脅摘要')
    print('   GET /api/threats/critical    - Critical 威脅')
    print('   GET /api/threats/by-ip/<ip>  - 查詢特定 IP')
    print('   GET /api/threats/nginx       - NGINX 攻擊')
    print('   GET /api/threats/auditbeat   - Auditbeat 事件')
    print('')
    app.run(host='0.0.0.0', port=5000, debug=False)

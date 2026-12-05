#!/usr/bin/env python3
"""
Risk Scorer - 風險評分融合層
/mnt/stat/threat-analysis-platform/fusion/risk_scorer.py
"""

import pandas as pd
import numpy as np
from datetime import datetime
from typing import Dict, List, Optional
import logging
from pathlib import Path
import yaml
import json

logger = logging.getLogger(__name__)
DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "config" / "fusion_config.yaml"

class RiskScorer:
    """
    風險評分融合層
    整合多個模型輸出，產生最終風險分數
    """

    def __init__(self, config_path: Optional[str] = None):
        resolved_path = Path(config_path) if config_path else DEFAULT_CONFIG_PATH
        with open(resolved_path, 'r', encoding='utf-8') as f:
            self.config = yaml.safe_load(f)

        self.weights = self.config['fusion']['weights']
        self.thresholds = self.config['fusion']['thresholds']

    def calculate_risk_score(
        self,
        anomaly_score: float,
        xgboost_prob: float = 0.0,
        sequence_risk: float = 0.0,
        ip_reputation: float = 0.0,
        deviation_score: float = 0.0
    ) -> float:
        """
        計算融合風險分數

        Formula:
        risk = anomaly_score * w1 + xgboost_prob * w2 + sequence_risk * w3 + ip_reputation * w4

        如果有 deviation_score，額外加權
        """
        risk = (
            anomaly_score * self.weights['anomaly_score'] +
            xgboost_prob * self.weights['xgboost_prob'] +
            sequence_risk * self.weights['sequence_risk'] +
            ip_reputation * self.weights['ip_reputation']
        )

        # Deviation boost: 如果偏離基線很大，提高風險
        if deviation_score > 2:  # > 2 sigma
            risk = min(1.0, risk * (1 + 0.1 * deviation_score))

        return min(1.0, max(0.0, risk))

    def categorize_risk(self, score: float) -> str:
        """根據分數分類風險等級"""
        if score >= self.thresholds['critical']:
            return 'critical'
        elif score >= self.thresholds['high']:
            return 'high'
        elif score >= self.thresholds['medium']:
            return 'medium'
        elif score >= self.thresholds['low']:
            return 'low'
        else:
            return 'info'

    def fuse_scores(self, events: pd.DataFrame) -> pd.DataFrame:
        """
        為所有事件計算融合風險分數

        Args:
            events: 包含各模型分數的 DataFrame

        Returns:
            帶有 risk_score 和 risk_level 的 DataFrame
        """
        results = events.copy()

        # 確保必要欄位存在
        score_cols = {
            'ensemble_anomaly_score': 0.0,
            'xgboost_prob': 0.0,
            'sequence_risk': 0.0,
            'ip_reputation_score': 0.0,
            'deviation_score': 0.0
        }

        for col, default in score_cols.items():
            if col not in results.columns:
                results[col] = default

        # 計算融合分數
        results['risk_score'] = results.apply(
            lambda row: self.calculate_risk_score(
                anomaly_score=row['ensemble_anomaly_score'],
                xgboost_prob=row['xgboost_prob'],
                sequence_risk=row['sequence_risk'],
                ip_reputation=row['ip_reputation_score'],
                deviation_score=row['deviation_score']
            ),
            axis=1
        )

        # 分類風險等級
        results['risk_level'] = results['risk_score'].apply(self.categorize_risk)

        # 排序
        results = results.sort_values('risk_score', ascending=False)

        return results

    def generate_alerts(self, scored_events: pd.DataFrame) -> List[Dict]:
        """
        從評分事件產生告警

        Returns:
            告警列表 (只包含 medium 以上)
        """
        alerts = []

        for _, row in scored_events.iterrows():
            if row['risk_level'] in ['critical', 'high', 'medium']:
                alert = {
                    'id': f"alert_{datetime.utcnow().strftime('%Y%m%d%H%M%S')}_{np.random.randint(1000, 9999)}",
                    'timestamp': datetime.utcnow().isoformat(),
                    'entity': row.get('src_ip', row.get('hostname', 'unknown')),
                    'risk_score': float(row['risk_score']),
                    'risk_level': row['risk_level'],
                    'category': row.get('category', 'unknown'),
                    'scores': {
                        'anomaly': float(row.get('ensemble_anomaly_score', 0)),
                        'xgboost': float(row.get('xgboost_prob', 0)),
                        'sequence': float(row.get('sequence_risk', 0)),
                        'reputation': float(row.get('ip_reputation_score', 0)),
                        'deviation': float(row.get('deviation_score', 0))
                    },
                    'supporting_evidence': self._get_evidence(row),
                    'suggested_actions': self._get_suggested_actions(row)
                }
                alerts.append(alert)

        return alerts

    def _get_evidence(self, row) -> List[str]:
        """收集支持證據"""
        evidence = []

        if row.get('ensemble_anomaly_score', 0) > 0.7:
            evidence.append(f"High anomaly score: {row['ensemble_anomaly_score']:.2f}")

        if row.get('bytes_per_conn', 0) > 100000:
            evidence.append(f"High bytes per connection: {row['bytes_per_conn']:.0f}")

        if row.get('unique_dst_ips', 0) > 50:
            evidence.append(f"Many destination IPs: {row['unique_dst_ips']}")

        if row.get('off_hours_ratio', 0) > 0.7:
            evidence.append(f"High off-hours activity: {row['off_hours_ratio']:.0%}")

        if row.get('failed_login_count', 0) > 5:
            evidence.append(f"Failed logins: {row['failed_login_count']}")

        if row.get('threat_intel_hits', 0) > 0:
            evidence.append(f"Threat intel matches: {row['threat_intel_hits']}")

        return evidence[:5]  # 最多 5 條

    def _get_suggested_actions(self, row) -> List[Dict]:
        """根據風險類別建議處置行動"""
        actions = []

        category = row.get('category', 'unknown')
        risk_level = row.get('risk_level', 'low')

        if category == 'data_exfiltration':
            actions = [
                {'priority': '0m', 'action': '立即隔離該 IP 的網路連線'},
                {'priority': '15m', 'action': '檢查該 IP 最近 24 小時的所有目標'},
                {'priority': '60m', 'action': '分析傳輸內容是否包含敏感資料'}
            ]
        elif category == 'scanning':
            actions = [
                {'priority': '15m', 'action': '確認是否為授權掃描'},
                {'priority': '30m', 'action': '檢查掃描目標的漏洞狀態'},
                {'priority': '60m', 'action': '更新防火牆規則阻擋'}
            ]
        elif category == 'brute_force':
            actions = [
                {'priority': '0m', 'action': '暫時封鎖來源 IP'},
                {'priority': '15m', 'action': '確認目標帳號是否被入侵'},
                {'priority': '30m', 'action': '啟用多因素驗證'}
            ]
        elif category == 'off_hours_activity':
            actions = [
                {'priority': '15m', 'action': '確認是否為合法維護作業'},
                {'priority': '30m', 'action': '檢查用戶活動歷史'},
                {'priority': '60m', 'action': '聯繫用戶確認'}
            ]
        else:
            if risk_level == 'critical':
                actions = [
                    {'priority': '0m', 'action': '立即隔離並通知 SOC'},
                    {'priority': '15m', 'action': '收集完整日誌進行分析'}
                ]
            elif risk_level == 'high':
                actions = [
                    {'priority': '15m', 'action': '分析師優先檢視'},
                    {'priority': '60m', 'action': '確認是否為誤報'}
                ]
            else:
                actions = [
                    {'priority': '60m', 'action': '納入觀察清單'}
                ]

        return actions


class EventGraphBuilder:
    """
    事件圖建構器
    建立攻擊路徑圖譜
    """

    def __init__(self):
        self.nodes = {}  # {node_id: {type, name, risk_score}}
        self.edges = []  # [{from, to, timestamp, action}]

    def add_node(self, node_id: str, node_type: str, name: str, risk_score: float = 0):
        """添加節點 (IP, Host, User, Process)"""
        self.nodes[node_id] = {
            'type': node_type,
            'name': name,
            'risk_score': risk_score
        }

    def add_edge(self, from_id: str, to_id: str, timestamp: datetime, action: str):
        """添加邊 (連線、存取、執行等)"""
        self.edges.append({
            'from': from_id,
            'to': to_id,
            'timestamp': timestamp.isoformat() if isinstance(timestamp, datetime) else timestamp,
            'action': action
        })

    def build_from_events(self, events: List[Dict]):
        """從事件列表建構圖"""
        for event in events:
            src = event.get('src_ip', event.get('source', ''))
            dst = event.get('dst_ip', event.get('destination', ''))

            if src:
                self.add_node(src, 'ip', src, event.get('risk_score', 0))
            if dst:
                self.add_node(dst, 'ip', dst)

            if src and dst:
                self.add_edge(
                    src, dst,
                    event.get('timestamp', datetime.utcnow()),
                    event.get('action', 'connect')
                )

    def find_attack_paths(self, start_node: str, max_depth: int = 5) -> List[List[str]]:
        """
        BFS 尋找從起始節點的攻擊路徑

        Returns:
            路徑列表
        """
        from collections import deque

        # 建立鄰接表
        adj = {}
        for edge in self.edges:
            if edge['from'] not in adj:
                adj[edge['from']] = []
            adj[edge['from']].append(edge['to'])

        # BFS
        paths = []
        queue = deque([(start_node, [start_node])])
        visited = set()

        while queue:
            node, path = queue.popleft()

            if len(path) > max_depth:
                continue

            if node in visited:
                continue
            visited.add(node)

            if len(path) > 1:
                paths.append(path)

            for neighbor in adj.get(node, []):
                if neighbor not in visited:
                    queue.append((neighbor, path + [neighbor]))

        return paths

    def to_dict(self) -> Dict:
        """輸出為字典格式"""
        return {
            'nodes': [
                {'id': k, **v}
                for k, v in self.nodes.items()
            ],
            'edges': self.edges
        }


# CLI 測試
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)

    # 測試數據
    test_events = pd.DataFrame({
        'src_ip': ['192.0.2.30', '192.0.2.10', '192.0.2.20'],
        'ensemble_anomaly_score': [0.85, 0.65, 0.45],
        'xgboost_prob': [0.7, 0.5, 0.3],
        'sequence_risk': [0.6, 0.4, 0.2],
        'ip_reputation_score': [0.8, 0.3, 0.1],
        'deviation_score': [3.5, 1.5, 0.5],
        'category': ['data_exfiltration', 'scanning', 'general_anomaly'],
        'bytes_per_conn': [500000, 1000, 500],
        'unique_dst_ips': [5, 150, 10],
    })

    # 風險評分
    scorer = RiskScorer()
    scored = scorer.fuse_scores(test_events)
    print("=== Scored Events ===")
    print(scored[['src_ip', 'risk_score', 'risk_level']])

    # 產生告警
    alerts = scorer.generate_alerts(scored)
    print(f"\n=== Generated {len(alerts)} Alerts ===")
    for alert in alerts:
        print(f"\n{alert['risk_level'].upper()}: {alert['entity']}")
        print(f"  Score: {alert['risk_score']:.2f}")
        print(f"  Category: {alert['category']}")
        print(f"  Evidence: {alert['supporting_evidence']}")
        print(f"  Actions: {[a['action'] for a in alert['suggested_actions']]}")

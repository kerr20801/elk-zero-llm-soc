#!/usr/bin/env python3
"""
Bot Detector v1.0
Bot vs Human 檢測 - 基於 Flow 層特徵分析
整合自 threat-analysis-platform flow_aggregator.py
"""

import math
import numpy as np
from datetime import datetime, timedelta
from elasticsearch import Elasticsearch
from collections import defaultdict, Counter
from typing import Dict, List, Any, Optional
import logging

logger = logging.getLogger(__name__)


class BotDetector:
    """Bot 檢測器 - 使用 Flow 層特徵識別 Bot vs Human"""
    
    def __init__(self, es_client: Elasticsearch):
        self.es = es_client
    
    def analyze_bots(self, hours: int = 24) -> List[Dict[str, Any]]:
        """
        分析 Bot 行為
        
        Args:
            hours: 分析時間範圍（小時）
            
        Returns:
            Bot 檢測結果列表
        """
        logger.info(f"🤖 開始 Bot 檢測分析（過去 {hours} 小時）...")
        
        # 從 NetFlow 提取特徵
        flow_features = self._aggregate_flow_features(hours)
        
        if not flow_features:
            logger.warning("⚠️  無 Flow 數據，跳過 Bot 檢測")
            return []
        
        # 計算 Bot 分數並分類
        bot_results = []
        for ip, features in flow_features.items():
            bot_score = self._calculate_bot_score(features)
            
            if bot_score >= 3:  # Bot Score >= 3 才報告
                bot_results.append({
                    'ip': ip,
                    'bot_score': bot_score,
                    'likelihood': self._get_bot_likelihood(bot_score),
                    'features': features,
                    'evidence': self._get_bot_evidence(features)
                })
        
        # 按 Bot Score 排序
        bot_results.sort(key=lambda x: x['bot_score'], reverse=True)
        
        logger.info(f"✅ 檢測到 {len(bot_results)} 個可疑 Bot")
        return bot_results
    
    def _aggregate_flow_features(self, hours: int) -> Dict[str, Dict[str, Any]]:
        """從 NetFlow 聚合特徵（按來源 IP）"""
        
        end_time = datetime.utcnow()
        start_time = end_time - timedelta(hours=hours)
        
        query = {
            'size': 10000,  # 抽樣分析
            'query': {
                'bool': {
                    'must': [
                        {'range': {'@timestamp': {
                            'gte': start_time.isoformat(),
                            'lte': end_time.isoformat()
                        }}}
                    ],
                    'must_not': [
                        # 過濾內網 IP
                        {'prefix': {'netflow.ipv4_src_addr.keyword': '10.'}},
                        {'prefix': {'netflow.ipv4_src_addr.keyword': '172.16.'}},
                        {'prefix': {'netflow.ipv4_src_addr.keyword': '192.168.'}}
                    ]
                }
            },
            '_source': [
                'netflow.ipv4_src_addr',
                'netflow.ipv4_dst_addr',
                'netflow.l4_src_port',
                'netflow.l4_dst_port',
                'netflow.in_bytes',
                'netflow.in_pkts',
                'netflow.first_switched',
                'netflow.last_switched',
                'netflow.protocol'
            ]
        }
        
        try:
            result = self.es.search(index='netflow-*', body=query)
            flows = [hit['_source']['netflow'] for hit in result['hits']['hits'] if 'netflow' in hit['_source']]
            
            logger.info(f"  載入 {len(flows)} 筆 NetFlow 記錄")
            
            # 按來源 IP 聚合
            ip_features = defaultdict(lambda: {
                'dst_ports': [],
                'dst_ips': [],
                'packet_sizes': [],
                'time_intervals': [],
                'flow_durations': [],
                'protocols': [],
                'total_flows': 0
            })
            
            for flow in flows:
                src_ip = flow.get('ipv4_src_addr')
                if not src_ip:
                    continue
                
                features = ip_features[src_ip]
                features['total_flows'] += 1
                
                # 收集特徵
                if flow.get('l4_dst_port'):
                    features['dst_ports'].append(flow['l4_dst_port'])
                
                if flow.get('ipv4_dst_addr'):
                    features['dst_ips'].append(flow['ipv4_dst_addr'])
                
                if flow.get('in_pkts') and flow.get('in_bytes'):
                    avg_size = flow['in_bytes'] / flow['in_pkts'] if flow['in_pkts'] > 0 else 0
                    features['packet_sizes'].append(avg_size)
                
                if flow.get('protocol'):
                    features['protocols'].append(flow['protocol'])
                
                # 計算 flow duration
                if flow.get('first_switched') and flow.get('last_switched'):
                    try:
                        first = datetime.fromisoformat(flow['first_switched'].replace('Z', '+00:00'))
                        last = datetime.fromisoformat(flow['last_switched'].replace('Z', '+00:00'))
                        duration = (last - first).total_seconds()
                        features['flow_durations'].append(duration)
                    except:
                        pass
            
            return dict(ip_features)
            
        except Exception as e:
            logger.error(f"Flow 查詢失敗: {e}")
            return {}
    
    def _calculate_bot_score(self, features: Dict[str, Any]) -> int:
        """
        計算 Bot 分數 (0-5)
        
        判斷標準：
        1. 端口熵值低 (< 2.0) = 掃描固定端口
        2. 封包大小變異係數低 (< 0.3) = 固定大小封包
        3. 時間間隔變異係數低 (< 0.3) = 規律時間間隔
        4. 目標 IP 數量多 (> 50) = Mass Scanner
        5. Flow 數量極高 (> 1000) = 自動化工具
        """
        score = 0
        
        # 1. 端口熵值
        if features['dst_ports']:
            port_entropy = self._calculate_entropy(features['dst_ports'])
            if port_entropy < 2.0:
                score += 1
        
        # 2. 封包大小變異係數
        if features['packet_sizes']:
            size_cv = self._calculate_cv(features['packet_sizes'])
            if size_cv < 0.3:
                score += 1
        
        # 3. 時間間隔變異係數（Timing Jitter）
        if len(features['flow_durations']) >= 2:
            duration_cv = self._calculate_cv(features['flow_durations'])
            if duration_cv < 0.3:
                score += 1
        
        # 4. 目標 IP 數量
        unique_ips = len(set(features['dst_ips']))
        if unique_ips > 50:
            score += 1
        
        # 5. Flow 數量
        if features['total_flows'] > 1000:
            score += 1
        
        return score
    
    @staticmethod
    def _calculate_entropy(values: List) -> float:
        """計算 Shannon Entropy"""
        if not values:
            return 0.0
        
        counts = Counter(values)
        total = len(values)
        
        entropy = 0.0
        for count in counts.values():
            p = count / total
            if p > 0:
                entropy -= p * math.log2(p)
        
        return entropy
    
    @staticmethod
    def _calculate_cv(values: List) -> float:
        """計算變異係數 (Coefficient of Variation)"""
        if not values or len(values) < 2:
            return 0.0
        
        arr = np.array(values)
        mean = np.mean(arr)
        
        if mean == 0:
            return 0.0
        
        std = np.std(arr)
        return std / mean
    
    @staticmethod
    def _get_bot_likelihood(score: int) -> str:
        """根據分數返回可能性"""
        if score >= 5:
            return "確定 Bot"
        elif score >= 4:
            return "極可能 Bot"
        elif score >= 3:
            return "高度可疑"
        elif score >= 2:
            return "可能 Bot"
        else:
            return "類人類行為"
    
    def _get_bot_evidence(self, features: Dict[str, Any]) -> List[str]:
        """生成證據列表"""
        evidence = []
        
        # 端口熵值
        if features['dst_ports']:
            port_entropy = self._calculate_entropy(features['dst_ports'])
            if port_entropy < 2.0:
                evidence.append(f"端口熵值低 ({port_entropy:.2f}) - 固定端口掃描")
        
        # 封包大小
        if features['packet_sizes']:
            size_cv = self._calculate_cv(features['packet_sizes'])
            if size_cv < 0.3:
                evidence.append(f"封包大小變異低 ({size_cv:.2f}) - 固定封包")
        
        # 時間規律
        if len(features['flow_durations']) >= 2:
            duration_cv = self._calculate_cv(features['flow_durations'])
            if duration_cv < 0.3:
                evidence.append(f"時間間隔規律 ({duration_cv:.2f}) - 自動化特徵")
        
        # 目標數量
        unique_ips = len(set(features['dst_ips']))
        if unique_ips > 50:
            evidence.append(f"掃描 {unique_ips} 個目標 - Mass Scanner")
        
        # Flow 數量
        if features['total_flows'] > 1000:
            evidence.append(f"高流量 ({features['total_flows']} flows) - 自動化工具")
        
        return evidence

#!/usr/bin/env python3
"""
Security AI Platform - Isolation Forest Detector
使用 Isolation Forest 進行異常檢測
"""

import os
import pickle
import logging
import numpy as np
from datetime import datetime, timedelta
from typing import Dict, List, Any, Tuple
from sklearn.ensemble import IsolationForest
from elasticsearch import Elasticsearch


class IsolationForestDetector:
    """
    Isolation Forest 異常檢測器
    - 自動學習正常流量模式
    - 檢測異常行為
    """

    def __init__(self, contamination=0.1, model_path='ai_models/isolation_forest.pkl'):
        """
        初始化 Isolation Forest 檢測器

        Args:
            contamination: 預期異常比例（0.1 = 10%）
            model_path: 模型儲存路徑
        """
        self.contamination = contamination
        self.model_path = model_path
        self.model = None
        self.feature_names = []
        self.logger = logging.getLogger(__name__)

        # 嘗試載入已訓練的模型
        self._load_model()

    def _load_model(self):
        """載入已訓練的模型"""
        if os.path.exists(self.model_path):
            try:
                with open(self.model_path, 'rb') as f:
                    data = pickle.load(f)
                    self.model = data['model']
                    self.feature_names = data['feature_names']
                self.logger.info(f"✅ 已載入模型: {self.model_path}")
            except Exception as e:
                self.logger.warning(f"模型載入失敗: {e}")
                self.model = None

    def _save_model(self):
        """儲存訓練好的模型"""
        try:
            os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
            with open(self.model_path, 'wb') as f:
                pickle.dump({
                    'model': self.model,
                    'feature_names': self.feature_names
                }, f)
            self.logger.info(f"✅ 模型已儲存: {self.model_path}")
        except Exception as e:
            self.logger.error(f"模型儲存失敗: {e}")

    def extract_features(self, events: List[Dict]) -> np.ndarray:
        """
        從事件中提取特徵

        特徵包括:
        - 請求頻率
        - 唯一路徑數
        - 錯誤率
        - User-Agent 熵值
        - 平均請求大小
        - 時間分布特徵
        """
        if not events:
            return np.array([])

        # 按 IP 聚合事件
        ip_stats = {}
        skipped_no_ip = 0
        skipped_non_string_ip = 0

        for event in events:
            # 獲取 IP（支援多種欄位名稱）
            ip = event.get('srcip') or event.get('clientip') or event.get('source_ip')

            if ip is None:
                skipped_no_ip += 1
                continue

            # Skip if IP is not a string (nested dict)
            if not isinstance(ip, str):
                skipped_non_string_ip += 1
                continue

            if ip not in ip_stats:
                ip_stats[ip] = {
                    'request_count': 0,
                    'unique_paths': set(),
                    'error_count': 0,
                    'total_bytes': 0,
                    'user_agents': set(),
                    'timestamps': []
                }

            stats = ip_stats[ip]
            stats['request_count'] += 1

            # 路徑（支援多種欄位名稱）
            path = event.get('request') or event.get('url') or event.get('request_path') or event.get('dsturl')
            if path and isinstance(path, str):
                stats['unique_paths'].add(path)

            # 錯誤
            status = event.get('response') or event.get('status_code') or event.get('status', 200)
            try:
                status = int(status)
                if status >= 400:
                    stats['error_count'] += 1
            except (ValueError, TypeError):
                pass

            # 大小
            bytes_val = event.get('bytes') or event.get('sentbyte') or event.get('sent_byte', 0)
            try:
                stats['total_bytes'] += int(bytes_val)
            except (ValueError, TypeError):
                pass

            # User-Agent（處理 Filebeat agent 欄位 vs 真實 user-agent）
            ua = None
            # 嘗試多種可能的欄位名稱
            if 'user_agent' in event and isinstance(event['user_agent'], str):
                ua = event['user_agent']
            elif 'useragent' in event and isinstance(event['useragent'], str):
                ua = event['useragent']
            elif 'http_user_agent' in event and isinstance(event['http_user_agent'], str):
                ua = event['http_user_agent']
            # 如果 agent 是字串（不是 Filebeat metadata dict）
            elif 'agent' in event and isinstance(event['agent'], str):
                ua = event['agent']

            if ua:
                stats['user_agents'].add(ua)

            # 時間戳
            timestamp = event.get('@timestamp')
            if timestamp:
                stats['timestamps'].append(timestamp)

        # Log statistics
        self.logger.info(f"   事件處理統計: 總事件={len(events)}, 跳過(無IP)={skipped_no_ip}, 跳過(非字串IP)={skipped_non_string_ip}, 唯一IP數={len(ip_stats)}")

        # 構建特徵矩陣
        features = []
        self.feature_names = [
            'request_count',
            'unique_paths',
            'error_rate',
            'avg_bytes',
            'ua_diversity',
            'time_variance'
        ]

        for ip, stats in ip_stats.items():
            feature_vector = [
                stats['request_count'],
                len(stats['unique_paths']),
                stats['error_count'] / max(stats['request_count'], 1),
                stats['total_bytes'] / max(stats['request_count'], 1),
                len(stats['user_agents']),
                self._calculate_time_variance(stats['timestamps'])
            ]
            features.append(feature_vector)

        return np.array(features)

    def _calculate_time_variance(self, timestamps: List[str]) -> float:
        """計算時間分布的變異數"""
        if len(timestamps) < 2:
            return 0.0

        try:
            # 轉換為時間戳數值
            time_values = []
            for ts in timestamps:
                if isinstance(ts, str):
                    dt = datetime.fromisoformat(ts.replace('Z', '+00:00'))
                    time_values.append(dt.timestamp())

            if len(time_values) < 2:
                return 0.0

            # 計算間隔的標準差
            intervals = np.diff(sorted(time_values))
            return float(np.std(intervals)) if len(intervals) > 0 else 0.0
        except Exception:
            return 0.0

    def train(self, training_events: List[Dict]) -> bool:
        """
        訓練 Isolation Forest 模型

        Args:
            training_events: 訓練用的事件列表（應該是正常流量）

        Returns:
            訓練是否成功
        """
        self.logger.info(f"🔧 開始訓練 Isolation Forest 模型...")
        self.logger.info(f"   訓練數據: {len(training_events)} 個事件")

        # 提取特徵
        features = self.extract_features(training_events)

        if len(features) < 10:
            self.logger.error(f"❌ 訓練數據不足（需要至少 10 個樣本，目前 {len(features)} 個）")
            return False

        self.logger.info(f"   特徵維度: {features.shape}")
        self.logger.info(f"   特徵名稱: {self.feature_names}")

        # 訓練模型
        try:
            self.model = IsolationForest(
                contamination=self.contamination,
                random_state=42,
                n_estimators=100
            )
            self.model.fit(features)

            # 儲存模型
            self._save_model()

            self.logger.info("✅ Isolation Forest 模型訓練完成！")
            return True

        except Exception as e:
            self.logger.error(f"❌ 模型訓練失敗: {e}")
            return False

    def detect_anomalies(self, events: List[Dict]) -> List[Dict]:
        """
        檢測異常事件

        Args:
            events: 要檢測的事件列表

        Returns:
            檢測到的異常列表
        """
        if self.model is None:
            self.logger.warning("⚠️  模型未訓練，無法進行異常檢測")
            return []

        # 提取特徵
        features = self.extract_features(events)

        if len(features) == 0:
            return []

        # 預測
        predictions = self.model.predict(features)
        anomaly_scores = self.model.score_samples(features)

        # 收集異常
        anomalies = []
        ip_list = list(set([
            e.get('srcip') or e.get('clientip') or e.get('source_ip', 'unknown')
            for e in events
        ]))

        for i, (prediction, score) in enumerate(zip(predictions, anomaly_scores)):
            if prediction == -1:  # -1 表示異常
                anomalies.append({
                    'type': 'ai_anomaly_detection',
                    'severity': 'high' if score < -0.5 else 'medium',
                    'source_ip': ip_list[i] if i < len(ip_list) else 'unknown',
                    'anomaly_score': float(score),
                    'features': {
                        name: float(features[i][j])
                        for j, name in enumerate(self.feature_names)
                    },
                    'description': f'AI 檢測到異常行為 (異常分數: {score:.3f})',
                    'recommendation': 'AI 模型識別為異常流量，建議進一步調查'
                })

        self.logger.info(f"🤖 AI 異常檢測: {len(anomalies)}/{len(features)} 個異常")

        return anomalies

    def auto_train_from_es(self, es: Elasticsearch, index_pattern: str,
                          hours: int = 24) -> bool:
        """
        自動從 ES 收集正常流量並訓練模型

        Args:
            es: Elasticsearch 連接
            index_pattern: 索引模式
            hours: 收集多少小時的歷史數據

        Returns:
            訓練是否成功
        """
        self.logger.info(f"📊 從 ES 收集訓練數據...")
        self.logger.info(f"   索引: {index_pattern}")
        self.logger.info(f"   時間範圍: 最近 {hours} 小時")

        # 構建查詢（收集正常流量）
        import pytz
        now = datetime.now(pytz.UTC)
        start_time = now - timedelta(hours=hours)

        query = {
            "bool": {
                "must": [
                    {"range": {"@timestamp": {"gte": start_time.isoformat(), "lte": now.isoformat()}}}
                ],
                "should": [
                    # 至少要有一個 IP 欄位
                    {"exists": {"field": "clientip"}},
                    {"exists": {"field": "srcip"}},
                    {"exists": {"field": "source_ip"}}
                ],
                "minimum_should_match": 1
            }
        }

        try:
            # 收集數據
            result = es.search(
                index=index_pattern,
                body={
                    "query": query,
                    "size": 10000  # 最多收集 10000 個事件
                }
            )

            events = [hit['_source'] for hit in result['hits']['hits']]
            self.logger.info(f"   收集到 {len(events)} 個事件")

            # 訓練模型
            return self.train(events)

        except Exception as e:
            self.logger.error(f"❌ 從 ES 收集數據失敗: {e}")
            return False

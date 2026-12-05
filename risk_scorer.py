#!/usr/bin/env python3
"""
XGBoost 風險評分模塊

功能：
1. 從安全事件中提取特徵
2. 使用弱標記邏輯計算 1-100 分的風險分數
3. 訓練和使用 XGBoost 模型進行風險評估
4. 支持增量學習和模型更新

作者：Security AI Platform Team
版本：v1.0
"""

import os
import json
import logging
import math
import pickle
from typing import Dict, List, Any, Optional, Tuple
from datetime import datetime
from collections import defaultdict
import numpy as np

# 嘗試導入 XGBoost，如果沒有安裝則使用規則引擎
try:
    import xgboost as xgb
    XGBOOST_AVAILABLE = True
except ImportError:
    XGBOOST_AVAILABLE = False
    logging.warning("⚠️  XGBoost 未安裝，將使用規則引擎模式")

logger = logging.getLogger(__name__)


class RiskScorer:
    """
    風險評分器

    使用弱標記邏輯和 XGBoost 模型對安全事件進行 1-100 分的風險評估
    """

    def __init__(self, model_path: str = "models/risk_scorer.model"):
        """
        初始化風險評分器

        Args:
            model_path: XGBoost 模型文件路徑
        """
        self.model_path = model_path
        self.model = None
        self.use_ml_model = False
        self.feature_names = [
            'payload_entropy',
            'url_entropy',
            'severity_level',
            'ti_score',
            'rate_spike',
            'error_rate',
            'target_count',
            'port_diversity',
            'time_concentration',
            'known_attacker'
        ]

        # 嘗試加載已訓練的模型
        if XGBOOST_AVAILABLE and os.path.exists(model_path):
            try:
                self.model = xgb.Booster()
                self.model.load_model(model_path)
                self.use_ml_model = True
                logger.info(f"✅ 已加載 XGBoost 模型: {model_path}")
            except Exception as e:
                logger.warning(f"⚠️  無法加載模型: {e}，使用規則引擎")

        # 訓練數據緩存
        self.training_cache = []
        self.cache_file = "data/risk_training_cache.jsonl"

    def extract_features(self, event: Dict[str, Any]) -> Dict[str, float]:
        """
        從安全事件中提取特徵

        Args:
            event: 安全事件字典

        Returns:
            特徵字典
        """
        features = {}

        # 1. Payload Entropy (0-8)
        payload = event.get('message', '') or event.get('attack_name', '')
        features['payload_entropy'] = self._calculate_entropy(payload)

        # 2. URL Entropy (0-8)
        url = event.get('url', '') or event.get('dstip', '')
        features['url_entropy'] = self._calculate_entropy(url)

        # 3. Severity Level (0-100)
        severity = event.get('severity', 'info').lower()
        severity_map = {
            'critical': 100,
            'high': 80,
            'medium': 50,
            'low': 30,
            'info': 10,
            'informational': 10
        }
        features['severity_level'] = severity_map.get(severity, 10)

        # 4. Threat Intelligence Score (0-100)
        ti_data = event.get('threat_intel', {})
        if isinstance(ti_data, dict):
            abuse_score = ti_data.get('abuseipdb', {}).get('abuseConfidenceScore', 0)
            features['ti_score'] = float(abuse_score)
        else:
            features['ti_score'] = 0.0

        # 5. Rate Spike (0-100)
        # 基於事件頻率計算
        event_count = event.get('count', 1)
        features['rate_spike'] = min(100, event_count * 2)

        # 6. Error Rate (0-100)
        # 如果是 NGINX 事件，檢查 HTTP 狀態碼
        status = event.get('status', 200)
        if status >= 500:
            features['error_rate'] = 100
        elif status >= 400:
            features['error_rate'] = 60
        else:
            features['error_rate'] = 0

        # 7. Target Count (0-100)
        targets = event.get('targets', [])
        if isinstance(targets, list):
            features['target_count'] = min(100, len(targets) * 10)
        else:
            features['target_count'] = 10

        # 8. Port Diversity (0-100)
        ports = event.get('ports', [])
        if isinstance(ports, list):
            features['port_diversity'] = min(100, len(set(ports)) * 5)
        else:
            features['port_diversity'] = 0

        # 9. Time Concentration (0-100)
        # 攻擊是否集中在短時間內
        duration = event.get('duration_minutes', 1440)  # 默認 24 小時
        if duration < 5:
            features['time_concentration'] = 100
        elif duration < 30:
            features['time_concentration'] = 80
        elif duration < 180:
            features['time_concentration'] = 50
        else:
            features['time_concentration'] = 20

        # 10. Known Attacker (0-100)
        is_known = event.get('is_known_attacker', False)
        features['known_attacker'] = 100.0 if is_known else 0.0

        return features

    def _calculate_entropy(self, text: str) -> float:
        """
        計算字符串的熵值

        Args:
            text: 輸入字符串

        Returns:
            熵值 (0-8)
        """
        if not text:
            return 0.0

        # 計算字符頻率
        freq = defaultdict(int)
        for char in text:
            freq[char] += 1

        # 計算熵
        text_len = len(text)
        entropy = 0.0
        for count in freq.values():
            if count > 0:
                prob = count / text_len
                entropy -= prob * math.log2(prob)

        return min(8.0, entropy)

    def calculate_weak_label(self, features: Dict[str, float]) -> float:
        """
        使用弱標記邏輯計算風險分數

        這是一個規則引擎，用於：
        1. 在沒有訓練數據時提供初始評分
        2. 為 XGBoost 訓練提供標記數據

        Args:
            features: 特徵字典

        Returns:
            風險分數 (1-100)
        """
        score = 0.0

        # 權重配置
        weights = {
            'payload_entropy': 0.15,      # Payload 複雜度
            'url_entropy': 0.10,          # URL 複雜度
            'severity_level': 0.20,       # 官方嚴重等級
            'ti_score': 0.15,             # 威脅情報分數
            'rate_spike': 0.10,           # 攻擊頻率
            'error_rate': 0.08,           # 錯誤率
            'target_count': 0.08,         # 受害目標數量
            'port_diversity': 0.05,       # 端口多樣性
            'time_concentration': 0.05,   # 時間集中度
            'known_attacker': 0.04        # 已知攻擊者
        }

        # Bucket 化特徵值（將連續值映射到離散分數）
        def bucketize(value, max_value=100):
            """將 0-max_value 的值映射到 0,20,40,60,80,100"""
            if value >= max_value * 0.9:
                return 100
            elif value >= max_value * 0.7:
                return 80
            elif value >= max_value * 0.5:
                return 60
            elif value >= max_value * 0.3:
                return 40
            elif value >= max_value * 0.1:
                return 20
            else:
                return 0

        # 計算加權分數
        for feature_name, weight in weights.items():
            feature_value = features.get(feature_name, 0)

            # 根據特徵類型進行 bucketize
            if feature_name in ['payload_entropy', 'url_entropy']:
                # 熵值範圍 0-8
                bucketed = bucketize(feature_value, max_value=8)
            elif feature_name in ['severity_level', 'ti_score', 'rate_spike',
                                 'error_rate', 'target_count', 'port_diversity',
                                 'time_concentration', 'known_attacker']:
                # 已經是 0-100 範圍
                bucketed = bucketize(feature_value, max_value=100)
            else:
                bucketed = feature_value

            score += weight * bucketed

        # 確保分數在 1-100 範圍內
        score = max(1.0, min(100.0, score))

        return round(score, 2)

    def score_event(self, event: Dict[str, Any]) -> Tuple[float, Dict[str, float]]:
        """
        對單個事件進行風險評分

        Args:
            event: 安全事件字典

        Returns:
            (風險分數, 特徵字典)
        """
        # 提取特徵
        features = self.extract_features(event)

        # 使用模型或規則引擎評分
        if self.use_ml_model and self.model:
            # 使用 XGBoost 模型
            feature_vector = [features.get(name, 0) for name in self.feature_names]
            dmatrix = xgb.DMatrix([feature_vector], feature_names=self.feature_names)
            risk_score = float(self.model.predict(dmatrix)[0])
            risk_score = max(1.0, min(100.0, risk_score))
        else:
            # 使用弱標記規則引擎
            risk_score = self.calculate_weak_label(features)

        return risk_score, features

    def score_events_batch(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        批量對事件進行風險評分

        Args:
            events: 事件列表

        Returns:
            帶有風險分數的事件列表
        """
        scored_events = []

        for event in events:
            risk_score, features = self.score_event(event)

            # 添加評分信息到事件
            scored_event = event.copy()
            scored_event['risk_score'] = risk_score
            scored_event['risk_features'] = features
            scored_event['risk_level'] = self._score_to_level(risk_score)

            scored_events.append(scored_event)

            # 緩存訓練數據
            self._cache_training_data(features, risk_score)

        return scored_events

    def _score_to_level(self, score: float) -> str:
        """
        將分數轉換為風險等級

        Args:
            score: 風險分數 (1-100)

        Returns:
            風險等級字符串
        """
        if score >= 80:
            return "Critical"
        elif score >= 60:
            return "High"
        elif score >= 40:
            return "Medium"
        elif score >= 20:
            return "Low"
        else:
            return "Info"

    def _cache_training_data(self, features: Dict[str, float], score: float):
        """
        緩存訓練數據，用於後續模型訓練

        Args:
            features: 特徵字典
            score: 風險分數
        """
        training_sample = {
            'features': features,
            'score': score,
            'timestamp': datetime.now().isoformat()
        }

        self.training_cache.append(training_sample)

        # 每收集 100 筆數據就寫入文件
        if len(self.training_cache) >= 100:
            self._flush_training_cache()

    def _flush_training_cache(self):
        """將訓練數據緩存寫入文件"""
        if not self.training_cache:
            return

        # 確保目錄存在
        os.makedirs(os.path.dirname(self.cache_file), exist_ok=True)

        # 追加寫入 JSONL 格式
        try:
            with open(self.cache_file, 'a', encoding='utf-8') as f:
                for sample in self.training_cache:
                    f.write(json.dumps(sample, ensure_ascii=False) + '\n')

            logger.info(f"✅ 已保存 {len(self.training_cache)} 筆訓練數據到 {self.cache_file}")
            self.training_cache = []
        except Exception as e:
            logger.error(f"❌ 保存訓練數據失敗: {e}")

    def train_model(self, min_samples: int = 1000) -> bool:
        """
        訓練 XGBoost 模型

        Args:
            min_samples: 最小訓練樣本數

        Returns:
            是否訓練成功
        """
        if not XGBOOST_AVAILABLE:
            logger.warning("⚠️  XGBoost 未安裝，無法訓練模型")
            return False

        # 先刷新緩存
        self._flush_training_cache()

        # 讀取訓練數據
        if not os.path.exists(self.cache_file):
            logger.warning(f"⚠️  訓練數據文件不存在: {self.cache_file}")
            return False

        samples = []
        with open(self.cache_file, 'r', encoding='utf-8') as f:
            for line in f:
                try:
                    sample = json.loads(line.strip())
                    samples.append(sample)
                except json.JSONDecodeError:
                    continue

        if len(samples) < min_samples:
            logger.warning(f"⚠️  訓練樣本不足: {len(samples)} < {min_samples}")
            return False

        logger.info(f"🎓 開始訓練 XGBoost 模型，樣本數: {len(samples)}")

        # 準備訓練數據
        X = []
        y = []
        for sample in samples:
            features = sample['features']
            feature_vector = [features.get(name, 0) for name in self.feature_names]
            X.append(feature_vector)
            y.append(sample['score'])

        X = np.array(X)
        y = np.array(y)

        # 創建 DMatrix
        dtrain = xgb.DMatrix(X, label=y, feature_names=self.feature_names)

        # XGBoost 參數
        params = {
            'objective': 'reg:squarederror',  # 回歸任務
            'max_depth': 6,
            'learning_rate': 0.1,
            'n_estimators': 100,
            'min_child_weight': 1,
            'subsample': 0.8,
            'colsample_bytree': 0.8,
            'reg_alpha': 0.1,
            'reg_lambda': 1.0,
            'eval_metric': 'rmse'
        }

        # 訓練模型
        try:
            self.model = xgb.train(
                params,
                dtrain,
                num_boost_round=100,
                verbose_eval=False
            )

            # 保存模型
            os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
            self.model.save_model(self.model_path)

            self.use_ml_model = True
            logger.info(f"✅ XGBoost 模型訓練完成，已保存: {self.model_path}")

            # 輸出特徵重要性
            importance = self.model.get_score(importance_type='weight')
            logger.info(f"📊 特徵重要性: {importance}")

            return True

        except Exception as e:
            logger.error(f"❌ 模型訓練失敗: {e}")
            return False

    def get_statistics(self, scored_events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        獲取風險評分統計信息

        Args:
            scored_events: 已評分的事件列表

        Returns:
            統計信息字典
        """
        if not scored_events:
            return {}

        scores = [e.get('risk_score', 0) for e in scored_events]

        # 按風險等級分組
        level_counts = {
            'Critical': 0,
            'High': 0,
            'Medium': 0,
            'Low': 0,
            'Info': 0
        }

        for event in scored_events:
            level = event.get('risk_level', 'Info')
            level_counts[level] = level_counts.get(level, 0) + 1

        stats = {
            'total_events': len(scored_events),
            'avg_risk_score': round(np.mean(scores), 2),
            'max_risk_score': round(np.max(scores), 2),
            'min_risk_score': round(np.min(scores), 2),
            'median_risk_score': round(np.median(scores), 2),
            'level_distribution': level_counts,
            'high_risk_count': level_counts['Critical'] + level_counts['High'],
            'using_ml_model': self.use_ml_model
        }

        return stats


def main():
    """測試風險評分器"""
    logging.basicConfig(
        level=logging.INFO,
        format='%(levelname)s:%(name)s:%(message)s'
    )

    # 創建評分器
    scorer = RiskScorer()

    # 測試事件
    test_events = [
        {
            'attack_name': 'SQL.Injection',
            'severity': 'critical',
            'message': "' OR '1'='1'; DROP TABLE users;--",
            'dstip': '192.0.2.30',
            'count': 50,
            'targets': ['192.0.2.30', '192.0.2.30'],
            'threat_intel': {
                'abuseipdb': {'abuseConfidenceScore': 95}
            }
        },
        {
            'attack_name': 'Port.Scan',
            'severity': 'medium',
            'message': 'TCP SYN scan detected',
            'dstip': '192.0.2.10',
            'count': 10,
            'ports': [22, 80, 443, 3306, 5432],
            'threat_intel': {
                'abuseipdb': {'abuseConfidenceScore': 30}
            }
        },
        {
            'attack_name': 'Normal.Traffic',
            'severity': 'info',
            'message': 'GET /index.html HTTP/1.1',
            'dstip': '192.0.2.30',
            'count': 1,
            'status': 200
        }
    ]

    # 批量評分
    scored = scorer.score_events_batch(test_events)

    print("\n📊 風險評分結果：\n")
    for event in scored:
        print(f"攻擊: {event.get('attack_name', 'Unknown')}")
        print(f"  風險分數: {event['risk_score']}")
        print(f"  風險等級: {event['risk_level']}")
        print(f"  關鍵特徵:")
        features = event['risk_features']
        for k, v in sorted(features.items(), key=lambda x: x[1], reverse=True)[:5]:
            print(f"    - {k}: {v:.2f}")
        print()

    # 統計信息
    stats = scorer.get_statistics(scored)
    print(f"📈 統計信息:")
    print(f"  總事件數: {stats['total_events']}")
    print(f"  平均風險分數: {stats['avg_risk_score']}")
    print(f"  高風險事件: {stats['high_risk_count']}")
    print(f"  風險分佈: {stats['level_distribution']}")
    print(f"  使用 ML 模型: {stats['using_ml_model']}")


if __name__ == '__main__':
    main()

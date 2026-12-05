#!/usr/bin/env python3
"""
Security AI Platform - Ensemble Detector
多模型集成威脅檢測器

Architecture:
    Isolation Forest (無監督) + Random Forest (監督) + XGBoost (精準分類) + LSTM (時序預測)
    → Soft Voting → Final Threat Score & Classification
"""

import os
import pickle
import logging
import numpy as np
from typing import Dict, List, Any, Tuple, Optional
from datetime import datetime


class BaseDetector:
    """基礎檢測器接口"""

    def __init__(self, model_path: str):
        self.model_path = model_path
        self.model = None
        self.logger = logging.getLogger(self.__class__.__name__)

    def fit(self, X: np.ndarray, y: Optional[np.ndarray] = None):
        """訓練模型"""
        raise NotImplementedError

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """預測概率 (0..1)，0=正常，1=異常"""
        raise NotImplementedError

    def score(self, X: np.ndarray) -> np.ndarray:
        """返回異常分數"""
        raise NotImplementedError

    def save(self):
        """儲存模型"""
        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        with open(self.model_path, 'wb') as f:
            pickle.dump(self.model, f)
        self.logger.info(f"✅ 模型已儲存: {self.model_path}")

    def load(self):
        """載入模型"""
        if os.path.exists(self.model_path):
            with open(self.model_path, 'rb') as f:
                self.model = pickle.load(f)
            self.logger.info(f"✅ 模型已載入: {self.model_path}")
            return True
        return False


class IsolationForestDetector(BaseDetector):
    """Isolation Forest - 無監督異常檢測"""

    def __init__(self, model_path: str = 'ai_models/isolation_forest.pkl',
                 contamination: float = 0.15):
        super().__init__(model_path)
        self.contamination = contamination
        self.load()

    def fit(self, X: np.ndarray, y: Optional[np.ndarray] = None):
        from sklearn.ensemble import IsolationForest
        self.model = IsolationForest(
            contamination=self.contamination,
            random_state=42,
            n_estimators=100
        )
        self.model.fit(X)
        self.save()

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """轉換異常分數為概率 (0..1)"""
        if self.model is None:
            raise ValueError("模型未訓練")

        scores = self.model.score_samples(X)
        # 異常分數範圍通常 [-1, 1]，負值越小越異常
        # 轉換為概率: score < 0 → prob > 0.5
        proba = 1 / (1 + np.exp(scores * 2))  # sigmoid transformation
        return proba

    def score(self, X: np.ndarray) -> np.ndarray:
        return self.model.score_samples(X)


class RandomForestDetector(BaseDetector):
    """Random Forest - 監督式分類器"""

    def __init__(self, model_path: str = 'ai_models/random_forest.pkl'):
        super().__init__(model_path)
        self.load()

    def fit(self, X: np.ndarray, y: np.ndarray):
        from sklearn.ensemble import RandomForestClassifier
        # 處理類別不平衡
        unique, counts = np.unique(y, return_counts=True)
        class_weights = dict(zip(unique, len(y) / (len(unique) * counts)))

        self.model = RandomForestClassifier(
            n_estimators=200,
            max_depth=20,
            class_weight=class_weights,
            random_state=42,
            n_jobs=-1
        )
        self.model.fit(X, y)
        self.save()

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """返回攻擊概率 (多類別取最高非normal概率)"""
        if self.model is None:
            raise ValueError("模型未訓練")

        proba = self.model.predict_proba(X)
        # 假設 class 0 = normal, 其他 = attacks
        # 返回非正常類別的最大概率
        if proba.shape[1] > 1:
            return 1 - proba[:, 0]  # 1 - P(normal)
        return proba[:, 0]

    def score(self, X: np.ndarray) -> np.ndarray:
        proba = self.predict_proba(X)
        return proba


class XGBoostDetector(BaseDetector):
    """XGBoost - 精準梯度提升分類器"""

    def __init__(self, model_path: str = 'ai_models/xgboost.pkl'):
        super().__init__(model_path)
        self.load()

    def fit(self, X: np.ndarray, y: np.ndarray):
        import xgboost as xgb

        # 計算 scale_pos_weight (處理不平衡)
        n_neg = np.sum(y == 0)
        n_pos = np.sum(y != 0)
        scale_pos_weight = n_neg / max(n_pos, 1)

        self.model = xgb.XGBClassifier(
            n_estimators=300,
            max_depth=10,
            learning_rate=0.1,
            scale_pos_weight=scale_pos_weight,
            objective='binary:logistic',
            random_state=42,
            n_jobs=-1
        )
        self.model.fit(X, y)
        self.save()

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        if self.model is None:
            raise ValueError("模型未訓練")

        proba = self.model.predict_proba(X)
        return proba[:, 1] if proba.shape[1] > 1 else proba[:, 0]

    def score(self, X: np.ndarray) -> np.ndarray:
        return self.predict_proba(X)


class LSTMDetector(BaseDetector):
    """LSTM - 時序異常檢測 (Future: Phase 3)"""

    def __init__(self, model_path: str = 'ai_models/lstm.pkl'):
        super().__init__(model_path)
        self.logger.warning("⚠️  LSTM 檢測器尚未實作 (Phase 3)")

    def fit(self, X: np.ndarray, y: Optional[np.ndarray] = None):
        raise NotImplementedError("LSTM training not implemented yet (Phase 3)")

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        # Placeholder: 返回中性概率
        return np.full(len(X), 0.5)

    def score(self, X: np.ndarray) -> np.ndarray:
        return self.predict_proba(X)


class EnsembleDetector:
    """
    集成檢測器 - Soft Voting

    Weights:
        - Isolation Forest: 0.30 (無監督，覆蓋率)
        - Random Forest:    0.35 (監督，可解釋性)
        - XGBoost:          0.35 (監督，精準度)
        - LSTM:             0.00 (Phase 3)
    """

    def __init__(self,
                 if_weight: float = 0.30,
                 rf_weight: float = 0.35,
                 xgb_weight: float = 0.35,
                 lstm_weight: float = 0.00):

        self.logger = logging.getLogger(self.__class__.__name__)

        # 初始化各模型
        self.if_detector = IsolationForestDetector()
        self.rf_detector = RandomForestDetector()
        self.xgb_detector = XGBoostDetector()
        self.lstm_detector = LSTMDetector()

        # 權重
        self.weights = {
            'if': if_weight,
            'rf': rf_weight,
            'xgb': xgb_weight,
            'lstm': lstm_weight
        }

        # 閾值
        self.thresholds = {
            'high_risk': 0.7,
            'medium_risk': 0.4
        }

    def predict(self, X: np.ndarray) -> List[Dict[str, Any]]:
        """
        集成預測

        Returns:
            List of predictions with:
            - final_score: 0..1
            - risk_level: high/medium/low
            - if_prob, rf_prob, xgb_prob: individual model probabilities
            - confidence: ensemble confidence
        """
        results = []

        # 各模型預測
        try:
            if_proba = self.if_detector.predict_proba(X) if self.if_detector.model else np.zeros(len(X))
        except Exception as e:
            self.logger.warning(f"IF prediction failed: {e}")
            if_proba = np.zeros(len(X))

        try:
            rf_proba = self.rf_detector.predict_proba(X) if self.rf_detector.model else np.zeros(len(X))
        except Exception as e:
            self.logger.warning(f"RF prediction failed: {e}")
            rf_proba = np.zeros(len(X))

        try:
            xgb_proba = self.xgb_detector.predict_proba(X) if self.xgb_detector.model else np.zeros(len(X))
        except Exception as e:
            self.logger.warning(f"XGBoost prediction failed: {e}")
            xgb_proba = np.zeros(len(X))

        # Soft Voting
        for i in range(len(X)):
            final_score = (
                self.weights['if'] * if_proba[i] +
                self.weights['rf'] * rf_proba[i] +
                self.weights['xgb'] * xgb_proba[i]
            )

            # 風險等級
            if final_score >= self.thresholds['high_risk']:
                risk_level = 'high'
            elif final_score >= self.thresholds['medium_risk']:
                risk_level = 'medium'
            else:
                risk_level = 'low'

            # Confidence = 模型預測一致性 (std 越小越一致)
            model_scores = np.array([if_proba[i], rf_proba[i], xgb_proba[i]])
            confidence = 1.0 - min(np.std(model_scores), 0.5) * 2  # 0.5..1.0

            results.append({
                'final_score': float(final_score),
                'risk_level': risk_level,
                'confidence': float(confidence),
                'if_prob': float(if_proba[i]),
                'rf_prob': float(rf_proba[i]),
                'xgb_prob': float(xgb_proba[i]),
                'timestamp': datetime.now().isoformat()
            })

        return results

    def explain(self, result: Dict[str, Any]) -> str:
        """解釋預測結果"""
        lines = []
        lines.append(f"🎯 風險等級: {result['risk_level'].upper()}")
        lines.append(f"📊 綜合分數: {result['final_score']:.3f}")
        lines.append(f"💡 信心度: {result['confidence']:.3f}")
        lines.append(f"\n各模型評分:")
        lines.append(f"  • Isolation Forest: {result['if_prob']:.3f} (權重 {self.weights['if']})")
        lines.append(f"  • Random Forest:    {result['rf_prob']:.3f} (權重 {self.weights['rf']})")
        lines.append(f"  • XGBoost:          {result['xgb_prob']:.3f} (權重 {self.weights['xgb']})")

        return '\n'.join(lines)


# ===== 使用範例 =====
if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)

    # 初始化集成檢測器
    ensemble = EnsembleDetector()

    # 模擬特徵數據 (6 features per IP)
    X_test = np.array([
        [10, 3, 0.1, 1024, 2, 5.2],      # Normal
        [500, 200, 0.8, 512, 15, 120.5], # Anomaly
    ])

    # 預測
    predictions = ensemble.predict(X_test)

    for i, pred in enumerate(predictions):
        print(f"\n=== IP #{i+1} ===")
        print(ensemble.explain(pred))

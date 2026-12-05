#!/usr/bin/env python3
"""
LSTM 攻擊鏈檢測模塊

功能：
1. 從 XGBoost 風險分數序列中識別攻擊模式
2. 檢測 APT 攻擊鏈（偵查 → 入侵 → 橫向移動 → 數據竊取）
3. 識別隱蔽型長期威脅
4. 預測攻擊下一步行為

作者：Security AI Platform Team
版本：v1.0
"""

import os
import json
import logging
import pickle
from typing import Dict, List, Any, Optional, Tuple
from datetime import datetime, timedelta
from collections import defaultdict, deque
import numpy as np

# 嘗試導入深度學習庫
try:
    import tensorflow as tf
    from tensorflow import keras
    from tensorflow.keras.models import Sequential, load_model
    from tensorflow.keras.layers import LSTM, Dense, Dropout
    KERAS_AVAILABLE = True
except ImportError:
    KERAS_AVAILABLE = False
    logging.warning("⚠️  TensorFlow/Keras 未安裝，將使用規則引擎模式")

logger = logging.getLogger(__name__)


class LSTMAttackDetector:
    """
    LSTM 攻擊鏈檢測器

    使用時序風險分數識別攻擊模式，特別是 APT 攻擊
    """

    # 攻擊模式定義
    ATTACK_PATTERNS = {
        'apt_reconnaissance': {
            'name': 'APT 偵查階段',
            'description': '持續性低強度掃描和信息收集',
            'risk_level': 'High',
            'indicators': ['gradual_increase', 'low_intensity', 'long_duration']
        },
        'apt_initial_compromise': {
            'name': 'APT 初始入侵',
            'description': '漏洞利用嘗試，建立立足點',
            'risk_level': 'Critical',
            'indicators': ['sudden_spike', 'exploit_attempts', 'after_recon']
        },
        'apt_lateral_movement': {
            'name': 'APT 橫向移動',
            'description': '內網擴散，目標跳轉',
            'risk_level': 'Critical',
            'indicators': ['internal_spread', 'multiple_targets', 'established_foothold']
        },
        'apt_data_exfiltration': {
            'name': 'APT 數據竊取',
            'description': 'C&C 通訊，數據外傳',
            'risk_level': 'Critical',
            'indicators': ['periodic_connection', 'outbound_traffic', 'established_access']
        },
        'burst_attack': {
            'name': '爆發式攻擊',
            'description': '短時間內大量攻擊',
            'risk_level': 'High',
            'indicators': ['sudden_spike', 'high_frequency', 'short_duration']
        },
        'brute_force': {
            'name': '暴力破解',
            'description': '持續的認證嘗試',
            'risk_level': 'Medium',
            'indicators': ['constant_rate', 'auth_failures', 'same_target']
        },
        'scanning': {
            'name': '掃描行為',
            'description': '自動化掃描工具',
            'risk_level': 'Low',
            'indicators': ['constant_low_score', 'multiple_ports', 'sequential']
        },
        'normal': {
            'name': '正常流量',
            'description': '無明顯攻擊模式',
            'risk_level': 'Info',
            'indicators': []
        }
    }

    def __init__(self,
                 model_path: str = "models/lstm_detector.h5",
                 window_size: int = 30,
                 sequence_threshold: int = 10):
        """
        初始化 LSTM 檢測器

        Args:
            model_path: LSTM 模型文件路徑
            window_size: 時間窗口大小（用於 LSTM 輸入）
            sequence_threshold: 最小序列長度（少於此長度不分析）
        """
        self.model_path = model_path
        self.window_size = window_size
        self.sequence_threshold = sequence_threshold
        self.model = None
        self.use_ml_model = False

        # 時序數據緩存（按來源 IP 分組）
        self.time_series_cache = defaultdict(lambda: {
            'scores': deque(maxlen=100),  # 最近 100 個分數
            'timestamps': deque(maxlen=100),
            'events': deque(maxlen=100)
        })

        # 攻擊鏈狀態追踪
        self.attack_chains = {}

        # 嘗試加載已訓練的模型
        if KERAS_AVAILABLE and os.path.exists(model_path):
            try:
                self.model = load_model(model_path)
                self.use_ml_model = True
                logger.info(f"✅ 已加載 LSTM 模型: {model_path}")
            except Exception as e:
                logger.warning(f"⚠️  無法加載模型: {e}，使用規則引擎")

    def update_time_series(self, events: List[Dict[str, Any]]):
        """
        更新時序數據緩存

        Args:
            events: 帶有風險分數的事件列表
        """
        for event in events:
            src_ip = event.get('src_ip') or event.get('sources', ['unknown'])[0]
            risk_score = event.get('risk_score', 0)
            timestamp = event.get('timestamp') or event.get('first_seen')

            # 添加到時序緩存
            self.time_series_cache[src_ip]['scores'].append(risk_score)
            self.time_series_cache[src_ip]['timestamps'].append(timestamp)
            self.time_series_cache[src_ip]['events'].append(event)

    def detect_patterns(self, source_ip: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        檢測攻擊模式

        Args:
            source_ip: 指定來源 IP（None 表示分析所有 IP）

        Returns:
            檢測到的攻擊模式列表
        """
        detected_patterns = []

        # 選擇要分析的 IP
        ips_to_analyze = [source_ip] if source_ip else list(self.time_series_cache.keys())

        for ip in ips_to_analyze:
            if ip not in self.time_series_cache:
                continue

            cache = self.time_series_cache[ip]
            scores = list(cache['scores'])
            timestamps = list(cache['timestamps'])
            events = list(cache['events'])

            # 序列太短，跳過
            if len(scores) < self.sequence_threshold:
                continue

            # 使用 ML 模型或規則引擎
            if self.use_ml_model and self.model:
                patterns = self._detect_with_lstm(ip, scores, timestamps, events)
            else:
                patterns = self._detect_with_rules(ip, scores, timestamps, events)

            detected_patterns.extend(patterns)

        return detected_patterns

    def _detect_with_rules(self,
                          source_ip: str,
                          scores: List[float],
                          timestamps: List[str],
                          events: List[Dict]) -> List[Dict[str, Any]]:
        """
        使用規則引擎檢測攻擊模式

        Args:
            source_ip: 來源 IP
            scores: 風險分數序列
            timestamps: 時間戳序列
            events: 事件列表

        Returns:
            檢測到的模式列表
        """
        patterns = []

        if len(scores) < self.sequence_threshold:
            return patterns

        # 計算統計特徵
        avg_score = np.mean(scores)
        max_score = np.max(scores)
        min_score = np.min(scores)
        std_score = np.std(scores)

        # 計算時間跨度
        try:
            first_time = datetime.fromisoformat(timestamps[0].replace('Z', '+00:00'))
            last_time = datetime.fromisoformat(timestamps[-1].replace('Z', '+00:00'))
            duration_hours = (last_time - first_time).total_seconds() / 3600
        except:
            duration_hours = 24  # 默認 24 小時

        # 計算趨勢（線性回歸斜率）
        if len(scores) >= 3:
            x = np.arange(len(scores))
            y = np.array(scores)
            trend = np.polyfit(x, y, 1)[0]  # 斜率
        else:
            trend = 0

        # 規則 1: APT 偵查（低分數 + 長時間 + 上升趨勢）
        if (avg_score < 40 and
            duration_hours > 12 and
            trend > 0.5 and
            len(scores) >= 20):

            patterns.append({
                'pattern_type': 'apt_reconnaissance',
                'pattern_name': self.ATTACK_PATTERNS['apt_reconnaissance']['name'],
                'description': self.ATTACK_PATTERNS['apt_reconnaissance']['description'],
                'risk_level': 'High',
                'confidence': min(0.85, 0.6 + trend * 0.05),
                'source_ip': source_ip,
                'duration_hours': duration_hours,
                'event_count': len(scores),
                'avg_risk_score': round(avg_score, 1),
                'trend': 'increasing',
                'indicators': {
                    'gradual_increase': trend > 0.5,
                    'low_intensity': avg_score < 40,
                    'long_duration': duration_hours > 12,
                    'persistence': len(scores) >= 20
                },
                'recommendation': '建議監控此 IP 的後續行為，可能是 APT 攻擊前期',
                'events': events
            })

        # 規則 2: APT 初始入侵（偵查後突然高分）
        if len(scores) >= 15:
            early_avg = np.mean(scores[:10])
            late_max = np.max(scores[-5:])

            if early_avg < 35 and late_max > 60:
                patterns.append({
                    'pattern_type': 'apt_initial_compromise',
                    'pattern_name': self.ATTACK_PATTERNS['apt_initial_compromise']['name'],
                    'description': self.ATTACK_PATTERNS['apt_initial_compromise']['description'],
                    'risk_level': 'Critical',
                    'confidence': 0.80,
                    'source_ip': source_ip,
                    'duration_hours': duration_hours,
                    'event_count': len(scores),
                    'score_jump': round(late_max - early_avg, 1),
                    'indicators': {
                        'after_recon': early_avg < 35,
                        'sudden_spike': late_max > 60,
                        'exploit_attempts': True
                    },
                    'recommendation': '⚠️ Critical: 疑似 APT 攻擊進入入侵階段，建議立即隔離此 IP',
                    'events': events
                })

        # 規則 3: 爆發式攻擊（短時間 + 高頻 + 高分）
        if (duration_hours < 2 and
            len(scores) >= 20 and
            avg_score > 50):

            patterns.append({
                'pattern_type': 'burst_attack',
                'pattern_name': self.ATTACK_PATTERNS['burst_attack']['name'],
                'description': self.ATTACK_PATTERNS['burst_attack']['description'],
                'risk_level': 'High',
                'confidence': 0.75,
                'source_ip': source_ip,
                'duration_hours': duration_hours,
                'event_count': len(scores),
                'avg_risk_score': round(avg_score, 1),
                'attack_rate': round(len(scores) / duration_hours, 1) if duration_hours > 0 else len(scores),
                'indicators': {
                    'sudden_spike': True,
                    'high_frequency': len(scores) >= 20,
                    'short_duration': duration_hours < 2
                },
                'recommendation': '建議立即封鎖此 IP',
                'events': events
            })

        # 規則 4: 暴力破解（恆定頻率 + 中等分數）
        if (std_score < 10 and
            30 < avg_score < 50 and
            len(scores) >= 15):

            patterns.append({
                'pattern_type': 'brute_force',
                'pattern_name': self.ATTACK_PATTERNS['brute_force']['name'],
                'description': self.ATTACK_PATTERNS['brute_force']['description'],
                'risk_level': 'Medium',
                'confidence': 0.70,
                'source_ip': source_ip,
                'duration_hours': duration_hours,
                'event_count': len(scores),
                'avg_risk_score': round(avg_score, 1),
                'score_stability': round(std_score, 1),
                'indicators': {
                    'constant_rate': std_score < 10,
                    'auth_failures': True,
                    'persistence': len(scores) >= 15
                },
                'recommendation': '建議啟用速率限制或封鎖此 IP',
                'events': events
            })

        # 規則 5: 掃描行為（低分 + 穩定）
        if (avg_score < 30 and
            std_score < 8 and
            len(scores) >= 10):

            patterns.append({
                'pattern_type': 'scanning',
                'pattern_name': self.ATTACK_PATTERNS['scanning']['name'],
                'description': self.ATTACK_PATTERNS['scanning']['description'],
                'risk_level': 'Low',
                'confidence': 0.65,
                'source_ip': source_ip,
                'duration_hours': duration_hours,
                'event_count': len(scores),
                'avg_risk_score': round(avg_score, 1),
                'indicators': {
                    'constant_low_score': avg_score < 30,
                    'multiple_ports': True,
                    'automated': std_score < 8
                },
                'recommendation': '建議監控，可能是自動化掃描工具',
                'events': events
            })

        return patterns

    def _detect_with_lstm(self,
                         source_ip: str,
                         scores: List[float],
                         timestamps: List[str],
                         events: List[Dict]) -> List[Dict[str, Any]]:
        """
        使用 LSTM 模型檢測攻擊模式

        Args:
            source_ip: 來源 IP
            scores: 風險分數序列
            timestamps: 時間戳序列
            events: 事件列表

        Returns:
            檢測到的模式列表
        """
        patterns = []

        # 準備 LSTM 輸入（滑動窗口）
        if len(scores) < self.window_size:
            return patterns

        # 標準化分數
        scores_array = np.array(scores[-self.window_size:])
        scores_normalized = (scores_array - np.mean(scores_array)) / (np.std(scores_array) + 1e-8)

        # Reshape 為 LSTM 輸入格式 (batch_size, timesteps, features)
        X = scores_normalized.reshape(1, self.window_size, 1)

        try:
            # 預測
            prediction = self.model.predict(X, verbose=0)[0]

            # 假設模型輸出 8 個類別的概率
            pattern_types = list(self.ATTACK_PATTERNS.keys())
            predicted_idx = np.argmax(prediction)
            confidence = float(prediction[predicted_idx])

            if confidence > 0.5:
                pattern_type = pattern_types[predicted_idx]
                pattern_info = self.ATTACK_PATTERNS[pattern_type]

                patterns.append({
                    'pattern_type': pattern_type,
                    'pattern_name': pattern_info['name'],
                    'description': pattern_info['description'],
                    'risk_level': pattern_info['risk_level'],
                    'confidence': round(confidence, 3),
                    'source_ip': source_ip,
                    'event_count': len(scores),
                    'avg_risk_score': round(np.mean(scores), 1),
                    'detection_method': 'LSTM Model',
                    'events': events
                })

        except Exception as e:
            logger.error(f"LSTM 預測失敗: {e}")

        return patterns

    def analyze_attack_chains(self,
                             patterns: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        分析攻擊鏈（關聯不同階段的攻擊）

        Args:
            patterns: 檢測到的攻擊模式列表

        Returns:
            攻擊鏈列表
        """
        attack_chains = []

        # 按來源 IP 分組
        patterns_by_ip = defaultdict(list)
        for pattern in patterns:
            ip = pattern['source_ip']
            patterns_by_ip[ip].append(pattern)

        # 分析每個 IP 的攻擊鏈
        for ip, ip_patterns in patterns_by_ip.items():
            # 至少 2 個模式才構成攻擊鏈
            if len(ip_patterns) < 2:
                continue

            # 排序（按時間或模式類型）
            sorted_patterns = sorted(ip_patterns,
                                    key=lambda x: x.get('pattern_type', ''))

            # 檢查是否包含 APT 階段
            apt_stages = []
            for p in sorted_patterns:
                if p['pattern_type'].startswith('apt_'):
                    apt_stages.append(p)

            if apt_stages:
                # 構建 APT 攻擊鏈
                total_duration = 0
                total_events = sum(p['event_count'] for p in apt_stages)
                max_risk = max(p.get('avg_risk_score', 0) for p in apt_stages)

                attack_chains.append({
                    'chain_type': 'APT Attack Chain',
                    'source_ip': ip,
                    'stages': [p['pattern_name'] for p in apt_stages],
                    'stage_count': len(apt_stages),
                    'total_events': total_events,
                    'max_risk_score': max_risk,
                    'risk_level': 'Critical',
                    'confidence': np.mean([p['confidence'] for p in apt_stages]),
                    'description': f"檢測到 {len(apt_stages)} 階段的 APT 攻擊鏈",
                    'recommendation': '🚨 Critical: 立即隔離此 IP，檢查受影響資產，進行深度威脅狩獵',
                    'patterns': apt_stages
                })

        return attack_chains

    def get_statistics(self, patterns: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        獲取攻擊模式統計

        Args:
            patterns: 檢測到的模式列表

        Returns:
            統計信息
        """
        if not patterns:
            return {}

        # 按類型統計
        type_counts = defaultdict(int)
        risk_level_counts = defaultdict(int)

        for p in patterns:
            type_counts[p['pattern_type']] += 1
            risk_level_counts[p['risk_level']] += 1

        # APT 攻擊計數
        apt_count = sum(1 for p in patterns if p['pattern_type'].startswith('apt_'))

        stats = {
            'total_patterns': len(patterns),
            'apt_patterns': apt_count,
            'pattern_distribution': dict(type_counts),
            'risk_distribution': dict(risk_level_counts),
            'using_ml_model': self.use_ml_model,
            'critical_count': risk_level_counts.get('Critical', 0),
            'high_count': risk_level_counts.get('High', 0)
        }

        return stats


def main():
    """測試 LSTM 攻擊檢測器"""
    logging.basicConfig(
        level=logging.INFO,
        format='%(levelname)s:%(name)s:%(message)s'
    )

    # 創建檢測器
    detector = LSTMAttackDetector()

    # 模擬 APT 攻擊時序數據
    print("\n🧪 測試案例 1: APT 偵查攻擊")
    apt_recon_events = []
    for i in range(25):
        apt_recon_events.append({
            'src_ip': '192.0.2.30',
            'risk_score': 15 + i * 0.8,  # 漸進上升
            'timestamp': f'2025-11-25T{10+i//2:02d}:{i%60:02d}:00Z',
            'attack_type': 'Port.Scan'
        })

    detector.update_time_series(apt_recon_events)
    patterns = detector.detect_patterns('192.0.2.30')

    for pattern in patterns:
        print(f"\n檢測到: {pattern['pattern_name']}")
        print(f"  風險等級: {pattern['risk_level']}")
        print(f"  置信度: {pattern['confidence']:.2%}")
        print(f"  建議: {pattern['recommendation']}")

    # 測試案例 2: 爆發式攻擊
    print("\n\n🧪 測試案例 2: 爆發式攻擊")
    burst_events = []
    for i in range(30):
        burst_events.append({
            'src_ip': '192.0.2.10',
            'risk_score': 60 + np.random.randint(-5, 5),
            'timestamp': f'2025-11-25T14:00:{i*2:02d}Z',
            'attack_type': 'SQL.Injection'
        })

    detector.update_time_series(burst_events)
    patterns = detector.detect_patterns('192.0.2.10')

    for pattern in patterns:
        print(f"\n檢測到: {pattern['pattern_name']}")
        print(f"  風險等級: {pattern['risk_level']}")
        print(f"  置信度: {pattern['confidence']:.2%}")
        print(f"  攻擊速率: {pattern.get('attack_rate', 'N/A')} 次/小時")

    # 統計信息
    all_patterns = detector.detect_patterns()
    stats = detector.get_statistics(all_patterns)
    print(f"\n\n📊 統計信息:")
    print(f"  檢測到模式: {stats['total_patterns']}")
    print(f"  APT 模式: {stats['apt_patterns']}")
    print(f"  Critical 級別: {stats['critical_count']}")
    print(f"  使用 ML 模型: {stats['using_ml_model']}")


if __name__ == '__main__':
    main()

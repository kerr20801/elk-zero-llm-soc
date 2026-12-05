#!/usr/bin/env python3
"""
Security AI Platform - Base Analyzer
基礎分析器類別 - 所有分析器的父類別
"""

import yaml
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Any
from elasticsearch import Elasticsearch
# Import RiskScorer for multi-dimensional risk scoring
try:
    from fusion.risk_scorer import RiskScorer
    RISK_SCORER_AVAILABLE = True
except ImportError:
    RISK_SCORER_AVAILABLE = False

# Import TelegramNotifier for threat alerts
try:
    from notifications.telegram_notifier import TelegramNotifier
    TELEGRAM_AVAILABLE = True
except ImportError:
    TELEGRAM_AVAILABLE = False


# 嘗試導入 AI 模型（如果可用）
try:
    import sys
    import os
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from ai_models.isolation_forest_detector import IsolationForestDetector
    AI_AVAILABLE = True
except ImportError:
    AI_AVAILABLE = False


class BaseAnalyzer:
    """
    基礎分析器類別
    所有日誌源分析器都繼承這個類別
    """

    def __init__(self, config_path='config/security_ai_config.yaml'):
        """初始化基礎分析器"""
        # 載入配置
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)

        # 設置日誌
        self.logger = logging.getLogger(self.__class__.__name__)

        # 連接 ES
        self.es = self._connect_es()

        # 子類別必須設定這些屬性
        self.index_pattern = None
        self.log_source_name = "Unknown"

        # AI 檢測器（如果可用）
        self.ai_detector = None

        # Initialize RiskScorer for multi-dimensional risk assessment
        self.risk_scorer = None
        if RISK_SCORER_AVAILABLE:
            try:
                self.risk_scorer = RiskScorer()
                self.logger.info("RiskScorer loaded successfully")
            except Exception as e:
                self.logger.warning(f"RiskScorer init failed: {e}")

        # Initialize TelegramNotifier for threat alerts
        self.telegram_notifier = None
        if TELEGRAM_AVAILABLE:
            try:
                tg_config = self.config.get('telegram', {})
                if tg_config.get('enabled', False):
                    self.telegram_notifier = TelegramNotifier(
                        bot_token=tg_config.get('bot_token', ''),
                        chat_id=tg_config.get('chat_id', ''),
                        enabled=True
                    )
                    self.logger.info("Telegram notifier initialized")
                    self.alert_levels = tg_config.get('alert_levels', ['critical', 'high'])
                else:
                    self.logger.info("Telegram notifications disabled in config")
            except Exception as e:
                self.logger.warning(f"Telegram notifier init failed: {e}")

        if AI_AVAILABLE:
            try:
                self.ai_detector = IsolationForestDetector()
                if self.ai_detector.model is not None:
                    self.logger.info("✅ AI 異常檢測模型已載入")
                else:
                    self.logger.info("⚠️  AI 模型未訓練，請先執行 train_ai_models.py")
            except Exception as e:
                self.logger.warning(f"AI 檢測器初始化失敗: {e}")

    def _connect_es(self) -> Elasticsearch:
        """連接 Elasticsearch"""
        es_config = self.config['elasticsearch']

        es_params = {
            'hosts': es_config['hosts']
        }

        if es_config.get('username'):
            es_params['basic_auth'] = (es_config['username'], es_config['password'])

        if es_config.get('ssl'):
            es_params['verify_certs'] = es_config.get('ssl_certificate_verification', True)

        try:
            es = Elasticsearch(**es_params)
            if es.ping():
                log_name = getattr(self, "log_source_name", "Unknown")
                self.logger.info(f"✅ {log_name} 已連接到 ES 集群")
                return es
            else:
                raise ConnectionError("無法 ping ES 集群")
        except Exception as e:
            self.logger.error(f"❌ ES 連接失敗: {e}")
            raise

    def analyze(self, time_window_minutes: int = 60, analysis_mode: str = 'rules') -> Dict[str, Any]:
        """
        執行分析（子類別必須實作）

        Args:
            time_window_minutes: 分析時間窗口（分鐘）
            analysis_mode: 分析模式 ('rules', 'ai', 'ml')

        Returns:
            分析結果字典
        """
        raise NotImplementedError("子類別必須實作 analyze() 方法")

    def get_base_query(self, time_window_minutes: int) -> Dict:
        """構建基礎時間範圍查詢"""
        now = datetime.now()
        start_time = now - timedelta(minutes=time_window_minutes)

        return {
            "bool": {
                "must": [
                    {"range": {"@timestamp": {"gte": start_time.isoformat(), "lte": now.isoformat()}}}
                ]
            }
        }

    def get_statistics(self, base_query: Dict) -> Dict:
        """獲取基礎統計資訊"""
        stats = {}

        try:
            count_result = self.es.count(
                index=self.index_pattern,
                body={"query": base_query}
            )
            stats['total_events'] = count_result['count']

        except Exception as e:
            self.logger.error(f"統計獲取失敗: {e}")
            stats['total_events'] = 0

        return stats

    def run_ai_detection(self, base_query: Dict) -> List[Dict]:
        """
        執行 AI 異常檢測

        Args:
            base_query: ES 查詢

        Returns:
            檢測到的異常列表
        """
        if not AI_AVAILABLE:
            self.logger.warning("⚠️  AI 模組未安裝，請安裝 scikit-learn")
            return []

        if self.ai_detector is None or self.ai_detector.model is None:
            self.logger.warning("⚠️  AI 模型未訓練，請先執行: python3 train_ai_models.py")
            return []

        try:
            self.logger.info("🤖 執行 AI 異常檢測...")

            # 從 ES 取得事件
            result = self.es.search(
                index=self.index_pattern,
                body={
                    "query": base_query,
                    "size": 1000  # 最多分析 1000 個事件
                }
            )

            events = [hit['_source'] for hit in result['hits']['hits']]

            if not events:
                self.logger.info("   無事件可分析")
                return []

            # 執行異常檢測
            anomalies = self.ai_detector.detect_anomalies(events)

            # Enhance with RiskScorer if available
            if self.risk_scorer and len(anomalies) > 0:
                self.logger.info(f"   Applying RiskScorer to {len(anomalies)} anomalies...")
                for anomaly in anomalies:
                    # Get anomaly score (IF score is typically negative)
                    if_score = abs(anomaly.get("anomaly_score", 0.5))
                    
                    # Calculate multi-dimensional risk score
                    risk_score = self.risk_scorer.calculate_risk_score(
                        anomaly_score=if_score,
                        xgboost_prob=0.0,  # Not available yet (Phase 2.2)
                        sequence_risk=0.0,  # LSTM not available yet (Phase 2.3)
                        ip_reputation=0.0   # Simple implementation for now
                    )
                    
                    # Get risk level
                    risk_level = self.risk_scorer.categorize_risk(risk_score)
                    
                    # Add to anomaly dict
                    anomaly["risk_score"] = risk_score
                    anomaly["risk_level"] = risk_level
                    anomaly["original_severity"] = anomaly.get("severity", "unknown")
                    
                    # Update severity based on risk level
                    if risk_level in ["critical", "high"]:
                        anomaly["severity"] = risk_level
                
                self.logger.info(f"   RiskScorer applied: {sum(1 for a in anomalies if a.get('risk_level') in ['critical', 'high'])} high/critical risks")

            # Send Telegram alerts for high/critical threats
            if self.telegram_notifier and len(anomalies) > 0:
                try:
                    alerts_sent = 0
                    for anomaly in anomalies:
                        risk_level = anomaly.get('risk_level', 'low')
                        if risk_level in getattr(self, 'alert_levels', ['critical', 'high']):
                            success = self.telegram_notifier.send_threat_alert(anomaly)
                            if success:
                                alerts_sent += 1

                    if alerts_sent > 0:
                        self.logger.info(f"   Telegram: {alerts_sent} alerts sent")
                except Exception as e:
                    self.logger.warning(f"Telegram notification failed: {e}")

            return anomalies

        except Exception as e:
            self.logger.error(f"AI 異常檢測失敗: {e}")
            return []

    def format_report(self, analysis_result: Dict) -> str:
        """格式化分析報告"""
        report = []
        report.append("\n" + "="*70)
        report.append(f"🛡️  {self.log_source_name} - 分析報告")
        report.append("="*70)
        report.append(f"\n⏰ 分析時間: {analysis_result.get('start_time', 'N/A')} ~ {analysis_result.get('end_time', 'N/A')}")
        report.append(f"📊 時間窗口: {analysis_result.get('time_window', 'N/A')}")

        # 統計
        stats = analysis_result.get('statistics', {})
        report.append(f"\n📈 事件統計:")
        report.append(f"   總事件數: {stats.get('total_events', 0)}")

        # 威脅摘要
        summary = analysis_result.get('summary', {})
        report.append(f"\n🚨 威脅摘要:")
        report.append(f"   總威脅數: {summary.get('total_threats', 0)}")
        report.append(f"   高危: {summary.get('high_severity', 0)}")
        report.append(f"   中危: {summary.get('medium_severity', 0)}")
        report.append(f"   低危: {summary.get('low_severity', 0)}")

        # 詳細威脅
        threats = analysis_result.get('threats_detected', [])
        if threats:
            report.append(f"\n⚠️  檢測到的威脅:")
            severity_icons = {'high': '🔴', 'medium': '🟠', 'low': '🟡'}

            for i, threat in enumerate(threats[:10], 1):
                icon = severity_icons.get(threat.get('severity', 'low'), '⚪')
                report.append(f"\n  {icon} 威脅 #{i}: {threat.get('type', 'Unknown')}")
                report.append(f"     嚴重度: {threat.get('severity', 'N/A').upper()}")
                report.append(f"     描述: {threat.get('description', 'N/A')}")
                report.append(f"     建議: {threat.get('recommendation', 'N/A')}")

            if len(threats) > 10:
                report.append(f"\n  ... 還有 {len(threats) - 10} 個威脅")

        report.append("\n" + "="*70 + "\n")

        return "\n".join(report)

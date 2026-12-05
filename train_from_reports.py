#!/usr/bin/env python3
"""
從歷史報告提取訓練數據並訓練 XGBoost 模型

功能：
1. 讀取 reports/*.json 歷史報告
2. 提取所有攻擊事件
3. 使用弱標記生成訓練數據
4. 訓練 XGBoost 模型
5. 保存模型供後續使用

作者：Security AI Platform Team
版本：v1.0
"""

import os
import json
import logging
from pathlib import Path
from typing import List, Dict, Any
from datetime import datetime
from risk_scorer import RiskScorer

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class ReportsTrainingDataExtractor:
    """從歷史報告提取訓練數據"""

    def __init__(self, reports_dir: str = "reports"):
        self.reports_dir = reports_dir
        self.scorer = RiskScorer()

    def extract_events_from_report(self, report_path: str) -> List[Dict[str, Any]]:
        """從單個報告文件提取事件"""
        try:
            with open(report_path, 'r', encoding='utf-8') as f:
                data = json.load(f)

            # 支持兩種格式：list 和 dict
            if isinstance(data, list):
                # 舊格式：直接是事件列表
                logger.info(f"✅ 從 {os.path.basename(report_path)} 提取 {len(data)} 個事件（列表格式）")
                return data

            if not isinstance(data, dict):
                logger.warning(f"⚠️  不支持的格式: {type(data)}")
                return []

            events = []

            # 1. 提取 IPS 攻擊事件（已評分）
            ips_attacks = data.get('ips_attacks', [])
            if isinstance(ips_attacks, list):
                for attack in ips_attacks:
                    # 這些事件已經有 risk_score, risk_features, risk_level
                    risk_score = attack.get('risk_score', 0)
                    if risk_score and risk_score > 0:
                        events.append({
                            'source': 'suricata',
                            'srcip': attack.get('sources', ['unknown'])[0] if attack.get('sources') else 'unknown',
                            'attack_name': attack.get('attack_type', 'Unknown'),
                            'severity': attack.get('severity', 'medium'),
                            'count': attack.get('count', 1),
                            'message': attack.get('attack_type', ''),
                            'threat_intel': attack.get('threat_intel', {}),
                            'is_known_attacker': len(attack.get('malicious_sources', [])) > 0,
                            'existing_risk_score': risk_score,
                            'existing_risk_features': attack.get('risk_features')
                        })

            # 2. NGINX 攻擊事件（目前結構是按攻擊類型分組的列表，沒有個別risk_score，跳過）
            # nginx攻擊已經包含在ips_attacks中，這裡不需要重複提取

            # 3. 提取 Auditbeat 可疑執行
            auditbeat = data.get('auditbeat_security', {})
            if isinstance(auditbeat, dict):
                suspicious = auditbeat.get('suspicious_execution', [])
                if isinstance(suspicious, list):
                    for event in suspicious:
                        # Auditbeat事件可能有評分
                        risk_score = event.get('risk_score', 0)
                        if risk_score and risk_score > 0:
                            events.append({
                                'source': 'auditbeat',
                                'srcip': 'localhost',
                                'attack_name': f"Suspicious: {event.get('process', 'unknown')}",
                                'severity': event.get('risk_level', 'medium').lower() if event.get('risk_level') else 'medium',
                                'count': event.get('count', 1),
                                'message': event.get('command', ''),
                                'threat_intel': {},
                                'existing_risk_score': risk_score,
                                'existing_risk_features': event.get('risk_features')
                            })

            # 4. 提取端口掃描
            port_scanning = data.get('port_scanning', [])
            if isinstance(port_scanning, list):
                for scan in port_scanning:
                    risk_score = scan.get('risk_score', 0)
                    if risk_score and risk_score > 0:
                        events.append({
                            'source': 'port_scan',
                            'srcip': scan.get('scanner_ip', 'unknown'),
                            'attack_name': 'Port Scanning',
                            'severity': scan.get('severity', 'medium'),
                            'count': scan.get('total_scans', 1),
                            'message': f"Scanned {scan.get('unique_ports', 0)} ports",
                            'threat_intel': scan.get('threat_intel', {}),
                            'existing_risk_score': risk_score,
                            'existing_risk_features': scan.get('risk_features')
                        })

            # 5. 提取攻擊鏈
            attack_chains = data.get('attack_chains', [])
            if isinstance(attack_chains, list):
                for chain in attack_chains:
                    risk_score = chain.get('risk_score', 0)
                    if risk_score and risk_score > 0:
                        attack_seq = chain.get('attack_sequence', [])
                        events.append({
                            'source': 'attack_chain',
                            'srcip': chain.get('source_ip', 'unknown'),
                            'attack_name': 'Attack Chain',
                            'severity': chain.get('severity', 'high'),
                            'count': len(attack_seq) if isinstance(attack_seq, list) else 1,
                            'message': ' -> '.join(attack_seq) if isinstance(attack_seq, list) else '',
                            'threat_intel': chain.get('threat_intel', {}),
                            'existing_risk_score': risk_score,
                            'existing_risk_features': chain.get('risk_features')
                        })

            logger.info(f"✅ 從 {os.path.basename(report_path)} 提取 {len(events)} 個事件")
            return events

        except Exception as e:
            logger.error(f"❌ 讀取報告失敗 {report_path}: {e}")
            return []

    def _map_nginx_severity(self, attack_type: str) -> str:
        """將 NGINX 攻擊類型映射到嚴重等級"""
        severity_map = {
            'SQL Injection': 'critical',
            'XSS': 'high',
            'Path Traversal': 'high',
            'Command Injection': 'critical',
            'XXE': 'high',
            'SSRF': 'high',
            'Scanner': 'medium',
            'Brute Force': 'medium',
            'Unknown': 'low'
        }
        return severity_map.get(attack_type, 'medium')

    def extract_all_events(self) -> List[Dict[str, Any]]:
        """從所有報告提取事件"""
        all_events = []

        # 查找所有 JSON 報告
        report_files = list(Path(self.reports_dir).glob("*.json"))

        if not report_files:
            logger.warning(f"⚠️  沒有找到報告文件: {self.reports_dir}/*.json")
            return []

        logger.info(f"📂 找到 {len(report_files)} 個報告文件")

        for report_file in sorted(report_files):
            events = self.extract_events_from_report(str(report_file))
            all_events.extend(events)

        logger.info(f"✅ 總計提取 {len(all_events)} 個事件")
        return all_events

    def generate_training_data(self, events: List[Dict[str, Any]]) -> int:
        """
        為事件生成訓練數據

        返回生成的樣本數
        """
        logger.info(f"🎓 開始生成訓練數據...")

        training_samples = []

        for event in events:
            # 提取特徵
            features = self.scorer.extract_features(event)

            # 使用弱標記生成分數
            # 如果事件已有評分（從high_risk_attacks來的），優先使用
            if 'existing_risk_score' in event and event['existing_risk_score']:
                score = event['existing_risk_score']
            else:
                score = self.scorer.calculate_weak_label(features)

            # 構建訓練樣本
            sample = {
                'features': features,
                'score': score,
                'timestamp': datetime.now().isoformat(),
                'source_event': {
                    'srcip': event.get('srcip', ''),
                    'attack_name': event.get('attack_name', ''),
                    'source': event.get('source', '')
                }
            }

            training_samples.append(sample)

        # 保存訓練數據
        if training_samples:
            cache_file = self.scorer.cache_file
            os.makedirs(os.path.dirname(cache_file), exist_ok=True)

            with open(cache_file, 'w', encoding='utf-8') as f:
                for sample in training_samples:
                    f.write(json.dumps(sample, ensure_ascii=False) + '\n')

            logger.info(f"✅ 已保存 {len(training_samples)} 筆訓練數據到 {cache_file}")

        return len(training_samples)

    def train_model(self, min_samples: int = 100) -> bool:
        """訓練 XGBoost 模型"""
        logger.info(f"🎓 開始訓練 XGBoost 模型...")

        # 調用 RiskScorer 的訓練方法
        success = self.scorer.train_model(min_samples=min_samples)

        if success:
            logger.info(f"✅ 模型訓練成功！")
        else:
            logger.error(f"❌ 模型訓練失敗")

        return success

    def run(self, min_samples: int = 20) -> Dict[str, Any]:
        """
        完整流程：提取數據 -> 生成訓練數據 -> 訓練模型

        Args:
            min_samples: 最小訓練樣本數（默認20，適合初期訓練）

        Returns:
            執行結果統計
        """
        logger.info("=" * 70)
        logger.info("📊 開始從歷史報告訓練 XGBoost 模型")
        logger.info("=" * 70)

        # 1. 提取事件
        events = self.extract_all_events()
        if not events:
            return {
                'success': False,
                'error': '沒有找到事件數據'
            }

        # 2. 生成訓練數據
        sample_count = self.generate_training_data(events)
        if sample_count < min_samples:
            return {
                'success': False,
                'error': f'訓練樣本不足: {sample_count} < {min_samples}',
                'events_extracted': len(events),
                'samples_generated': sample_count
            }

        # 3. 訓練模型
        train_success = self.train_model(min_samples=min_samples)

        result = {
            'success': train_success,
            'events_extracted': len(events),
            'samples_generated': sample_count,
            'model_trained': train_success,
            'model_path': self.scorer.model_path if train_success else None
        }

        logger.info("=" * 70)
        logger.info(f"📊 訓練完成")
        logger.info(f"  提取事件: {result['events_extracted']}")
        logger.info(f"  生成樣本: {result['samples_generated']}")
        logger.info(f"  訓練成功: {result['model_trained']}")
        if result['model_path']:
            logger.info(f"  模型路徑: {result['model_path']}")
        logger.info("=" * 70)

        return result


def main():
    """主程序"""
    extractor = ReportsTrainingDataExtractor(reports_dir="reports")

    # 執行訓練（降低最小樣本數到20）
    result = extractor.run(min_samples=20)

    if result['success']:
        print("\n✅ XGBoost 模型訓練成功！")
        print(f"   - 從 {result['events_extracted']} 個事件生成 {result['samples_generated']} 筆訓練數據")
        print(f"   - 模型已保存: {result['model_path']}")
        print(f"\n📌 下次執行分析時，將自動使用訓練好的模型進行評分")
    else:
        print(f"\n❌ 訓練失敗: {result.get('error', 'Unknown error')}")
        if 'samples_generated' in result:
            print(f"   - 已提取 {result['events_extracted']} 個事件")
            print(f"   - 已生成 {result['samples_generated']} 筆訓練數據")
            print(f"\n💡 提示：需要至少20筆樣本才能訓練模型")


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""
Attack Analyzer v3.7
攻擊分析器 - 智能攻擊分組、意圖分類、優先級排序
"""

import re
from typing import Dict, List, Any, Optional
from collections import defaultdict
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


class AttackGroup:
    """攻擊群組 - 代表一組相關的攻擊事件"""

    def __init__(self, group_id: str, attack_type: str):
        self.group_id = group_id
        self.attack_type = attack_type
        self.events = []
        self.source_ips = set()
        self.target_ips = set()
        self.target_ports = set()
        self.urls = set()
        self.intent = None
        self.relevance = 'UNKNOWN'
        self.risk_score = 0.0
        self.first_seen = None
        self.last_seen = None

    def add_event(self, event: Dict[str, Any]):
        """添加事件到群組"""
        self.events.append(event)
        self.source_ips.add(event.get('src_ip'))
        self.target_ips.add(event.get('dst_ip'))

        if event.get('dst_port'):
            self.target_ports.add(event.get('dst_port'))

        if event.get('url'):
            self.urls.add(event.get('url'))

        # 更新時間範圍
        timestamp = event.get('timestamp')
        if timestamp:
            if not self.first_seen or timestamp < self.first_seen:
                self.first_seen = timestamp
            if not self.last_seen or timestamp > self.last_seen:
                self.last_seen = timestamp

    def to_dict(self) -> Dict[str, Any]:
        """轉換為字典格式"""
        return {
            'group_id': self.group_id,
            'attack_type': self.attack_type,
            'event_count': len(self.events),
            'source_ips': list(self.source_ips),
            'target_ips': list(self.target_ips),
            'target_ports': list(self.target_ports),
            'urls': list(self.urls)[:10],  # 限制 URL 數量
            'intent': self.intent,
            'relevance': self.relevance,
            'risk_score': self.risk_score,
            'first_seen': self.first_seen,
            'last_seen': self.last_seen,
            'sample_events': self.events[:3]  # 保留 3 個樣本
        }


class AttackAnalyzer:
    """
    攻擊分析器 v3.7
    功能：
    1. 攻擊分組（按類型）
    2. 意圖分類（RCE, Webshell, SQL Injection, etc.）
    3. 相關性評估（基於資產 IP）
    4. 風險評分（0-100）
    """

    # 意圖分類規則（基於正則表達式）
    INTENT_PATTERNS = {
        'RCE': [
            r'eval-stdin\.php',
            r'/vendor/phpunit/',
            r'system\(',
            r'exec\(',
            r'Remote\.Code\.Execution',
            r'Command\.Injection',
        ],
        'Webshell': [
            r'\.php\?',
            r'shell\.php',
            r'cmd=',
            r'Webshell',
            r'backdoor',
        ],
        'IoT_Exploit': [
            r'/cgi-bin/',
            r'hnap',
            r'IoT\.',
            r'Router\.',
            r'/setup\.cgi',
        ],
        'SQL_Injection': [
            r'SQL\.Injection',
            r'union.*select',
            r'\'.*or.*1=1',
            r'\.php\?id=',
        ],
        'Path_Traversal': [
            r'\.\./\.\.',
            r'Path\.Traversal',
            r'Directory\.Traversal',
        ],
        'Brute_Force': [
            r'Brute\.Force',
            r'Dictionary\.Attack',
            r'Login\.Brute',
        ],
        'XSS': [
            r'Cross\.Site\.Scripting',
            r'XSS',
            r'<script>',
        ],
        'Buffer_Overflow': [
            r'Buffer\.Overflow',
            r'Stack\.Overflow',
        ],
        'Reconnaissance': [
            r'Scan',
            r'Probe',
            r'Discovery',
        ],
    }

    # 意圖嚴重性分數（用於風險計算）
    INTENT_SEVERITY = {
        'RCE': 40,
        'Webshell': 35,
        'SQL_Injection': 30,
        'Buffer_Overflow': 30,
        'Path_Traversal': 25,
        'IoT_Exploit': 25,
        'Brute_Force': 20,
        'XSS': 15,
        'Reconnaissance': 10,
        'Unknown': 5,
    }

    def __init__(self, asset_ips: List[str] = None):
        """
        初始化攻擊分析器

        Args:
            asset_ips: 已知資產 IP 列表（用於相關性計算）
        """
        self.asset_ips = set(asset_ips or [])
        logger.info(f"✅ 攻擊分析器已初始化，已知資產: {len(self.asset_ips)} 個")

    def group_attacks(self, attacks: List[Dict[str, Any]]) -> List[AttackGroup]:
        """
        將攻擊事件分組

        Args:
            attacks: 攻擊事件列表（來自 analyze_ips_attacks）

        Returns:
            攻擊群組列表
        """
        logger.info(f"🔍 開始分析 {len(attacks)} 個攻擊類型...")

        groups = []

        for attack in attacks:
            attack_type = attack.get('attack_type', 'Unknown')

            # 創建群組
            group = AttackGroup(
                group_id=f"AG_{len(groups)+1:03d}",
                attack_type=attack_type
            )

            # 添加所有事件到群組
            for event in attack.get('sample_events', []):
                group.add_event(event)

            # 分類意圖
            group.intent = self._classify_intent(attack_type, attack.get('sample_events', []))

            # 計算相關性
            group.relevance = self._calculate_relevance(group)

            # 計算風險分數
            group.risk_score = self._calculate_risk_score(group)

            groups.append(group)

        # 按風險分數排序
        groups.sort(key=lambda g: g.risk_score, reverse=True)

        logger.info(f"✅ 完成分組，共 {len(groups)} 個攻擊群組")
        return groups

    def _classify_intent(self, attack_type: str, events: List[Dict]) -> str:
        """
        分類攻擊意圖

        Args:
            attack_type: 攻擊類型名稱
            events: 事件樣本

        Returns:
            意圖標籤（RCE, Webshell, etc.）
        """
        # 收集所有文本進行匹配
        text_to_match = attack_type

        # 添加 URL 信息
        for event in events[:5]:  # 只檢查前 5 個事件
            url = event.get('url', '')
            if url:
                text_to_match += ' ' + url

        # 遍歷意圖規則
        for intent, patterns in self.INTENT_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, text_to_match, re.IGNORECASE):
                    return intent

        return 'Unknown'

    def _calculate_relevance(self, group: AttackGroup) -> str:
        """
        計算攻擊相關性（是否針對已知資產）

        Args:
            group: 攻擊群組

        Returns:
            相關性等級：HIGH, MEDIUM, LOW, NONE
        """
        if not self.asset_ips:
            return 'UNKNOWN'

        # 檢查目標 IP 是否在已知資產中
        targeted_assets = group.target_ips & self.asset_ips

        if len(targeted_assets) >= 3:
            return 'HIGH'
        elif len(targeted_assets) >= 1:
            return 'MEDIUM'
        elif group.target_ips:
            # 有目標但不在已知資產中
            return 'LOW'
        else:
            return 'NONE'

    def _calculate_risk_score(self, group: AttackGroup) -> float:
        """
        計算風險分數（0-100）

        考慮因素：
        1. 事件數量（max 30 分）
        2. 意圖嚴重性（max 40 分）
        3. 相關性（max 20 分）
        4. 來源 IP 多樣性（max 10 分）

        Args:
            group: 攻擊群組

        Returns:
            風險分數（0-100）
        """
        score = 0.0

        # 1. 事件數量分數（最多 30 分）
        event_count = len(group.events)
        event_score = min(event_count / 10.0 * 30, 30.0)
        score += event_score

        # 2. 意圖嚴重性分數（最多 40 分）
        intent_score = self.INTENT_SEVERITY.get(group.intent, 5)
        score += intent_score

        # 3. 相關性分數（最多 20 分）
        relevance_scores = {
            'HIGH': 20,
            'MEDIUM': 15,
            'LOW': 10,
            'NONE': 0,
            'UNKNOWN': 5
        }
        score += relevance_scores.get(group.relevance, 5)

        # 4. 來源 IP 多樣性分數（最多 10 分）
        source_diversity = min(len(group.source_ips) / 5.0 * 10, 10.0)
        score += source_diversity

        return min(score, 100.0)

    def get_priority_groups(self, groups: List[AttackGroup], top_n: int = 10) -> List[AttackGroup]:
        """
        獲取優先級最高的攻擊群組

        Args:
            groups: 攻擊群組列表
            top_n: 返回數量

        Returns:
            高優先級群組
        """
        return sorted(groups, key=lambda g: g.risk_score, reverse=True)[:top_n]

    def get_statistics(self, groups: List[AttackGroup]) -> Dict[str, Any]:
        """
        獲取統計信息

        Args:
            groups: 攻擊群組列表

        Returns:
            統計數據
        """
        total_events = sum(len(g.events) for g in groups)
        total_sources = len(set(ip for g in groups for ip in g.source_ips))
        total_targets = len(set(ip for g in groups for ip in g.target_ips))

        # 意圖分布
        intent_distribution = defaultdict(int)
        for g in groups:
            intent_distribution[g.intent] += 1

        # 相關性分布
        relevance_distribution = defaultdict(int)
        for g in groups:
            relevance_distribution[g.relevance] += 1

        return {
            'total_groups': len(groups),
            'total_events': total_events,
            'total_source_ips': total_sources,
            'total_target_ips': total_targets,
            'intent_distribution': dict(intent_distribution),
            'relevance_distribution': dict(relevance_distribution),
            'avg_risk_score': sum(g.risk_score for g in groups) / len(groups) if groups else 0,
            'max_risk_score': max((g.risk_score for g in groups), default=0),
        }


# 便利函數
def analyze_attacks(attacks: List[Dict[str, Any]], asset_ips: List[str] = None) -> tuple:
    """
    便利函數：分析攻擊並返回群組和統計

    Args:
        attacks: 攻擊列表
        asset_ips: 資產 IP 列表

    Returns:
        (groups, statistics)
    """
    analyzer = AttackAnalyzer(asset_ips=asset_ips)
    groups = analyzer.group_attacks(attacks)
    stats = analyzer.get_statistics(groups)
    return groups, stats

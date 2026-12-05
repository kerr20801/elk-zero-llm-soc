#!/usr/bin/env python3
"""
威脅情報整合模組 - v3.5
支援多個威脅情報源，可降級運作（無 API key 也能用）
"""

import requests
import logging
import time
from typing import Dict, Any, Optional, List
from datetime import datetime, timedelta
import json
import os

logger = logging.getLogger(__name__)


class ThreatIntelligence:
    """
    威脅情報整合器
    支援多個情報源，自動降級，有 key 就用，沒 key 就跳過
    """

    def __init__(self, config: Dict[str, Any] = None):
        """
        初始化威脅情報整合器

        Args:
            config: 配置字典，包含 API keys（可選）
        """
        self.config = config or {}
        self.cache = {}  # 簡單的記憶體快取
        self.cache_ttl = 3600  # 快取 1 小時

        # API 配置
        self.abuseipdb_key = self.config.get('abuseipdb_api_key', '')
        self.otx_key = self.config.get('otx_api_key', '')
        self.virustotal_key = self.config.get('virustotal_api_key', '')

        # 統計
        self.stats = {
            'abuseipdb_queries': 0,
            'otx_queries': 0,
            'virustotal_queries': 0,
            'cache_hits': 0,
            'total_queries': 0
        }

        # 可用性檢查
        self.available_sources = self._check_available_sources()
        logger.info(f"✅ 威脅情報整合器已初始化，可用源: {', '.join(self.available_sources)}")

    def _check_available_sources(self) -> List[str]:
        """檢查哪些情報源可用"""
        sources = []

        if self.abuseipdb_key:
            sources.append('AbuseIPDB')
        if self.otx_key:
            sources.append('AlienVault OTX')
        if self.virustotal_key:
            sources.append('VirusTotal')

        # 總是可用的免費源
        sources.append('Blocklist.de')
        sources.append('IPVoid')

        return sources

    def _get_cache_key(self, source: str, identifier: str) -> str:
        """生成快取鍵"""
        return f"{source}:{identifier}"

    def _check_cache(self, cache_key: str) -> Optional[Dict[str, Any]]:
        """檢查快取"""
        if cache_key in self.cache:
            cached_data, cached_time = self.cache[cache_key]
            if time.time() - cached_time < self.cache_ttl:
                self.stats['cache_hits'] += 1
                return cached_data
        return None

    def _save_cache(self, cache_key: str, data: Dict[str, Any]):
        """保存到快取"""
        self.cache[cache_key] = (data, time.time())

    def lookup_ip(self, ip: str) -> Dict[str, Any]:
        """
        查詢 IP 威脅情報（整合所有可用源）

        Args:
            ip: IP 地址

        Returns:
            威脅情報結果
        """
        self.stats['total_queries'] += 1

        result = {
            'ip': ip,
            'is_malicious': False,
            'threat_score': 0,  # 0-100
            'threat_level': 'clean',  # clean/low/medium/high/critical
            'sources': [],
            'tags': [],
            'reports': []
        }

        # 1. AbuseIPDB（需要 API key）
        if self.abuseipdb_key:
            abuseipdb_data = self._query_abuseipdb(ip)
            if abuseipdb_data:
                result['sources'].append('AbuseIPDB')
                result['threat_score'] = max(result['threat_score'], abuseipdb_data.get('abuseConfidenceScore', 0))
                if abuseipdb_data.get('totalReports', 0) > 0:
                    result['is_malicious'] = True
                    result['tags'].extend(abuseipdb_data.get('usageType', '').split(','))

        # 2. AlienVault OTX（需要 API key）
        if self.otx_key:
            otx_data = self._query_otx(ip)
            if otx_data:
                result['sources'].append('AlienVault OTX')
                if otx_data.get('pulse_count', 0) > 0:
                    result['is_malicious'] = True
                    result['threat_score'] = max(result['threat_score'], 70)
                    result['tags'].append('OTX_Pulse')

        # 3. VirusTotal（需要 API key）
        if self.virustotal_key:
            vt_data = self._query_virustotal(ip)
            if vt_data:
                result['sources'].append('VirusTotal')
                malicious_count = vt_data.get('malicious', 0)
                if malicious_count > 0:
                    result['is_malicious'] = True
                    result['threat_score'] = max(result['threat_score'], min(malicious_count * 10, 100))

        # 4. Blocklist.de（免費，無需 API key）
        blocklist_data = self._query_blocklist_de(ip)
        if blocklist_data and blocklist_data.get('listed'):
            result['sources'].append('Blocklist.de')
            result['is_malicious'] = True
            result['threat_score'] = max(result['threat_score'], 60)
            result['tags'].append('Blocklist')

        # 5. IPVoid（免費，無需 API key，網頁抓取）
        # 注意：為了避免被封，這個暫時關閉，可以手動啟用
        # ipvoid_data = self._query_ipvoid(ip)

        # 計算威脅等級
        result['threat_level'] = self._calculate_threat_level(result['threat_score'])

        # 去重標籤
        result['tags'] = list(set([t.strip() for t in result['tags'] if t.strip()]))

        return result

    def _query_abuseipdb(self, ip: str) -> Optional[Dict[str, Any]]:
        """查詢 AbuseIPDB"""
        cache_key = self._get_cache_key('abuseipdb', ip)
        cached = self._check_cache(cache_key)
        if cached:
            return cached

        try:
            self.stats['abuseipdb_queries'] += 1
            headers = {
                'Key': self.abuseipdb_key,
                'Accept': 'application/json'
            }
            params = {
                'ipAddress': ip,
                'maxAgeInDays': 90,
                'verbose': ''
            }

            response = requests.get(
                'https://api.abuseipdb.com/api/v2/check',
                headers=headers,
                params=params,
                timeout=15  # v3.5: 增加 timeout
            )

            if response.status_code == 200:
                data = response.json().get('data', {})
                self._save_cache(cache_key, data)
                return data
            else:
                logger.warning(f"AbuseIPDB query failed: {response.status_code}")
                return None

        except Exception as e:
            logger.error(f"AbuseIPDB error: {e}")
            return None

    def _query_otx(self, ip: str) -> Optional[Dict[str, Any]]:
        """查詢 AlienVault OTX"""
        cache_key = self._get_cache_key('otx', ip)
        cached = self._check_cache(cache_key)
        if cached:
            return cached

        try:
            self.stats['otx_queries'] += 1
            headers = {
                'X-OTX-API-KEY': self.otx_key
            }

            response = requests.get(
                f'https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general',
                headers=headers,
                timeout=15  # v3.5: 增加 timeout 避免超時
            )

            if response.status_code == 200:
                data = response.json()
                self._save_cache(cache_key, data)
                return data
            else:
                logger.warning(f"OTX query failed: {response.status_code}")
                return None

        except Exception as e:
            logger.error(f"OTX error: {e}")
            return None

    def _query_virustotal(self, ip: str) -> Optional[Dict[str, Any]]:
        """查詢 VirusTotal"""
        cache_key = self._get_cache_key('virustotal', ip)
        cached = self._check_cache(cache_key)
        if cached:
            return cached

        try:
            self.stats['virustotal_queries'] += 1
            headers = {
                'x-apikey': self.virustotal_key
            }

            response = requests.get(
                f'https://www.virustotal.com/api/v3/ip_addresses/{ip}',
                headers=headers,
                timeout=15  # v3.5: 增加 timeout
            )

            if response.status_code == 200:
                data = response.json()
                stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                result = {
                    'malicious': stats.get('malicious', 0),
                    'suspicious': stats.get('suspicious', 0),
                    'harmless': stats.get('harmless', 0)
                }
                self._save_cache(cache_key, result)
                return result
            else:
                logger.warning(f"VirusTotal query failed: {response.status_code}")
                return None

        except Exception as e:
            logger.error(f"VirusTotal error: {e}")
            return None

    def _query_blocklist_de(self, ip: str) -> Optional[Dict[str, Any]]:
        """
        查詢 Blocklist.de（免費，無需 API key）
        這是一個開放的黑名單資料庫
        """
        cache_key = self._get_cache_key('blocklist', ip)
        cached = self._check_cache(cache_key)
        if cached:
            return cached

        try:
            # Blocklist.de 提供 DNS 查詢方式
            # 如果 IP 在黑名單中，DNS 查詢會返回結果
            import socket

            # 反轉 IP（例如 1.2.3.4 → 4.3.2.1）
            reversed_ip = '.'.join(reversed(ip.split('.')))
            query = f"{reversed_ip}.all.bl.blocklist.de"

            try:
                socket.gethostbyname(query)
                # 如果能解析，說明在黑名單中
                result = {'listed': True, 'source': 'blocklist.de'}
                self._save_cache(cache_key, result)
                return result
            except socket.gaierror:
                # 無法解析，說明不在黑名單中
                result = {'listed': False, 'source': 'blocklist.de'}
                self._save_cache(cache_key, result)
                return result

        except Exception as e:
            logger.debug(f"Blocklist.de error (可忽略): {e}")
            return {'listed': False, 'source': 'blocklist.de'}

    def _calculate_threat_level(self, score: int) -> str:
        """根據分數計算威脅等級"""
        if score >= 80:
            return 'critical'
        elif score >= 60:
            return 'high'
        elif score >= 40:
            return 'medium'
        elif score >= 20:
            return 'low'
        else:
            return 'clean'

    def batch_lookup(self, ips: List[str], max_queries: int = 50) -> Dict[str, Dict[str, Any]]:
        """
        批量查詢 IP

        Args:
            ips: IP 列表
            max_queries: 最大查詢數量（避免超過 API 限制）

        Returns:
            {ip: threat_data}
        """
        results = {}
        count = 0

        for ip in ips:
            if count >= max_queries:
                logger.warning(f"達到最大查詢數量限制 ({max_queries})，停止查詢")
                break

            results[ip] = self.lookup_ip(ip)
            count += 1

            # 避免 API rate limit（每個 IP 間隔 0.5 秒）
            if count < len(ips) and count < max_queries:
                time.sleep(0.5)

        return results

    def get_stats(self) -> Dict[str, Any]:
        """獲取統計信息"""
        return {
            **self.stats,
            'available_sources': self.available_sources,
            'cache_size': len(self.cache)
        }

    def enrich_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        為事件添加威脅情報

        Args:
            event: 標準化事件

        Returns:
            添加了威脅情報的事件
        """
        # 查詢來源 IP
        if event.get('src_ip') and event['src_ip'] != 'unknown':
            src_intel = self.lookup_ip(event['src_ip'])
            event['src_threat_level'] = src_intel['threat_level']
            event['src_threat_score'] = src_intel['threat_score']
            event['src_is_malicious'] = src_intel['is_malicious']
            event['src_threat_tags'] = src_intel['tags']

        # 查詢目標 IP（如果是外部 IP）
        dst_ip = event.get('dst_ip', '')
        if dst_ip and dst_ip != 'unknown' and not self._is_private_ip(dst_ip):
            dst_intel = self.lookup_ip(dst_ip)
            event['dst_threat_level'] = dst_intel['threat_level']
            event['dst_threat_score'] = dst_intel['threat_score']
            event['dst_is_malicious'] = dst_intel['is_malicious']
            event['dst_threat_tags'] = dst_intel['tags']

        return event

    def _is_private_ip(self, ip: str) -> bool:
        """檢查是否為私有 IP"""
        try:
            parts = [int(p) for p in ip.split('.')]
            if parts[0] == 10:
                return True
            if parts[0] == 172 and 16 <= parts[1] <= 31:
                return True
            if parts[0] == 192 and parts[1] == 168:
                return True
            return False
        except:
            return False


# 單例模式（可選）
_threat_intel_instance = None

def get_threat_intelligence(config: Dict[str, Any] = None) -> ThreatIntelligence:
    """獲取威脅情報單例"""
    global _threat_intel_instance
    if _threat_intel_instance is None:
        _threat_intel_instance = ThreatIntelligence(config)
    return _threat_intel_instance

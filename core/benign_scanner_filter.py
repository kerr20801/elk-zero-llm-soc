#!/usr/bin/env python3
"""
Benign Scanner Filter
識別並標註已知的安全研究機構和掃描服務
"""

from typing import List, Dict, Any


class BenignScannerFilter:
    """良性掃描器過濾器"""
    
    # 已知良性掃描器特徵（組織名稱關鍵字）
    BENIGN_PATTERNS = {
        'censys': ['Censys', 'censys', 'University of Michigan'],
        'shadowserver': ['Shadowserver', 'shadowserver'],
        'shodan': ['Shodan', 'shodan'],
        'rapid7': ['Rapid7', 'rapid7'],
        'binaryedge': ['BinaryEdge', 'binaryedge'],
        'onyphe': ['ONYPHE', 'onyphe'],
        'internet_census': ['Internet Census'],
        'research': ['Research', 'University', 'DoD', 'Department of Defense']
    }
    
    def is_benign_scanner(self, ip_info: Dict[str, Any]) -> tuple:
        """
        檢查 IP 是否為已知良性掃描器
        
        Args:
            ip_info: IP 相關信息（可包含 ASN, org name, etc.）
            
        Returns:
            (is_benign: bool, scanner_type: str or None)
        """
        # 檢查 ASN 組織名稱
        asn_org = ip_info.get('asn_org', '')
        
        for scanner_type, patterns in self.BENIGN_PATTERNS.items():
            for pattern in patterns:
                if pattern.lower() in asn_org.lower():
                    return (True, scanner_type)
        
        return (False, None)
    
    def filter_and_classify(self, sources: List[Dict]) -> Dict[str, List]:
        """
        將來源分類為良性和惡意
        
        Args:
            sources: 來源 IP 列表，每個包含 IP 和相關信息
            
        Returns:
            {'benign': [...], 'malicious': [...]}
        """
        benign = []
        malicious = []
        
        for source in sources:
            is_benign, scanner_type = self.is_benign_scanner(source)
            
            if is_benign:
                source['scanner_type'] = scanner_type
                source['is_benign'] = True
                benign.append(source)
            else:
                source['is_benign'] = False
                malicious.append(source)
        
        return {
            'benign': benign,
            'malicious': malicious
        }

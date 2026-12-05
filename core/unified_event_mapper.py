#!/usr/bin/env python3
"""
統一事件映射器 - v4.0 核心組件
將所有不同格式的日誌統一成標準格式
"""

from datetime import datetime
from typing import Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)


class UnifiedEventMapper:
    """
    統一事件映射器
    將 IPS/Traffic/VPN/NetFlow 等不同格式的日誌統一成標準 schema
    """

    # 標準事件 Schema
    STANDARD_SCHEMA = {
        "@timestamp": str,      # ISO 8601 時間戳
        "src_ip": str,          # 來源 IP
        "dst_ip": str,          # 目標 IP
        "src_port": int,        # 來源端口
        "dst_port": int,        # 目標端口
        "severity": str,        # critical/high/medium/low/info
        "log_type": str,        # ips/vpn/traffic/netflow
        "event_type": str,      # exploit/login/scan/blocked/anomaly
        "attack": str,          # 攻擊類型（可為 None）
        "asset_src": str,       # 來源資產名稱
        "asset_dst": str,       # 目標資產名稱
        "action": str,          # allow/deny/dropped
        "proto": str,           # tcp/udp/icmp
        "bytes_sent": int,      # 發送字節數
        "bytes_recv": int,      # 接收字節數
        "user": str,            # 用戶名（VPN）
        "message": str          # 原始訊息
    }

    # 嚴重性映射
    SEVERITY_MAP = {
        "critical": "critical",
        "high": "high",
        "medium": "medium",
        "low": "low",
        "info": "info",
        "informational": "info",
        "information": "info",
        "warning": "medium",
        "error": "high",
        "alert": "high"
    }

    # 協議映射（數字 → 名稱）
    PROTO_MAP = {
        1: "icmp",
        6: "tcp",
        17: "udp",
        47: "gre",
        50: "esp",
        51: "ah",
        58: "icmpv6"
    }

    # 高危端口
    HIGH_RISK_PORTS = [22, 23, 445, 3389, 1433, 3306, 5432, 6379, 27017]

    def __init__(self, asset_map_getter=None):
        """
        初始化映射器

        Args:
            asset_map_getter: 資產映射獲取函數，接收 IP 返回資產信息
        """
        self.get_asset_info = asset_map_getter or self._default_asset_getter

    def _default_asset_getter(self, ip: str) -> Dict[str, str]:
        """默認資產獲取器"""
        return {
            "name": ip,
            "type": "unknown",
            "risk_level": "medium"
        }

    def normalize_event(self, raw_event: Dict[str, Any], log_type: str = None) -> Dict[str, Any]:
        """
        自動檢測並標準化事件

        Args:
            raw_event: 原始事件
            log_type: 日誌類型（如果已知）

        Returns:
            標準化事件
        """
        # 自動檢測日誌類型
        if log_type is None:
            log_type = self._detect_log_type(raw_event)

        # 根據類型調用對應的標準化函數
        if log_type == "ips" or log_type == "utm":
            return self.normalize_ips_event(raw_event)
        elif log_type == "traffic":
            return self.normalize_traffic_event(raw_event)
        elif log_type == "vpn" or log_type == "event":
            return self.normalize_vpn_event(raw_event)
        elif log_type == "netflow":
            return self.normalize_netflow_event(raw_event)
        else:
            logger.warning(f"Unknown log type: {log_type}")
            return self._create_base_event(raw_event, "unknown")

    def _detect_log_type(self, event: Dict[str, Any]) -> str:
        """自動檢測日誌類型"""
        event_type = event.get("type", "").lower()

        if event_type == "utm" or "attack" in event:
            return "ips"
        elif event_type == "traffic":
            return "traffic"
        elif event_type == "event" or "tunnelip" in event or "user" in event:
            return "vpn"
        elif "flow" in event_type or "netflow" in event_type:
            return "netflow"

        return "unknown"

    def normalize_ips_event(self, raw_event: Dict[str, Any]) -> Dict[str, Any]:
        """
        標準化 IPS 事件

        原始格式:
        {
            "@timestamp": "2025-11-19T14:54:28.000Z",
            "srcip": "162.243.100.148",
            "dstip": "192.0.2.10",
            "srcport": 57486,
            "dstport": 80,
            "severity": "high",
            "attack": "SystemBC.Botnet",
            "type": "utm",
            "action": "dropped"
        }
        """
        return {
            "@timestamp": raw_event.get("@timestamp"),
            "src_ip": raw_event.get("srcip", "unknown"),
            "dst_ip": raw_event.get("dstip", "unknown"),
            "src_port": int(raw_event.get("srcport", 0) or 0),
            "dst_port": int(raw_event.get("dstport", 0) or 0),
            "severity": self._map_severity(raw_event.get("severity", "info")),
            "log_type": "ips",
            "event_type": "exploit",
            "attack": raw_event.get("attack", "Unknown Attack"),
            "asset_src": self.get_asset_info(raw_event.get("srcip", "")),
            "asset_dst": self.get_asset_info(raw_event.get("dstip", "")),
            "action": raw_event.get("action", "unknown"),
            "proto": self._map_proto(raw_event.get("proto")),
            "bytes_sent": int(raw_event.get("sentbyte", 0) or 0),
            "bytes_recv": int(raw_event.get("rcvdbyte", 0) or 0),
            "user": None,
            "message": raw_event.get("msg", ""),
            # 保留原始事件用於調試
            "_raw": raw_event
        }

    def normalize_traffic_event(self, raw_event: Dict[str, Any]) -> Dict[str, Any]:
        """
        標準化 Traffic 事件

        原始格式:
        {
            "@timestamp": "2025-11-19T14:13:06.000Z",
            "srcip": "192.0.2.10",
            "dstip": "8.8.8.8",
            "srcport": 52101,
            "dstport": 53,
            "action": "dns",
            "type": "traffic",
            "proto": 17,
            "sentbyte": 1024,
            "rcvdbyte": 2048
        }
        """
        return {
            "@timestamp": raw_event.get("@timestamp"),
            "src_ip": raw_event.get("srcip", "unknown"),
            "dst_ip": raw_event.get("dstip", "unknown"),
            "src_port": int(raw_event.get("srcport", 0) or 0),
            "dst_port": int(raw_event.get("dstport", 0) or 0),
            "severity": self._infer_traffic_severity(raw_event),
            "log_type": "traffic",
            "event_type": self._classify_traffic_event(raw_event),
            "attack": None,
            "asset_src": self.get_asset_info(raw_event.get("srcip", "")),
            "asset_dst": self.get_asset_info(raw_event.get("dstip", "")),
            "action": raw_event.get("action", "allow"),
            "proto": self._map_proto(raw_event.get("proto")),
            "bytes_sent": int(raw_event.get("sentbyte", 0) or 0),
            "bytes_recv": int(raw_event.get("rcvdbyte", 0) or 0),
            "user": None,
            "message": "",
            "_raw": raw_event
        }

    def normalize_vpn_event(self, raw_event: Dict[str, Any]) -> Dict[str, Any]:
        """
        標準化 VPN 事件

        原始格式:
        {
            "@timestamp": "2025-11-13T23:50:49.000Z",
            "user": "218.32.249.125",
            "remip": "218.32.249.125",
            "tunnelip": "N/A",
            "action": "tunnel-stats",
            "type": "event",
            "msg": "VPN login successful"
        }
        """
        return {
            "@timestamp": raw_event.get("@timestamp"),
            "src_ip": raw_event.get("remip", "unknown"),
            "dst_ip": raw_event.get("tunnelip", "VPN Gateway"),
            "src_port": 0,
            "dst_port": 0,
            "severity": self._infer_vpn_severity(raw_event),
            "log_type": "vpn",
            "event_type": self._classify_vpn_event(raw_event),
            "attack": None,
            "asset_src": "External",
            "asset_dst": "VPN Gateway",
            "action": raw_event.get("action", "unknown"),
            "proto": "vpn",
            "bytes_sent": int(raw_event.get("sentbyte", 0) or 0),
            "bytes_recv": int(raw_event.get("rcvdbyte", 0) or 0),
            "user": raw_event.get("user", "unknown"),
            "message": raw_event.get("msg", ""),
            "_raw": raw_event
        }

    def normalize_netflow_event(self, raw_event: Dict[str, Any]) -> Dict[str, Any]:
        """
        標準化 NetFlow 事件（為未來準備）

        NetFlow 通常有:
        - src_ip/dst_ip
        - src_port/dst_port
        - bytes/packets
        - protocol
        """
        return {
            "@timestamp": raw_event.get("@timestamp") or raw_event.get("timestamp"),
            "src_ip": raw_event.get("src_ip") or raw_event.get("srcip", "unknown"),
            "dst_ip": raw_event.get("dst_ip") or raw_event.get("dstip", "unknown"),
            "src_port": int(raw_event.get("src_port", 0) or raw_event.get("srcport", 0) or 0),
            "dst_port": int(raw_event.get("dst_port", 0) or raw_event.get("dstport", 0) or 0),
            "severity": "info",  # NetFlow 預設為 info
            "log_type": "netflow",
            "event_type": "flow",
            "attack": None,
            "asset_src": self.get_asset_info(raw_event.get("src_ip") or raw_event.get("srcip", "")),
            "asset_dst": self.get_asset_info(raw_event.get("dst_ip") or raw_event.get("dstip", "")),
            "action": "allow",
            "proto": self._map_proto(raw_event.get("protocol") or raw_event.get("proto")),
            "bytes_sent": int(raw_event.get("bytes", 0) or raw_event.get("in_bytes", 0) or 0),
            "bytes_recv": int(raw_event.get("out_bytes", 0) or 0),
            "user": None,
            "message": "",
            "_raw": raw_event
        }

    def _create_base_event(self, raw_event: Dict[str, Any], log_type: str) -> Dict[str, Any]:
        """創建基礎事件（當無法識別類型時）"""
        return {
            "@timestamp": raw_event.get("@timestamp"),
            "src_ip": "unknown",
            "dst_ip": "unknown",
            "src_port": 0,
            "dst_port": 0,
            "severity": "info",
            "log_type": log_type,
            "event_type": "unknown",
            "attack": None,
            "asset_src": "Unknown",
            "asset_dst": "Unknown",
            "action": "unknown",
            "proto": "unknown",
            "bytes_sent": 0,
            "bytes_recv": 0,
            "user": None,
            "message": str(raw_event),
            "_raw": raw_event
        }

    def _map_severity(self, severity: str) -> str:
        """映射嚴重性等級"""
        if not severity:
            return "info"
        return self.SEVERITY_MAP.get(severity.lower(), "info")

    def _infer_traffic_severity(self, event: Dict[str, Any]) -> str:
        """推斷 Traffic 事件的嚴重性"""
        action = event.get("action", "").lower()
        dst_port = int(event.get("dstport", 0) or 0)

        # 封鎖的流量
        if action == "deny" or action == "block":
            return "medium"

        # 高危端口的允許流量
        if action == "allow" and dst_port in self.HIGH_RISK_PORTS:
            return "low"

        return "info"

    def _classify_traffic_event(self, event: Dict[str, Any]) -> str:
        """分類 Traffic 事件類型"""
        action = event.get("action", "").lower()
        dst_port = int(event.get("dstport", 0) or 0)

        if action == "deny" or action == "block":
            return "blocked"
        elif dst_port in [22, 23, 3389]:
            return "remote_access"
        elif dst_port in [80, 443, 8080, 8443]:
            return "web_traffic"
        elif dst_port in [445, 139]:
            return "smb_traffic"
        elif dst_port == 53:
            return "dns_query"
        else:
            return "normal"

    def _infer_vpn_severity(self, event: Dict[str, Any]) -> str:
        """推斷 VPN 事件的嚴重性"""
        msg = event.get("msg", "").lower()
        action = event.get("action", "").lower()

        if "fail" in msg or "error" in msg or "denied" in msg:
            return "high"
        elif "success" in msg or "login" in msg or "connected" in msg:
            return "low"
        elif "logout" in msg or "disconnect" in msg:
            return "info"

        return "info"

    def _classify_vpn_event(self, event: Dict[str, Any]) -> str:
        """分類 VPN 事件類型"""
        msg = event.get("msg", "").lower()
        action = event.get("action", "").lower()

        if "login" in msg or "logon" in msg or "connected" in msg:
            return "login"
        elif "logout" in msg or "logoff" in msg or "disconnect" in msg:
            return "logout"
        elif "fail" in msg or "error" in msg:
            return "login_failed"
        elif "tunnel" in action:
            return "vpn_tunnel"
        else:
            return "vpn_activity"

    def _map_proto(self, proto: Any) -> str:
        """映射協議"""
        if proto is None:
            return "unknown"

        # 如果是數字
        if isinstance(proto, int):
            return self.PROTO_MAP.get(proto, str(proto))

        # 如果是字符串但可以轉成數字
        if isinstance(proto, str) and proto.isdigit():
            proto_num = int(proto)
            return self.PROTO_MAP.get(proto_num, proto)

        # 直接返回字符串
        return str(proto).lower()

    def batch_normalize(self, raw_events: list, log_type: str = None) -> list:
        """
        批量標準化事件

        Args:
            raw_events: 原始事件列表
            log_type: 日誌類型（可選）

        Returns:
            標準化事件列表
        """
        normalized = []
        for raw_event in raw_events:
            try:
                normalized.append(self.normalize_event(raw_event, log_type))
            except Exception as e:
                logger.error(f"Error normalizing event: {e}")
                logger.debug(f"Raw event: {raw_event}")
                # 創建錯誤事件
                error_event = self._create_base_event(raw_event, "error")
                error_event["message"] = f"Normalization error: {str(e)}"
                normalized.append(error_event)

        return normalized

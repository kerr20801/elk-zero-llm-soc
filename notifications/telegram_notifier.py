#!/usr/bin/env python3
"""
Telegram Notifier - Security AI Platform
自動發送威脅告警到 Telegram
"""

import requests
import logging
from typing import Dict, List, Optional
from datetime import datetime

logger = logging.getLogger(__name__)


class TelegramNotifier:
    """Telegram 通知器 - 發送安全威脅告警"""
    
    def __init__(self, bot_token: str, chat_id: str, enabled: bool = True):
        self.bot_token = bot_token
        self.chat_id = chat_id
        self.enabled = enabled
        self.api_url = f"https://api.telegram.org/bot{bot_token}"
        
        if not self.enabled:
            logger.info("Telegram notifications DISABLED")
        elif not bot_token or bot_token == "YOUR_BOT_TOKEN_HERE":
            logger.warning("Telegram bot token not configured")
            self.enabled = False
        else:
            logger.info(f"Telegram notifications ENABLED (chat: {chat_id})")
    
    def send_message(self, message: str, parse_mode: str = "Markdown") -> bool:
        if not self.enabled:
            return False
        
        try:
            url = f"{self.api_url}/sendMessage"
            payload = {
                "chat_id": self.chat_id,
                "text": message,
                "parse_mode": parse_mode
            }
            
            response = requests.post(url, json=payload, timeout=10)
            return response.status_code == 200
                
        except Exception as e:
            logger.error(f"Telegram error: {e}")
            return False
    
    def send_threat_alert(self, threat: Dict) -> bool:
        if not self.enabled:
            return False
        
        risk_level = threat.get("risk_level", "unknown").upper()
        emoji_map = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}
        emoji = emoji_map.get(risk_level, "⚠️")
        
        msg = f"""{emoji} *Security Alert - {risk_level}*

*IP:* 
*Risk Score:* {threat.get("risk_score", 0):.3f}
*Time:* {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}

*Details:* {threat.get("description", "No description")}
"""
        return self.send_message(msg)
    
    def test_connection(self) -> bool:
        if not self.enabled:
            return False
        try:
            msg = f"✅ Test - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
            return self.send_message(msg)
        except:
            return False

    def send_document(self, file_path: str, caption: str = None) -> bool:
        '''發送文件（PDF, 圖片等）到 Telegram'''
        if not self.enabled:
            return False
        
        try:
            import os
            if not os.path.exists(file_path):
                logger.error(f'File not found: {file_path}')
                return False
            
            url = f'{self.api_url}/sendDocument'
            
            with open(file_path, 'rb') as f:
                files = {'document': f}
                data = {'chat_id': self.chat_id}
                
                if caption:
                    data['caption'] = caption
                
                response = requests.post(url, data=data, files=files, timeout=30)
                
                if response.status_code == 200:
                    logger.info(f'Document sent successfully: {file_path}')
                    return True
                else:
                    logger.error(f'Failed to send document: {response.text}')
                    return False
                    
        except Exception as e:
            logger.error(f'Error sending document: {e}')
            return False

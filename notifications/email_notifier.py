#!/usr/bin/env python3
"""
Email 通知模組 - 用於發送威脅分析報告
支援企業內部 SMTP 伺服器
"""

import smtplib
import os
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.application import MIMEApplication
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


class EmailNotifier:
    """郵件通知器 - 支援附件和 HTML 內容"""
    
    def __init__(self, config):
        """
        初始化郵件通知器
        
        Args:
            config: 郵件配置字典，包含:
                - smtp_server: SMTP 伺服器地址
                - smtp_port: SMTP 端口（通常 25, 587, 465）
                - smtp_use_tls: 是否使用 TLS（True/False）
                - smtp_username: SMTP 用戶名（可選）
                - smtp_password: SMTP 密碼（可選）
                - from_address: 發件人地址
                - to_addresses: 收件人列表
                - subject_prefix: 郵件主題前綴
        """
        self.smtp_server = config.get('smtp_server', 'localhost')
        self.smtp_port = config.get('smtp_port', 587)
        self.smtp_use_tls = config.get('smtp_use_tls', True)
        self.smtp_username = config.get('smtp_username', '')
        self.smtp_password = config.get('smtp_password', '')
        self.from_address = config.get('from_address', 'security-ai@company.com')
        self.to_addresses = config.get('to_addresses', [])
        self.subject_prefix = config.get('subject_prefix', '[威脅情報]')
        
        logger.info(f"✅ 郵件通知器已初始化: {self.smtp_server}:{self.smtp_port}")
        logger.info(f"📧 收件人: {', '.join(self.to_addresses)}")
    
    def send_report(self, report_file_path, subject=None, body_text=None):
        """
        發送報告郵件
        
        Args:
            report_file_path: 報告文件路徑（.md 或 .json）
            subject: 郵件主題（可選，自動生成）
            body_text: 郵件正文（可選）
        
        Returns:
            True if successful, False otherwise
        """
        try:
            # 檢查文件是否存在
            if not os.path.exists(report_file_path):
                logger.error(f"❌ 報告文件不存在: {report_file_path}")
                return False
            
            # 生成郵件主題
            if not subject:
                timestamp = datetime.now().strftime('%Y-%m-%d %H:%M')
                subject = f"{self.subject_prefix} 威脅分析報告 - {timestamp}"
            
            # 創建郵件
            msg = MIMEMultipart()
            msg['From'] = self.from_address
            msg['To'] = ', '.join(self.to_addresses)
            msg['Subject'] = subject
            
            # 郵件正文
            if not body_text:
                body_text = f"""
威脅分析報告已生成，請查看附件。

報告文件: {os.path.basename(report_file_path)}
生成時間: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

此郵件由 Security AI Platform 自動發送。
"""
            
            msg.attach(MIMEText(body_text, 'plain', 'utf-8'))
            
            # 添加報告附件
            with open(report_file_path, 'rb') as f:
                file_data = f.read()
                
                # 判斷文件類型
                if report_file_path.endswith('.md'):
                    attachment = MIMEApplication(file_data, _subtype='markdown')
                elif report_file_path.endswith('.json'):
                    attachment = MIMEApplication(file_data, _subtype='json')
                else:
                    attachment = MIMEApplication(file_data)
                
                attachment.add_header(
                    'Content-Disposition', 
                    'attachment',
                    filename=os.path.basename(report_file_path)
                )
                msg.attach(attachment)
            
            # 發送郵件
            logger.info(f"📤 正在發送郵件到: {', '.join(self.to_addresses)}")
            
            if self.smtp_use_tls:
                # TLS 加密連接
                with smtplib.SMTP(self.smtp_server, self.smtp_port, timeout=30) as server:
                    server.starttls()
                    if self.smtp_username and self.smtp_password:
                        server.login(self.smtp_username, self.smtp_password)
                    server.send_message(msg)
            else:
                # 非加密連接
                with smtplib.SMTP(self.smtp_server, self.smtp_port, timeout=30) as server:
                    if self.smtp_username and self.smtp_password:
                        server.login(self.smtp_username, self.smtp_password)
                    server.send_message(msg)
            
            logger.info(f"✅ 郵件發送成功: {subject}")
            return True
            
        except smtplib.SMTPAuthenticationError as e:
            logger.error(f"❌ SMTP 認證失敗: {e}")
            return False
        except smtplib.SMTPException as e:
            logger.error(f"❌ SMTP 錯誤: {e}")
            return False
        except Exception as e:
            logger.error(f"❌ 郵件發送失敗: {e}")
            return False
    
    def send_html_report(self, report_file_path, html_content=None, subject=None):
        """
        發送 HTML 格式的報告郵件
        
        Args:
            report_file_path: 報告文件路徑（作為附件）
            html_content: HTML 內容（可選）
            subject: 郵件主題（可選）
        
        Returns:
            True if successful, False otherwise
        """
        try:
            if not os.path.exists(report_file_path):
                logger.error(f"❌ 報告文件不存在: {report_file_path}")
                return False
            
            # 生成郵件主題
            if not subject:
                timestamp = datetime.now().strftime('%Y-%m-%d %H:%M')
                subject = f"{self.subject_prefix} 威脅分析報告 - {timestamp}"
            
            # 創建郵件
            msg = MIMEMultipart('alternative')
            msg['From'] = self.from_address
            msg['To'] = ', '.join(self.to_addresses)
            msg['Subject'] = subject
            
            # 如果沒有提供 HTML 內容，從 Markdown 文件讀取並轉換
            if not html_content:
                with open(report_file_path, 'r', encoding='utf-8') as f:
                    md_content = f.read()
                
                # 簡單的 HTML 包裝（可以使用 markdown2html 庫進行更好的轉換）
                html_content = f"""
                <html>
                <head>
                    <style>
                        body {{ font-family: Arial, sans-serif; line-height: 1.6; }}
                        h1 {{ color: #2c3e50; }}
                        h2 {{ color: #34495e; }}
                        table {{ border-collapse: collapse; width: 100%; }}
                        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
                        th {{ background-color: #f2f2f2; }}
                        .critical {{ color: red; font-weight: bold; }}
                        .high {{ color: orange; font-weight: bold; }}
                        .medium {{ color: #FFA500; }}
                    </style>
                </head>
                <body>
                    <pre>{md_content}</pre>
                </body>
                </html>
                """
            
            # 純文本版本
            text_part = MIMEText("請使用支援 HTML 的郵件客戶端查看此報告，或查看附件。", 'plain', 'utf-8')
            html_part = MIMEText(html_content, 'html', 'utf-8')
            
            msg.attach(text_part)
            msg.attach(html_part)
            
            # 添加原始報告附件
            with open(report_file_path, 'rb') as f:
                attachment = MIMEApplication(f.read(), _subtype='markdown')
                attachment.add_header(
                    'Content-Disposition',
                    'attachment',
                    filename=os.path.basename(report_file_path)
                )
                msg.attach(attachment)
            
            # 發送郵件
            logger.info(f"📤 正在發送 HTML 郵件到: {', '.join(self.to_addresses)}")
            
            if self.smtp_use_tls:
                with smtplib.SMTP(self.smtp_server, self.smtp_port, timeout=30) as server:
                    server.starttls()
                    if self.smtp_username and self.smtp_password:
                        server.login(self.smtp_username, self.smtp_password)
                    server.send_message(msg)
            else:
                with smtplib.SMTP(self.smtp_server, self.smtp_port, timeout=30) as server:
                    if self.smtp_username and self.smtp_password:
                        server.login(self.smtp_username, self.smtp_password)
                    server.send_message(msg)
            
            logger.info(f"✅ HTML 郵件發送成功: {subject}")
            return True
            
        except Exception as e:
            logger.error(f"❌ HTML 郵件發送失敗: {e}")
            return False
    
    def test_connection(self):
        """測試 SMTP 連接"""
        try:
            logger.info(f"🔍 測試 SMTP 連接: {self.smtp_server}:{self.smtp_port}")
            
            if self.smtp_use_tls:
                with smtplib.SMTP(self.smtp_server, self.smtp_port, timeout=10) as server:
                    server.starttls()
                    if self.smtp_username and self.smtp_password:
                        server.login(self.smtp_username, self.smtp_password)
                    logger.info("✅ SMTP 連接測試成功（TLS）")
                    return True
            else:
                with smtplib.SMTP(self.smtp_server, self.smtp_port, timeout=10) as server:
                    if self.smtp_username and self.smtp_password:
                        server.login(self.smtp_username, self.smtp_password)
                    logger.info("✅ SMTP 連接測試成功")
                    return True
                    
        except smtplib.SMTPAuthenticationError as e:
            logger.error(f"❌ SMTP 認證失敗: {e}")
            logger.error("請檢查用戶名和密碼")
            return False
        except smtplib.SMTPConnectError as e:
            logger.error(f"❌ SMTP 連接失敗: {e}")
            logger.error(f"請檢查伺服器地址和端口: {self.smtp_server}:{self.smtp_port}")
            return False
        except Exception as e:
            logger.error(f"❌ SMTP 測試失敗: {e}")
            return False


# 單例模式（可選）
_email_notifier_instance = None

def get_email_notifier(config=None):
    """獲取郵件通知器單例"""
    global _email_notifier_instance
    if _email_notifier_instance is None and config:
        _email_notifier_instance = EmailNotifier(config)
    return _email_notifier_instance

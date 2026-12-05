#!/usr/bin/env python3
"""
自動發送最新威脅分析報告到郵件
"""

import yaml
import glob
import os
import sys
import logging

logging.basicConfig(level=logging.INFO)

import os; sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from notifications.email_notifier import EmailNotifier

def main():
    # 讀取配置
    with open('config/security_ai_config.yaml', 'r', encoding='utf-8') as f:
        config = yaml.safe_load(f)
    
    email_config = config.get('email_notification', {})
    
    # 檢查是否啟用
    if not email_config.get('enabled'):
        print("⚠️  郵件通知未啟用")
        sys.exit(0)
    
    print("="*60)
    print("📧 威脅分析報告郵件發送程序")
    print("="*60)
    
    # 找到最新報告
    reports = glob.glob('reports/secure/threat_report_*.md')
    if not reports:
        print("❌ 沒有找到報告文件")
        print("請先執行: python3 advanced_threat_analyzer.py")
        sys.exit(1)
    
    latest_report = max(reports, key=os.path.getmtime)
    report_name = os.path.basename(latest_report)
    
    print(f"📄 最新報告: {report_name}")
    print(f"📧 收件人: {', '.join(email_config.get('to_addresses', []))}")
    print()
    
    # 創建郵件通知器
    notifier = EmailNotifier(email_config)
    
    # 發送郵件
    from datetime import datetime
    subject = f"威脅分析報告 - {datetime.now().strftime('%Y-%m-%d %H:%M')}"
    
    body = f"""
威脅分析報告已生成，請查看附件。

報告文件: {report_name}
生成時間: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

此郵件由 Security AI Platform 自動發送。
如需查看歷史報告，請 SSH 登入 security-ai-platform 查看。

---
Security AI Platform v3.6
"""
    
    print("📤 正在發送郵件...")
    success = notifier.send_report(
        report_file_path=latest_report,
        subject=subject,
        body_text=body
    )
    
    if success:
        print("✅ 郵件發送成功！")
        print("="*60)
        sys.exit(0)
    else:
        print("❌ 郵件發送失敗")
        print("請檢查日誌獲取詳細錯誤資訊")
        print("="*60)
        sys.exit(1)

if __name__ == "__main__":
    main()

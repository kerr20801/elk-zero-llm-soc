import yaml
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email import encoders
import os
import sys
import glob

# 讀取配置
with open('config/security_ai_config.yaml', 'r', encoding='utf-8') as f:
    config = yaml.safe_load(f)

email_config = config.get('email_notification', {})

print('Email enabled: {}'.format(email_config.get('enabled', False)))

# 從命令行參數或自動找最新檔案
if len(sys.argv) >= 2:
    report_file = sys.argv[1]
    if len(sys.argv) >= 3:
        json_file = sys.argv[2]
    else:
        json_file = report_file.replace('_enhanced_v2.md', '.json').replace('_enhanced.md', '.json').replace('.md', '.json')
else:
    # 找最新的 v2 報告
    v2_reports = glob.glob('reports/*_enhanced_v2.md')
    if v2_reports:
        report_file = sorted(v2_reports)[-1]
        json_file = report_file.replace('_enhanced_v2.md', '.json')
    else:
        print('錯誤：找不到 v2 報告')
        sys.exit(1)

print('報告檔案: {}'.format(report_file))
print('JSON 檔案: {}'.format(json_file))

# 創建郵件
msg = MIMEMultipart()
msg['From'] = email_config['from_address']
msg['To'] = ', '.join(email_config['to_addresses'])
msg['Subject'] = email_config.get('subject_prefix', '') + ' 增強版威脅分析報告 v2 (含 APT/Payload 分析)'

# 郵件正文
body = '''這是您的增強版威脅分析報告 v2。

新增高級分析：
✅ APT 威脅和攻擊成功跡象
✅ HTTP Payload 深度分析（路徑遍歷/SQLi/RCE/掃描器）
✅ 針對性攻擊特徵（關鍵字/技術棧/已知攻擊者）

包含 7 大統計表格：
1. 風險評分總覽
2. TOP 10 高風險攻擊
3. TOP 10 危險來源 IP
4. TOP 10 被攻擊目標
5. 風險分數分布
6. FortiGate vs XGBoost 對比
7. 完整攻擊列表

詳細報告請見附件。

---
此郵件由 Security AI Platform 自動生成
'''

msg.attach(MIMEText(body, 'plain', 'utf-8'))

# 附加 Markdown 報告
if os.path.exists(report_file):
    print('附加報告: {}'.format(os.path.basename(report_file)))
    with open(report_file, 'rb') as f:
        part = MIMEBase('application', 'octet-stream')
        part.set_payload(f.read())
        encoders.encode_base64(part)
        part.add_header('Content-Disposition', 'attachment; filename={}'.format(os.path.basename(report_file)))
        msg.attach(part)
else:
    print('警告：報告檔案不存在: {}'.format(report_file))

# 附加 JSON 報告
if os.path.exists(json_file):
    print('附加 JSON: {}'.format(os.path.basename(json_file)))
    with open(json_file, 'rb') as f:
        part = MIMEBase('application', 'json')
        part.set_payload(f.read())
        encoders.encode_base64(part)
        part.add_header('Content-Disposition', 'attachment; filename={}'.format(os.path.basename(json_file)))
        msg.attach(part)
else:
    print('警告：JSON 檔案不存在: {}'.format(json_file))

# 發送郵件
recipients_str = ', '.join(email_config['to_addresses'])
print('正在發送郵件到 {}...'.format(recipients_str))
try:
    server = smtplib.SMTP(email_config['smtp_server'], email_config['smtp_port'])
    server.starttls()
    server.login(email_config['smtp_username'], email_config['smtp_password'])
    server.send_message(msg)
    server.quit()
    print('郵件發送成功！')
    print('收件人: {}'.format(recipients_str))
except Exception as e:
    print('郵件發送失敗: {}'.format(e))
    import traceback
    traceback.print_exc()

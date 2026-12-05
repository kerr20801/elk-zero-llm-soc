# 🔒 安全通知方案指南

## 問題分析

Telegram 作為威脅情報報告發送渠道存在以下資安風險：
1. 報告包含敏感內網資訊（IP、資產、攻擊細節）
2. Telegram Bot 訊息不是端到端加密
3. 訊息存儲在 Telegram 服務器（境外）
4. Bot Token 洩露風險
5. 可能違反企業資安政策

---

## 替代方案（按安全性排序）

### 🥇 方案 1：僅本地存檔（最安全）

**適用場景**：高度敏感環境，完全不允許外傳

**實施步驟**：

```python
# 修改 advanced_threat_analyzer.py
# 註解掉 Telegram 發送部分

# 僅保存到本地
report_path = f"reports/threat_report_{timestamp}.md"
with open(report_path, 'w') as f:
    f.write(report)

# 設置嚴格權限
os.chmod(report_path, 0o600)  # 僅擁有者可讀寫
```

**安全加固**：
```bash
# 加密報告目錄
sudo cryptsetup luksFormat /dev/sdb1
sudo mount /dev/mapper/reports /secure/reports

# 設置目錄權限
chmod 700 /secure/reports
chown soc:soc /secure/reports
```

**優點**：
- ✅ 零外洩風險
- ✅ 完全內部控制
- ✅ 符合所有合規要求

**缺點**：
- ⚠️ 需要登入服務器查看
- ⚠️ 無即時通知

---

### 🥈 方案 2：企業內部郵件（推薦）

**適用場景**：有企業郵件系統，需要即時通知

**實施步驟**：

1. **修改配置**

編輯 `config/security_ai_config.yaml`：
```yaml
notification:
  type: email  # 從 telegram 改為 email
  email:
    smtp_server: mail.company.internal
    smtp_port: 587
    smtp_use_tls: true
    smtp_username: soc-reports@company.com
    smtp_password: "${SMTP_PASSWORD}"  # 使用環境變量
    from_address: soc-reports@company.com
    to_addresses:
      - soc-team@company.com
      - security-ops@company.com
    subject_prefix: "[威脅情報]"
```

2. **創建 Email 通知器**

創建 `notifications/email_notifier.py`：
```python
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.application import MIMEApplication
import os

class EmailNotifier:
    def __init__(self, config):
        self.smtp_server = config['smtp_server']
        self.smtp_port = config['smtp_port']
        self.smtp_use_tls = config.get('smtp_use_tls', True)
        self.smtp_username = config['smtp_username']
        self.smtp_password = config['smtp_password']
        self.from_address = config['from_address']
        self.to_addresses = config['to_addresses']
        self.subject_prefix = config.get('subject_prefix', '[報告]')

    def send_report(self, report_path, subject):
        msg = MIMEMultipart()
        msg['From'] = self.from_address
        msg['To'] = ', '.join(self.to_addresses)
        msg['Subject'] = f"{self.subject_prefix} {subject}"

        # 添加報告為附件
        with open(report_path, 'rb') as f:
            attachment = MIMEApplication(f.read(), _subtype="markdown")
            attachment.add_header('Content-Disposition', 'attachment',
                                filename=os.path.basename(report_path))
            msg.attach(attachment)

        # 發送郵件
        with smtplib.SMTP(self.smtp_server, self.smtp_port) as server:
            if self.smtp_use_tls:
                server.starttls()
            server.login(self.smtp_username, self.smtp_password)
            server.send_message(msg)
```

**優點**：
- ✅ 企業內部控制
- ✅ 即時通知
- ✅ 審計追蹤
- ✅ 可加密（S/MIME）

**缺點**：
- ⚠️ 需要 SMTP 配置
- ⚠️ 郵件可能被掃描

---

### 🥉 方案 3：Mattermost（自架通訊系統）

**適用場景**：想要類似 Slack 的體驗，但需要完全自主控制

**部署步驟**：

```bash
# 使用 Docker 部署 Mattermost
docker run -d \
  --name mattermost \
  -p 8065:8065 \
  -v /opt/mattermost/config:/mattermost/config \
  -v /opt/mattermost/data:/mattermost/data \
  mattermost/mattermost-team-edition
```

**整合步驟**：

1. 創建 Incoming Webhook
2. 修改 `notifications/mattermost_notifier.py`：

```python
import requests

class MattermostNotifier:
    def __init__(self, webhook_url):
        self.webhook_url = webhook_url

    def send_report(self, report_text, title):
        payload = {
            "text": f"## {title}\n\n{report_text[:1000]}...",
            "attachments": [{
                "fallback": "威脅情報報告",
                "color": "#FF0000",
                "title": title,
                "text": report_text
            }]
        }
        requests.post(self.webhook_url, json=payload)
```

**優點**：
- ✅ 完全自主控制
- ✅ 類似 Slack 體驗
- ✅ 開源免費
- ✅ 端到端加密（Enterprise 版）

**缺點**：
- ⚠️ 需要維護服務器
- ⚠️ 初期設置時間

---

### 🏅 方案 4：內部 SIEM / API

**適用場景**：已有 SIEM 或監控平台

**實施步驟**：

```python
# 發送到 Splunk
import splunklib.client as client

service = client.connect(
    host='splunk.company.com',
    port=8089,
    username='admin',
    password='YOUR_password_HERE'
)

# 發送事件
service.indexes['security'].submit(json.dumps(report_data))
```

```python
# 發送到 Elasticsearch
from elasticsearch import Elasticsearch

es = Elasticsearch(['https://es.company.com:9200'])
es.index(index='security-reports', document=report_data)
```

**優點**：
- ✅ 整合現有系統
- ✅ 自動化分析
- ✅ 完全內部控制

**缺點**：
- ⚠️ 需要 SIEM 系統
- ⚠️ 可能需要開發

---

## 🔐 加密強化方案

如果必須使用外部服務，可以加密報告內容：

### 使用 GPG 加密

```python
import gnupg

gpg = gnupg.GPG()

# 加密報告
with open('report.md', 'rb') as f:
    encrypted = gpg.encrypt_file(
        f,
        recipients=['soc@company.com'],
        output='report.md.gpg'
    )

# 發送加密後的文件（即使被攔截也無法解密）
send_encrypted_report('report.md.gpg')
```

---

## 🎯 推薦實施順序

### 階段 1：立即改善（今天）
1. **脫敏處理**
   - 移除報告中的內部 IP（用 x.x.x.x 代替）
   - 移除資產名稱細節
   - 只保留攻擊類型和統計

2. **限制 Telegram 權限**
   - 定期輪換 Bot Token
   - 使用私密群組
   - 啟用雙重驗證

### 階段 2：短期改善（本週）
1. **配置企業郵件**
   - 使用內部 SMTP
   - 啟用 TLS 加密
   - 限制收件人

### 階段 3：長期改善（本月）
1. **部署 Mattermost**
   - 自架通訊系統
   - 完全內部控制

2. **或整合 SIEM**
   - 發送到 Splunk/Elasticsearch
   - 自動化分析

---

## 📋 快速決策表

| 需求 | 推薦方案 | 安全性 | 易用性 | 成本 |
|------|---------|--------|--------|------|
| 最高安全性 | 僅本地存檔 | ⭐⭐⭐⭐⭐ | ⭐⭐ | 免費 |
| 即時通知 + 安全 | 企業郵件 | ⭐⭐⭐⭐ | ⭐⭐⭐⭐ | 免費 |
| 團隊協作 | Mattermost | ⭐⭐⭐⭐ | ⭐⭐⭐⭐⭐ | 低 |
| SIEM 整合 | API/Webhook | ⭐⭐⭐⭐⭐ | ⭐⭐⭐ | 中 |
| 繼續用 Telegram | 加密 + 脫敏 | ⭐⭐ | ⭐⭐⭐⭐⭐ | 免費 |

---

## 🛠️ 實施協助

需要我幫你實施哪個方案？我可以：

1. **配置企業郵件通知**（創建 email_notifier.py）
2. **部署 Mattermost**（提供 Docker Compose 配置）
3. **實施報告脫敏**（修改報告生成邏輯）
4. **整合 SIEM API**（創建 API 發送器）

告訴我你的選擇！

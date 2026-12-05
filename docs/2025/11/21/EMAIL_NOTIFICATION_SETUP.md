# 📧 郵件通知配置指南

**狀態**: 📝 待配置
**安全性**: ⭐⭐⭐⭐ (推薦方案)

---

## 🎯 方案優勢

相比 Telegram：
- ✅ 企業內部控制（使用內部 SMTP）
- ✅ 即時通知
- ✅ 審計追蹤（郵件記錄）
- ✅ 可加密（TLS/SSL）
- ✅ 不需要外部服務
- ✅ 符合資安合規

---

## 📋 前置要求

### 需要知道的資訊：

1. **SMTP 伺服器地址** - 例如：`mail.company.com` 或 `smtp.gmail.com`
2. **SMTP 端口** - 常見端口：
   - `25` - 標準 SMTP（無加密）
   - `587` - SMTP with TLS（推薦）
   - `465` - SMTPS（SSL）
3. **認證資訊**（如需要）：
   - 用戶名
   - 密碼
4. **收件人郵箱** - SOC 團隊的郵箱地址

---

## 🔧 配置步驟

### 步驟 1: 編輯配置文件

```bash
cd /home/ubuntu/security-ai-platform
nano config/security_ai_config.yaml
```

### 步驟 2: 添加郵件配置

在配置文件中添加以下內容：

```yaml
# 郵件通知配置
email_notification:
  enabled: true  # 啟用郵件通知
  
  # SMTP 伺服器設置
  smtp_server: mail.company.internal    # 替換成你的 SMTP 伺服器
  smtp_port: 587                        # 587=TLS, 465=SSL, 25=無加密
  smtp_use_tls: true                    # 使用 TLS 加密（推薦）
  
  # 認證資訊（如果 SMTP 需要認證）
  smtp_username: soc-reports@company.com    # SMTP 用戶名
  smtp_password: "${SMTP_PASSWORD}"        # 使用環境變量（安全）
  
  # 發件人和收件人
  from_address: soc-reports@company.com     # 發件人地址
  to_addresses:                             # 收件人列表
    - soc-team@company.com
    - security-ops@company.com
  
  # 郵件主題前綴
  subject_prefix: "[威脅情報]"
```

**重要**: 不要直接在配置文件中寫密碼！使用環境變量。

### 步驟 3: 設置密碼環境變量

```bash
# 編輯 ~/.bashrc
nano ~/.bashrc

# 在文件末尾添加（替換成你的密碼）
export SMTP_PASSWORD="your_smtp_password_here"

# 重新載入
source ~/.bashrc
```

### 步驟 4: 測試郵件連接

```bash
cd /home/ubuntu/security-ai-platform
source venv/bin/activate
python3 test_email_notification.py
```

---

## 📧 常見 SMTP 設置範例

### 範例 1: Gmail（個人測試用）

```yaml
email_notification:
  enabled: true
  smtp_server: smtp.gmail.com
  smtp_port: 587
  smtp_use_tls: true
  smtp_username: your-email@gmail.com
  smtp_password: "${SMTP_PASSWORD}"  # 使用應用程式密碼，不是 Gmail 密碼！
  from_address: your-email@gmail.com
  to_addresses:
    - recipient@company.com
  subject_prefix: "[威脅情報]"
```

**Gmail 注意事項**:
1. 必須啟用「兩步驟驗證」
2. 產生「應用程式密碼」: https://myaccount.google.com/apppasswords
3. 使用應用程式密碼作為 `SMTP_PASSWORD`

### 範例 2: Microsoft 365 / Outlook

```yaml
email_notification:
  enabled: true
  smtp_server: smtp.office365.com
  smtp_port: 587
  smtp_use_tls: true
  smtp_username: your-email@company.com
  smtp_password: "${SMTP_PASSWORD}"
  from_address: your-email@company.com
  to_addresses:
    - soc-team@company.com
  subject_prefix: "[威脅情報]"
```

### 範例 3: 企業內部 SMTP（無認證）

```yaml
email_notification:
  enabled: true
  smtp_server: mail.internal.company.com
  smtp_port: 25
  smtp_use_tls: false
  smtp_username: ""  # 空白表示不需要認證
  smtp_password: ""
  from_address: security-ai@company.com
  to_addresses:
    - soc@company.com
  subject_prefix: "[威脅情報]"
```

### 範例 4: 企業 SMTP with TLS（推薦）

```yaml
email_notification:
  enabled: true
  smtp_server: smtp.company.internal
  smtp_port: 587
  smtp_use_tls: true
  smtp_username: soc-robot@company.com
  smtp_password: "${SMTP_PASSWORD}"
  from_address: security-reports@company.com
  to_addresses:
    - soc-team@company.com
    - security-manager@company.com
    - noc@company.com
  subject_prefix: "[🚨 威脅情報]"
```

---

## 🧪 測試步驟

### 1. 測試 SMTP 連接

```bash
cd /home/ubuntu/security-ai-platform
source venv/bin/activate
python3 test_email_notification.py
```

**預期輸出**:
```
============================================================
📧 郵件通知測試程序
============================================================

📋 郵件配置:
   SMTP 伺服器: mail.company.com
   SMTP 端口: 587
   使用 TLS: True
   發件人: soc-reports@company.com
   收件人: soc-team@company.com

🔍 測試 1: SMTP 連接測試
✅ SMTP 連接成功！

📤 測試 2: 發送測試郵件
   使用報告: reports/secure/threat_report_20251121_121256.md
✅ 測試郵件發送成功！
   請檢查收件箱（可能在垃圾郵件夾）
```

### 2. 檢查收件箱

- 檢查收件箱（包括垃圾郵件夾）
- 確認收到測試郵件
- 確認附件可以正常開啟

---

## 🔄 整合到自動化流程

### 選項 A: 同時保存本地 + 發送郵件

修改 `advanced_threat_analyzer.py`（在文件末尾添加）：

```python
# 在 run_full_analysis() 函數的最後添加

# 發送郵件通知（如果啟用）
email_config = self.config.get('email_notification', {})
if email_config.get('enabled'):
    from notifications.email_notifier import EmailNotifier
    email_notifier = EmailNotifier(email_config)
    
    logger.info("📧 發送郵件通知...")
    success = email_notifier.send_report(
        report_file_path=report_file,
        subject=f"威脅分析報告 - {datetime.now().strftime('%Y-%m-%d %H:%M')}"
    )
    
    if success:
        logger.info("✅ 郵件發送成功")
    else:
        logger.warning("⚠️ 郵件發送失敗，但報告已保存到本地")
```

### 選項 B: 使用獨立腳本發送

創建 `send_latest_report_email.py`:

```python
#!/usr/bin/env python3
import yaml
import glob
import os
import sys

sys.path.append('/home/ubuntu/security-ai-platform')
from notifications.email_notifier import EmailNotifier

# 讀取配置
with open('config/security_ai_config.yaml', 'r') as f:
    config = yaml.safe_load(f)

email_config = config.get('email_notification', {})
if not email_config.get('enabled'):
    print("郵件通知未啟用")
    sys.exit(0)

# 找到最新報告
reports = glob.glob('reports/secure/threat_report_*.md')
if not reports:
    print("沒有報告文件")
    sys.exit(1)

latest_report = max(reports, key=os.path.getmtime)

# 發送郵件
notifier = EmailNotifier(email_config)
success = notifier.send_report(latest_report)

sys.exit(0 if success else 1)
```

然後在 cron job 中調用：

```bash
# 每天早上 9:00 執行分析 + 發送郵件
0 9 * * * /home/ubuntu/security-ai-platform/run_daily_analysis.sh && /home/ubuntu/security-ai-platform/venv/bin/python3 /home/ubuntu/security-ai-platform/send_latest_report_email.py
```

---

## 🐛 常見問題排除

### 問題 1: SMTP 連接失敗

**錯誤**: `SMTPConnectError`

**解決方案**:
1. 檢查 SMTP 伺服器地址是否正確
2. 檢查端口是否正確（587/465/25）
3. 檢查防火牆是否允許連接
4. 測試連接: `telnet smtp.server.com 587`

### 問題 2: 認證失敗

**錯誤**: `SMTPAuthenticationError`

**解決方案**:
1. 檢查用戶名和密碼
2. 如果是 Gmail，確認使用「應用程式密碼」
3. 檢查環境變量: `echo $SMTP_PASSWORD`
4. 確認 SMTP 伺服器需要認證

### 問題 3: TLS/SSL 錯誤

**錯誤**: `SSL: CERTIFICATE_VERIFY_FAILED`

**解決方案**:
1. 確認 `smtp_use_tls: true` 設置正確
2. 更新 SSL 證書: `pip install --upgrade certifi`
3. 如果是內部伺服器，可能需要禁用證書驗證（不推薦）

### 問題 4: 郵件被標記為垃圾郵件

**解決方案**:
1. 設置 SPF 記錄
2. 設置 DKIM 簽名
3. 使用企業郵箱作為發件人
4. 添加到白名單
5. 聯繫郵件管理員

### 問題 5: 附件太大無法發送

**錯誤**: 郵件伺服器拒絕大附件

**解決方案**:
1. 壓縮報告: `gzip report.md`
2. 只發送 Markdown 文件，不發送 JSON
3. 在郵件正文中提供下載連結
4. 調整郵件伺服器的大小限制

---

## 🔒 安全最佳實踐

### 1. 密碼管理

**不要** 直接在配置文件中寫密碼：
```yaml
# ❌ 不安全
smtp_password:"YOUR_password_HERE"
```

**應該** 使用環境變量：
```yaml
# ✅ 安全
smtp_password: "${SMTP_PASSWORD}"
```

### 2. TLS 加密

**總是** 使用 TLS 加密：
```yaml
smtp_port: 587
smtp_use_tls: true
```

### 3. 專用帳號

- 使用專門的郵件帳號（如 `soc-reports@company.com`）
- 不要使用個人郵箱
- 限制帳號權限（只能發送）

### 4. 收件人控制

- 只發送給需要的人
- 定期審查收件人列表
- 使用郵件群組方便管理

---

## 📊 監控和維護

### 檢查郵件發送日誌

```bash
# 查看 analyzer 日誌
tail -f logs/analyzer_cron.log | grep -E "郵件|Email"

# 查看系統郵件日誌（如果有權限）
tail -f /var/log/mail.log
```

### 定期測試

```bash
# 每週執行一次測試
python3 test_email_notification.py
```

### 監控指標

- 郵件發送成功率
- 發送延遲時間
- SMTP 連接錯誤率
- 收件箱到達率

---

## ✅ 配置檢查清單

部署前確認：

- [ ] SMTP 伺服器地址正確
- [ ] SMTP 端口和 TLS 設置正確
- [ ] 認證資訊（如需要）設置正確
- [ ] 密碼使用環境變量，不在配置文件中明文
- [ ] 收件人地址正確
- [ ] 測試郵件發送成功
- [ ] 收件箱確認收到測試郵件
- [ ] 附件可以正常開啟
- [ ] 郵件不在垃圾郵件夾（或已加入白名單）
- [ ] Cron job 已更新（如需自動發送）

---

## 🚀 快速開始（3 分鐘）

如果你只是想快速測試（使用 Gmail）：

```bash
# 1. 產生 Gmail 應用程式密碼
# 訪問: https://myaccount.google.com/apppasswords

# 2. 設置環境變量
export SMTP_PASSWORD="YOUR_PASSWORD_HERE"

# 3. 編輯配置（使用 Gmail 範例）
nano config/security_ai_config.yaml

# 4. 測試
source venv/bin/activate
python3 test_email_notification.py
```

---

*文件創建於 2025-11-21*
*Security AI Platform - 郵件通知模組*

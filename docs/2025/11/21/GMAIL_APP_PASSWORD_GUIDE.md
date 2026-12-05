# 🔐 Gmail 應用程式密碼設置指南

## ⚠️ 當前問題

Gmail 認證失敗：**Username and Password not accepted**

可能原因：
1. 應用程式密碼已過期或被撤銷
2. Gmail 帳戶未啟用「兩步驟驗證」
3. 應用程式密碼設置錯誤

---

## 🚀 解決步驟

### 步驟 1: 確認啟用兩步驟驗證

1. 訪問：https://myaccount.google.com/security
2. 找到「兩步驟驗證」
3. 確認狀態為「已啟用」
4. 如果未啟用，點擊啟用並完成設置

### 步驟 2: 產生新的應用程式密碼

1. **訪問應用程式密碼頁面**：
   https://myaccount.google.com/apppasswords

2. **如果看不到「應用程式密碼」選項**：
   - 確認已啟用「兩步驟驗證」
   - 確認不是使用「高級保護計劃」（Advanced Protection）

3. **產生新密碼**：
   - 選擇應用程式：「郵件」
   - 選擇裝置：「其他（自訂名稱）」
   - 輸入名稱：「Security AI Platform」
   - 點擊「產生」

4. **複製 16 位密碼**：
   - 格式：`xxxx xxxx xxxx xxxx`（有空格）
   - 或者：`xxxxxxxxxxxxxxxx`（無空格，都可以用）

### 步驟 3: 更新配置

編輯配置文件：
```bash
nano config/security_ai_config.yaml
```

找到 `smtp_password` 並直接貼上新密碼（測試用）：
```yaml
email_notification:
  enabled: true
  smtp_server: smtp.gmail.com
  smtp_port: 587
  smtp_use_tls: true
  smtp_username: secops@example.com
  smtp_password:"YOUR_password_HERE"  # 直接貼上，移除空格
  from_address: secops@example.com
  to_addresses:
    - secops@example.com
  subject_prefix: "[威脅情報測試]"
```

### 步驟 4: 測試

```bash
cd /home/ubuntu/security-ai-platform
source venv/bin/activate
python3 test_email_notification.py
```

---

## 🔧 故障排除

### 問題 1: 找不到「應用程式密碼」選項

**可能原因**：
- 未啟用兩步驟驗證
- 使用工作或學校帳戶（需要管理員權限）
- 啟用了「高級保護計劃」

**解決方案**：
1. 確認啟用兩步驟驗證
2. 如果是工作帳戶，聯繫 IT 管理員
3. 如果使用高級保護，需要使用 OAuth 2.0

### 問題 2: 應用程式密碼仍然無效

**可能原因**：
- 複製時包含空格
- 使用了舊密碼
- Gmail 帳戶被鎖定

**解決方案**：
```bash
# 測試是否包含空格
echo "你的密碼" | wc -c
# 應該是 17（16 位密碼 + 換行符）

# 如果是 20，表示有空格，移除空格：
echo "xxxx xxxx xxxx xxxx" | tr -d ' '
```

### 問題 3: 仍然認證失敗

**替代方案 1：使用其他郵箱**

如果有 Outlook/Office 365：
```yaml
email_notification:
  smtp_server: smtp.office365.com
  smtp_port: 587
  smtp_username: your-email@outlook.com
  smtp_password: "你的密碼"  # Office 365 可以直接用帳號密碼
```

**替代方案 2：使用企業內部 SMTP**

如果公司有內部郵件伺服器：
```yaml
email_notification:
  smtp_server: mail.company.internal
  smtp_port: 25
  smtp_use_tls: false
  smtp_username: ""
  smtp_password: ""
  from_address: security-ai@company.com
  to_addresses:
    - your-email@company.com
```

---

## 📝 快速測試腳本

創建快速測試腳本：

```bash
cat > /tmp/test_gmail_quick.py << 'EOF'
import smtplib
from email.mime.text import MIMEText

# 修改這裡
GMAIL_USER = "secops@example.com"
GMAIL_APP_PASSWORD="YOUR_APP_PASSWORD_HERE"  # 16位，無空格

try:
    print("🔍 測試 Gmail SMTP 連接...")
    
    server = smtplib.SMTP('smtp.gmail.com', 587)
    server.starttls()
    server.login(GMAIL_USER, GMAIL_APP_PASSWORD)
    
    print("✅ 連接成功！")
    
    # 發送測試郵件
    msg = MIMEText("這是一封測試郵件")
    msg['Subject'] = "Gmail SMTP 測試成功"
    msg['From'] = GMAIL_USER
    msg['To'] = GMAIL_USER
    
    server.send_message(msg)
    server.quit()
    
    print("✅ 測試郵件已發送！檢查收件箱")
    
except smtplib.SMTPAuthenticationError as e:
    print(f"❌ 認證失敗: {e}")
    print("請檢查：")
    print("1. 是否啟用兩步驟驗證？")
    print("2. 應用程式密碼是否正確？")
    print("3. 是否有空格？")
except Exception as e:
    print(f"❌ 錯誤: {e}")
EOF

python3 /tmp/test_gmail_quick.py
```

---

## 🎯 推薦操作流程

1. **訪問**: https://myaccount.google.com/apppasswords
2. **產生新的應用程式密碼**
3. **複製密碼**（移除空格）
4. **告訴我新密碼**，我幫你測試
5. **或者自己測試**：用上面的快速測試腳本

---

## 💡 小提示

- 應用程式密碼只顯示一次，務必保存！
- 可以產生多個應用程式密碼，舊的不會失效
- 建議定期更換密碼
- 如果懷疑密碼洩露，立即撤銷

---

*需要我的幫助隨時告訴我！*

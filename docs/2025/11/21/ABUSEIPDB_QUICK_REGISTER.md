# 🚀 AbuseIPDB 快速註冊指南（2 分鐘）

## 步驟 1：訪問註冊頁面

在瀏覽器打開：
```
https://www.abuseipdb.com/register
```

## 步驟 2：填寫註冊表單

| 欄位 | 填寫內容 | 範例 |
|------|---------|------|
| **Email** | 你的真實郵箱（需要驗證） | your.email@gmail.com |
| **Username** | 任意用戶名 | security_team_tw |
| **Password** | 設置密碼（至少 8 位） | SecurePass123! |

勾選：
- ☑️ I agree to the Terms of Service
- ☑️ I am not a robot（完成 reCAPTCHA）

點擊 **Create Account**

## 步驟 3：驗證郵箱

1. 檢查你的郵箱收件夾
2. 找到來自 `AbuseIPDB <no-reply@abuseipdb.com>` 的郵件
3. 主題：**Verify your AbuseIPDB account**
4. 點擊郵件中的 **Verify Email Address** 按鈕

## 步驟 4：獲取 API Key

驗證完成後，系統會自動跳轉到控制台。如果沒有：

1. 訪問：https://www.abuseipdb.com/account/api
2. 或登入後，點擊右上角頭像 → **API**
3. 點擊 **Create Key** 按鈕
4. 複製 **API Key**（長字串）

範例 Key：
```
a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2g3h4i5j6k7l8m9n0
```

## 步驟 5：配置到系統

SSH 連接到服務器：
```bash
ssh ubuntu@192.0.2.10
cd /home/ubuntu/security-ai-platform
```

編輯配置文件：
```bash
nano config/security_ai_config.yaml
```

添加：
```yaml
threat_intelligence:
  otx_api_key:"YOUR_api_key_HERE"  # 如果已有
  abuseipdb_api_key:"YOUR_api_key_HERE"  # 替換成你剛才複製的 key
  virustotal_api_key: ""
```

保存並退出（Ctrl+O, Enter, Ctrl+X）

## 步驟 6：測試

運行測試腳本：
```bash
source venv/bin/activate
python3 test_threat_intel.py
```

你應該看到：
```
可用情報源: AbuseIPDB, AlienVault OTX, Blocklist.de, IPVoid
```

## 步驟 7：查看額度

訪問：https://www.abuseipdb.com/account/api

你會看到：
```
Daily Rate Limit: 1000 requests
Rate Limit Window: 1 day
Requests Today: 0 / 1000
```

---

## 📊 免費版限制

| 項目 | 免費版 | 付費版 |
|------|--------|--------|
| 查詢次數 | 1000/天 | 無限制 |
| 查詢速率 | 60/分鐘 | 無限制 |
| 歷史數據 | 90 天 | 365 天 |
| 批量查詢 | ❌ | ✅ |
| 批量下載 | ❌ | ✅ |

**💡 對我們來說**：1000 次/天 **足夠使用**（因為有快取機制）

---

## ✅ 完成！

現在你擁有：
- ✅ 1000 次/天 IP 信譽查詢
- ✅ 濫用信心分數（Abuse Confidence Score）
- ✅ 攻擊報告數量
- ✅ IP 使用類型（數據中心、ISP、企業等）

**預期提升**：威脅情報覆蓋率再提升 **~20-30%**，總計可達 **~70-80%**

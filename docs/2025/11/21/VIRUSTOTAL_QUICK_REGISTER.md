# 🚀 VirusTotal 快速註冊指南（10 分鐘）

## ⚠️ 注意

VirusTotal 註冊稍微複雜一些，因為：
- 需要完成 Google reCAPTCHA v3 驗證
- 可能需要郵箱驗證
- 免費額度較少（500 次/天，4 次/分鐘）

**建議**：先註冊 OTX 和 AbuseIPDB，如果需要更全面的掃描再註冊 VirusTotal

---

## 步驟 1：訪問註冊頁面

在瀏覽器打開：
```
https://www.virustotal.com/gui/join-us
```

## 步驟 2：填寫註冊表單

| 欄位 | 填寫內容 | 範例 |
|------|---------|------|
| **Email** | 你的真實郵箱（需要驗證） | your.email@gmail.com |
| **Password** | 設置密碼（至少 8 位） | VTPassword123! |

勾選：
- ☑️ I agree to the Terms of Service and Privacy Policy
- ☑️ 完成 reCAPTCHA 驗證（會自動檢測）

點擊 **Sign up**

**💡 提示**：
- reCAPTCHA 可能需要你選擇圖片（如：選擇所有包含交通燈的圖片）
- 如果一直失敗，嘗試：
  - 換一個瀏覽器（Chrome、Firefox）
  - 關閉 VPN
  - 清除瀏覽器 Cookie

## 步驟 3：驗證郵箱

1. 檢查你的郵箱收件夾
2. 找到來自 `VirusTotal <noreply@virustotal.com>` 的郵件
3. 主題：**Verify your VirusTotal email**
4. 點擊郵件中的驗證連結

## 步驟 4：獲取 API Key

驗證完成後：

1. 訪問：https://www.virustotal.com/gui/my-apikey
2. 或登入後，點擊右上角**頭像圖標** → **API key**
3. 複製 **API Key**（64 位十六進制字串）

範例 Key：
```
a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2
```

**⚠️ 注意**：
- API Key 只顯示一次，請務必保存
- 如果忘記，可以重新生成（舊的會失效）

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
  abuseipdb_api_key:"YOUR_api_key_HERE"  # 如果已有
  virustotal_api_key:"YOUR_api_key_HERE"  # 替換成你剛才複製的 key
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
可用情報源: AbuseIPDB, AlienVault OTX, VirusTotal, Blocklist.de, IPVoid
```

## 步驟 7：查看額度

訪問：https://www.virustotal.com/gui/user/[你的用戶名]/apikey

你會看到：
```
Requests per day: 500
Requests per minute: 4
```

---

## 📊 免費版限制

| 項目 | 免費版 | 付費版 |
|------|--------|--------|
| 查詢次數 | 500/天 | 無限制 |
| 查詢速率 | 4/分鐘 | 300-1000/分鐘 |
| 文件大小 | 650 MB | 650 MB |
| 私有掃描 | ❌ | ✅ |
| 批量查詢 | ❌ | ✅ |
| 高級功能 | ❌ | ✅ |

**💡 對我們來說**：500 次/天 **可以用**，但需要謹慎使用（因為有快取和批量限制）

---

## 📈 VirusTotal 的價值

VirusTotal 最大的優勢是：
- ✅ 70+ 防毒引擎掃描結果
- ✅ 惡意文件檢測
- ✅ URL 檢測
- ✅ 關聯分析（哪些文件包含這個 IP）

但對於 **IP 信譽查詢**，OTX 和 AbuseIPDB 已經足夠。

**建議**：
- 只在**高價值目標**使用 VirusTotal（如：持續攻擊的 IP）
- 優先使用 OTX 和 AbuseIPDB

---

## ✅ 完成！

現在你擁有**完整的威脅情報堆疊**：
- ✅ AlienVault OTX（無限制，社群數據）
- ✅ AbuseIPDB（1000 次/天，IP 信譽）
- ✅ VirusTotal（500 次/天，多引擎掃描）
- ✅ Blocklist.de（免費，黑名單）
- ✅ IPVoid（免費，簡單查詢）

**預期威脅情報覆蓋率**：**~80-95%**

---

## 🎯 優先級建議

如果只能註冊一個：
1. **AlienVault OTX**（無限制，最強大）

如果可以註冊兩個：
1. **AlienVault OTX**
2. **AbuseIPDB**（這兩個組合已經非常強大）

如果三個都註冊：
- 完美！威脅情報覆蓋率最大化

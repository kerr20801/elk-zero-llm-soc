# 🚀 AlienVault OTX 快速註冊指南（5 分鐘）

## 步驟 1：訪問註冊頁面

在瀏覽器打開：
```
https://otx.alienvault.com/accounts/signup
```

## 步驟 2：填寫註冊表單

填寫以下信息（可以用假資料，沒有驗證）：

| 欄位 | 填寫內容 | 範例 |
|------|---------|------|
| **Email** | 你的真實郵箱（需要驗證） | your.email@gmail.com |
| **Username** | 任意用戶名 | security_analyst_2025 |
| **Password** | 設置密碼（至少 8 位） | YourPassword123! |
| **Full Name** | 你的名字（可隨意） | Security Team |
| **Country** | 選擇國家 | Taiwan |

點擊 **Sign Up**

## 步驟 3：驗證郵箱

1. 檢查你的郵箱收件夾
2. 找到來自 `noreply@alienvault.com` 的郵件
3. 點擊郵件中的驗證連結

**💡 提示**：
- 如果沒收到，檢查垃圾郵件夾
- 可以點擊 "Resend verification email" 重發

## 步驟 4：獲取 API Key

驗證完成後，登入 OTX：

1. 訪問：https://otx.alienvault.com/
2. 點擊右上角**頭像**
3. 選擇 **Settings**（設置）
4. 找到 **API Integration** 區塊
5. 複製 **OTX Key**（64 位十六進制字串）

範例 Key：
```
a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2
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

添加（或找到 `threat_intelligence` 區塊並修改）：
```yaml
threat_intelligence:
  otx_api_key:"YOUR_api_key_HERE"  # 替換成你剛才複製的 key
  abuseipdb_api_key: ""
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
可用情報源: AlienVault OTX, Blocklist.de, IPVoid
```

## 步驟 7：重新運行分析

```bash
python3 advanced_threat_analyzer.py
```

現在報告中應該會顯示更多威脅情報匹配！

---

## ✅ 完成！

現在你擁有：
- ✅ **無限制** 的威脅情報查詢
- ✅ Pulse（威脅活動報告）
- ✅ IP/Domain/Hash 查詢
- ✅ 全球安全社群數據

**預期提升**：威脅情報覆蓋率從 **~5%** 提升到 **~40-60%**

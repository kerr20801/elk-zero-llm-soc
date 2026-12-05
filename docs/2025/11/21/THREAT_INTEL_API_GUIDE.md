# 🔑 威脅情報 API Key 註冊指南

## 📋 目錄
1. [概述](#概述)
2. [AbuseIPDB](#abuseipdb)
3. [AlienVault OTX](#alienvault-otx)
4. [VirusTotal](#virustotal)
5. [配置 API Keys](#配置-api-keys)
6. [API 額度說明](#api-額度說明)

---

## 概述

威脅情報模組支援多個情報源，**即使沒有 API keys 也能運作**（使用免費源如 Blocklist.de）。

但如果你想獲得更強大的威脅情報能力，建議註冊以下免費 API keys：

| 情報源 | 免費額度 | 註冊難度 | 推薦優先級 | 註冊時間 |
|--------|---------|---------|-----------|---------|
| **AbuseIPDB** | 1000 次/天 | ⭐ 簡單 | 🔥 最高 | 2 分鐘 |
| **AlienVault OTX** | 無限制 | ⭐⭐ 中等 | 🔥 高 | 5 分鐘 |
| **VirusTotal** | 500 次/天 | ⭐⭐⭐ 較難 | 🔥 中 | 10 分鐘 |

---

## AbuseIPDB

### 🎯 功能
- IP 信譽查詢
- 攻擊報告數量
- 濫用信心分數
- IP 使用類型

### 📝 註冊步驟

#### 1. 訪問註冊頁面
```
https://www.abuseipdb.com/register
```

#### 2. 填寫註冊表單
- Email: 你的郵箱
- Username: 任意用戶名
- Password: 設置密碼
- 勾選同意條款

#### 3. 驗證郵箱
- 檢查郵箱收到的驗證郵件
- 點擊驗證連結

#### 4. 獲取 API Key
```
https://www.abuseipdb.com/account/api
```
- 登入後訪問上述連結
- 點擊 "Create Key"
- 複製 API Key（格式：長字串）

#### 5. 免費額度
- ✅ 1000 次查詢/天
- ✅ 可查詢 IP 信譽
- ✅ 可查看 90 天內的報告
- ❌ 無法批量下載

### 📊 API 示例響應
```json
{
  "ipAddress": "162.243.100.148",
  "abuseConfidenceScore": 85,
  "totalReports": 42,
  "lastReportedAt": "2025-11-20T10:30:00+00:00",
  "usageType": "Data Center/Web Hosting/Transit"
}
```

---

## AlienVault OTX

### 🎯 功能
- 開源威脅情報平台
- Pulse（威脅活動報告）
- IP/Domain/Hash 查詢
- **完全免費，無限制**

### 📝 註冊步驟

#### 1. 訪問註冊頁面
```
https://otx.alienvault.com/accounts/signup
```

#### 2. 填寫註冊表單
- Email: 你的郵箱
- Username: 任意用戶名
- Password: 設置密碼
- Full Name: 你的名字（可以隨意填）
- Country: 選擇國家

#### 3. 驗證郵箱
- 檢查郵箱收到的驗證郵件
- 點擊驗證連結

#### 4. 獲取 API Key
```
https://otx.alienvault.com/settings
```
- 登入後點擊右上角頭像
- 選擇 "Settings"
- 找到 "API Integration" 區塊
- 複製 "OTX Key"（64 位十六進制字串）

#### 5. 免費額度
- ✅ **無限制查詢**
- ✅ 完整的威脅情報數據
- ✅ 社群貢獻的 Pulse
- ✅ 可訂閱威脅情報

### 📊 API 示例響應
```json
{
  "pulse_info": {
    "count": 5,
    "pulses": [
      {
        "name": "SystemBC Botnet Campaign",
        "created": "2025-11-15T00:00:00",
        "tags": ["malware", "botnet", "c2"]
      }
    ]
  }
}
```

---

## VirusTotal

### 🎯 功能
- IP/Domain/File/URL 分析
- 多引擎掃描結果（70+ 防毒引擎）
- 關聯的檔案和 URL
- WHOIS 信息

### 📝 註冊步驟

#### 1. 訪問註冊頁面
```
https://www.virustotal.com/gui/join-us
```

#### 2. 填寫註冊表單
- Email: 你的郵箱
- Password: 設置密碼
- 勾選同意條款
- **完成 reCAPTCHA 驗證**

#### 3. 驗證郵箱
- 檢查郵箱收到的驗證郵件
- 點擊驗證連結

#### 4. 獲取 API Key
```
https://www.virustotal.com/gui/my-apikey
```
- 登入後訪問上述連結
- 或點擊右上角頭像 → "API key"
- 複製 API Key（64 位十六進制字串）

#### 5. 免費額度
- ✅ 500 次查詢/天
- ✅ 4 次查詢/分鐘
- ❌ 無法批量下載
- ❌ 無法使用高級功能（需付費）

### 📊 API 示例響應
```json
{
  "data": {
    "attributes": {
      "last_analysis_stats": {
        "malicious": 15,
        "suspicious": 2,
        "harmless": 60,
        "undetected": 5
      }
    }
  }
}
```

---

## 配置 API Keys

### 方法 1: 修改配置文件（推薦）

編輯 `config/security_ai_config.yaml`，添加：

```yaml
# 威脅情報配置
threat_intelligence:
  abuseipdb_api_key:"YOUR_api_key_HERE"
  otx_api_key:"YOUR_api_key_HERE"
  virustotal_api_key:"YOUR_api_key_HERE"
```

### 方法 2: 環境變量

```bash
export ABUSEIPDB_API_KEY="YOUR_API_KEY_HERE"
export OTX_API_KEY="YOUR_API_KEY_HERE"
export VIRUSTOTAL_API_KEY="YOUR_API_KEY_HERE"
```

### 方法 3: 直接傳入代碼

```python
from core.threat_intelligence import ThreatIntelligence

config = {
    'abuseipdb_api_key': '你的_AbuseIPDB_Key',
    'otx_api_key': '你的_OTX_Key',
    'virustotal_api_key': '你的_VirusTotal_Key'
}

ti = ThreatIntelligence(config)
```

---

## API 額度說明

### 📊 每日查詢建議

假設你每天分析 **1000 個 IPS 攻擊事件**：

| 場景 | AbuseIPDB | OTX | VirusTotal | 總查詢數 |
|------|-----------|-----|------------|---------|
| **查詢所有來源 IP** | 1000 | 1000 | 500 | 2500 |
| **只查詢外部 IP** | 800 | 800 | 400 | 2000 |
| **只查詢高危事件** | 200 | 200 | 100 | 500 |

### ⚠️ 避免超額的策略

1. **快取機制**（已實現）
   - 1 小時內相同 IP 不重複查詢
   - 減少 60-80% 的 API 調用

2. **優先級過濾**
   - 只查詢 severity >= high 的事件
   - 只查詢外部 IP（跳過內部 IP）

3. **批量查詢限制**
   ```python
   # 限制每次最多查詢 50 個 IP
   ti.batch_lookup(ips, max_queries=50)
   ```

4. **輪換使用**
   - 優先使用 AlienVault OTX（無限制）
   - AbuseIPDB 和 VirusTotal 作為補充

---

## 🎯 建議的註冊優先級

### 第一步：AlienVault OTX（必註冊）
- ✅ 完全免費無限制
- ✅ 註冊簡單（5 分鐘）
- ✅ 數據質量高
- **立即註冊：** https://otx.alienvault.com/accounts/signup

### 第二步：AbuseIPDB（強烈推薦）
- ✅ 額度充足（1000/天）
- ✅ IP 信譽評分準確
- ✅ 註冊最簡單（2 分鐘）
- **立即註冊：** https://www.abuseipdb.com/register

### 第三步：VirusTotal（可選）
- ⚠️ 額度較少（500/天）
- ✅ 多引擎掃描全面
- ⚠️ 註冊稍複雜（需 reCAPTCHA）
- **立即註冊：** https://www.virustotal.com/gui/join-us

---

## ✅ 驗證配置

註冊完成後，運行測試腳本驗證：

```bash
cd /home/ubuntu/security-ai-platform
source venv/bin/activate
python3 test_threat_intel.py
```

你應該看到：
```
可用情報源: AbuseIPDB, AlienVault OTX, VirusTotal, Blocklist.de, IPVoid
```

---

## 🚀 快速開始（3 分鐘）

如果你現在就想開始，只需註冊 **AlienVault OTX**（最容易，無限制）：

1. 訪問：https://otx.alienvault.com/accounts/signup
2. 填寫郵箱、用戶名、密碼
3. 驗證郵箱
4. 獲取 API Key：https://otx.alienvault.com/settings
5. 添加到配置文件：
   ```yaml
   threat_intelligence:
     otx_api_key:"YOUR_api_key_HERE"
   ```
6. 重新運行分析器

Done！🎉

---

## 💡 常見問題

### Q1: 我一個 key 都沒有，能用嗎？
**A:** 可以！系統會使用免費源（Blocklist.de），但威脅情報覆蓋率較低。

### Q2: 哪個 API 最重要？
**A:** AlienVault OTX，因為完全免費無限制，且數據質量高。

### Q3: 會不會超過免費額度？
**A:** 不會，系統有快取機制和批量查詢限制。

### Q4: API Key 安全嗎？
**A:** 是的，只要：
- 不要提交到公開的 Git 倉庫
- 使用 `.gitignore` 排除 `config/*.yaml`
- 定期輪換 API Key

### Q5: 可以用企業版 API 嗎？
**A:** 可以！只需替換 API Key，代碼無需修改。

---

## 📞 支持

如有問題，請檢查：
- 官方文檔：各 API 官網的文檔區
- 本項目 Issues：GitHub Issues
- 測試腳本：`python3 test_threat_intel.py`

---

**最後更新：** 2025-11-21
**版本：** v3.5

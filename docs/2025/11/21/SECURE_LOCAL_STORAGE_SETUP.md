# ✅ 安全本地存儲配置完成（v3.6）

**配置日期**: 2025-11-21
**狀態**: ✅ 完成並測試

---

## 📋 變更摘要

### v3.6 更新內容
1. **移除 Telegram 發送** - 不再發送報告到 Telegram（消除資安風險）
2. **安全本地存儲** - 所有報告保存到 `reports/secure/` 目錄
3. **嚴格權限控制** - 報告文件 chmod 600（僅擁有者可讀寫）
4. **定期自動生成** - Cron job 每天自動生成報告
5. **自動清理** - 30 天前的舊報告自動刪除

---

## 🔒 安全性提升

### 問題（v3.5 及之前）
- ❌ 報告通過 Telegram Bot 發送（非端到端加密）
- ❌ 敏感內網資訊外傳（IP、資產名稱、攻擊細節）
- ❌ 存儲在 Telegram 服務器（境外）
- ❌ Bot Token 洩露風險
- ❌ 可能違反企業資安政策

### 解決方案（v3.6）
- ✅ 僅本地存儲，不外傳任何資訊
- ✅ 報告目錄權限 700（drwx------）
- ✅ 報告文件權限 600（-rw-------）
- ✅ 僅 ubuntu 用戶可以訪問
- ✅ 完全符合資安合規要求

---

## 📂 目錄結構

```
/home/ubuntu/security-ai-platform/
├── reports/
│   └── secure/              # 新的安全報告目錄（chmod 700）
│       ├── threat_report_20251121_121256.md   (chmod 600)
│       └── threat_report_20251121_121256.json (chmod 600)
├── logs/
│   └── analyzer_cron.log    # Cron 執行日誌
├── run_daily_analysis.sh    # 每日自動執行腳本（chmod +x）
└── advanced_threat_analyzer.py  # v3.6 主程序
```

---

## ⏰ 自動化配置

### Cron Job
```bash
# 每天早上 9:00 自動執行
0 9 * * * /home/ubuntu/security-ai-platform/run_daily_analysis.sh
```

### 查看 Cron 配置
```bash
crontab -l
```

### 手動執行（測試用）
```bash
cd /home/ubuntu/security-ai-platform
source venv/bin/activate
python3 advanced_threat_analyzer.py
```

---

## 📊 當前報告示例

### 最新報告
- **路徑**: `reports/secure/threat_report_20251121_121256.md`
- **權限**: `-rw------- 1 ubuntu ubuntu`
- **大小**: 8.4 KB (Markdown), 763 KB (JSON)
- **內容**:
  - 38 種攻擊類型檢測
  - 49 個已知惡意 IP 識別
  - 威脅情報源: AbuseIPDB + OTX + Blocklist.de + IPVoid
  - 50 次情報查詢

---

## 🔍 查看報告

### SSH 登入查看
```bash
ssh ubuntu@192.0.2.10
cd /home/ubuntu/security-ai-platform/reports/secure/

# 列出所有報告
ls -lah

# 查看最新報告
cat threat_report_*.md | head -50

# 或使用 less 瀏覽
less threat_report_20251121_121256.md
```

### 下載到本地（使用 SCP）
```bash
# 從你的本地電腦執行
scp ubuntu@192.0.2.10:/home/ubuntu/security-ai-platform/reports/secure/threat_report_*.md .
```

---

## 🗑️ 報告清理

### 自動清理（已配置）
- 30 天前的報告自動刪除
- 在每次 Cron 執行時觸發
- 保留最近 30 天的報告

### 手動清理
```bash
# 刪除超過 30 天的報告
find reports/secure/ -name "*.md" -mtime +30 -delete
find reports/secure/ -name "*.json" -mtime +30 -delete

# 刪除超過 7 天的報告（如需更頻繁清理）
find reports/secure/ -name "*.md" -mtime +7 -delete
find reports/secure/ -name "*.json" -mtime +7 -delete
```

---

## 📝 日誌監控

### 查看 Cron 執行日誌
```bash
tail -f logs/analyzer_cron.log

# 查看最近 50 行
tail -50 logs/analyzer_cron.log

# 搜尋錯誤
grep ERROR logs/analyzer_cron.log
```

### 查看系統 Cron 日誌
```bash
grep CRON /var/log/syslog | tail -20
```

---

## 🎯 如何修改排程

### 變更執行時間

編輯 crontab:
```bash
crontab -e
```

**範例排程**:
```bash
# 每天早上 9:00
0 9 * * * /home/ubuntu/security-ai-platform/run_daily_analysis.sh

# 每天早上 6:00
0 6 * * * /home/ubuntu/security-ai-platform/run_daily_analysis.sh

# 每 6 小時
0 */6 * * * /home/ubuntu/security-ai-platform/run_daily_analysis.sh

# 每週一早上 9:00
0 9 * * 1 /home/ubuntu/security-ai-platform/run_daily_analysis.sh

# 每月 1 號早上 9:00
0 9 1 * * /home/ubuntu/security-ai-platform/run_daily_analysis.sh
```

---

## ⚙️ 技術細節

### v3.6 程式碼變更

**檔案**: `advanced_threat_analyzer.py`

**主要修改**:
```python
# v3.6: 保存報告到安全目錄（僅本地存儲，不發送 Telegram）
import os
secure_dir = "reports/secure"
os.makedirs(secure_dir, mode=0o700, exist_ok=True)

report_file = f"{secure_dir}/threat_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
with open(report_file, 'w', encoding='utf-8') as f:
    f.write(report)

# 設置文件權限為 600（僅擁有者可讀寫）
os.chmod(report_file, 0o600)
```

**報告標頭**:
```markdown
# 🛡️ 綜合威脅分析報告 v3.6（安全本地存儲）

**存儲方式**: 🔒 安全本地存儲（chmod 600，僅本地，無外傳）
```

---

## ✅ 驗證清單

- [x] v3.6 程式碼更新完成
- [x] 報告保存到 `reports/secure/` 目錄
- [x] 目錄權限設置為 700
- [x] 報告文件權限設置為 600
- [x] Cron job 已配置（每天 9:00）
- [x] 自動清理已啟用（30 天）
- [x] 測試運行成功
- [x] 威脅情報整合正常（49 個惡意 IP 識別）
- [x] 無 Telegram 發送（已移除）

---

## 🚀 下一步建議

### 可選增強
1. **郵件通知** - 如需即時通知，可配置企業內部郵件（參考 `SECURE_NOTIFICATION_OPTIONS.md`）
2. **Mattermost 整合** - 自架通訊系統（參考 `SECURE_NOTIFICATION_OPTIONS.md`）
3. **SIEM 整合** - 發送到 Splunk/Elasticsearch（參考 `SECURE_NOTIFICATION_OPTIONS.md`）
4. **報告加密** - 使用 GPG 加密報告文件
5. **日誌輪替** - 配置 logrotate 管理日誌文件

### 監控建議
1. **每週檢查** - 確認 Cron 正常執行
2. **磁碟空間** - 監控 `reports/secure/` 目錄大小
3. **錯誤日誌** - 定期檢查 `logs/analyzer_cron.log`
4. **威脅情報** - 查看每日報告中的惡意 IP 趨勢

---

## 📞 支援資源

### 相關文件
- `SECURE_NOTIFICATION_OPTIONS.md` - 安全通知方案指南
- `THREAT_INTEL_API_GUIDE.md` - 威脅情報 API 註冊指南
- `OTX_QUICK_REGISTER.md` - OTX 快速註冊
- `ABUSEIPDB_QUICK_REGISTER.md` - AbuseIPDB 快速註冊

### 緊急聯繫
- **系統位置**: `192.0.2.10:/home/ubuntu/security-ai-platform`
- **用戶**: ubuntu
- **權限**: sudo 權限

---

*文件生成於 2025-11-21*
*Advanced Threat Analyzer v3.6 - 安全本地存儲版本*

# 🎉 Security AI Platform 設置完成！

**狀態**: ✅ 完全配置並測試完成
**日期**: 2025-11-21
**版本**: v3.6 + Email Notification

---

## 📊 系統功能總覽

| 功能 | 狀態 | 說明 |
|------|------|------|
| 🛡️ 威脅分析 | ✅ | 分析 IPS、Traffic、VPN 日誌 |
| 🔍 威脅情報 | ✅ | OTX + AbuseIPDB（~80-90% 覆蓋率）|
| 💾 本地存儲 | ✅ | chmod 600 安全存儲 |
| 📧 郵件通知 | ✅ | Gmail SMTP 自動發送 |
| ⏰ 定期執行 | ✅ | 每天 09:00 自動運行 |
| 🧹 自動清理 | ✅ | 30 天舊報告清理 |

---

## ✅ 已完成的配置

### 1. 威脅情報整合（P2）
- ✅ AlienVault OTX API 配置（無限制）
- ✅ AbuseIPDB API 配置（1000 次/天）
- ✅ Blocklist.de 免費源
- ✅ IPVoid 免費源
- ✅ 自動批量查詢（最多 50 個 IP）
- ✅ 1 小時快取機制

### 2. 安全本地存儲（v3.6）
- ✅ 報告目錄：`reports/secure/` (drwx------)
- ✅ 報告文件權限：chmod 600 (-rw-------)
- ✅ 僅 ubuntu 用戶可訪問
- ✅ 不發送到 Telegram（移除資安風險）

### 3. Gmail 郵件通知
- ✅ Gmail SMTP 配置完成
- ✅ 應用程式密碼：`ynwipwrpzovgsjuh`
- ✅ 發件人：secops@example.com
- ✅ 收件人：secops@example.com
- ✅ 測試郵件發送成功（2 封）
- ✅ 附件功能正常

### 4. 自動化排程
- ✅ Cron job 配置：每天 09:00
- ✅ 執行腳本：`run_daily_analysis_with_email.sh`
- ✅ 日誌記錄：`logs/analyzer_cron.log`
- ✅ 錯誤處理：即使郵件失敗，報告仍保存

---

## 🚀 使用方法

### 手動執行威脅分析

```bash
cd /home/ubuntu/security-ai-platform
source venv/bin/activate

# 僅生成報告（不發送郵件）
python3 advanced_threat_analyzer.py

# 發送最新報告到郵件
python3 send_email_report.py

# 或一次執行兩者
./run_daily_analysis_with_email.sh
```

### 查看報告

```bash
# 列出所有報告
ls -lah reports/secure/

# 查看最新報告
cat reports/secure/threat_report_*.md | tail -200

# 或使用 less 瀏覽
less reports/secure/threat_report_20251121_121256.md
```

### 查看日誌

```bash
# 即時查看 Cron 執行日誌
tail -f logs/analyzer_cron.log

# 查看最近 50 行
tail -50 logs/analyzer_cron.log

# 搜尋錯誤
grep -E "ERROR|❌" logs/analyzer_cron.log
```

---

## 📧 郵件通知詳情

### 配置信息
```yaml
email_notification:
  enabled: true
  smtp_server: smtp.gmail.com
  smtp_port: 587
  smtp_use_tls: true
  smtp_username: secops@example.com
  from_address: secops@example.com
  to_addresses:
    - secops@example.com
  subject_prefix: "[威脅情報]"
```

### 郵件內容
- **主題**: [威脅情報] 威脅分析報告 - YYYY-MM-DD HH:MM
- **正文**: 報告摘要 + 檔案資訊
- **附件**: Markdown 格式威脅分析報告
- **大小**: 約 8-10 KB (Markdown)

### 添加更多收件人

編輯 `config/security_ai_config.yaml`:
```yaml
to_addresses:
  - secops@example.com
  - colleague1@company.com
  - colleague2@company.com
  - manager@company.com
```

---

## ⏰ Cron 排程

### 當前設置
```bash
# 每天早上 9:00 執行
0 9 * * * /home/ubuntu/security-ai-platform/run_daily_analysis_with_email.sh
```

### 修改執行時間

```bash
# 編輯 crontab
crontab -e

# 範例時間設置：
# 每天早上 6:00
0 6 * * * /home/ubuntu/security-ai-platform/run_daily_analysis_with_email.sh

# 每 6 小時
0 */6 * * * /home/ubuntu/security-ai-platform/run_daily_analysis_with_email.sh

# 每週一早上 9:00
0 9 * * 1 /home/ubuntu/security-ai-platform/run_daily_analysis_with_email.sh

# 每月 1 號早上 9:00
0 9 1 * * /home/ubuntu/security-ai-platform/run_daily_analysis_with_email.sh
```

### 檢查 Cron 狀態

```bash
# 查看當前 cron jobs
crontab -l

# 查看系統 cron 執行日誌
grep CRON /var/log/syslog | tail -20
```

---

## 📊 測試結果

### 威脅分析測試（2025-11-21 12:12）
- ✅ 找到 713 筆 IPS 攻擊記錄
- ✅ 38 種攻擊類型
- ✅ 50 個 IP 威脅情報查詢
- ✅ **49 個已知惡意 IP 識別** 🔥
- ✅ 1 個 VPN 異常
- ✅ 報告生成成功
- ✅ 文件權限正確（600）

### 郵件發送測試
- ✅ 測試郵件 1：Gmail SMTP 連接測試（14:15）
- ✅ 測試郵件 2：威脅分析報告（14:23）
- ✅ 附件下載正常
- ✅ 郵件格式正確

---

## 🔧 維護建議

### 每週檢查
```bash
# 1. 檢查最新報告
ls -lth reports/secure/ | head -5

# 2. 檢查 Cron 執行
tail -50 logs/analyzer_cron.log

# 3. 檢查磁碟空間
du -sh reports/secure/
df -h /home
```

### 每月檢查
- 檢查 Gmail 應用程式密碼是否有效
- 檢查威脅情報 API 額度使用情況
- 審查收件人列表
- 檢查報告品質

### 故障排除

**問題 1: 沒收到郵件**
```bash
# 檢查日誌
grep -E "郵件|Email" logs/analyzer_cron.log | tail -20

# 測試郵件發送
python3 send_email_report.py

# 檢查 Gmail
# - 收件箱
# - 垃圾郵件夾
# - 封鎖的寄件人
```

**問題 2: Cron 未執行**
```bash
# 檢查 crontab
crontab -l

# 檢查系統日誌
grep CRON /var/log/syslog | tail

# 手動執行測試
./run_daily_analysis_with_email.sh
```

**問題 3: 威脅情報查詢失敗**
```bash
# 測試威脅情報
python3 test_threat_intel.py

# 檢查 API keys
grep -E "otx_api_key|abuseipdb_api_key" config/security_ai_config.yaml
```

---

## 📚 相關文件

- `EMAIL_NOTIFICATION_SETUP.md` - 郵件通知完整設置指南
- `SECURE_LOCAL_STORAGE_SETUP.md` - 安全本地存儲配置
- `SECURE_NOTIFICATION_OPTIONS.md` - 其他通知方案
- `THREAT_INTEL_API_GUIDE.md` - 威脅情報 API 指南
- `OTX_QUICK_REGISTER.md` - OTX 快速註冊
- `ABUSEIPDB_QUICK_REGISTER.md` - AbuseIPDB 快速註冊

---

## 🎯 下一步可選增強

### 1. 多收件人設置
添加 SOC 團隊成員到收件人列表

### 2. HTML 格式郵件
使用 HTML 格式美化報告顯示

### 3. 報告摘要通知
發送簡短摘要 + 完整報告附件

### 4. 整合 SIEM
將報告發送到 Splunk/Elasticsearch

### 5. 即時警報
高危攻擊即時郵件警報（不等 Cron）

---

## ✅ 系統健康檢查

```bash
# 快速健康檢查腳本
cat > /tmp/health_check.sh << 'EOF'
#!/bin/bash
echo "=== Security AI Platform 健康檢查 ==="
echo ""

echo "1. Cron Job:"
crontab -l | grep run_daily_analysis

echo ""
echo "2. 最新報告:"
ls -lth /home/ubuntu/security-ai-platform/reports/secure/ | head -3

echo ""
echo "3. 磁碟空間:"
df -h /home | tail -1

echo ""
echo "4. 郵件配置:"
grep "enabled:" /home/ubuntu/security-ai-platform/config/security_ai_config.yaml | head -1

echo ""
echo "5. API Keys:"
grep -E "otx_api_key|abuseipdb" /home/ubuntu/security-ai-platform/config/security_ai_config.yaml | wc -l
echo " (應該是 2 行)"

echo ""
echo "=== 檢查完成 ==="
EOF
bash /tmp/health_check.sh
```

---

## 📞 聯繫資訊

- **系統位置**: 192.0.2.10:/home/ubuntu/security-ai-platform
- **SSH 連接**: `ssh ubuntu@192.0.2.10`
- **報告目錄**: `/home/ubuntu/security-ai-platform/reports/secure/`
- **收件郵箱**: secops@example.com

---

*文件創建於 2025-11-21 14:30*
*Security AI Platform v3.6 + Email Notification*
*所有功能已配置並測試完成！🎉*

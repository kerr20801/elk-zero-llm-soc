# 🛡️ Security AI Platform - 項目總覽

## 📊 項目狀態

**當前版本**: v2.0
**最後更新**: 2025-11-20
**狀態**: ✅ 生產可用

---

## 🚀 快速開始

### 執行威脅分析
```bash
cd /home/ubuntu/security-ai-platform
source venv/bin/activate
python3 advanced_threat_analyzer.py
```

### 查看最新報告
```bash
ls -lt reports/ | head -5
```

---

## 📁 核心文件

| 文件 | 用途 | 狀態 |
|------|------|------|
| `advanced_threat_analyzer.py` | v2.0 主分析引擎 | ✅ 完成 |
| `config/security_ai_config.yaml` | 主配置文件 | ✅ 已配置 |
| `config/asset_map.yml` | 資產標記配置 | ✅ 已配置 |
| `ARCHITECTURE.md` | 系統架構文檔 | ✅ 完成 |
| `CHANGELOG.md` | 修改記錄 | ✅ 完成 |

---

## 🎯 核心功能

### ✅ 已實現
- [x] IPS 真實攻擊檢測（367 筆/24h）
- [x] 資產標記系統
- [x] VPN 異常檢測
- [x] Markdown 報告生成
- [x] Telegram 自動通知
- [x] 多數據源整合（IPS/Traffic/VPN）

### ⚠️ 部分實現
- [~] 端口掃描檢測（aggregations 錯誤）
- [~] 防火牆封鎖分析（aggregations 錯誤）
- [~] NetFlow 整合（框架已建立）

### ❌ 待實現
- [ ] Bot 流量檢測
- [ ] 可疑外連分析
- [ ] ML 異常檢測
- [ ] 威脅情報 API
- [ ] Web Dashboard

---

## 📈 實際成果

### 過去 24 小時分析結果（2025-11-20）

```
🚨 IPS 攻擊: 367 筆
   ├─ 攻擊類型: 37 種
   ├─ 嚴重性: 全部 CRITICAL
   └─ Top 3:
       • PHPUnit RCE (37 次)
       • ThinkPHP RCE (13 次)
       • DZS GPON RCE (7 次)

🔐 VPN 異常: 1 個異常用戶

📊 主要目標:
   • Web 伺服器 #1 (192.0.2.10)
   • 192.0.2.10
   • 192.0.2.10

✅ 報告已自動發送到 Telegram
```

---

## 🔧 配置信息

### Elasticsearch 集群
- es01/es02/https://chat.example.com:9200
- 索引: `fortinet*`, `netflow-*`, `sflow-*`

### Telegram Bot
- Bot Token: 7508320507:AAFx...
- Chat ID: 890702280
- 狀態: ✅ 已測試

### 資產標記
- 已標記: 2 個資產
- 網段映射: 2 個網段
- 狀態: ✅ 運作中

---

## 📚 文檔導航

| 文檔 | 說明 |
|------|------|
| [ARCHITECTURE.md](./ARCHITECTURE.md) | 詳細系統架構與設計 |
| [CHANGELOG.md](./CHANGELOG.md) | 完整修改記錄與版本歷史 |
| [README.md](./README.md) | 原始項目說明 |
| [TELEGRAM_SETUP_GUIDE.md](./TELEGRAM_SETUP_GUIDE.md) | Telegram 設定指南 |

---

## 🐛 已知問題

1. **Aggregations 查詢錯誤**
   - 影響: 掃描分析和防火牆封鎖分析
   - 狀態: 待修復
   - 優先級: 中

2. **NetFlow 整合未完成**
   - 影響: 無流量統計分析
   - 狀態: 框架已建立
   - 優先級: 中

---

## 📞 支援

- 項目位置: `ubuntu@192.0.2.10:/home/ubuntu/security-ai-platform`
- 報告目錄: `./reports/`
- 日誌位置: 標準輸出

---

## 🎉 主要改進 (v1.0 → v2.0)

| 項目 | v1.0 | v2.0 | 改進 |
|------|------|------|------|
| 報告格式 | PDF（中文問題） | Markdown | ✅ 100% |
| 攻擊識別 | 僅頻率統計 | IPS signatures | ✅ 質的提升 |
| 資產顯示 | 僅 IP | IP + 資產名稱 | ✅ 100% |
| 報告內容 | IP + 數字 | 類型 + 手法 + URL | ✅ 質的提升 |
| 數據源 | 3 個 | 6+ 個 | ✅ 100% |

---

**感謝使用 Security AI Platform！**

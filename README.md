# 🛡️ ELK Zero-LLM SOC (Security AI Platform)

**Zero-LLM, On-Premise SOC & Threat Risk Scoring Platform (Built for ELK)**

> **📌 架構歸檔說明**：本專案為 **2025 年實戰建置之企業 SOC 威脅分析架構去敏歸檔版**。在企業大量原始日誌（動輒數百萬筆 Firewall / NGINX / IPS log）場景下，純靠 LLM / AI Agent 往往難以吞吐且成本高昂；本架構示範如何用 **ELK + 統計規則 + 輕量本地 ML（Isolation Forest / LSTM / XGBoost）** 先完成第一線降噪、異常偵測與風險評分。

專為**已建置 ELK（Elasticsearch）環境、且無外部 LLM API** 的資安維運（SOC / SecOps）團隊設計的威脅分析與自動化報表平台。本平台**主要以 ELK 作為資料收集與查詢核心**，自動從 Elasticsearch 讀取多源安全日誌進行風險評分，並產出 Markdown / HTML / PDF 日報與 Telegram / Email 告警。（另附免 ELK 的離線 Demo 供快速體驗。）

** 附加ELK 9 一鍵加密安裝腳本 install_elk9_ubuntu26.sh **

---

## ✨ 核心特色

- **🚫 Zero-LLM Ready**：不依賴 OpenAI / Claude / Gemini 等雲端 LLM API，無 token 成本與資料外洩風險。
- **🔌 多日誌源分析器 (`analyzers/`)**：
  - Fortinet Firewall / IPS (`fortinet_analyzer.py`)
  - Nginx Access / Error (`nginx_analyzer.py`)
  - Fail2Ban (`fail2ban_analyzer.py`)
  - Auditbeat (`auditbeat_analyzer.py`)
- **🧠 多層 AI / ML 檢測引擎 (`ai_models/`, `core/`, `fusion/`)**：
  - **Isolation Forest / Ensemble**（異常行為檢測）
  - **LSTM Sequence Detector**（時序攻擊偵測）
  - **XGBoost Risk Scorer**（多維度風險融合評分與分級：`critical` / `high` / `medium` / `low` / `info`）
  - **Threat Intelligence & Bot / Benign Scanner Filter**（誤報過濾與威脅情資加權）
- **📊 自動化報表與通知 (`notifications/`)**：
  - Markdown / HTML / PDF 威脅報告生成（範例見 [examples/sample_report.md](examples/sample_report.md)）
  - Email 與 Telegram 即時告警推送

---

## 🏗️ 系統架構

```mermaid
flowchart LR
    ES["Elasticsearch (ELK)<br/>Fortinet / Nginx / Fail2Ban / Auditbeat"] --> A["Analyzers & Unified Mapper"]
    JSONL["Offline JSONL / Demo Data"] --> A
    A --> B["Statistical & Benign Filter (core/)"]
    B --> C["ML Detectors<br/>Isolation Forest / LSTM"]
    B --> D["Threat Intel Enrichment"]
    C --> E["Risk Scorer Fusion (fusion/risk_scorer.py)"]
    D --> E
    E --> F["Reports (MD / HTML / PDF)<br/>& Alerts (Email / Telegram)"]
```

---

## 🚀 快速開始

### 1. 安裝依賴

```bash
git clone <your-repo-url>
cd Security-AI-Platform-Public
python -m venv .venv
# Linux / macOS: source .venv/bin/activate
# Windows:       .venv\Scripts\activate
pip install -r requirements.txt
```

### 2. 免 ELK 離線體驗（1 分鐘試跑）

不需架設 Elasticsearch，直接用內建匿名範例事件跑一次 `RiskScorer` 並產出報告：

```bash
python demo_offline.py
```

執行後會在 `reports/demo_threat_report.md` 產出風險分級摘要報告。

### 3. 連接 Elasticsearch（正式環境）

1. 複製 `.env.template` 為 `.env` 並填入 ES / SMTP / Telegram 參數。
2. 編輯 `config/security_ai_config.yaml` 與 `config/fusion_config.yaml`。
3. 執行互動式選單或排程分析：

```bash
python security_ai_menu.py
# 或直接執行：
python run_ai_analysis.py
```

---

## 📁 目錄結構

```text
Security-AI-Platform-Public/
├── analyzers/          # Fortinet / Nginx / Fail2Ban / Auditbeat 分析器
├── ai_models/          # Isolation Forest、Ensemble 與特徵定義 (feature_schema.yaml)
├── core/               # 統一事件映射、異常統計、Bot 與良性掃描過濾、威脅情資
├── fusion/             # 多模型風險融合評分 (risk_scorer.py)
├── notifications/      # Email、Telegram 與 PDF 報告產生器
├── config/             # 系統、資產與融合權重設定檔
├── data/               # 訓練特徵快取範例 (risk_training_cache.jsonl)
├── models/             # 預訓練 XGBoost 範例模型 (risk_scorer.model)
├── examples/           # 脫敏威脅分析報告範例 (sample_report.md)
├── docs/               # 架構與部署指南
├── demo_offline.py     # 免 ELK 離線 Demo 入口
├── security_ai_menu.py # 互動式 CLI 主選單
└── requirements.txt    # 統一 Python 依賴清單
```

---

## ❓ 目前資料源限制說明

- 目前 `analyzers/` 預設以 **Elasticsearch (ELK)** 作為主要查詢後端。
- 但核心檢測與評分層（`core/`、`ai_models/`、`fusion/`）僅依賴標準化後的 Python dict / DataFrame，因此可像 `demo_offline.py` 一樣輕鬆擴充讀取 **本地 JSONL / Syslog / Splunk / Wazuh** 等其他資料源。

---

## 💡 擴充方向（Roadmap / Ideas）

> 本專案定位為輕量、免 LLM 的基礎框架，以下為歡迎社群自行延伸的方向：

- **CVE / KEV 自動關聯**：將 IPS Attack Signature（如 `PHPUnit`、`ThinkPHP`、`Apache` 等）或主機套件資訊對應至 **NVD / CISA KEV / EPSS**，並將 Exploit 活躍度納入 `RiskScorer` 權重。
- **NetFlow / sFlow 東西向流量偵測**：補足邊界防火牆之外的內網東西向可視性，偵測內網橫向移動（Lateral Movement）、異常 Port 掃描與高流量外傳。
- **更多日誌輸入介面**：實作不依賴 ES 的 `JsonlAnalyzer` / `SyslogReceiver`，直接對接本地日誌檔或 Webhook。
- **SOAR 聯動**：對 `critical` 等級事件串接防火牆封鎖或工單系統 Webhook。


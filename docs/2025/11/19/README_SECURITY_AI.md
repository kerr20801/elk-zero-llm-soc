# Security AI Platform - Phase 1

**ES-Only Behavior Analysis（無 ML 的行為式威脅分析）**

## 🎯 專案目標

從 Fortinet Firewall Logs 中檢測威脅，使用純統計分析（不使用 ML），為 Phase 2-4 打基礎。

---

## 📁 專案結構

```
~/security-ai-platform/
├── config/
│   └── security_ai_config.yaml    # 配置檔案
├── src/
│   └── (未來擴展)
├── data/
│   └── (數據快取)
├── logs/
│   ├── analysis.log              # 分析日誌
│   └── alerts.json               # 威脅告警
├── docs/
│   └── (文檔)
├── tests/
│   └── (測試)
├── requirements_security.txt      # Python 依賴
├── es_analyzer_phase1.py         # Phase 1 主程式
└── README.md                     # 本檔案
```

---

## 🚀 快速開始

### Step 1: 配置 ES 連接

編輯 `security_ai_config.yaml`:

```yaml
elasticsearch:
  host: "your-es-host"      # 修改為實際 ES 主機
  port: 9200
  scheme: "http"            # 或 https
  username: ""              # 如果需要
  password: ""              # 如果需要
  index_pattern: "fortinet-*"
```

### Step 2: 安裝依賴

```bash
cd ~/security-ai-platform

# 創建虛擬環境
python3 -m venv venv
source venv/bin/activate

# 安裝依賴
pip install -r requirements_security.txt
```

### Step 3: 測試連接

```bash
# 先測試 ES 連接
curl http://your-es-host:9200

# 查看 index
curl http://your-es-host:9200/_cat/indices?v
```

### Step 4: 執行分析

```bash
# 分析最近 60 分鐘
python3 es_analyzer_phase1.py --window 60

# 分析最近 24 小時並輸出報告
python3 es_analyzer_phase1.py --window 1440 --output logs/report.json

# 指定配置檔案
python3 es_analyzer_phase1.py --config config/security_ai_config.yaml --window 60
```

---

## 🛡️ Phase 1 功能

### 1. 高頻率 IP 檢測
- **目的**: 檢測 DDoS 或掃描行為
- **方法**: ES Aggregation 統計 IP 請求數
- **閾值**: 60 分鐘內 > 100 次請求

### 2. 可疑 User-Agent 檢測
- **目的**: 識別掃描工具
- **檢測**: sqlmap, nikto, nmap, curl, python-requests, etc.
- **嚴重度**: HIGH

### 3. 惡意 Pattern 掃描
- **SQL Injection**: `union`, `select`, `or 1=1`, `admin'--`
- **XSS**: `<script>`, `javascript:`, `onerror=`
- **Path Traversal**: `../`, `etc/passwd`
- **Command Injection**: `;`, `|`, `&&`, `` ` ``

### 4. 錯誤率分析
- **目的**: 檢測大量失敗嘗試
- **閾值**: 30% 以上錯誤率（4xx + 5xx）
- **用途**: 掃描/暴力破解檢測

### 5. 路徑掃描檢測
- **目的**: 檢測目錄爆破
- **方法**: 統計單一 IP 訪問的唯一路徑數
- **閾值**: > 50 個不同路徑

---

## 📊 輸出範例

```
======================================================================
🛡️  Security AI Platform - Phase 1 分析報告
======================================================================

⏰ 分析時間: 2024-11-19T08:00:00 ~ 2024-11-19T09:00:00
📊 時間窗口: 60 minutes

📈 流量統計:
   總請求數: 15234

🚨 威脅摘要:
   總威脅數: 5
   高危: 3
   中危: 2
   低危: 0

⚠️  檢測到的威脅:

  🔴 威脅 #1: sql_injection
     嚴重度: HIGH
     描述: 檢測到 SQL Injection 攻擊特徵: union select
     建議: 立即調查相關請求，可能正在進行 SQL Injection 攻擊

  🔴 威脅 #2: suspicious_user_agent
     嚴重度: HIGH
     描述: 檢測到可疑 User-Agent: sqlmap
     建議: 可能是掃描工具或自動化攻擊

  🟠 威脅 #3: high_frequency_ip
     嚴重度: MEDIUM
     描述: IP 192.0.2.30 在時間窗口內發送了 150 個請求
     建議: 檢查是否為 DDoS 或掃描行為

======================================================================
```

---

## ⚙️ 配置說明

### 閾值調整

編輯 `security_ai_config.yaml`:

```yaml
behavior_analysis:
  thresholds:
    high_frequency_threshold: 100     # 高頻率請求閾值
    unique_path_threshold: 50         # 唯一路徑數閾值
    entropy_threshold: 4.0            # UA 熵值閾值
    error_rate_threshold: 0.3         # 錯誤率閾值 (30%)
```

### 自定義惡意 Pattern

```yaml
behavior_analysis:
  malicious_patterns:
    custom_attack: ["your_pattern_1", "your_pattern_2"]
```

---

## 🔧 故障排除

### 問題 1: 無法連接 ES

```bash
# 檢查 ES 狀態
curl http://your-es-host:9200

# 檢查網路
ping your-es-host

# 檢查防火牆
telnet your-es-host 9200
```

### 問題 2: Index 不存在

```bash
# 查看所有 index
curl http://your-es-host:9200/_cat/indices?v

# 更新 config 中的 index_pattern
```

### 問題 3: 欄位名稱不符

根據實際 Fortinet log 格式，修改程式中的欄位名稱：
- `srcip` → `src_ip` 或 `source_ip`
- `url` → `uri` 或 `request_uri`
- `user_agent` → `http_user_agent`

---

## 📈 Phase 2-4 規劃

### Phase 2: ML 基礎
- Isolation Forest (異常檢測)
- XGBoost (威脅分類)
- LSTM (時序異常)

### Phase 3: MCP 智能路由
- ML 快速過濾 (99% 流量, 1-10ms)
- MCP Tools (CTI 查詢, 10-50ms)
- LLM 深度分析 (0.1-0.2% 複雜案例, 2-5s)

### Phase 4: VT-Level Sandbox
- 檔案沙箱分析
- 行為分析
- 威脅情報整合

---

## 📞 下一步

### 1. 測試 ES 連接

```bash
python3 es_analyzer_phase1.py --window 5
```

### 2. 調整欄位名稱

根據實際 log 格式修改 `es_analyzer_phase1.py` 中的欄位。

### 3. 設定定期分析

```bash
# 使用 cron 每小時執行
0 * * * * cd ~/security-ai-platform && source venv/bin/activate && python3 es_analyzer_phase1.py --window 60 --output logs/hourly_report.json
```

### 4. 整合告警

後續可整合 Slack/Email/Telegram 告警。

---

## 🎯 關鍵差異：為何不用 ML

**Phase 1 優勢**:
- ✅ 無需訓練數據
- ✅ 規則清晰透明
- ✅ 零誤報（規則明確）
- ✅ 即時生效

**何時需要 ML（Phase 2）**:
- 檢測未知攻擊模式
- 降低誤報率
- 自適應學習
- 複雜行為關聯分析

---

**現在開始測試吧！** 🚀

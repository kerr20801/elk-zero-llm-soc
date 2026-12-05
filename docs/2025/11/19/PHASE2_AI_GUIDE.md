# Security AI Platform - Phase 2: AI 模型使用指南

## 🤖 Phase 2 新功能

### Isolation Forest - AI 異常檢測
- **自動學習正常流量模式**
- **無需標註數據**
- **檢測未知的異常行為**

---

## 🚀 快速開始

### Step 1: 訓練 AI 模型

**首次使用必須先訓練模型！**

```bash
ssh ubuntu@192.0.2.10
cd ~/security-ai-platform
source venv/bin/activate

# 訓練 NGINX 日誌的 AI 模型
python3 train_ai_models.py --index nginx-logs-* --hours 24

# 訓練 Fortinet 日誌的 AI 模型
python3 train_ai_models.py --index fortinet401f-* --hours 24
```

**訓練參數說明**：
```
--index       日誌索引模式（預設: nginx-logs-*）
--hours       訓練數據時間範圍（預設: 24 小時）
--contamination  預期異常比例（預設: 0.1 = 10%）
--model-path  模型儲存路徑（預設: ai_models/isolation_forest.pkl）
```

---

### Step 2: 使用 AI 分析

**方法 1：互動式選單**
```bash
cd ~/security-ai-platform
source venv/bin/activate
python3 security_ai_menu.py
```

操作流程：
1. 選單 → 1 (日誌源) → 選擇 NGINX/Fortinet
2. 選單 → 2 (時間範圍) → 選擇時間
3. 選單 → 3 (分析模式) → 選擇 "2. AI 異常檢測"
4. 選單 → 99 (執行分析)

---

## 📊 AI 訓練示範

### 範例：訓練 NGINX 日誌模型

```bash
cd ~/security-ai-platform
source venv/bin/activate

# 使用最近 24 小時的數據訓練
python3 train_ai_models.py \
  --index nginx-logs-* \
  --hours 24 \
  --contamination 0.1
```

**預期輸出**：
```
======================================================================
🤖 Security AI Platform - AI 模型訓練
======================================================================

📊 訓練參數:
   索引模式: nginx-logs-*
   時間範圍: 最近 24 小時
   預期異常比例: 10.0%
   模型儲存路徑: ai_models/isolation_forest.pkl

======================================================================

🔌 連接 Elasticsearch...
✅ 已連接到 ES 集群

🧠 初始化 Isolation Forest 檢測器...

📚 從 ES 收集訓練數據並訓練模型...
   收集到 5432 個事件
🔧 開始訓練 Isolation Forest 模型...
   訓練數據: 5432 個事件
   特徵維度: (342, 6)
   特徵名稱: ['request_count', 'unique_paths', 'error_rate',
              'avg_bytes', 'ua_diversity', 'time_variance']
✅ Isolation Forest 模型訓練完成！
✅ 模型已儲存: ai_models/isolation_forest.pkl

======================================================================
✅ AI 模型訓練完成！
======================================================================

模型已儲存到: ai_models/isolation_forest.pkl

現在可以在選單中使用 'AI 異常檢測' 模式了！
```

---

## 🧠 AI 如何工作

### Isolation Forest 原理

**特徵提取**（每個 IP）：
1. **request_count** - 請求頻率
2. **unique_paths** - 訪問的唯一路徑數
3. **error_rate** - HTTP 錯誤率（4xx + 5xx）
4. **avg_bytes** - 平均請求大小
5. **ua_diversity** - User-Agent 多樣性
6. **time_variance** - 時間分布變異數

**異常檢測**：
- 正常流量會形成特定的模式
- 異常行為（攻擊、掃描）會偏離正常模式
- AI 模型自動識別偏離值

**範例**：
```
正常流量 IP:
  - request_count: 50
  - unique_paths: 5
  - error_rate: 0.02
  → 異常分數: 0.3 (正常)

掃描攻擊 IP:
  - request_count: 500
  - unique_paths: 200
  - error_rate: 0.8
  → 異常分數: -1.5 (異常！)
```

---

## 📈 AI vs 規則式檢測

### Phase 1 - 規則式檢測
```
✅ 優點:
   - 規則明確，零誤報
   - 即時生效
   - 易於理解

❌ 缺點:
   - 只能檢測已知攻擊模式
   - 需要手動調整閾值
   - 無法檢測新型攻擊
```

### Phase 2 - AI 異常檢測
```
✅ 優點:
   - 自動學習正常模式
   - 檢測未知攻擊
   - 適應環境變化

⚠️  注意:
   - 需要訓練數據
   - 可能有誤報（需要調整 contamination）
   - 訓練需要時間
```

---

## 🔧 常見問題

### Q1: 訓練失敗："訓練數據不足"
**A:**
```bash
# 增加時間範圍
python3 train_ai_models.py --index nginx-logs-* --hours 72

# 或檢查 ES 是否有數據
curl -X GET "https://chat.example.com:9200/nginx-logs-*/_count"
```

### Q2: AI 分析顯示"模型未訓練"
**A:**
```bash
# 先訓練模型
python3 train_ai_models.py --index nginx-logs-* --hours 24

# 確認模型文件存在
ls -lh ai_models/isolation_forest.pkl
```

### Q3: 誤報率太高怎麼辦？
**A:**
```bash
# 降低 contamination 參數（預期異常比例）
python3 train_ai_models.py \
  --index nginx-logs-* \
  --hours 24 \
  --contamination 0.05  # 從 0.1 降到 0.05
```

### Q4: 如何重新訓練模型？
**A:**
```bash
# 直接重新執行訓練，會覆蓋舊模型
python3 train_ai_models.py --index nginx-logs-* --hours 48

# 或刪除舊模型再訓練
rm ai_models/isolation_forest.pkl
python3 train_ai_models.py --index nginx-logs-* --hours 24
```

---

## 💡 最佳實踐

### 1. 訓練數據選擇
```
✅ 建議：
   - 使用「正常」時段的數據訓練（例如週末、深夜）
   - 至少 24 小時的數據
   - 確保數據量充足（> 1000 個事件）

❌ 避免：
   - 使用包含攻擊的時段訓練
   - 數據量太少（< 100 個事件）
   - 過舊的數據（> 30 天）
```

### 2. 模型更新頻率
```
建議每週或每月重新訓練一次：

# 每週日凌晨 2 點自動訓練（cron）
0 2 * * 0 cd /home/ubuntu/security-ai-platform && source venv/bin/activate && python3 train_ai_models.py --index nginx-logs-* --hours 168
```

### 3. Contamination 參數調整
```
環境                   | Contamination | 說明
--------------------|--------------|------------------
正常網站流量          | 0.05-0.1     | 預期異常少
高流量電商網站         | 0.1-0.15     | 預期異常適中
面向公網的 API        | 0.15-0.2     | 預期異常較多
```

---

## 📦 專案結構（Phase 2）

```
~/security-ai-platform/
├── ai_models/                         # 🆕 AI 模型模組
│   ├── __init__.py
│   ├── isolation_forest_detector.py   # Isolation Forest 檢測器
│   └── isolation_forest.pkl           # 訓練好的模型（執行訓練後產生）
│
├── analyzers/                         # 分析器（已更新支援 AI）
│   ├── base_analyzer.py               # ✅ 已整合 AI 檢測
│   ├── nginx_analyzer.py
│   ├── fortinet_analyzer.py
│   ├── fail2ban_analyzer.py
│   └── auditbeat_analyzer.py
│
├── train_ai_models.py                 # 🆕 AI 模型訓練腳本
├── security_ai_menu.py                # 互動式選單
├── requirements_security_phase2.txt   # 🆕 Phase 2 依賴
│
├── config/
│   └── security_ai_config.yaml        # 配置
│
├── reports/                           # 分析報告
└── venv/                              # Python 環境
```

---

## 🎯 下一步

### 1. 訓練模型
```bash
python3 train_ai_models.py --index nginx-logs-* --hours 24
```

### 2. 測試 AI 檢測
```bash
python3 security_ai_menu.py
# 選擇 AI 異常檢測模式
```

### 3. 定期更新模型
```bash
# 設定 cron job 每週自動訓練
```

---

## 🚀 Future: Phase 3

**即將推出**：
- LSTM 時序預測（預測未來攻擊）
- XGBoost 威脅分類（多類別分類）
- 深度學習模型（更準確的檢測）

---

**開始使用 AI 威脅檢測吧！** 🤖

# Security AI Platform - 即時監控方案

**問題**: 目前系統是批次處理（每日定時），缺乏即時告警能力
**目標**: 在高危攻擊發生時立即告警，而非等到隔天報告

---

## 📊 方案比較

| 方案 | 複雜度 | 實施時間 | 資源消耗 | 告警延遲 | 推薦度 |
|------|--------|---------|---------|---------|--------|
| 方案1: 增量執行 | ⭐ | 1 天 | 低 | 15分鐘 | ⭐⭐⭐⭐⭐ |
| 方案2: 雙層架構 | ⭐⭐ | 3-5 天 | 中 | <1分鐘 | ⭐⭐⭐⭐ |
| 方案3: 流式處理 | ⭐⭐⭐⭐⭐ | 2-3 週 | 高 | <10秒 | ⭐⭐ |

---

## 🚀 方案 1: 增量執行模式（推薦）

### 核心概念

```
批次分析（深度）          增量分析（即時）
每日 1 次                 每 15 分鐘 1 次
↓                        ↓
完整報告                  高危告警
```

### 架構設計

```
┌─────────────────────────────────────────┐
│         Elasticsearch                   │
└──────────────┬──────────────────────────┘
               │
       ┌───────┴────────┐
       │                │
       ▼                ▼
┌──────────────┐  ┌──────────────┐
│ 增量監控      │  │ 批次分析      │
│ 每15分鐘     │  │ 每日1次       │
│              │  │              │
│ • 簡化特徵   │  │ • 完整特徵   │
│ • 快速評分   │  │ • XGBoost    │
│ • 高危告警   │  │ • LSTM       │
│              │  │ • APT分析    │
└──────┬───────┘  └──────┬───────┘
       │                 │
       ▼                 ▼
┌──────────────┐  ┌──────────────┐
│ Slack/Email  │  │ 完整報告      │
│ 即時告警     │  │ MD + JSON    │
└──────────────┘  └──────────────┘
```

### 實施步驟

#### 1. 創建輕量級評分器

```python
# lightweight_scorer.py
class LightweightScorer:
    """輕量級即時評分器 - 只用關鍵特徵"""

    def __init__(self):
        # 只用5個最重要的特徵
        self.critical_features = [
            'severity_level',      # FortiGate嚴重性
            'payload_entropy',     # Payload複雜度
            'rate_spike',          # 攻擊頻率
            'ti_score',           # 威脅情報
            'target_count'        # 目標數量
        ]

    def quick_score(self, event):
        """快速評分 - <100ms"""
        score = 0

        # 規則1: FortiGate Critical
        if event.get('severity') == 'critical':
            score += 30

        # 規則2: 高熵值 (可能加密/混淆)
        if event.get('payload_entropy', 0) > 0.7:
            score += 20

        # 規則3: 威脅情報命中
        if event.get('ti_malicious', False):
            score += 25

        # 規則4: 攻擊頻率異常
        if event.get('rate_spike', 0) > 0.8:
            score += 15

        # 規則5: 多目標攻擊
        if event.get('target_count', 0) > 10:
            score += 10

        return min(score, 100)

    def is_critical(self, score):
        """判斷是否需要立即告警"""
        return score >= 70  # Critical: 70+
```

#### 2. 創建增量監控腳本

```python
# incremental_monitor.py
import time
from datetime import datetime, timedelta
from lightweight_scorer import LightweightScorer
from notifications.slack_notifier import send_slack_alert

class IncrementalMonitor:
    def __init__(self):
        self.scorer = LightweightScorer()
        self.last_check_time = datetime.now() - timedelta(minutes=15)

    def check_new_events(self):
        """檢查最近15分鐘的新事件"""

        # 查詢Elasticsearch - 只取最近15分鐘
        query = {
            "query": {
                "bool": {
                    "must": [
                        {"range": {"@timestamp": {
                            "gte": self.last_check_time.isoformat()
                        }}}
                    ],
                    "filter": [
                        {"term": {"event.dataset": "fortinet.firewall"}}
                    ]
                }
            }
        }

        # 執行查詢
        results = self.es.search(index="fortinet*", body=query, size=1000)

        critical_events = []
        for hit in results['hits']['hits']:
            event = hit['_source']

            # 快速評分
            score = self.scorer.quick_score(event)

            # 只處理高危事件
            if self.scorer.is_critical(score):
                critical_events.append({
                    'timestamp': event.get('@timestamp'),
                    'source_ip': event.get('source', {}).get('ip'),
                    'dest_ip': event.get('destination', {}).get('ip'),
                    'attack_type': event.get('fortinet', {}).get('attack_name'),
                    'score': score
                })

        # 更新檢查時間
        self.last_check_time = datetime.now()

        return critical_events

    def send_alerts(self, critical_events):
        """發送即時告警"""
        if not critical_events:
            return

        # 整理成告警訊息
        alert_msg = f"🚨 **即時威脅告警** ({len(critical_events)} 個高危事件)\n\n"

        for idx, event in enumerate(critical_events[:5], 1):
            alert_msg += f"{idx}. **{event['attack_type']}**\n"
            alert_msg += f"   - 風險分數: {event['score']}/100\n"
            alert_msg += f"   - 來源: {event['source_ip']}\n"
            alert_msg += f"   - 目標: {event['dest_ip']}\n"
            alert_msg += f"   - 時間: {event['timestamp']}\n\n"

        if len(critical_events) > 5:
            alert_msg += f"... 還有 {len(critical_events)-5} 個事件\n"

        # 發送到Slack
        send_slack_alert(alert_msg)

def main():
    monitor = IncrementalMonitor()

    while True:
        try:
            # 檢查新事件
            critical_events = monitor.check_new_events()

            # 發送告警
            if critical_events:
                monitor.send_alerts(critical_events)
                print(f"✅ 發送 {len(critical_events)} 個告警")
            else:
                print("✅ 無高危事件")

            # 等待15分鐘
            time.sleep(900)  # 15分鐘

        except Exception as e:
            print(f"❌ 錯誤: {e}")
            time.sleep(60)  # 錯誤時等待1分鐘

if __name__ == '__main__':
    main()
```

#### 3. 設定為系統服務

```bash
# /etc/systemd/system/security-monitor.service
[Unit]
Description=Security AI Platform - Incremental Monitor
After=network.target

[Service]
Type=simple
User=ubuntu
WorkingDirectory=/home/ubuntu/security-ai-platform
ExecStart=/home/ubuntu/security-ai-platform/venv/bin/python3 incremental_monitor.py
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

### 優點

✅ **實施簡單** - 1天內完成
✅ **資源消耗低** - 輕量級規則引擎
✅ **告警精準** - 只告警真正高危的
✅ **不影響現有** - 與批次分析並存

### 缺點

❌ **延遲15分鐘** - 不是真正即時（但已足夠）
❌ **特徵簡化** - 準確度略低於完整XGBoost

---

## 🏗️ 方案 2: 雙層架構（進階）

### 核心概念

分離**即時告警層**和**深度分析層**

```
Layer 1: 即時告警層 (輕ML)
    ↓
  規則引擎 (簡單快速)
    ↓
  風險分數 > 70 → 立即告警

Layer 2: 深度分析層 (重ML)
    ↓
  XGBoost + LSTM (每日)
    ↓
  完整報告 + APT檢測
```

### 架構設計

```
┌─────────────────────────────────────────┐
│         Elasticsearch                   │
└──────────────┬──────────────────────────┘
               │
       ┌───────┴────────┐
       │                │
       ▼                ▼
┌──────────────────────────────┐  ┌────────────────────┐
│ Layer 1: 即時告警             │  │ Layer 2: 深度分析   │
│                              │  │                    │
│ ┌────────────────────────┐  │  │ ┌────────────────┐ │
│ │ Lightweight ML         │  │  │ │ XGBoost        │ │
│ │ - 5個核心特徵          │  │  │ │ - 10個完整特徵  │ │
│ │ - 決策樹/邏輯迴歸      │  │  │ │ - 高精度評分   │ │
│ │ - <100ms 推論         │  │  │ │                │ │
│ └────────┬───────────────┘  │  │ └────────┬───────┘ │
│          │                   │  │          │         │
│          ▼                   │  │          ▼         │
│ ┌────────────────────────┐  │  │ ┌────────────────┐ │
│ │ 風險閾值判斷            │  │  │ │ LSTM攻擊鏈    │ │
│ │ - Critical: 80+        │  │  │ │ - APT檢測     │ │
│ │ - High: 60-79          │  │  │ │                │ │
│ └────────┬───────────────┘  │  │ └────────┬───────┘ │
│          │                   │  │          │         │
│          ▼                   │  │          ▼         │
│ ┌────────────────────────┐  │  │ ┌────────────────┐ │
│ │ Slack/SMS即時告警      │  │  │ │ 完整報告        │ │
│ └────────────────────────┘  │  │ └────────────────┘ │
│                              │  │                    │
│ 執行頻率: 每分鐘             │  │ 執行頻率: 每日     │
└──────────────────────────────┘  └────────────────────┘
```

### 輕量級ML模型選擇

#### 選項A: 決策樹（推薦）

```python
from sklearn.tree import DecisionTreeClassifier

# 訓練簡單決策樹
model = DecisionTreeClassifier(
    max_depth=5,        # 限制深度，保持快速
    min_samples_split=20
)

# 只用5個特徵
X_train = features[['severity_level', 'payload_entropy',
                    'ti_score', 'rate_spike', 'target_count']]
y_train = labels  # 0=Low, 1=High

model.fit(X_train, y_train)

# 推論速度: <10ms
prediction = model.predict(new_event)
```

**優點**:
- 推論超快 (<10ms)
- 可解釋性強
- 不需GPU

#### 選項B: 邏輯迴歸

```python
from sklearn.linear_model import LogisticRegression

model = LogisticRegression(max_iter=100)
model.fit(X_train, y_train)

# 推論速度: <5ms
probability = model.predict_proba(new_event)[0][1]
```

### 實施步驟

1. **訓練輕量級模型**（1天）
   - 從現有數據提取樣本
   - 訓練決策樹/邏輯迴歸
   - 驗證準確度 >75%

2. **建立即時監控服務**（2天）
   - Python daemon 持續運行
   - 每分鐘查詢新事件
   - 輕ML推論
   - 高危立即告警

3. **整合告警通道**（1天）
   - Slack Webhook
   - Email（高危用）
   - SMS（可選）

4. **測試與調優**（1天）
   - 調整閾值避免過度告警
   - 驗證告警準確度

### 優點

✅ **真正即時** - <1分鐘延遲
✅ **準確度高** - 輕ML仍有75-80%準確度
✅ **分層處理** - 即時+深度分析並存
✅ **資源可控** - 輕ML資源消耗低

### 缺點

❌ **需要訓練** - 需要標註數據訓練輕ML
❌ **維護兩套** - 輕ML和重ML都要維護
❌ **實施時間** - 3-5天

---

## 🌊 方案 3: 流式處理架構（企業級）

### 核心概念

真正的**流式處理**，事件到達即處理

```
Filebeat/Logstash
    ↓
  Kafka (訊息佇列)
    ↓
Flink/Spark Streaming
    ↓
  即時ML推論
    ↓
  告警系統
```

### 架構設計

```
┌───────────────┐
│ FortiGate Log │
└───────┬───────┘
        │
        ▼
┌───────────────┐     ┌──────────────┐
│  Filebeat     │────▶│    Kafka     │
└───────────────┘     │  (訊息佇列)  │
                      └──────┬───────┘
                             │
                             ▼
                      ┌──────────────┐
                      │ Flink Stream │
                      │              │
                      │ ┌──────────┐ │
                      │ │特徵提取  │ │
                      │ └────┬─────┘ │
                      │      ▼       │
                      │ ┌──────────┐ │
                      │ │ML推論    │ │
                      │ │(ONNX)    │ │
                      │ └────┬─────┘ │
                      │      ▼       │
                      │ ┌──────────┐ │
                      │ │風險評分  │ │
                      │ └────┬─────┘ │
                      └──────┼───────┘
                             │
                    ┌────────┴────────┐
                    │                 │
                    ▼                 ▼
            ┌──────────────┐  ┌──────────────┐
            │  即時告警     │  │ Elasticsearch │
            │ (Slack/SMS)  │  │   (存儲)      │
            └──────────────┘  └──────────────┘
```

### 關鍵技術

1. **Kafka**: 高吞吐量訊息佇列
2. **Flink**: 流式處理引擎
3. **ONNX**: ML模型加速推論
4. **Redis**: 狀態管理

### 優點

✅ **真正即時** - <10秒延遲
✅ **高吞吐量** - 處理10萬+事件/秒
✅ **可擴展** - 水平擴展
✅ **企業級** - 生產環境標準架構

### 缺點

❌ **複雜度高** - 需要多個組件
❌ **資源消耗大** - Kafka+Flink+Redis
❌ **實施時間長** - 2-3週
❌ **維護成本高** - 需要專職維護

---

## 💡 推薦實施路徑

### Phase 1: 快速見效（1週內）

**選擇方案1: 增量執行模式**

```bash
# 週一
- 實施輕量級評分器
- 創建增量監控腳本

# 週二-三
- 整合Slack告警
- 測試與調優

# 週四-五
- 設定為系統服務
- 驗證穩定性
```

**預期效果**:
- 15分鐘內發現高危攻擊
- 立即Slack告警
- 不影響現有批次分析

### Phase 2: 優化提升（1個月內）

**升級到方案2: 雙層架構**

```bash
# Week 1-2
- 收集標註數據
- 訓練輕量級ML模型（決策樹）

# Week 3
- 建立即時監控服務
- 整合輕ML推論

# Week 4
- 測試與調優
- 生產環境部署
```

**預期效果**:
- <1分鐘告警延遲
- 75-80% 準確度
- 完整的雙層架構

### Phase 3: 企業級（3-6個月，視需求）

**可選：方案3流式處理**

僅在以下情況考慮:
- 日誌量 >10萬筆/天
- 需要 <10秒延遲
- 有專職團隊維護

---

## 🎯 具體建議

### 立即行動（本週）

```bash
# 1. 創建輕量級評分器
cat > lightweight_scorer.py << 'EOF'
[上面的代碼]
EOF

# 2. 創建增量監控腳本
cat > incremental_monitor.py << 'EOF'
[上面的代碼]
EOF

# 3. 設定Slack Webhook
# 到Slack建立Incoming Webhook
# 更新config/security_ai_config.yaml

# 4. 測試運行
python3 incremental_monitor.py
```

### Slack告警範例

```
🚨 **即時威脅告警** (3 個高危事件)

1. **Bash.Function.Definitions.Remote.Code.Execution**
   - 風險分數: 85/100
   - 來源: 192.159.99.95
   - 目標: 192.0.2.10
   - 時間: 2025-11-26 09:15:32

2. **PHPUnit.Eval-stdin.PHP.Remote.Code.Execution**
   - 風險分數: 82/100
   - 來源: 79.124.40.174
   - 目標: 192.0.2.10
   - 時間: 2025-11-26 09:16:45

3. **SQL.Injection**
   - 風險分數: 78/100
   - 來源: 20.10.155.3
   - 目標: 192.0.2.10
   - 時間: 2025-11-26 09:17:12

🔗 詳細報告將在今晚8:00發送
```

---

## 📊 方案對比總結

| 需求 | 方案1 | 方案2 | 方案3 |
|------|-------|-------|-------|
| 告警延遲 | 15分鐘 | <1分鐘 | <10秒 |
| 實施難度 | ⭐ | ⭐⭐ | ⭐⭐⭐⭐⭐ |
| 準確度 | 70% | 75-80% | 80-85% |
| 資源消耗 | 低 | 中 | 高 |
| 維護成本 | 低 | 中 | 高 |
| 推薦度 | ⭐⭐⭐⭐⭐ | ⭐⭐⭐⭐ | ⭐⭐ |

## ✅ 結論

**建議採用方案1（增量執行）作為起點**:
1. 快速實施（1天）
2. 立即見效（15分鐘延遲已足夠大多數場景）
3. 低風險（不影響現有系統）
4. 可擴展（未來升級到方案2）

**如果需求明確要求<1分鐘延遲，再考慮方案2**

**方案3僅在企業級大規模場景才需要**

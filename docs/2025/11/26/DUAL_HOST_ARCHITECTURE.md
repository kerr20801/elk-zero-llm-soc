# Security AI Platform - 雙主機架構設計

**設計理念**: 職責分離、即時+深度分析、數據整合

---

## 🏗️ 整體架構

```
┌─────────────────────────────────────────────────────────────┐
│                    整體架構圖                                │
└─────────────────────────────────────────────────────────────┘

                    ┌──────────────┐
                    │ NGINX Logs   │
                    └──────┬───────┘
                           │
           ┌───────────────┼───────────────┐
           │               │               │
           ▼               ▼               ▼
    ┌──────────┐    ┌──────────┐   ┌──────────┐
    │ ES Node1 │    │ ES Node2 │   │ ES Node3 │
    └──────┬───┘    └─────┬────┘   └─────┬────┘
           │              │              │
           └──────────────┼──────────────┘
                          │
        ┌─────────────────┴─────────────────┐
        │                                   │
        ▼                                   ▼
┌────────────────────┐            ┌────────────────────┐
│   主機A (新增)      │            │   主機B (現有)      │
│ 即時監控主機        │            │ 深度分析 + 整合     │
│ 192.0.2.10       │            │ 192.0.2.10        │
└────────────────────┘            └────────────────────┘
        │                                   │
        │ REST API                          │
        │ (每15分鐘)                        │
        └──────────────┐    ┌───────────────┘
                       │    │
                       ▼    ▼
              ┌────────────────────┐
              │  數據整合邏輯       │
              │  (在主機B執行)     │
              └─────────┬──────────┘
                        │
          ┌─────────────┼─────────────┐
          │             │             │
          ▼             ▼             ▼
    ┌──────────┐  ┌──────────┐  ┌──────────┐
    │  Slack   │  │  Email   │  │   API    │
    │ 即時告警  │  │ 每日報告  │  │  整合    │
    └──────────┘  └──────────┘  └──────────┘
```

---

## 📋 主機A - 即時監控主機（新增）

### 職責定位

**專注**: NGINX Web攻擊即時監控
**目標**: 15分鐘內發現並告警高危Web攻擊
**原則**: 輕量、快速、穩定

### 硬體需求

| 項目 | 需求 | 說明 |
|------|------|------|
| CPU | 2 核心 | 輕量計算 |
| RAM | 2 GB | 小數據集 |
| Storage | 20 GB | 只存暫存數據 |
| Network | 100 Mbps | 查詢ES + API |

**成本**: 低（可用虛擬機或容器）

### 軟體架構

```
┌─────────────────────────────────────────┐
│        主機A - 即時監控                  │
├─────────────────────────────────────────┤
│                                         │
│  ┌─────────────────────────────────┐   │
│  │  nginx_realtime_monitor.py      │   │
│  │  (主程序 - 每15分鐘執行)         │   │
│  └──────────────┬──────────────────┘   │
│                 │                       │
│         ┌───────┴────────┐              │
│         │                │              │
│         ▼                ▼              │
│  ┌──────────────┐ ┌──────────────┐     │
│  │ ES查詢模組   │ │ 輕量級評分   │     │
│  │              │ │              │     │
│  │ • 只查NGINX  │ │ • 5個特徵    │     │
│  │ • 15分鐘窗口 │ │ • 規則引擎   │     │
│  │ • <1000筆    │ │ • <100ms     │     │
│  └──────┬───────┘ └──────┬───────┘     │
│         │                │              │
│         └───────┬────────┘              │
│                 ▼                        │
│  ┌─────────────────────────────────┐   │
│  │   告警判斷                       │   │
│  │   • Critical: 80+               │   │
│  │   • High: 60-79                 │   │
│  └──────────────┬──────────────────┘   │
│                 │                       │
│         ┌───────┴────────┐              │
│         │                │              │
│         ▼                ▼              │
│  ┌──────────────┐ ┌──────────────┐     │
│  │ Slack告警    │ │ REST API     │     │
│  │ (即時)       │ │ (推送到主機B) │     │
│  └──────────────┘ └──────────────┘     │
│                                         │
└─────────────────────────────────────────┘
```

### 核心代碼結構

```python
# nginx_realtime_monitor.py
class NginxRealtimeMonitor:
    """NGINX 即時監控 - 專注Web攻擊"""

    def __init__(self):
        self.es_client = Elasticsearch([...])
        self.last_check = datetime.now() - timedelta(minutes=15)
        self.api_endpoint = "http://192.0.2.10:5000/api/realtime"

    def fetch_nginx_events(self):
        """從ES抓取最近15分鐘的NGINX日誌"""
        query = {
            "query": {
                "bool": {
                    "must": [
                        {"range": {"@timestamp": {
                            "gte": self.last_check.isoformat()
                        }}},
                        {"term": {"event.dataset": "nginx.access"}}
                    ]
                }
            },
            "size": 1000  # 只取1000筆
        }

        results = self.es_client.search(
            index="nginx-*",
            body=query
        )

        return results['hits']['hits']

    def analyze_events(self, events):
        """輕量級分析 - 5個核心特徵"""
        threats = []

        for event in events:
            source = event['_source']

            # 特徵1: URL長度異常
            url = source.get('url', {}).get('original', '')
            url_length = len(url)

            # 特徵2: SQL注入模式
            sqli_patterns = ['select', 'union', 'drop', "'", '--']
            has_sqli = any(p in url.lower() for p in sqli_patterns)

            # 特徵3: 路徑遍歷
            has_traversal = '../' in url or '..\' in url

            # 特徵4: RCE嘗試
            rce_patterns = ['system(', 'exec(', 'wget', 'curl']
            has_rce = any(p in url.lower() for p in rce_patterns)

            # 特徵5: 狀態碼異常
            status_code = source.get('http', {}).get('response', {}).get('status_code', 0)
            is_error = status_code >= 400

            # 快速評分
            score = 0
            if url_length > 500: score += 20
            if has_sqli: score += 30
            if has_traversal: score += 25
            if has_rce: score += 35
            if is_error: score += 10

            if score >= 60:  # High以上才記錄
                threats.append({
                    'timestamp': source.get('@timestamp'),
                    'source_ip': source.get('source', {}).get('ip'),
                    'url': url[:100],
                    'method': source.get('http', {}).get('request', {}).get('method'),
                    'status': status_code,
                    'score': min(score, 100),
                    'patterns': {
                        'sqli': has_sqli,
                        'traversal': has_traversal,
                        'rce': has_rce
                    }
                })

        return threats

    def send_slack_alert(self, threats):
        """發送Slack即時告警"""
        if not threats:
            return

        # 只告警Critical (80+)
        critical = [t for t in threats if t['score'] >= 80]
        if not critical:
            return

        message = f"🚨 **NGINX 即時威脅告警** ({len(critical)} 個高危攻擊)\n\n"

        for idx, threat in enumerate(critical[:3], 1):
            message += f"{idx}. **{threat['patterns']}**\n"
            message += f"   - 風險分數: {threat['score']}/100\n"
            message += f"   - 來源IP: {threat['source_ip']}\n"
            message += f"   - URL: {threat['url']}\n"
            message += f"   - 時間: {threat['timestamp']}\n\n"

        # 發送到Slack
        webhook_url = "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"
        requests.post(webhook_url, json={"text": message})

    def push_to_main_platform(self, threats):
        """推送數據到主機B（深度分析平台）"""
        if not threats:
            return

        payload = {
            'timestamp': datetime.now().isoformat(),
            'source': 'nginx_realtime',
            'threats': threats
        }

        try:
            response = requests.post(
                self.api_endpoint,
                json=payload,
                timeout=10
            )
            print(f"✅ 推送 {len(threats)} 個威脅到主平台")
        except Exception as e:
            print(f"❌ 推送失敗: {e}")

    def run(self):
        """主執行邏輯"""
        print(f"🔍 檢查 NGINX 日誌 ({self.last_check} ~ now)")

        # 1. 抓取事件
        events = self.fetch_nginx_events()
        print(f"📊 找到 {len(events)} 筆日誌")

        # 2. 分析
        threats = self.analyze_events(events)
        print(f"⚠️  發現 {len(threats)} 個威脅")

        # 3. 告警
        self.send_slack_alert(threats)

        # 4. 推送到主平台
        self.push_to_main_platform(threats)

        # 5. 更新時間
        self.last_check = datetime.now()

if __name__ == '__main__':
    monitor = NginxRealtimeMonitor()
    monitor.run()
```

### 部署方式

```bash
# Cron - 每15分鐘執行
*/15 * * * * cd /opt/nginx-monitor && python3 nginx_realtime_monitor.py >> /var/log/nginx-monitor.log 2>&1
```

---

## 📋 主機B - 深度分析 + 整合中心（現有擴展）

### 新增職責

原有職責不變，新增：
1. **接收主機A的即時數據**
2. **數據整合與關聯分析**
3. **對外API服務**

### 新增模組架構

```
┌─────────────────────────────────────────┐
│      主機B - 擴展模組                    │
├─────────────────────────────────────────┤
│                                         │
│  ┌─────────────────────────────────┐   │
│  │  api_server.py (新增)            │   │
│  │  Flask REST API                  │   │
│  └──────────────┬──────────────────┘   │
│                 │                       │
│         ┌───────┴────────┐              │
│         │                │              │
│         ▼                ▼              │
│  ┌──────────────┐ ┌──────────────┐     │
│  │ /api/realtime│ │ /api/query   │     │
│  │ 接收主機A數據│ │ 外部查詢接口 │     │
│  └──────┬───────┘ └──────────────┘     │
│         │                               │
│         ▼                               │
│  ┌─────────────────────────────────┐   │
│  │  data_integrator.py (新增)      │   │
│  │  數據整合與關聯分析              │   │
│  └──────────────┬──────────────────┘   │
│                 │                       │
│         ┌───────┴────────┐              │
│         │                │              │
│         ▼                ▼              │
│  ┌──────────────┐ ┌──────────────┐     │
│  │ 即時 + 深度  │ │ 時間序列分析 │     │
│  │ 數據關聯    │ │ (LSTM)       │     │
│  └──────┬───────┘ └──────┬───────┘     │
│         │                │              │
│         └───────┬────────┘              │
│                 ▼                        │
│  ┌─────────────────────────────────┐   │
│  │  unified_report.py              │   │
│  │  整合報告生成                    │   │
│  │  • 即時告警摘要                  │   │
│  │  • 深度分析結果                  │   │
│  │  • 趨勢與關聯                    │   │
│  └─────────────────────────────────┘   │
│                                         │
└─────────────────────────────────────────┘
```

### 核心代碼 - API Server

```python
# api_server.py
from flask import Flask, request, jsonify
import json
from datetime import datetime

app = Flask(__name__)

# 存儲即時數據
realtime_cache = []

@app.route('/api/realtime', methods=['POST'])
def receive_realtime():
    """接收主機A的即時監控數據"""
    try:
        data = request.json

        # 存儲到快取
        realtime_cache.append(data)

        # 保留最近24小時
        cutoff = datetime.now() - timedelta(hours=24)
        realtime_cache[:] = [
            d for d in realtime_cache
            if datetime.fromisoformat(d['timestamp']) > cutoff
        ]

        # 持久化到文件
        with open('data/realtime_threats.jsonl', 'a') as f:
            f.write(json.dumps(data) + '\n')

        print(f"✅ 接收到 {len(data['threats'])} 個即時威脅")

        return jsonify({
            'status': 'success',
            'received': len(data['threats'])
        })

    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500

@app.route('/api/query', methods=['GET'])
def query_threats():
    """外部查詢接口"""
    hours = int(request.args.get('hours', 24))

    cutoff = datetime.now() - timedelta(hours=hours)

    # 過濾數據
    recent = [
        d for d in realtime_cache
        if datetime.fromisoformat(d['timestamp']) > cutoff
    ]

    return jsonify({
        'count': len(recent),
        'data': recent
    })

@app.route('/api/stats', methods=['GET'])
def get_stats():
    """統計接口"""
    total = len(realtime_cache)

    critical = sum(
        1 for d in realtime_cache
        for t in d['threats']
        if t['score'] >= 80
    )

    return jsonify({
        'total_events': total,
        'critical_threats': critical,
        'last_update': realtime_cache[-1]['timestamp'] if realtime_cache else None
    })

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
```

### 核心代碼 - 數據整合器

```python
# data_integrator.py
class DataIntegrator:
    """整合即時 + 深度分析數據"""

    def __init__(self):
        self.realtime_file = 'data/realtime_threats.jsonl'
        self.batch_file = 'reports/threat_report_latest.json'

    def load_realtime_data(self, hours=24):
        """載入即時監控數據"""
        threats = []
        cutoff = datetime.now() - timedelta(hours=hours)

        with open(self.realtime_file, 'r') as f:
            for line in f:
                data = json.loads(line)
                timestamp = datetime.fromisoformat(data['timestamp'])

                if timestamp > cutoff:
                    threats.extend(data['threats'])

        return threats

    def load_batch_data(self):
        """載入批次分析數據"""
        with open(self.batch_file, 'r') as f:
            return json.load(f)

    def correlate_data(self, realtime, batch):
        """關聯分析 - 找出即時與深度數據的關聯"""

        correlations = []

        # 找出即時告警的IP在深度分析中的表現
        realtime_ips = set(t['source_ip'] for t in realtime)

        for attack in batch.get('ips_attacks', []):
            attack_sources = set(attack.get('sources', []))

            # 交集
            common_ips = realtime_ips & attack_sources

            if common_ips:
                correlations.append({
                    'ip': list(common_ips),
                    'realtime_score': [
                        t['score'] for t in realtime
                        if t['source_ip'] in common_ips
                    ],
                    'batch_score': attack.get('risk_score'),
                    'attack_type': attack.get('attack_type'),
                    'correlation': 'CONFIRMED'  # 即時+深度都發現
                })

        return correlations

    def generate_integrated_report(self):
        """生成整合報告"""

        # 1. 載入數據
        realtime = self.load_realtime_data()
        batch = self.load_batch_data()

        # 2. 關聯分析
        correlations = self.correlate_data(realtime, batch)

        # 3. 生成報告
        report = f"""# 🔄 整合威脅分析報告

**生成時間**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

---

## 📊 數據總覽

| 數據源 | 事件數 | 高危數 |
|--------|--------|--------|
| 即時監控 (15分鐘) | {len(realtime)} | {sum(1 for t in realtime if t['score']>=80)} |
| 深度分析 (24小時) | {len(batch.get('ips_attacks',[]))} | {sum(1 for a in batch.get('ips_attacks',[]) if a.get('risk_score',0)>=80)} |

## 🔗 關聯發現

發現 {len(correlations)} 個即時與深度分析的關聯事件：

"""

        for idx, corr in enumerate(correlations, 1):
            report += f"""
### {idx}. {corr['attack_type']}

- **來源IP**: {', '.join(corr['ip'])}
- **即時分數**: {max(corr['realtime_score'])}/100
- **深度分數**: {corr['batch_score']}/100
- **判定**: {corr['correlation']} ✅
"""

        return report
```

---

## 🔄 數據流程

### 即時監控流程（每15分鐘）

```
主機A 執行
    ↓
查詢 NGINX 日誌 (ES)
    ↓
輕量級分析 (5特徵)
    ↓
發現高危攻擊
    ↓
    ├→ Slack 即時告警
    └→ POST 到主機B API
          ↓
     主機B 接收並存儲
```

### 深度分析流程（每日）

```
主機B 執行
    ↓
查詢全部日誌 (ES)
    ↓
XGBoost + LSTM 分析
    ↓
生成完整報告
    ↓
    ├→ 郵件發送
    └→ 存儲到文件系統
```

### 整合分析流程（每日）

```
主機B 執行
    ↓
載入即時數據 (API快取)
    ↓
載入深度數據 (報告)
    ↓
數據關聯分析
    ↓
生成整合報告
    ↓
郵件/API 輸出
```

---

## 💰 成本分析

| 項目 | 主機A | 主機B | 總計 |
|------|-------|-------|------|
| 硬體 | 2核2G | 4核8G | 6核10G |
| 成本/月 | $10 | $40 (現有) | $50 |
| 增加成本 | **$10** | $0 | **$10** |

---

## 📈 效益分析

| 指標 | 單主機方案 | 雙主機方案 | 改善 |
|------|-----------|-----------|------|
| 告警延遲 | 24小時 | 15分鐘 | **99% ↓** |
| 系統穩定性 | 中 | 高 | 故障隔離 |
| 擴展性 | 低 | 高 | 獨立擴展 |
| 維護複雜度 | 低 | 中 | 可接受 |

---

## 🚀 實施計劃

### Week 1: 主機A基礎建設

**Day 1-2**: 環境準備
```bash
# 1. 準備主機A (VM/Container)
# 2. 安裝Python 3.10+
# 3. 安裝依賴
pip install elasticsearch requests flask
```

**Day 3-4**: 開發即時監控
```bash
# 1. 實現 nginx_realtime_monitor.py
# 2. 測試ES連線
# 3. 測試Slack告警
```

**Day 5**: 部署與測試
```bash
# 1. 設定Cron
# 2. 執行測試
# 3. 監控運行狀況
```

### Week 2: 主機B API擴展

**Day 1-2**: API開發
```bash
# 1. 實現 api_server.py
# 2. 實現 data_integrator.py
# 3. 單元測試
```

**Day 3-4**: 整合測試
```bash
# 1. 主機A → 主機B 推送測試
# 2. 數據關聯測試
# 3. 整合報告測試
```

**Day 5**: 上線
```bash
# 1. 生產環境部署
# 2. 監控Dashboard
# 3. 文件更新
```

---

## ✅ 為什麼是2台不是3台？

### 3台方案的問題

```
主機A (即時) → 主機C (整合) → 主機B (深度)
                   ↓
              過度設計
              資源浪費
              運維複雜
```

### 2台方案的優勢

```
主機A (即時) ──API──▶ 主機B (深度+整合)
     ↓                      ↓
  Slack告警            完整報告+API
```

**主機B已經有計算能力，加個API server很輕鬆**

---

## 🎯 結論

**推薦: 雙主機架構**

1. **主機A**: 輕量級NGINX即時監控
   - 職責單一
   - 資源占用低
   - 故障不影響深度分析

2. **主機B**: 深度分析 + 數據整合中心
   - 利用現有資源
   - API擴展簡單
   - 數據整合方便

**總增加成本**: $10/月
**效益**: 告警延遲從24小時→15分鐘（99%改善）

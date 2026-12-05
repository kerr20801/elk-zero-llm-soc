# 🚀 Threat Analyzer v4.0 升級計劃

## 📊 當前狀態分析 (v2.0)

### 數據源統計
```
✅ fortinet101f:  9,354,197,717 筆 (93億)
✅ fortinet501e:  7,999,341,424 筆 (79億)
✅ fortinet401f:    551,882,911 筆 (5.5億) ← 當前使用
✅ netflow:         928,706,976 筆 (9.28億) ← 待整合
✅ sflow:           447,175,787 筆 (4.47億) ← 待整合
```

### 欄位結構檢查

#### IPS 日誌 (type=utm)
```
✅ @timestamp: 2025-11-19T14:54:28.000Z (ISO 8601 ✓)
✅ srcip: 162.243.100.148
✅ dstip: 192.0.2.10
✅ srcport: 57486
✅ dstport: 80
✅ severity: high  ← 有
✅ attack: SystemBC.Botnet
✅ type: utm
✅ action: dropped
```

#### Traffic 日誌 (type=traffic)
```
✅ @timestamp: 2025-11-19T14:13:06.000Z (ISO 8601 ✓)
✅ srcip: 192.0.2.10
✅ dstip: 8.8.8.8
✅ srcport: 52101
✅ dstport: 53
✅ action: dns
✅ type: traffic
✅ proto: 17
❌ severity: 不存在 ← 需要添加
```

#### VPN 日誌 (type=event)
```
✅ @timestamp: 2025-11-13T23:50:49.000Z (ISO 8601 ✓)
✅ user: 218.32.249.125
✅ remip: 218.32.249.125
⚠️  tunnelip: N/A
✅ action: tunnel-stats
✅ type: event
❌ severity: 不存在 ← 需要添加
```

### 問題診斷

✅ **已解決**:
- @timestamp 統一使用 ISO 8601
- srcip/dstip 命名一致
- 索引模式可用 (fortinet*)

❌ **待解決**:
1. 缺少統一的 `log_type` 欄位（ips / vpn / traffic / netflow）
2. 缺少統一的 `event_type` 欄位（login / scan / exploit / anomaly）
3. Traffic/VPN 缺少 `severity` 欄位
4. 沒有 `asset` 欄位（需要動態映射）
5. 只使用 fortinet401f，未整合其他 fortinet 索引和 netflow

---

## 🎯 v4.0 升級目標

**從**: 單一數據源威脅報告
**到**: 半自動 SOC 系統

### 核心改進
1. ✅ 統一數據模型（所有日誌遵守相同 schema）
2. 🌐 威脅情報整合（本地化 IP 黑名單）
3. 🔍 VPN 行為分析（Impossible Travel）
4. 🤖 ML Baseline 異常檢測
5. 📊 資產矩陣可視化
6. ⏱️ 攻擊時間線圖表
7. 🏆 事件自動排序（Ranking）
8. 🛡️ 自動響應機制（可選）

---

## 📋 實施計劃

## Phase 1: 統一數據模型 (1-2 天) 🔥 最優先

### 1.1 創建統一欄位映射器

**目標**: 所有日誌都輸出統一格式

**標準 Schema**:
```python
{
    "@timestamp": "2025-11-20T14:00:00.000Z",  # ISO 8601
    "src_ip": "192.0.2.30",                   # 統一命名
    "dst_ip": "192.0.2.10",                  # 統一命名
    "src_port": 12345,
    "dst_port": 80,
    "severity": "critical",                     # critical/high/medium/low/info
    "log_type": "ips",                         # ips/vpn/traffic/netflow
    "event_type": "exploit",                   # login/scan/exploit/anomaly
    "attack": "PHPUnit.RCE",                   # 攻擊類型
    "asset_src": "Unknown",                    # 來源資產
    "asset_dst": "Web 伺服器 #1",              # 目標資產
    "action": "dropped",                       # allow/deny/dropped
    "proto": "tcp",                            # tcp/udp/icmp
    "bytes_sent": 1024,
    "bytes_recv": 2048
}
```

**實施文件**: `core/unified_event_mapper.py`

```python
class UnifiedEventMapper:
    def __init__(self, asset_map):
        self.asset_map = asset_map

    def normalize_ips_event(self, raw_event):
        """標準化 IPS 事件"""
        return {
            "@timestamp": raw_event["@timestamp"],
            "src_ip": raw_event["srcip"],
            "dst_ip": raw_event["dstip"],
            "src_port": raw_event.get("srcport", 0),
            "dst_port": raw_event.get("dstport", 0),
            "severity": self._map_severity(raw_event.get("severity", "info")),
            "log_type": "ips",
            "event_type": "exploit",
            "attack": raw_event.get("attack", "Unknown"),
            "asset_src": self._get_asset(raw_event["srcip"]),
            "asset_dst": self._get_asset(raw_event["dstip"]),
            "action": raw_event.get("action", "unknown"),
            "proto": raw_event.get("proto", "unknown")
        }

    def normalize_traffic_event(self, raw_event):
        """標準化 Traffic 事件"""
        return {
            "@timestamp": raw_event["@timestamp"],
            "src_ip": raw_event["srcip"],
            "dst_ip": raw_event["dstip"],
            "src_port": raw_event.get("srcport", 0),
            "dst_port": raw_event.get("dstport", 0),
            "severity": self._infer_traffic_severity(raw_event),
            "log_type": "traffic",
            "event_type": self._classify_traffic_event(raw_event),
            "attack": None,
            "asset_src": self._get_asset(raw_event["srcip"]),
            "asset_dst": self._get_asset(raw_event["dstip"]),
            "action": raw_event.get("action", "allow"),
            "proto": self._map_proto(raw_event.get("proto")),
            "bytes_sent": raw_event.get("sentbyte", 0),
            "bytes_recv": raw_event.get("rcvdbyte", 0)
        }

    def normalize_vpn_event(self, raw_event):
        """標準化 VPN 事件"""
        return {
            "@timestamp": raw_event["@timestamp"],
            "src_ip": raw_event.get("remip", "unknown"),
            "dst_ip": raw_event.get("tunnelip", "N/A"),
            "src_port": 0,
            "dst_port": 0,
            "severity": self._infer_vpn_severity(raw_event),
            "log_type": "vpn",
            "event_type": self._classify_vpn_event(raw_event),
            "attack": None,
            "asset_src": "External",
            "asset_dst": "VPN Gateway",
            "action": raw_event.get("action", "unknown"),
            "user": raw_event.get("user", "unknown"),
            "message": raw_event.get("msg", "")
        }

    def _map_severity(self, severity):
        """嚴重性映射"""
        mapping = {
            "critical": "critical",
            "high": "high",
            "medium": "medium",
            "low": "low",
            "info": "info",
            "informational": "info"
        }
        return mapping.get(severity.lower(), "info")

    def _infer_traffic_severity(self, event):
        """推斷 Traffic 嚴重性"""
        action = event.get("action", "")
        if action == "deny":
            return "medium"
        elif action == "allow":
            # 檢查是否為高危端口
            dst_port = event.get("dstport", 0)
            if dst_port in [22, 23, 3389, 445]:
                return "low"
        return "info"

    def _classify_traffic_event(self, event):
        """分類 Traffic 事件類型"""
        action = event.get("action", "")
        dst_port = event.get("dstport", 0)

        if action == "deny":
            return "blocked"
        elif dst_port in [22, 23, 3389]:
            return "remote_access"
        elif dst_port in [80, 443, 8080]:
            return "web_traffic"
        else:
            return "normal"

    def _infer_vpn_severity(self, event):
        """推斷 VPN 嚴重性"""
        msg = event.get("msg", "").lower()
        if "fail" in msg or "error" in msg:
            return "high"
        elif "success" in msg or "login" in msg:
            return "low"
        return "info"

    def _classify_vpn_event(self, event):
        """分類 VPN 事件類型"""
        msg = event.get("msg", "").lower()
        action = event.get("action", "").lower()

        if "login" in msg or "logon" in msg:
            return "login"
        elif "logout" in msg or "logoff" in msg:
            return "logout"
        elif "fail" in msg:
            return "login_failed"
        else:
            return "vpn_activity"

    def _get_asset(self, ip):
        """取得資產名稱"""
        info = self.asset_map.get_asset_info(ip)
        return info.get("name", ip)

    def _map_proto(self, proto):
        """協議映射"""
        if isinstance(proto, int):
            mapping = {1: "icmp", 6: "tcp", 17: "udp"}
            return mapping.get(proto, str(proto))
        return proto
```

### 1.2 修改主分析器使用統一模型

**修改**: `advanced_threat_analyzer.py`

所有查詢後立即標準化:
```python
# 原本
for hit in result['hits']['hits']:
    src = hit['_source']
    attack_type = src.get('attack')
    # ... 直接使用原始欄位

# 改為
mapper = UnifiedEventMapper(self.asset_map)
for hit in result['hits']['hits']:
    raw_event = hit['_source']
    event = mapper.normalize_ips_event(raw_event)
    # ... 使用標準化欄位
```

---

## Phase 2: 威脅情報整合 (1 天)

### 2.1 本地化 IP 黑名單

**實施文件**: `threat_intel/ip_reputation.py`

**數據源**:
- FireHOL Level 1-4 (每日更新)
- Emerging Threats IP List
- Spamhaus DROP/EDROP

```python
class IPReputationChecker:
    def __init__(self):
        self.blacklists = self._load_blacklists()
        self.cache = {}

    def _load_blacklists(self):
        """載入本地黑名單"""
        lists = {
            'firehol_level1': self._download_firehol(1),
            'firehol_level2': self._download_firehol(2),
            'emerging_threats': self._download_et_ips()
        }
        return lists

    def check_ip(self, ip):
        """檢查 IP 信譽"""
        if ip in self.cache:
            return self.cache[ip]

        result = {
            'is_malicious': False,
            'lists': [],
            'threat_type': None
        }

        for list_name, ips in self.blacklists.items():
            if ip in ips:
                result['is_malicious'] = True
                result['lists'].append(list_name)

        if result['is_malicious']:
            if 'botnet' in result['lists']:
                result['threat_type'] = 'Botnet'
            elif 'c2' in result['lists']:
                result['threat_type'] = 'C2 Server'
            else:
                result['threat_type'] = 'Known Malicious'

        self.cache[ip] = result
        return result
```

### 2.2 報告中顯示威脅情報

```markdown
### 🌐 威脅情報分析

✅ 檢測到 3 個已知惡意 IP:
- 192.159.99.95 (FireHOL Level 1, Botnet)
- 188.166.238.42 (Emerging Threats, Scanner)
- 79.124.40.174 (FireHOL Level 2, C2 Server)

⚠️ 攻擊來自已知威脅源，建議立即封鎖
```

---

## Phase 3: VPN 行為分析 (1 天)

### 3.1 Impossible Travel 檢測

**實施文件**: `analyzers/vpn_behavior_analyzer.py`

```python
class VPNBehaviorAnalyzer:
    def detect_impossible_travel(self, vpn_events):
        """檢測不可能旅行"""
        from geopy.distance import geodesic

        user_sessions = defaultdict(list)
        for event in sorted(vpn_events, key=lambda x: x['@timestamp']):
            user = event.get('user')
            user_sessions[user].append(event)

        anomalies = []
        for user, sessions in user_sessions.items():
            for i in range(1, len(sessions)):
                prev = sessions[i-1]
                curr = sessions[i]

                # 計算地理距離和時間差
                distance_km = self._calc_distance(
                    prev.get('src_ip'),
                    curr.get('src_ip')
                )
                time_diff_hours = self._calc_time_diff(
                    prev['@timestamp'],
                    curr['@timestamp']
                )

                # 最快速度 (假設飛機 900 km/h)
                max_speed = 900
                required_hours = distance_km / max_speed

                if time_diff_hours < required_hours:
                    anomalies.append({
                        'user': user,
                        'from_ip': prev.get('src_ip'),
                        'to_ip': curr.get('src_ip'),
                        'distance_km': distance_km,
                        'time_diff_hours': time_diff_hours,
                        'severity': 'high',
                        'description': f'不可能旅行: {distance_km:.0f}km 在 {time_diff_hours:.1f}小時'
                    })

        return anomalies
```

---

## Phase 4: ML Baseline 異常檢測 (2-3 天)

### 4.1 流量 Baseline

**實施文件**: `ml/baseline_detector.py`

```python
from sklearn.ensemble import IsolationForest
import numpy as np

class BaselineDetector:
    def __init__(self):
        self.models = {}
        self.baselines = {}

    def train_traffic_baseline(self, asset_ip, historical_data):
        """訓練資產流量 baseline"""
        # 特徵: 每小時流量統計
        features = []
        for hour_data in historical_data:
            features.append([
                hour_data['total_bytes'],
                hour_data['unique_destinations'],
                hour_data['avg_packet_size'],
                hour_data['tcp_ratio'],
                hour_data['udp_ratio']
            ])

        X = np.array(features)
        model = IsolationForest(contamination=0.1)
        model.fit(X)

        self.models[asset_ip] = model
        self.baselines[asset_ip] = {
            'mean_bytes': np.mean([f[0] for f in features]),
            'std_bytes': np.std([f[0] for f in features])
        }

    def detect_anomaly(self, asset_ip, current_data):
        """檢測異常"""
        if asset_ip not in self.models:
            return None

        model = self.models[asset_ip]
        baseline = self.baselines[asset_ip]

        feature = np.array([[
            current_data['total_bytes'],
            current_data['unique_destinations'],
            current_data['avg_packet_size'],
            current_data['tcp_ratio'],
            current_data['udp_ratio']
        ]])

        prediction = model.predict(feature)[0]

        if prediction == -1:  # 異常
            deviation = (current_data['total_bytes'] - baseline['mean_bytes']) / baseline['std_bytes']
            return {
                'asset': asset_ip,
                'severity': 'high' if abs(deviation) > 3 else 'medium',
                'anomaly_type': 'traffic_spike' if deviation > 0 else 'traffic_drop',
                'deviation_percent': (deviation * 100),
                'current_bytes': current_data['total_bytes'],
                'baseline_bytes': baseline['mean_bytes']
            }

        return None
```

---

## Phase 5: 資產矩陣與時間線 (1-2 天)

### 5.1 資產攻擊矩陣

**報告格式**:
```markdown
### 📊 資產攻擊矩陣 (過去 24 小時)

| 資產 | 類型 | 攻擊次數 | 最高嚴重性 | Top 攻擊類型 | 狀態 |
|------|------|----------|------------|--------------|------|
| Web 伺服器 #1 (192.0.2.10) | web_server | 127 | CRITICAL | PHPUnit RCE (42) | 🛡️ 已防護 |
| Jump Server (192.0.2.10) | bastion | 52 | HIGH | SSH Brute Force | 🛡️ 已防護 |
| K8s Master (192.0.2.10) | orchestration | 18 | MEDIUM | Port Scan | ⚠️ 內部掃描 |
```

### 5.2 攻擊時間線

```markdown
### ⏱️ 攻擊時間線 (24 小時)

00:00 ─────▁▁▁▂▃▄▅█████▅▄▃▂▁▁▁──────────▁▁▂▃▅████▅▃▂▁▁ 23:00

高峰時段:
- 02:00-04:00: Web 掃描高峰 (PHPUnit, ThinkPHP)
- 13:00-14:00: VPN 異常登入嘗試
- 19:00-20:00: Port Scan 活動
```

---

## Phase 6: 事件排序與自動響應 (1 天)

### 6.1 事件 Ranking

```python
def calculate_event_score(event):
    """計算事件分數"""
    score = 0

    # 嚴重性權重
    severity_weight = {
        'critical': 100,
        'high': 50,
        'medium': 20,
        'low': 5,
        'info': 1
    }
    score += severity_weight.get(event['severity'], 0)

    # 資產價值權重
    asset_value = {
        'critical_server': 50,
        'web_server': 30,
        'database': 40,
        'workstation': 10
    }
    asset_type = event.get('asset_dst_type', 'unknown')
    score += asset_value.get(asset_type, 5)

    # 頻率加成
    if event.get('count', 1) > 10:
        score += 20

    # 威脅情報加成
    if event.get('is_malicious_ip'):
        score += 30

    return score
```

### 6.2 自動封鎖 (可選)

```python
class AutoBlocker:
    def __init__(self, fortigate_api):
        self.api = fortigate_api

    def should_block(self, event):
        """判斷是否應該封鎖"""
        # 自動封鎖條件
        if event['severity'] == 'critical' and event['count'] > 5:
            return True
        if event.get('attack_type') in ['RCE', 'SQL Injection', 'Command Injection']:
            return True
        if event.get('is_botnet_ip'):
            return True
        return False

    def block_ip(self, ip, reason):
        """封鎖 IP"""
        self.api.add_to_blacklist(ip, reason, duration=3600)  # 1小時
```

---

## 📅 實施時間表

| Phase | 任務 | 工作量 | 優先級 |
|-------|------|--------|--------|
| Phase 1 | 統一數據模型 | 2 天 | 🔥 P0 |
| Phase 2 | 威脅情報整合 | 1 天 | 🔴 P1 |
| Phase 3 | VPN 行為分析 | 1 天 | 🔴 P1 |
| Phase 4 | ML Baseline | 2-3 天 | 🟡 P2 |
| Phase 5 | 資產矩陣/時間線 | 1-2 天 | 🟡 P2 |
| Phase 6 | 排序/自動響應 | 1 天 | 🟢 P3 |

**總計**: 8-10 天

---

## 🎯 v4.0 預期成果

### 報告改進

**v2.0 報告**:
```
🚨 IPS 攻擊：522 筆
   • PHPUnit RCE (42 次)
   • 來源：192.159.99.95
```

**v4.0 報告**:
```
🚨 IPS 攻擊：522 筆（整合 4 個數據源）

🌐 威脅情報分析：
   ✅ 3 個已知惡意 IP（Botnet + C2 Server）

📊 資產攻擊矩陣：
   • Web 伺服器 #1: 127 次攻擊 (CRITICAL)
   • Jump Server: 52 次嘗試 (HIGH)

⏱️ 攻擊時間線：
   • 02:00-04:00 高峰 (Web 掃描)
   • 13:00 VPN 異常登入

🤖 ML 異常檢測：
   • Web 伺服器流量 +140% (異常)
   • Jump Server 非典型登入時間

🛡️ 自動響應：
   • 已封鎖 2 個 Botnet IP
   • 已觸發 VPN 多因素驗證
```

---

## ✅ 檢查清單

### Phase 1: 統一數據模型
- [ ] 創建 `UnifiedEventMapper` 類別
- [ ] 實現 `normalize_ips_event()`
- [ ] 實現 `normalize_traffic_event()`
- [ ] 實現 `normalize_vpn_event()`
- [ ] 修改主分析器使用統一模型
- [ ] 測試所有日誌類型標準化

### Phase 2: 威脅情報
- [ ] 下載 FireHOL 黑名單
- [ ] 實現 `IPReputationChecker`
- [ ] 整合到分析流程
- [ ] 報告中顯示威脅情報

### Phase 3: VPN 分析
- [ ] 實現 Impossible Travel 檢測
- [ ] 添加地理位置數據庫
- [ ] 計算距離和時間差
- [ ] 生成 VPN 異常報告

### Phase 4: ML Baseline
- [ ] 收集歷史數據
- [ ] 訓練 Isolation Forest 模型
- [ ] 實現異常檢測邏輯
- [ ] 整合到報告

### Phase 5: 可視化
- [ ] 生成資產攻擊矩陣
- [ ] 生成攻擊時間線
- [ ] ASCII 圖表生成

### Phase 6: 排序與響應
- [ ] 實現事件評分系統
- [ ] (可選) 實現自動封鎖
- [ ] 測試響應機制

---

**文檔版本**: v4.0-PLAN
**創建日期**: 2025-11-20
**預計完成**: 2025-12-01

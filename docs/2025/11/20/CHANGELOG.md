# 📝 Security AI Platform - 修改記錄

## 版本歷史

### v2.0 (2025-11-20) - 綜合威脅分析系統

#### 🎉 重大功能更新

##### 1. 新增 `advanced_threat_analyzer.py`
完整的威脅分析引擎，整合多種數據源和分析能力。

**新增模組**:
- `analyze_ips_attacks()` - IPS 真實攻擊檢測
- `analyze_port_scanning()` - 端口/IP 掃描行為分析
- `analyze_vpn_anomalies()` - VPN 異常登入檢測
- `analyze_firewall_blocks()` - 防火牆封鎖事件分析
- `build_attack_chain()` - 攻擊鏈時間序列重建
- `get_asset_info()` - 資產標記映射系統

##### 2. 新增資產標記系統
創建 `config/asset_map.yml` 配置文件

**功能**:
- IP 到資產名稱映射
- 設備類型分類（web_server, monitoring_server, etc.）
- 風險等級標記（low, medium, high）
- 網段批量映射

**範例配置**:
```yaml
assets:
  '192.0.2.10':
    name: 'Web 伺服器 #1'
    type: 'web_server'
    risk_level: 'high'
```

##### 3. 報告格式改進
從 PDF → Markdown，解決中文字體問題

**改進內容**:
- ✅ 完整顯示中文字符
- ✅ 清晰的階層結構
- ✅ 包含攻擊類型和手法
- ✅ 顯示資產名稱而非僅 IP
- ✅ 提供攻擊樣本細節

#### 🔧 核心功能修復

##### 修復 #1: 索引模式錯誤
**問題**: 使用錯誤的 Elasticsearch 索引模式
```
logstash-* → 無數據 (Total: 0)
vcenter-*  → 非防火牆數據 (vCenter 日誌)
```

**解決方案**:
```python
# 修改所有查詢使用正確索引
index="fortinet*"  # fortinet401f-*, fortinet101f-*, fortinet501e-*
```

**影響文件**:
- `advanced_threat_analyzer.py` (所有 ES 查詢)

##### 修復 #2: f-string 嵌套語法錯誤
**問題**: 報告生成時 f-string 不能嵌套
```python
# 錯誤寫法
report += f"目標: {', '.join([f'{ip} ({get_info(ip)['name']})' for ip in ips])}"
```

**解決方案**: 拆分為多行避免嵌套
```python
# 正確寫法
targets_with_names = [ip + " (" + self.get_asset_info(ip)["name"] + ")" for ip in attack["targets"][:3]]
targets_str = ", ".join(targets_with_names)
report += f"- **攻擊目標**: {targets_str}\n"
```

**影響文件**:
- `advanced_threat_analyzer.py` (line 423-425)

##### 修復 #3: Telegram 通知器初始化
**問題**: TelegramNotifier 需要參數但沒有提供

**解決方案**:
```python
# 從配置文件讀取
import yaml
with open('config/security_ai_config.yaml', 'r') as f:
    config = yaml.safe_load(f)

tg_config = config['telegram']
notifier = TelegramNotifier(tg_config['bot_token'], tg_config['chat_id'])
```

#### 📊 數據源發現

通過探索 Elasticsearch，發現以下可用數據源：

| 數據源 | 索引模式 | 數據量 | 狀態 |
|--------|---------|--------|------|
| FortiGate IPS | fortinet401f-* | 5,436+ 筆 | ✅ 已整合 |
| FortiGate Traffic | fortinet401f-* | 538M+ 筆 | ✅ 已整合 |
| FortiGate VPN | fortinet401f-* | 35,885+ 筆 | ✅ 已整合 |
| FortiGate SSL | fortinet401f-* | 434,865+ 筆 | ⚠️ 待整合 |
| NetFlow | netflow-* | 9.8M+ 筆/天 | ⚠️ 框架已建立 |
| sFlow | sflow-* | 大量 | ⚠️ 待整合 |
| NGINX | nginx-* | 406,038+ 筆 | ❌ 未整合 |

#### 🎯 分析能力提升

##### IPS 攻擊檢測 (v2.0 新功能)

**v1.0 分析**:
```
發現可疑連接: 192.159.99.95 → 192.0.2.10
連接次數: 37 次
風險等級: 高
```

**v2.0 分析**:
```
攻擊類型: PHPUnit.Eval-stdin.PHP.Remote.Code.Execution
嚴重性: CRITICAL
攻擊次數: 37
攻擊來源: 192.159.99.95
攻擊目標: 192.0.2.10 (Web 伺服器 #1)
攻擊 URL: /vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php
防護動作: dropped
首次發現: 2025-11-19 17:35:55
最後發現: 2025-11-20 05:58:12
```

**改進點**:
- ✅ 識別具體攻擊類型（PHPUnit RCE）
- ✅ 顯示攻擊嚴重性（CRITICAL）
- ✅ 包含攻擊 URL 和參數
- ✅ 顯示防護動作（dropped）
- ✅ 資產名稱映射
- ✅ 時間範圍追蹤

##### VPN 異常檢測 (v2.0 新功能)

**檢測邏輯**:
```python
if unique_source_ips >= 3:
    severity = 'high' if unique_source_ips >= 5 else 'medium'
    anomaly = f'同一用戶從 {unique_source_ips} 個不同 IP 登入'
```

**輸出範例**:
```
用戶: john.doe
異常: 同一用戶從 4 個不同 IP 登入
登入次數: 12
來源 IP: 203.x.x.x, 118.x.x.x, 61.x.x.x, 114.x.x.x
嚴重性: MEDIUM
```

#### 📈 實際測試結果

**測試日期**: 2025-11-20
**測試範圍**: 過去 24 小時

**結果**:
```
✅ IPS 攻擊: 367 筆攻擊，37 種攻擊類型
   - 全部 CRITICAL 級別
   - Top 3: PHPUnit RCE (37), ThinkPHP RCE (13), DZS GPON RCE (7)

✅ VPN 異常: 1 個異常用戶
   - 從多個不同 IP 登入

⚠️ 掃描分析: aggregations 錯誤（待修復）

⚠️ 防火牆封鎖: aggregations 錯誤（待修復）

✅ 報告生成: 成功
✅ Telegram 發送: 成功
```

---

### v1.0 (2025-11-19) - 初始版本

#### 功能
- ✅ Elasticsearch 連接
- ✅ 基礎日誌分析（NGINX, Fortinet, Fail2ban）
- ✅ 簡單頻率統計
- ✅ PDF 報告生成
- ✅ Telegram 通知

#### 已知問題
- ❌ PDF 中文顯示問題
- ❌ 分析深度不足
- ❌ 無真實攻擊類型識別
- ❌ 無資產標記
- ❌ 報告內容空洞

---

## 文件修改記錄

### 新增文件

#### 2025-11-20
- `advanced_threat_analyzer.py` - v2.0 主分析引擎
- `config/asset_map.yml` - 資產標記配置
- `ARCHITECTURE.md` - 系統架構文檔
- `CHANGELOG.md` - 本修改記錄

### 修改文件

#### `config/security_ai_config.yaml`
```diff
+ telegram:
+   enabled: true
+   bot_token:"YOUR_token_HERE"
+   chat_id: "890702280"
+   alert_levels:
+     - critical
+     - high
```

#### `notifications/telegram_notifier.py`
```diff
+ def send_document(self, file_path: str, caption: str = None) -> bool:
+     """發送文件到 Telegram"""
+     if not self.enabled:
+         return False
+     try:
+         url = f'{self.api_url}/sendDocument'
+         with open(file_path, 'rb') as f:
+             files = {'document': f}
+             data = {'chat_id': self.chat_id}
+             if caption:
+                 data['caption'] = caption
+             response = requests.post(url, data=data, files=files, timeout=30)
+             return response.status_code == 200
+     except Exception as e:
+         print(f'發送文件失敗: {e}')
+         return False
```

---

## 技術債務

### 待修復問題

#### 1. Aggregations 查詢錯誤
**問題**: 掃描分析和防火牆封鎖分析出現 'aggregations' key error

**可能原因**:
- ES 查詢返回結構不包含 aggregations
- 可能是數據量過大導致 timeout
- 可能是 field mapping 問題

**計劃修復方案**:
```python
# 添加錯誤處理和檢查
result = self.es.search(index="fortinet*", body=query)
if 'aggregations' not in result:
    logger.warning("Query returned no aggregations")
    return []
```

#### 2. NetFlow 整合未完成
**狀態**: 框架已建立，但未完整整合

**待實現**:
- NetFlow 數據與 IPS 攻擊關聯
- 流量統計分析
- 異常流量檢測

#### 3. 缺少威脅情報整合
**計劃**:
- 整合 VirusTotal API
- 整合 AbuseIPDB
- IP 信譽評分

---

## 性能優化記錄

### 查詢優化

#### ES 查詢超時設置
```python
# 增加複雜查詢的超時時間
result = self.es.search(
    index="fortinet*",
    body=query,
    request_timeout=60  # 60 秒超時
)
```

#### 限制返回數據量
```python
# IPS 查詢限制在 1000 筆
query = {
    "size": 1000,  # 限制返回數量
    "query": {...}
}
```

---

## 測試記錄

### 2025-11-20 測試

#### 測試 1: 索引模式驗證
```bash
# 測試不同索引模式
logstash-* → 0 筆
vcenter-*  → 100M+ 筆 (非防火牆)
fortinet*  → 538M+ 筆 ✅
```

#### 測試 2: IPS 攻擊檢測
```
時間範圍: 24 小時
結果: 367 筆攻擊，37 種類型
執行時間: ~3 秒
狀態: ✅ 成功
```

#### 測試 3: VPN 異常檢測
```
時間範圍: 24 小時
結果: 1 個異常用戶
執行時間: ~2 秒
狀態: ✅ 成功
```

#### 測試 4: Telegram 發送
```
報告大小: 15KB
發送時間: <1 秒
狀態: ✅ 成功
```

---

## 配置變更記錄

### Elasticsearch 配置
- 無變更（使用現有集群）

### Telegram 配置
```yaml
# 2025-11-20 新增
bot_token:"YOUR_token_HERE"
chat_id: "890702280"
```

### 資產映射初始配置
```yaml
# 2025-11-20 創建
assets:
  '192.0.2.10': Zabbix 監控伺服器
  '192.0.2.10': Web 伺服器 #1
  '192.0.2.10': [待標記]
  '192.0.2.10': [待標記]
```

---

## 下一步計劃

### Phase 1: Bug 修復 (1 週)
- [ ] 修復 aggregations 查詢錯誤
- [ ] 完善錯誤處理
- [ ] 添加更多測試案例

### Phase 2: 功能增強 (2-3 週)
- [ ] 完整 NetFlow 整合
- [ ] Bot 流量檢測
- [ ] 可疑外連分析
- [ ] 威脅情報 API 整合

### Phase 3: 優化與擴展 (1 個月)
- [ ] ML 異常檢測（Isolation Forest）
- [ ] 攻擊鏈可視化
- [ ] 歷史趨勢分析
- [ ] Web Dashboard

---

## 貢獻者
- Security Team
- AI Assistant (Claude)

---

**最後更新**: 2025-11-20

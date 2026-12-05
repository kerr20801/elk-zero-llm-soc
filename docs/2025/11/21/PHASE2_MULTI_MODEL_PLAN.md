# Security AI Platform - Phase 2 多模型實施計畫

**建立日期**: 2025-11-19
**負責人**: Security AI Team
**目標**: 建構工業級多模型集成威脅檢測系統

---

## ✅ Phase 2.1 已完成 (本日完成)

### 1. Fortinet Isolation Forest 訓練與驗證
- **狀態**: ✅ 完成
- **數據**: 10,000 events, 1,184 unique IPs
- **模型**:  (已儲存)
- **特徵維度**: (1184, 6)
- **Contamination**: 0.15 (敏感度提升 50%)

### 2. Fortinet 日誌品質驗證
- **狀態**: ✅ 完成
- **總事件數**: 250,879,632 (近 7 天)
- **欄位完整度**: 80% (8/10 核心欄位)
- **結論**: 數據充足，品質良好，適合訓練

### 3. 多模型框架建立
- **狀態**: ✅ 完成
- **文件**:
  -  - 集成檢測器 (IF + RF + XGBoost + LSTM 接口)
  -  - 特徵定義與標準化流程
  -  - 標註計畫模板

### 4. Soft Voting 投票機制
- **狀態**: ✅ 完成
- **權重配置**:
  - Isolation Forest: 30% (無監督，覆蓋率)
  - Random Forest: 35% (監督，可解釋性)
  - XGBoost: 35% (監督，精準度)
  - LSTM: 0% (Phase 3)
- **閾值**:
  - High Risk: ≥ 0.7
  - Medium Risk: ≥ 0.4
  - Low Risk: < 0.4

---

## 📋 Phase 2.2 短期計畫 (2 週內)

### 目標: Random Forest + XGBoost 訓練與部署

#### 1. 數據標註 (Week 1)
**負責人**: Security Analyst + Data Team
**交付物**: 

**標註目標**:
- **總樣本數**: 5,000 - 10,000 (每類至少 500)
- **標籤類別**:
  

**標註來源**:
1. **歷史告警** - 從 Phase 1 規則檢測結果提取已知攻擊 (自動標註)
2. **專家標註** - 安全分析師手動標註可疑流量 (50 筆/天)
3. **合成數據** - 使用 sqlmap, nikto, nmap 生成攻擊流量 (可選)

**標註工具**:


#### 2. Random Forest 訓練 (Week 1)
**命令**:


**評估指標** (目標):
- AUC: > 0.90
- Precision@100: > 0.85 (前 100 預測中 85% 正確)
- Recall: > 0.80
- FPR: < 0.05 (低誤報率)

#### 3. XGBoost 訓練 (Week 2)
**命令**:


**優化**:
- 類別不平衡處理 (scale_pos_weight)
- Grid Search 超參數調優
- Early Stopping (避免過擬合)

#### 4. 集成測試與調優 (Week 2)
**測試腳本**:


**權重調優**:
- 根據驗證集 AUC 調整 if/rf/xgb 權重
- 閾值調整 (ROC curve 分析)
- A/B testing (舊模型 vs 新集成)

---

## 📊 Phase 2.3 中期計畫 (1 個月內)

### 目標: LSTM 時序預測與 CI/CD 管道

#### 1. LSTM 數據準備
**時序特徵**:
- 10-minute windowed aggregation
- Features per window:
  - bytes_per_sec
  - requests_per_sec
  - unique_src_ips
  - avg_uri_len
  - error_rate

**數據格式**:


#### 2. LSTM 訓練


#### 3. CI/CD 管道
**模型版本化**:


**自動化測試**:


**部署管道**:


---

## 🔍 監控與維運

### 1. 監控指標 (Grafana Dashboard)


### 2. 數據漂移檢測


### 3. 告警通道


---

## 🚀 立即可執行命令

### 測試 Ensemble Detector (使用現有 IF 模型)


### 查看已完成文件


---

## 📞 聯絡與資源

- **文檔**: 
- **診斷報告**: 
- **訓練日誌**: 

---

**下一步**: 開始數據標註，2 週內完成 RF + XGBoost 訓練

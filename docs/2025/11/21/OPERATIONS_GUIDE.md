# 🔧 Security AI Platform - 運維指南

## 📋 目錄
1. [系統交接](#系統交接)
2. [清理不需要的文件](#清理不需要的文件)
3. [打包與版本控制](#打包與版本控制)
4. [日誌輸出頻率](#日誌輸出頻率)
5. [ML 訓練策略](#ml-訓練策略)
6. [定時任務設置](#定時任務設置)
7. [故障排除](#故障排除)

---

## 1. 系統交接

### 1.1 用戶權限設置

#### 創建專用用戶
```bash
# 創建 SOC 團隊用戶
sudo useradd -m -s /bin/bash soc_analyst
sudo usermod -aG sudo soc_analyst

# 設置密碼
sudo passwd soc_analyst

# 授予項目目錄權限
sudo chown -R soc_analyst:soc_analyst /home/ubuntu/security-ai-platform
```

#### SSH 密鑰配置
```bash
# 生成 SSH 密鑰對
ssh-keygen -t ed25519 -C "soc_analyst@security"

# 複製公鑰到服務器
ssh-copy-id soc_analyst@192.0.2.10
```

### 1.2 交接文檔清單

提供給用戶的文檔：
- ✅ `OPERATIONS_GUIDE.md` - 本運維指南
- ✅ `ARCHITECTURE.md` - 系統架構
- ✅ `CHANGELOG.md` - 修改記錄
- ✅ `V4_UPGRADE_PLAN.md` - 未來升級計劃
- ✅ `PROJECT_SUMMARY.md` - 快速開始

### 1.3 用戶培訓清單

**基礎操作** (30分鐘):
- [ ] SSH 登入
- [ ] 查看最新報告
- [ ] 執行手動分析
- [ ] 查看 Telegram 通知

**進階操作** (1小時):
- [ ] 修改配置文件
- [ ] 添加資產標記
- [ ] 自定義分析時間範圍
- [ ] 查看日誌和錯誤

**故障排除** (30分鐘):
- [ ] 檢查服務狀態
- [ ] 查看錯誤日誌
- [ ] 重啟服務
- [ ] 聯繫支援

### 1.4 快速開始腳本

創建給用戶的快速開始腳本：
```bash
# /home/soc_analyst/run_analysis.sh
#!/bin/bash
cd /home/ubuntu/security-ai-platform
source venv/bin/activate
python3 advanced_threat_analyzer.py
echo "報告已發送到 Telegram"
```

使用方式：
```bash
# 執行分析
./run_analysis.sh

# 查看最新報告
ls -lt reports/ | head -5

# 查看特定報告
cat reports/threat_report_YYYYMMDD_HHMMSS.md
```

---

## 2. 清理不需要的文件

### 2.1 當前問題診斷

```
問題: 4789 個 Python 文件，391MB
原因: venv 虛擬環境被計算在內
```

### 2.2 需要保留的文件

**核心文件** (必須保留):
```
security-ai-platform/
├── advanced_threat_analyzer.py          ← 主程式 v3.0
├── core/
│   ├── unified_event_mapper.py          ← 統一事件映射器
│   └── __init__.py
├── config/
│   ├── security_ai_config.yaml          ← 主配置
│   └── asset_map.yml                    ← 資產映射
├── notifications/
│   └── telegram_notifier.py             ← Telegram 通知
├── reports/                             ← 報告輸出目錄
├── venv/                                ← Python 虛擬環境
├── requirements.txt                     ← 依賴清單
├── ARCHITECTURE.md                      ← 架構文檔
├── CHANGELOG.md                         ← 修改記錄
├── OPERATIONS_GUIDE.md                  ← 本文檔
└── V4_UPGRADE_PLAN.md                   ← 升級計劃
```

### 2.3 可以刪除的文件

**測試和開發文件** (可刪除):
```bash
# 備份文件
rm advanced_threat_analyzer_v2_backup.py

# 舊版本腳本（已整合到 v3.0）
rm generate_ai_report.py
rm auto_ai_report_telegram.py
rm deep_threat_analysis.py
rm create_presentation_report.py
rm demo_ai_analysis.py

# 測試腳本
rm test_*.py
rm check_*.py

# 開發文檔（已過時）
rm AI_DIAGNOSIS.md

# 舊版分析器
rm -rf analyzers/  # v3.0 已整合
rm -rf fusion/     # 如果不使用

# 臨時文件
rm -rf ai_models/  # 如果沒有訓練好的模型
```

### 2.4 清理腳本

創建自動清理腳本：
```bash
# /home/ubuntu/security-ai-platform/cleanup.sh
#!/bin/bash

echo "🧹 開始清理不需要的文件..."

# 備份重要文件（以防萬一）
mkdir -p backup_before_cleanup
cp advanced_threat_analyzer.py backup_before_cleanup/
cp -r config/ backup_before_cleanup/
cp -r core/ backup_before_cleanup/

# 刪除舊版本腳本
rm -f generate_ai_report.py
rm -f auto_ai_report_telegram.py
rm -f deep_threat_analysis.py
rm -f create_presentation_report.py
rm -f demo_ai_analysis.py
rm -f advanced_threat_analyzer_v2_backup.py

# 刪除測試文件
rm -f test_*.py
rm -f check_*.py

# 刪除臨時文件
rm -f AI_DIAGNOSIS.md
rm -f available_sources.json

# 刪除舊版目錄
rm -rf analyzers/
rm -rf fusion/

# 清理舊報告（保留最近 30 天）
find reports/ -name "*.md" -mtime +30 -delete
find reports/ -name "*.json" -mtime +30 -delete

# 清理 Python 緩存
find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null
find . -type f -name "*.pyc" -delete

echo "✅ 清理完成！"
echo "📊 清理後大小:"
du -sh .
```

執行清理：
```bash
chmod +x cleanup.sh
./cleanup.sh
```

### 2.5 清理後預期結果

```
清理前: 4789 個文件, 391MB
清理後: ~20 個核心文件, ~50MB (不含 venv)
```

---

## 3. 打包與版本控制

### 3.1 GitLab 準備

#### 初始化 Git 倉庫
```bash
cd /home/ubuntu/security-ai-platform

# 初始化 Git
git init

# 創建 .gitignore
cat > .gitignore << 'EOF'
# Python
__pycache__/
*.py[cod]
*$py.class
*.so
.Python
venv/
env/

# 報告和日誌
reports/*.md
reports/*.json
reports/*.pdf
*.log

# 配置文件中的敏感信息
config/security_ai_config.yaml

# IDE
.vscode/
.idea/
*.swp

# OS
.DS_Store
Thumbs.db

# 備份
backup*/
*.bak
EOF

# 創建配置模板（不含敏感信息）
cp config/security_ai_config.yaml config/security_ai_config.yaml.template
# 手動編輯 template，移除密碼和 token
```

#### 添加文件到 Git
```bash
# 添加核心文件
git add advanced_threat_analyzer.py
git add core/
git add notifications/
git add config/security_ai_config.yaml.template
git add config/asset_map.yml
git add requirements.txt
git add *.md

# 查看將要提交的文件
git status

# 創建第一次提交
git commit -m "Initial commit: Security AI Platform v3.0

- 統一事件映射器 (UnifiedEventMapper)
- 多數據源整合 (177億筆)
- 自動威脅分析
- Telegram 通知整合
- 完整文檔"
```

### 3.2 推送到 GitLab

```bash
# 添加 GitLab 遠程倉庫
git remote add origin https://gitlab.company.com/security/ai-platform.git

# 或使用 SSH
git remote add origin git@gitlab.company.com:security/ai-platform.git

# 推送到 GitLab
git push -u origin main
```

### 3.3 版本標記

```bash
# 為當前版本打標籤
git tag -a v3.0 -m "Release v3.0: Unified Data Model"

# 推送標籤
git push origin v3.0

# 查看所有標籤
git tag -l
```

### 3.4 快速打包腳本

```bash
# /home/ubuntu/security-ai-platform/package.sh
#!/bin/bash

VERSION=$(date +%Y%m%d_%H%M%S)
PACKAGE_NAME="security-ai-platform-${VERSION}"

echo "📦 開始打包 ${PACKAGE_NAME}..."

# 創建打包目錄
mkdir -p dist

# 打包（排除不需要的文件）
tar -czf dist/${PACKAGE_NAME}.tar.gz \
    --exclude='venv' \
    --exclude='reports' \
    --exclude='__pycache__' \
    --exclude='*.pyc' \
    --exclude='.git' \
    --exclude='backup*' \
    .

echo "✅ 打包完成: dist/${PACKAGE_NAME}.tar.gz"
ls -lh dist/${PACKAGE_NAME}.tar.gz
```

### 3.5 部署到新環境

```bash
# 在新服務器上
scp dist/security-ai-platform-*.tar.gz newserver:/opt/

# 解壓
cd /opt
tar -xzf security-ai-platform-*.tar.gz

# 安裝依賴
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# 配置
cp config/security_ai_config.yaml.template config/security_ai_config.yaml
# 編輯配置文件，填入實際的 ES 和 Telegram 配置

# 測試
python3 advanced_threat_analyzer.py
```

---

## 4. 日誌輸出頻率

### 4.1 建議的報告頻率

| 報告類型 | 頻率 | 時間 | 原因 |
|---------|------|------|------|
| **即時告警** | 實時 | 24/7 | 高危攻擊立即通知 |
| **每小時摘要** | 每小時 | 整點 | 監控突發事件 |
| **日報** | 每天 | 早上 9:00 | 過去 24 小時完整分析 |
| **週報** | 每週一 | 早上 10:00 | 趨勢分析 |
| **月報** | 每月 1 號 | 早上 10:00 | 月度統計 |

### 4.2 Crontab 配置

```bash
# 編輯 crontab
crontab -e

# 添加以下任務
# 每小時執行（整點）
0 * * * * cd /home/ubuntu/security-ai-platform && source venv/bin/activate && python3 advanced_threat_analyzer.py >> /var/log/security-ai/hourly.log 2>&1

# 每天早上 9:00 執行（24小時報告）
0 9 * * * cd /home/ubuntu/security-ai-platform && source venv/bin/activate && python3 advanced_threat_analyzer.py >> /var/log/security-ai/daily.log 2>&1

# 每週一早上 10:00（7天報告）
0 10 * * 1 cd /home/ubuntu/security-ai-platform && source venv/bin/activate && python3 -c "from advanced_threat_analyzer import AdvancedThreatAnalyzer; a=AdvancedThreatAnalyzer(); a.run_full_analysis(hours=168)" >> /var/log/security-ai/weekly.log 2>&1
```

### 4.3 日誌管理

```bash
# 創建日誌目錄
sudo mkdir -p /var/log/security-ai
sudo chown ubuntu:ubuntu /var/log/security-ai

# 配置 logrotate（自動輪轉日誌）
sudo cat > /etc/logrotate.d/security-ai << 'EOF'
/var/log/security-ai/*.log {
    daily
    rotate 30
    compress
    delaycompress
    notifempty
    create 0644 ubuntu ubuntu
    sharedscripts
}
EOF
```

### 4.4 報告保留策略

```bash
# 報告保留時間
- 即時告警: 7 天
- 每小時摘要: 30 天
- 日報: 90 天
- 週報: 365 天
- 月報: 永久保留

# 自動清理腳本（添加到 crontab）
0 3 * * * find /home/ubuntu/security-ai-platform/reports -name "*hourly*.md" -mtime +7 -delete
0 3 * * * find /home/ubuntu/security-ai-platform/reports -name "*daily*.md" -mtime +90 -delete
```

---

## 5. ML 訓練策略

### 5.1 當前狀態

**v3.0**:
- ❌ 尚未實現 ML 訓練
- ✅ 基於規則的分析（IPS signatures）
- ✅ 統計異常檢測（threshold-based）

**v4.0 計劃**:
- 🔄 Isolation Forest（異常檢測）
- 🔄 時間序列預測
- 🔄 行為基線學習

### 5.2 ML 訓練頻率建議

#### 初始訓練（首次部署）
```bash
訓練週期: 7-14 天歷史數據
目的: 建立正常行為基線
頻率: 一次性
```

#### 增量訓練（運行中）
```bash
頻率建議:
├─ 每週訓練: 適合穩定環境
├─ 每月訓練: 適合變化較小的環境
└─ 季度訓練: 適合非常穩定的環境

推薦: 每週日凌晨 3:00
原因:
  - 流量較低時段
  - 包含完整一週的數據
  - 不影響工作時間
```

#### 觸發式訓練（特殊情況）
```bash
觸發條件:
├─ 新資產上線
├─ 網路架構變更
├─ 誤報率 >10%
└─ 漏報事件發生
```

### 5.3 ML 訓練時間估算

```bash
數據量: 177億筆
訓練方式: 取樣 + 增量

預期時間:
├─ 初始訓練: 2-4 小時（使用 1000萬筆樣本）
├─ 增量訓練: 30-60 分鐘（使用最近 7 天數據）
└─ 快速更新: 10-15 分鐘（只更新權重）
```

### 5.4 訓練腳本模板（v4.0）

```python
# /home/ubuntu/security-ai-platform/train_ml_models.py
#!/usr/bin/env python3
"""
ML 模型訓練腳本
"""

from datetime import datetime, timedelta
from sklearn.ensemble import IsolationForest
import pickle

def train_baseline_models(days=7):
    """
    訓練異常檢測基線模型

    Args:
        days: 使用過去多少天的數據訓練
    """
    print(f"🤖 開始訓練模型（使用過去 {days} 天數據）...")

    # 1. 收集訓練數據
    # TODO: 從 ES 收集數據

    # 2. 特徵工程
    # - 每小時流量統計
    # - 獨特目標IP數
    # - 協議分佈
    # - 端口分佈

    # 3. 訓練模型
    model = IsolationForest(
        contamination=0.1,  # 預期 10% 為異常
        random_state=42
    )
    # model.fit(X_train)

    # 4. 保存模型
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    model_path = f"models/baseline_{timestamp}.pkl"
    # pickle.dump(model, open(model_path, 'wb'))

    print(f"✅ 模型已保存: {model_path}")

    # 5. 驗證模型
    # TODO: 使用驗證集測試

    return model_path

if __name__ == "__main__":
    train_baseline_models(days=7)
```

### 5.5 訓練 Crontab

```bash
# 每週日凌晨 3:00 訓練模型
0 3 * * 0 cd /home/ubuntu/security-ai-platform && source venv/bin/activate && python3 train_ml_models.py >> /var/log/security-ai/training.log 2>&1
```

### 5.6 學習策略建議

```
階段 1 (第 1-2 週):
└─ 目標: 建立基線
   ├─ 只記錄，不告警
   ├─ 收集正常行為模式
   └─ 調整閾值

階段 2 (第 3-4 週):
└─ 目標: 測試和調優
   ├─ 開啟告警（低敏感度）
   ├─ 記錄誤報/漏報
   └─ 調整模型參數

階段 3 (第 5 週起):
└─ 目標: 生產運行
   ├─ 正式告警
   ├─ 定期訓練
   └─ 持續優化
```

---

## 6. 定時任務設置

### 6.1 完整 Crontab 配置

```bash
# 創建完整的定時任務
crontab -e

# 添加以下內容:
SHELL=/bin/bash
PATH=/usr/local/bin:/usr/bin:/bin
MAILTO=soc@company.com

# ============================================
# Security AI Platform 定時任務
# ============================================

# 1. 每小時執行威脅分析
0 * * * * cd /home/ubuntu/security-ai-platform && source venv/bin/activate && python3 advanced_threat_analyzer.py

# 2. 每天 9:00 生成日報
0 9 * * * cd /home/ubuntu/security-ai-platform && source venv/bin/activate && python3 advanced_threat_analyzer.py

# 3. 每週一 10:00 生成週報（7天數據）
0 10 * * 1 cd /home/ubuntu/security-ai-platform && source venv/bin/activate && python3 -c "from advanced_threat_analyzer import AdvancedThreatAnalyzer; a=AdvancedThreatAnalyzer(); a.run_full_analysis(hours=168)"

# 4. 每月 1 號 10:00 生成月報（30天數據）
0 10 1 * * cd /home/ubuntu/security-ai-platform && source venv/bin/activate && python3 -c "from advanced_threat_analyzer import AdvancedThreatAnalyzer; a=AdvancedThreatAnalyzer(); a.run_full_analysis(hours=720)"

# 5. 每週日凌晨 3:00 訓練 ML 模型（v4.0）
# 0 3 * * 0 cd /home/ubuntu/security-ai-platform && source venv/bin/activate && python3 train_ml_models.py

# 6. 每天凌晨 2:00 清理舊報告
0 2 * * * find /home/ubuntu/security-ai-platform/reports -name "*.md" -mtime +30 -delete

# 7. 每天凌晨 1:00 清理 Python 緩存
0 1 * * * find /home/ubuntu/security-ai-platform -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null
```

### 6.2 監控定時任務

```bash
# 查看 cron 日誌
sudo tail -f /var/log/syslog | grep CRON

# 查看最近執行的任務
grep CRON /var/log/syslog | tail -20

# 測試 cron 任務（手動執行）
cd /home/ubuntu/security-ai-platform && source venv/bin/activate && python3 advanced_threat_analyzer.py
```

---

## 7. 故障排除

### 7.1 常見問題

#### 問題 1: Telegram 通知失敗
```bash
# 檢查配置
cat config/security_ai_config.yaml | grep telegram

# 測試 Telegram 連接
python3 -c "
from notifications.telegram_notifier import TelegramNotifier
import yaml
with open('config/security_ai_config.yaml', 'r') as f:
    config = yaml.safe_load(f)
notifier = TelegramNotifier(config['telegram']['bot_token'], config['telegram']['chat_id'])
notifier.send_message('測試消息')
"
```

#### 問題 2: Elasticsearch 連接失敗
```bash
# 測試 ES 連接
python3 -c "
from elasticsearch import Elasticsearch
import yaml
with open('config/security_ai_config.yaml', 'r') as f:
    config = yaml.safe_load(f)
es = Elasticsearch(config['elasticsearch']['hosts'],
                   basic_auth=(config['elasticsearch']['username'],
                             config['elasticsearch']['password']),
                   verify_certs=False)
print(es.info())
"
```

#### 問題 3: 分析器無法執行
```bash
# 檢查 Python 環境
which python3
python3 --version

# 檢查依賴
pip list | grep -E 'elasticsearch|yaml|requests'

# 重新安裝依賴
pip install -r requirements.txt
```

### 7.2 日誌查看

```bash
# 查看系統日誌
tail -f /var/log/security-ai/daily.log

# 查看 cron 執行記錄
grep "advanced_threat_analyzer" /var/log/syslog

# 查看最新報告
ls -lt reports/ | head -5
```

### 7.3 緊急聯繫

```
問題層級 1 (Critical): 系統完全無法運行
└─ 聯繫: 系統管理員 / 開發團隊
   └─ 響應時間: 1 小時內

問題層級 2 (High): 報告無法生成
└─ 聯繫: SOC Team Lead
   └─ 響應時間: 4 小時內

問題層級 3 (Medium): 誤報/漏報
└─ 聯繫: 分析師團隊
   └─ 響應時間: 24 小時內
```

---

## 附錄 A: 快速命令參考

```bash
# 執行分析
cd /home/ubuntu/security-ai-platform && source venv/bin/activate && python3 advanced_threat_analyzer.py

# 查看最新報告
ls -lt reports/ | head -5

# 查看特定時間範圍（12小時）
python3 -c "from advanced_threat_analyzer import AdvancedThreatAnalyzer; a=AdvancedThreatAnalyzer(); a.run_full_analysis(hours=12)"

# 清理舊報告
find reports/ -name "*.md" -mtime +30 -delete

# 查看系統狀態
systemctl status cron
```

---

**文檔版本**: v1.0
**最後更新**: 2025-11-21
**維護者**: Security Team

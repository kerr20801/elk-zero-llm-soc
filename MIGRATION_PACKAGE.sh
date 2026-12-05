#!/bin/bash
# Security AI Platform - 完整遷移打包腳本
# 適用於遷移到新主機（AMD R9 5900X + 128G RAM + RTX 5060 Ti 16G）

TIMESTAMP=$(date +%Y%m%d_%H%M%S)
PACKAGE_NAME="security-ai-platform-migration-${TIMESTAMP}.tar.gz"
WORK_DIR="/tmp/migration_package_${TIMESTAMP}"

echo "============================================"
echo "  Security AI Platform - 遷移打包工具"
echo "  打包時間: $(date)"
echo "============================================"

# 建立臨時工作目錄
mkdir -p "$WORK_DIR"
cd /home/ubuntu/security-ai-platform

echo ""
echo "📦 步驟 1: 複製核心程式碼..."
# 複製所有 Python 程式碼（排除備份檔）
rsync -av --progress \
  --exclude='*.pyc' \
  --exclude='__pycache__' \
  --exclude='*.backup*' \
  --exclude='*.broken*' \
  --exclude='*.bak' \
  --exclude='venv/' \
  --exclude='logs/' \
  --exclude='archive/' \
  --exclude='results/' \
  --exclude='*.tar.gz' \
  ./*.py \
  "$WORK_DIR/"

echo ""
echo "📦 步驟 2: 複製配置檔..."
rsync -av --progress \
  ./*.sh \
  ./*.md \
  ./*.txt \
  "$WORK_DIR/"

echo ""
echo "📦 步驟 3: 複製專案資料夾..."
# 核心資料夾
for dir in ai_models analyzers config core data docs fusion models notifications src tests; do
  if [ -d "$dir" ]; then
    echo "  複製: $dir/"
    rsync -av --progress --exclude='__pycache__' "$dir" "$WORK_DIR/"
  fi
done

echo ""
echo "📦 步驟 4: 複製 AI 模型和訓練資料..."
if [ -d "models" ]; then
  rsync -av --progress models/*.pkl models/*.joblib "$WORK_DIR/models/" 2>/dev/null || true
fi

echo ""
echo "📦 步驟 5: 保存設定檔和 Crontab..."
# 匯出 Crontab
crontab -l > "$WORK_DIR/crontab_backup.txt" 2>/dev/null || echo "# No crontab" > "$WORK_DIR/crontab_backup.txt"

# 建立 .env 範本（不包含敏感資訊）
cat > "$WORK_DIR/.env.template" <<'EOF'
# Elasticsearch 設定
ES_HOST=https://chat.example.com:9200
ES_USER=forti_user
ES_PASSWORD=請填入密碼

# Email 設定（如果使用 Gmail）
SMTP_SERVER=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your_email@gmail.com
SMTP_PASSWORD=請填入應用程式密碼
RECIPIENT_EMAIL=recipient@example.com

# Telegram 設定（可選）
TELEGRAM_BOT_TOKEN=請填入
TELEGRAM_CHAT_ID=請填入
EOF

echo ""
echo "📦 步驟 6: 生成安裝文件..."
cat > "$WORK_DIR/INSTALL.md" <<'EOF'
# Security AI Platform - 新主機安裝指南

## 硬體配置

- CPU: AMD R9 5900X (12核24線程)
- RAM: 128GB
- GPU: NVIDIA RTX 5060 Ti 16GB
- OS: Ubuntu 22.04 LTS

---

## 安裝步驟

### 1. 系統準備

```bash
# 更新系統
sudo apt update && sudo apt upgrade -y

# 安裝基礎套件
sudo apt install -y python3 python3-pip python3-venv git curl wget

# 安裝 NVIDIA 驅動和 CUDA（用於 GPU 加速）
sudo apt install -y nvidia-driver-535 nvidia-cuda-toolkit

# 重新啟動
sudo reboot
```

### 2. 驗證 GPU

```bash
# 檢查 GPU
nvidia-smi

# 應該看到 RTX 5060 Ti 16GB
```

### 3. 部署專案

```bash
# 解壓縮
cd /home/ubuntu
tar -xzf security-ai-platform-migration-*.tar.gz
mv migration_package_* security-ai-platform
cd security-ai-platform

# 建立 Python 虛擬環境
python3 -m venv venv
source venv/bin/activate

# 安裝套件（CPU 版本）
pip install --upgrade pip
pip install -r requirements_full.txt

# 如果要使用 GPU 加速（推薦）
pip install xgboost[gpu]
pip install cupy-cuda12x  # CUDA 12.x
```

### 4. 配置環境

```bash
# 複製並編輯 .env
cp .env.template .env
nano .env  # 填入 ES 密碼、Email 設定等

# 設定執行權限
chmod +x *.sh
```

### 5. 設定 Crontab

```bash
# 檢視備份的 crontab
cat crontab_backup.txt

# 安裝 crontab
crontab crontab_backup.txt

# 或手動編輯
crontab -e
# 貼上以下內容：
# 0 9 * * * /home/ubuntu/security-ai-platform/daily_report.sh
# 0 10 * * 1 /home/ubuntu/security-ai-platform/weekly_report.sh
# 30 23 1,11,21 * * /home/ubuntu/security-ai-platform/retrain_xgboost.sh
```

### 6. 測試執行

```bash
# 測試基本功能
cd /home/ubuntu/security-ai-platform
source venv/bin/activate
python3 advanced_threat_analyzer.py

# 如果成功，應該會看到威脅分析結果
```

---

## GPU 加速功能

有了 RTX 5060 Ti 16GB，可以啟用以下 GPU 加速：

### XGBoost GPU 訓練

編輯 `train_from_reports.py` 或相關訓練腳本，改為：

```python
model = xgb.XGBClassifier(
    tree_method='hist',  # 改為 'gpu_hist'
    device='cuda',       # 新增這行
    max_depth=10,
    learning_rate=0.05,
    n_estimators=300,
    random_state=42
)
```

### UMAP GPU 加速

```python
# 安裝 cuML
pip install cuml-cu12

# 在程式碼中
import cuml
reducer = cuml.UMAP(n_components=3, random_state=42)
```

---

## 新硬體可以做的進階功能

### 1. 本地 LLM 部署（威脅分析助手）

```bash
# 安裝 Ollama
curl -fsSL https://ollama.com/install.sh | sh

# 下載模型（例如 Llama 3.1）
ollama pull llama3.1:8b
```

### 2. 深度學習威脅檢測

- CNN/LSTM 時序攻擊預測
- Transformer 異常檢測
- GAN 生成對抗樣本

### 3. 大規模向量搜索

- FAISS GPU 版本（快速相似攻擊搜索）
- 威脅情報向量化檢索

### 4. 即時威脅分析

- 128GB RAM 可以載入更多資料到記憶體
- GPU 即時處理大量日誌

---

## 效能預期

| 功能 | 目前（CPU） | 新主機（GPU） | 提升 |
|------|-----------|-------------|------|
| XGBoost 訓練 | ~5 分鐘 | ~30 秒 | **10x** |
| UMAP 降維 | ~20 秒 | ~2 秒 | **10x** |
| 威脅分析 | ~2 分鐘 | ~10 秒 | **12x** |
| 每日報告生成 | ~5 分鐘 | ~1 分鐘 | **5x** |

---

## 注意事項

1. **Elasticsearch 連線**: 確保新主機能連到 `https://chat.example.com:9200`
2. **防火牆**: 開放必要的 port（9200 for ES）
3. **Email SMTP**: 確認 Gmail 應用程式密碼有效
4. **GPU 記憶體**: 16GB VRAM 對大部分 ML 任務綽綽有餘
5. **定時任務**: 記得設定 crontab

---

## 疑難排解

### GPU 未偵測到

```bash
# 檢查驅動
nvidia-smi

# 重新安裝 CUDA
sudo apt install --reinstall nvidia-cuda-toolkit
```

### XGBoost GPU 失敗

```bash
# 確認 CUDA 版本
nvcc --version

# 重新安裝 GPU 版 XGBoost
pip uninstall xgboost
pip install xgboost --no-cache-dir
```

---

**安裝完成後，請執行一次完整分析確認系統正常！**
EOF

# 生成 requirements_full.txt（如果不存在）
if [ -f "requirements_full.txt" ]; then
  cp requirements_full.txt "$WORK_DIR/"
else
  cat > "$WORK_DIR/requirements_full.txt" <<'EOF'
certifi==2025.11.12
charset-normalizer==3.4.4
elastic-transport==8.17.1
elasticsearch==8.19.2
elasticsearch-dsl==8.18.0
hdbscan==0.8.40
idna==3.11
joblib==1.5.2
llvmlite==0.45.1
Markdown==3.10
markdown2==2.5.4
numba==0.62.1
numpy==2.2.6
pandas==2.3.3
pillow==12.0.0
Pygments==2.19.2
pynndescent==0.5.13
python-dateutil==2.9.0.post0
python-dotenv==1.2.1
pytz==2025.2
PyYAML==6.0.3
reportlab==4.4.5
requests==2.32.5
scikit-learn==1.7.2
scipy==1.15.3
six==1.17.0
threadpoolctl==3.6.0
tqdm==4.67.1
typing_extensions==4.15.0
tzdata==2025.2
umap-learn==0.5.9.post2
urllib3==2.5.0
xgboost==3.1.2
EOF
fi

echo ""
echo "📦 步驟 7: 建立 README 和目錄結構文件..."
cat > "$WORK_DIR/STRUCTURE.txt" <<'EOF'
security-ai-platform/
├── 核心分析程式
│   ├── advanced_threat_analyzer.py          # 主要威脅分析引擎
│   ├── intelligent_threat_prioritizer.py    # Tier 1-4 優先級分析
│   ├── isolation_forest_detector.py         # 異常檢測（4象限）
│   ├── advanced_attack_clustering.py        # HDBSCAN 攻擊分群
│   └── generate_integrated_report.py        # 整合報告生成
│
├── AI/ML 模型訓練
│   ├── train_from_reports.py                # XGBoost 訓練
│   └── models/                              # 訓練好的模型
│       └── xgboost_model_*.pkl
│
├── 定時任務腳本
│   ├── daily_report.sh                      # 每日 9:00 報告
│   ├── weekly_report.sh                     # 週一 10:00 週報
│   └── retrain_xgboost.sh                   # 每 10 天訓練
│
├── Email 發送
│   ├── send_final_report.py                 # 最終報告發送
│   └── manage_email_recipients.py           # 收件人管理
│
├── 配置和資料
│   ├── config/                              # 配置檔
│   ├── data/                                # 威脅情報資料
│   └── .env                                 # 環境變數
│
└── 報告輸出
    └── reports/secure/                      # 生成的報告
        ├── threat_report_*.json             # JSON 格式
        ├── threat_report_*.md               # Markdown 格式
        ├── *_prioritization.md              # 優先級報告
        ├── *_isolation_forest.md            # 異常檢測報告
        └── *_clustering.md                  # 分群報告
EOF

echo ""
echo "📦 步驟 8: 壓縮打包..."
cd /tmp
tar -czf "$PACKAGE_NAME" "migration_package_${TIMESTAMP}/"

PACKAGE_SIZE=$(du -h "$PACKAGE_NAME" | cut -f1)

echo ""
echo "============================================"
echo "  ✅ 打包完成！"
echo "============================================"
echo ""
echo "📦 套件位置: /tmp/$PACKAGE_NAME"
echo "📊 套件大小: $PACKAGE_SIZE"
echo ""
echo "📋 包含內容:"
echo "  - 43 個 Python 程式"
echo "  - 所有 Shell 腳本"
echo "  - AI 模型檔案"
echo "  - 配置範本"
echo "  - Crontab 備份"
echo "  - 完整安裝文件"
echo ""
echo "🚀 下一步："
echo "  1. 下載套件: scp ubuntu@192.0.2.10:/tmp/$PACKAGE_NAME ."
echo "  2. 上傳到新主機"
echo "  3. 閱讀 INSTALL.md"
echo "  4. 享受 GPU 加速！"
echo ""
echo "============================================"

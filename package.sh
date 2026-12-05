#!/bin/bash
# Security AI Platform - 打包腳本
# 版本: v3.5
# 用途: 打包整個系統為可部署的壓縮檔

set -e

VERSION="v3.5"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
PACKAGE_NAME="security-ai-platform-${VERSION}-${TIMESTAMP}"
PACKAGE_DIR="/tmp/${PACKAGE_NAME}"
OUTPUT_FILE="${HOME}/${PACKAGE_NAME}.tar.gz"

echo "=========================================="
echo "Security AI Platform 打包工具"
echo "版本: ${VERSION}"
echo "=========================================="

# 1. 創建打包目錄
echo ""
echo "📦 步驟 1/6: 創建打包目錄..."
mkdir -p "${PACKAGE_DIR}"

# 2. 複製核心檔案
echo "📦 步驟 2/6: 複製核心檔案..."

# 核心 Python 檔案
cp -v advanced_threat_analyzer.py "${PACKAGE_DIR}/"
cp -v risk_scorer.py "${PACKAGE_DIR}/"
cp -v lstm_attack_detector.py "${PACKAGE_DIR}/"
cp -v generate_enhanced_report_fixed.py "${PACKAGE_DIR}/"
cp -v add_advanced_analysis.py "${PACKAGE_DIR}/"
cp -v send_report_email_v2.py "${PACKAGE_DIR}/"

# 配置檔案
mkdir -p "${PACKAGE_DIR}/config"
cp -v config/security_ai_config.yaml "${PACKAGE_DIR}/config/"

# Core 模組
mkdir -p "${PACKAGE_DIR}/core"
cp -v core/*.py "${PACKAGE_DIR}/core/"

# Notifications 模組
if [ -d "notifications" ]; then
    mkdir -p "${PACKAGE_DIR}/notifications"
    cp -v notifications/*.py "${PACKAGE_DIR}/notifications/"
fi

# 3. 複製文件
echo "📦 步驟 3/6: 複製文件..."
cp -v README.md "${PACKAGE_DIR}/" 2>/dev/null || echo "README.md not found, skipping..."
cp -v ARCHITECTURE.md "${PACKAGE_DIR}/" 2>/dev/null || echo "ARCHITECTURE.md not found, skipping..."
cp -v requirements.txt "${PACKAGE_DIR}/" 2>/dev/null || echo "requirements.txt not found, creating..."

# 生成 requirements.txt
cat > "${PACKAGE_DIR}/requirements.txt" << 'EOFR'
elasticsearch>=8.0.0
xgboost>=2.0.0
tensorflow>=2.13.0
numpy>=1.24.0
pandas>=2.0.0
pyyaml>=6.0
requests>=2.31.0
scikit-learn>=1.3.0
EOFR

# 4. 創建必要目錄
echo "📦 步驟 4/6: 創建必要目錄結構..."
mkdir -p "${PACKAGE_DIR}/models"
mkdir -p "${PACKAGE_DIR}/reports"
mkdir -p "${PACKAGE_DIR}/logs"

# 複製已訓練模型（如果存在）
if [ -f "models/risk_scorer.model" ]; then
    cp -v models/risk_scorer.model "${PACKAGE_DIR}/models/"
fi

if [ -f "models/lstm_detector.h5" ]; then
    cp -v models/lstm_detector.h5 "${PACKAGE_DIR}/models/"
fi

# 5. 創建部署腳本
echo "📦 步驟 5/6: 創建部署腳本..."

# 安裝腳本
cat > "${PACKAGE_DIR}/install.sh" << 'EOFINSTALL'
#!/bin/bash
# Security AI Platform - 安裝腳本

set -e

echo "=========================================="
echo "Security AI Platform 安裝程序"
echo "=========================================="

# 檢查 Python 版本
echo ""
echo "檢查 Python 版本..."
PYTHON_VERSION=$(python3 --version 2>&1 | grep -oP '(?<=Python )\d+\.\d+')
REQUIRED_VERSION="3.10"

if [ "$(printf '%s\n' "$REQUIRED_VERSION" "$PYTHON_VERSION" | sort -V | head -n1)" != "$REQUIRED_VERSION" ]; then
    echo "❌ 錯誤: 需要 Python 3.10 或更高版本"
    echo "   當前版本: Python $PYTHON_VERSION"
    exit 1
fi

echo "✅ Python 版本符合要求: Python $PYTHON_VERSION"

# 創建虛擬環境
echo ""
echo "創建 Python 虛擬環境..."
python3 -m venv venv
source venv/bin/activate

# 安裝依賴
echo ""
echo "安裝 Python 依賴套件..."
pip install --upgrade pip
pip install -r requirements.txt

echo ""
echo "=========================================="
echo "✅ 安裝完成！"
echo "=========================================="
echo ""
echo "下一步："
echo "1. 編輯 config/security_ai_config.yaml 設定 Elasticsearch 連線"
echo "2. 設定郵件通知參數"
echo "3. 執行測試: source venv/bin/activate && python3 advanced_threat_analyzer.py"
echo ""
EOFINSTALL

chmod +x "${PACKAGE_DIR}/install.sh"

# 執行腳本
cat > "${PACKAGE_DIR}/run.sh" << 'EOFRUN'
#!/bin/bash
# 執行威脅分析

cd "$(dirname "$0")"

if [ ! -d "venv" ]; then
    echo "❌ 錯誤: 虛擬環境不存在，請先執行 ./install.sh"
    exit 1
fi

source venv/bin/activate
python3 advanced_threat_analyzer.py "$@"
EOFRUN

chmod +x "${PACKAGE_DIR}/run.sh"

# 生成報告腳本
cat > "${PACKAGE_DIR}/generate_report.sh" << 'EOFREPORT'
#!/bin/bash
# 從 JSON 生成增強報告

cd "$(dirname "$0")"

if [ $# -lt 1 ]; then
    echo "使用方式: $0 <json_file>"
    echo "範例: $0 reports/threat_report_20251125_204043.json"
    exit 1
fi

JSON_FILE="$1"

if [ ! -f "$JSON_FILE" ]; then
    echo "❌ 錯誤: 找不到檔案 $JSON_FILE"
    exit 1
fi

source venv/bin/activate

echo "步驟 1/2: 生成增強報告..."
python3 generate_enhanced_report_fixed.py "$JSON_FILE"

ENHANCED_MD="${JSON_FILE%.json}_enhanced.md"

echo "步驟 2/2: 添加高級威脅分析..."
python3 add_advanced_analysis.py "$ENHANCED_MD" "$JSON_FILE"

echo "✅ 完成！報告: ${JSON_FILE%.json}_enhanced_v2.md"
EOFREPORT

chmod +x "${PACKAGE_DIR}/generate_report.sh"

# 發送郵件腳本
cat > "${PACKAGE_DIR}/send_email.sh" << 'EOFEMAIL'
#!/bin/bash
# 發送報告郵件

cd "$(dirname "$0")"

if [ $# -lt 2 ]; then
    echo "使用方式: $0 <md_file> <json_file>"
    echo "範例: $0 reports/threat_report_*_enhanced_v2.md reports/threat_report_*.json"
    exit 1
fi

MD_FILE="$1"
JSON_FILE="$2"

source venv/bin/activate
python3 send_report_email_v2.py "$MD_FILE" "$JSON_FILE"
EOFEMAIL

chmod +x "${PACKAGE_DIR}/send_email.sh"

# 6. 創建 README
cat > "${PACKAGE_DIR}/DEPLOY.md" << 'EOFDEPLOY'
# Security AI Platform - 部署指南

## 快速開始

### 1. 解壓縮
```bash
tar -xzf security-ai-platform-*.tar.gz
cd security-ai-platform-*
```

### 2. 安裝依賴
```bash
./install.sh
```

### 3. 配置系統
編輯 `config/security_ai_config.yaml`：
```yaml
elasticsearch:
  hosts:
    - https://your-es-host:9200
  username: your_username
  password: your_password

email_notification:
  enabled: true
  smtp_server: smtp.gmail.com
  smtp_port: 587
  smtp_username: your_email@gmail.com
  smtp_password: your_app_password
  from_address: your_email@gmail.com
  to_addresses:
    - recipient@example.com
```

### 4. 測試運行
```bash
./run.sh
```

### 5. 設定定時任務
```bash
crontab -e

# 每日早上 8:00 執行分析
0 8 * * * cd /path/to/security-ai-platform && ./run.sh

# 找到最新報告並發送郵件
30 8 * * * cd /path/to/security-ai-platform && ./send_email.sh reports/*_enhanced_v2.md reports/*.json | tail -1
```

## 目錄結構

```
security-ai-platform/
├── install.sh                        # 安裝腳本
├── run.sh                            # 執行分析
├── generate_report.sh                # 生成報告
├── send_email.sh                     # 發送郵件
├── config/
│   └── security_ai_config.yaml       # 配置檔
├── core/                             # 核心模組
├── models/                           # AI 模型
├── reports/                          # 報告輸出
└── logs/                             # 日誌
```

## 使用範例

### 執行完整分析
```bash
./run.sh
```

### 從現有 JSON 生成報告
```bash
./generate_report.sh reports/threat_report_20251125_204043.json
```

### 發送報告郵件
```bash
./send_email.sh \
  reports/threat_report_20251125_204043_enhanced_v2.md \
  reports/threat_report_20251125_204043.json
```

## 系統需求

- Ubuntu 20.04+ / RHEL 8+
- Python 3.10+
- 4 GB+ RAM
- 10 GB+ 儲存空間
- 網路存取: Elasticsearch + Internet (威脅情報 API)

## 故障排除

### 問題: Elasticsearch 連線失敗
**解決**:
1. 檢查 `config/security_ai_config.yaml` 中的連線設定
2. 確認網路可達性: `curl -k https://your-es-host:9200`
3. 檢查帳號密碼是否正確

### 問題: 郵件發送失敗
**解決**:
1. Gmail 需使用「應用程式密碼」，不是一般密碼
2. 確認 SMTP 設定正確
3. 檢查防火牆是否允許 587 port

### 問題: XGBoost 模型未找到
**解決**: 系統首次運行會使用規則引擎，累積 100 筆數據後自動訓練模型

## 技術支援

- 架構文件: `ARCHITECTURE.md`
- 問題回報: secops@example.com
EOFDEPLOY

# 7. 壓縮打包
echo "📦 步驟 6/6: 壓縮打包..."
cd /tmp
tar -czf "${OUTPUT_FILE}" "${PACKAGE_NAME}/"

# 清理臨時目錄
rm -rf "${PACKAGE_DIR}"

# 完成
echo ""
echo "=========================================="
echo "✅ 打包完成！"
echo "=========================================="
echo ""
echo "打包檔案: ${OUTPUT_FILE}"
echo "檔案大小: $(du -h ${OUTPUT_FILE} | cut -f1)"
echo ""
echo "部署步驟:"
echo "1. 傳輸檔案到目標主機"
echo "   scp ${OUTPUT_FILE} user@target-host:~/"
echo ""
echo "2. 在目標主機上解壓縮"
echo "   tar -xzf ${PACKAGE_NAME}.tar.gz"
echo "   cd ${PACKAGE_NAME}"
echo ""
echo "3. 執行安裝"
echo "   ./install.sh"
echo ""
echo "4. 編輯配置"
echo "   vi config/security_ai_config.yaml"
echo ""
echo "5. 測試運行"
echo "   ./run.sh"
echo ""

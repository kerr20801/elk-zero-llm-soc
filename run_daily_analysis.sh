#!/bin/bash
# 每日威脅分析報告生成腳本
# v3.6: 僅本地存儲，不發送 Telegram

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"
source venv/bin/activate

# 運行分析
python3 advanced_threat_analyzer.py >> logs/analyzer_cron.log 2>&1

# 清理超過 30 天的舊報告（可選）
find reports/secure/ -name "*.md" -mtime +30 -delete
find reports/secure/ -name "*.json" -mtime +30 -delete

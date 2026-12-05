#!/bin/bash
# 每日威脅分析報告生成 + 郵件通知
# v3.6 + Email: 本地存儲 + 郵件通知

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"
source venv/bin/activate

echo "==========================================" >> logs/analyzer_cron.log
echo "開始執行威脅分析 - $(date)" >> logs/analyzer_cron.log
echo "==========================================" >> logs/analyzer_cron.log

# 1. 運行威脅分析
python3 advanced_threat_analyzer.py >> logs/analyzer_cron.log 2>&1
ANALYSIS_EXIT=$?

if [ $ANALYSIS_EXIT -eq 0 ]; then
    echo "✅ 威脅分析完成" >> logs/analyzer_cron.log
    
    # 2. 發送郵件通知
    echo "📧 發送郵件通知..." >> logs/analyzer_cron.log
    python3 send_email_report.py >> logs/analyzer_cron.log 2>&1
    EMAIL_EXIT=$?
    
    if [ $EMAIL_EXIT -eq 0 ]; then
        echo "✅ 郵件發送成功" >> logs/analyzer_cron.log
    else
        echo "⚠️  郵件發送失敗，但報告已保存到本地" >> logs/analyzer_cron.log
    fi
else
    echo "❌ 威脅分析失敗" >> logs/analyzer_cron.log
fi

# 3. 清理超過 30 天的舊報告
find reports/secure/ -name "*.md" -mtime +30 -delete 2>> logs/analyzer_cron.log
find reports/secure/ -name "*.json" -mtime +30 -delete 2>> logs/analyzer_cron.log

echo "完成時間: $(date)" >> logs/analyzer_cron.log
echo "==========================================" >> logs/analyzer_cron.log
echo "" >> logs/analyzer_cron.log

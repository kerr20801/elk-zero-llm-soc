#!/bin/bash
# 每週威脅分析週報自動生成與發送
# 執行時間：每週一上午 10:00

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

# 設定日誌檔
LOG_FILE="$PROJECT_DIR/logs/weekly_report_$(date +%Y%m%d).log"
mkdir -p $PROJECT_DIR/logs

echo "=====================================" >> $LOG_FILE
echo "開始執行週報生成" >> $LOG_FILE
echo "執行時間: $(date)" >> $LOG_FILE
echo "=====================================" >> $LOG_FILE

# 步驟 1: 生成週報
echo "1. 生成週報..." >> $LOG_FILE
/usr/bin/python3 $PROJECT_DIR/weekly_report_analyzer.py >> $LOG_FILE 2>&1

if [ $? -eq 0 ]; then
    echo "✅ 週報生成完成" >> $LOG_FILE
else
    echo "❌ 週報生成失敗" >> $LOG_FILE
    exit 1
fi

# 步驟 2: 發送週報郵件
echo "2. 發送週報郵件..." >> $LOG_FILE
/usr/bin/python3 $PROJECT_DIR/send_weekly_report.py >> $LOG_FILE 2>&1

if [ $? -eq 0 ]; then
    echo "✅ 週報郵件發送成功" >> $LOG_FILE
else
    echo "❌ 週報郵件發送失敗" >> $LOG_FILE
    exit 1
fi

echo "=====================================" >> $LOG_FILE
echo "週報完成" >> $LOG_FILE
echo "=====================================" >> $LOG_FILE

# 清理 30 天前的週報日誌
find $PROJECT_DIR/logs -name "weekly_report_*.log" -mtime +30 -delete

exit 0

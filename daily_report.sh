#!/bin/bash
# 每日威脅分析報告自動生成與發送
# 執行時間：每天上午 9:00

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"
source venv/bin/activate

# 設定日誌檔
LOG_FILE="$PROJECT_DIR/logs/daily_report_$(date +%Y%m%d).log"
mkdir -p $PROJECT_DIR/logs

echo "=====================================" >> $LOG_FILE
echo "開始執行每日威脅分析報告" >> $LOG_FILE
echo "執行時間: $(date)" >> $LOG_FILE
echo "=====================================" >> $LOG_FILE

# 步驟 0: 更新威脅情報資料庫（確保使用最新資料）
echo "0. 更新威脅情報資料庫..." >> $LOG_FILE
if [ -f "update_threat_intel_cache.py" ]; then
    python3 update_threat_intel_cache.py >> $LOG_FILE 2>&1

    if [ $? -eq 0 ]; then
        echo "✅ 威脅情報更新完成" >> $LOG_FILE
    else
        echo "⚠️  威脅情報更新失敗，繼續使用現有資料" >> $LOG_FILE
    fi
else
    echo "⚠️  update_threat_intel_cache.py 不存在，跳過" >> $LOG_FILE
fi

# 執行完整威脅分析（過去 24 小時）
echo "1. 執行威脅分析..." >> $LOG_FILE
python3 advanced_threat_analyzer.py >> $LOG_FILE 2>&1

if [ $? -eq 0 ]; then
    echo "✅ 威脅分析完成" >> $LOG_FILE
else
    echo "❌ 威脅分析失敗" >> $LOG_FILE
    exit 1
fi

# 生成整合完整報告（AI + ML + APT 分析）
echo "2. 生成整合完整報告..." >> $LOG_FILE

# 找到最新生成的 JSON 報告
LATEST_JSON=$(ls -t reports/secure/threat_report_*.json 2>/dev/null | head -1)

if [ -n "$LATEST_JSON" ]; then
    echo "  使用 JSON: $LATEST_JSON" >> $LOG_FILE
    python3 generate_integrated_report.py "$LATEST_JSON" >> $LOG_FILE 2>&1

    if [ $? -eq 0 ]; then
        echo "✅ 整合報告生成完成" >> $LOG_FILE
        # 找到整合報告檔案
        INTEGRATED_REPORT="${LATEST_JSON%.json}_integrated.md"
    else
        echo "⚠️  整合報告生成失敗，使用原始報告" >> $LOG_FILE
        INTEGRATED_REPORT="${LATEST_JSON%.json}.md"
    fi
else
    echo "⚠️  找不到 JSON 報告" >> $LOG_FILE
fi

# 生成智能威脅優先級分析（Charles 的需求：找出需要專家看的 1%）
echo "3. 生成智能威脅優先級分析..." >> $LOG_FILE

if [ -n "$LATEST_JSON" ]; then
    python3 intelligent_threat_prioritizer.py "$LATEST_JSON" >> $LOG_FILE 2>&1

    if [ $? -eq 0 ]; then
        echo "✅ 優先級分析完成" >> $LOG_FILE
    else
        echo "⚠️  優先級分析失敗（非致命）" >> $LOG_FILE
    fi
fi

# 生成 Isolation Forest 異常檢測
echo "4. Isolation Forest 異常檢測..." >> $LOG_FILE

if [ -n "$LATEST_JSON" ]; then
    python3 isolation_forest_detector.py "$LATEST_JSON" >> $LOG_FILE 2>&1

    if [ $? -eq 0 ]; then
        echo "✅ 異常檢測完成" >> $LOG_FILE
    else
        echo "⚠️  異常檢測失敗（非致命）" >> $LOG_FILE
    fi
fi

# 生成 HDBSCAN 攻擊分群分析
echo "5. HDBSCAN 攻擊分群分析..." >> $LOG_FILE

if [ -n "$LATEST_JSON" ]; then
    python3 advanced_attack_clustering.py "$LATEST_JSON" >> $LOG_FILE 2>&1

    if [ $? -eq 0 ]; then
        echo "✅ 攻擊分群完成" >> $LOG_FILE
    else
        echo "⚠️  攻擊分群失敗（非致命）" >> $LOG_FILE
    fi
fi

# 發送郵件報告（使用整合報告）
echo "6. 發送郵件報告..." >> $LOG_FILE

# 使用 send_final_report.py 發送整合報告
python3 send_final_report.py >> $LOG_FILE 2>&1

if [ $? -eq 0 ]; then
    echo "✅ 郵件發送成功" >> $LOG_FILE
else
    echo "❌ 郵件發送失敗" >> $LOG_FILE
    exit 1
fi

echo "=====================================" >> $LOG_FILE
echo "每日報告完成" >> $LOG_FILE
echo "=====================================" >> $LOG_FILE

# 清理 7 天前的日誌
find $PROJECT_DIR/logs -name "daily_report_*.log" -mtime +7 -delete

exit 0

#!/bin/bash
# XGBoost 模型重新訓練腳本
# 執行時間：每 10 天一次（自動）或手動執行（緊急）

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"
source venv/bin/activate

# 設定日誌檔
LOG_FILE="$PROJECT_DIR/logs/xgboost_retrain_$(date +%Y%m%d).log"
mkdir -p $PROJECT_DIR/logs

echo "==========================================" >> $LOG_FILE
echo "開始 XGBoost 模型重新訓練" >> $LOG_FILE
echo "執行時間: $(date)" >> $LOG_FILE
echo "==========================================" >> $LOG_FILE

# 檢查參數（是否為手動緊急訓練）
MANUAL_MODE=false
if [ "$1" == "--emergency" ]; then
    MANUAL_MODE=true
    echo "🚨 緊急手動訓練模式" >> $LOG_FILE
else
    echo "📅 定期自動訓練（每 10 天）" >> $LOG_FILE
fi

# 備份舊模型
if [ -f "models/risk_scorer.model" ]; then
    BACKUP_FILE="models/risk_scorer.model.backup_$(date +%Y%m%d_%H%M%S)"
    cp models/risk_scorer.model $BACKUP_FILE
    echo "✅ 已備份舊模型: $BACKUP_FILE" >> $LOG_FILE
fi

# 重新訓練模型（使用過去 30 天報告）
echo "🤖 開始訓練 XGBoost 模型..." >> $LOG_FILE
python3 train_from_reports.py >> $LOG_FILE 2>&1

if [ $? -eq 0 ]; then
    echo "✅ XGBoost 模型訓練成功" >> $LOG_FILE

    # 檢查新模型大小
    if [ -f "models/risk_scorer.model" ]; then
        NEW_SIZE=$(stat -f%z "models/risk_scorer.model" 2>/dev/null || stat -c%s "models/risk_scorer.model" 2>/dev/null)
        echo "📊 新模型大小: $NEW_SIZE bytes" >> $LOG_FILE
    fi

    # 如果是手動模式，發送通知郵件
    if [ "$MANUAL_MODE" = true ]; then
        echo "📧 手動訓練完成，建議執行測試" >> $LOG_FILE
    fi

    exit_code=0
else
    echo "❌ XGBoost 模型訓練失敗" >> $LOG_FILE

    # 恢復備份
    if [ -f "$BACKUP_FILE" ]; then
        mv $BACKUP_FILE models/risk_scorer.model
        echo "⚠️  已恢復舊模型" >> $LOG_FILE
    fi

    exit_code=1
fi

echo "==========================================" >> $LOG_FILE
echo "訓練完成時間: $(date)" >> $LOG_FILE
echo "==========================================" >> $LOG_FILE

# 清理 30 天前的備份
find models/ -name "risk_scorer.model.backup_*" -mtime +30 -delete 2>> $LOG_FILE

# 清理 30 天前的日誌
find logs/ -name "xgboost_retrain_*.log" -mtime +30 -delete 2>> $LOG_FILE

exit $exit_code

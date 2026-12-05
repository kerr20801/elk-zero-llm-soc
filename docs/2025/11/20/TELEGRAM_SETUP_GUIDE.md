# Telegram 告警設置指南

## 快速開始 (5 分鐘)

### 步驟 1: 創建 Telegram Bot

1. 在 Telegram 中搜索 `@BotFather`
2. 發送 `/newbot` 命令
3. 按提示設置 bot 名稱
4. 複製 Bot Token (格式: `123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11`)

### 步驟 2: 獲取 Chat ID

**方法 A: 個人聊天**
1. 在 Telegram 搜索你的 bot (剛建立的名稱)
2. 發送 `/start` 給bot
3. 訪問: `https://api.telegram.org/bot<YOUR_BOT_TOKEN>/getUpdates`
4. 找到 `"chat":{"id":123456789}` - 這就是你的 Chat ID

**方法 B: 群組聊天**
1. 創建一個 Telegram 群組
2. 將你的 bot 加入群組
3. 在群組中發送任何訊息
4. 訪問: `https://api.telegram.org/bot<YOUR_BOT_TOKEN>/getUpdates`
5. 找到 `"chat":{"id":-1001234567890}` - 負數是群組 ID

### 步驟 3: 配置平台

編輯配置文件：
```bash
cd ~/security-ai-platform
vi config/security_ai_config.yaml
```

添加以下配置到文件末尾：
```yaml
# Telegram 通知設置
telegram:
  enabled: true
  bot_token: "YOUR_BOT_TOKEN_HERE"  # 從 @BotFather 獲取
  chat_id: "YOUR_CHAT_ID_HERE"      # 從 getUpdates 獲取
  
  # 告警設置
  alert_on_levels:
    - critical  # 一定發送
    - high      # 一定發送
    # - medium  # 可選：取消註解以啟用
    # - low     # 不建議：太多訊息
  
  # 批次報告 (每次分析後發送摘要)
  send_batch_summary: true
  batch_min_threats: 1  # 至少檢測到1個威脅才發送

  # 系統告警
  alert_on_errors: true  # 模型載入失敗、數據漂移等
```

### 步驟 4: 測試連接

```bash
cd ~/security-ai-platform
source venv/bin/activate

# 測試 Telegram 連接
python3 << EOF
from notifications.telegram_notifier import TelegramNotifier

# 替換成你的實際值
bot_token = "YOUR_BOT_TOKEN"
chat_id = "YOUR_CHAT_ID"

notifier = TelegramNotifier(bot_token, chat_id)
if notifier.test_connection():
    print("✅ SUCCESS - Check your Telegram!")
else:
    print("❌ FAILED - Check token and chat_id")

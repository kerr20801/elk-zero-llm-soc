#!/bin/bash
# 移動文檔到對應日期目錄

# 11/26 的文件
mv ARCHITECTURE.md docs/2025/11/26/
mv PRESENTATION.md docs/2025/11/26/
mv REALTIME_MONITORING_PLAN.md docs/2025/11/26/ 2>/dev/null || true
mv DUAL_HOST_ARCHITECTURE.md docs/2025/11/26/ 2>/dev/null || true

# 11/25 的文件
mv examples_json_integration.md docs/2025/11/25/ 2>/dev/null || true
mv 20251125.md docs/2025/11/25/ 2>/dev/null || true

# 11/24 的文件
mv threat_report_20251121_092726.md docs/2025/11/24/ 2>/dev/null || true

# 11/21 的文件
mv SETUP_COMPLETE.md docs/2025/11/21/ 2>/dev/null || true
mv GMAIL_APP_PASSWORD_GUIDE.md docs/2025/11/21/ 2>/dev/null || true
mv EMAIL_NOTIFICATION_SETUP.md docs/2025/11/21/ 2>/dev/null || true
mv SECURE_LOCAL_STORAGE_SETUP.md docs/2025/11/21/ 2>/dev/null || true
mv SECURE_NOTIFICATION_OPTIONS.md docs/2025/11/21/ 2>/dev/null || true
mv VIRUSTOTAL_QUICK_REGISTER.md docs/2025/11/21/ 2>/dev/null || true
mv ABUSEIPDB_QUICK_REGISTER.md docs/2025/11/21/ 2>/dev/null || true
mv OTX_QUICK_REGISTER.md docs/2025/11/21/ 2>/dev/null || true
mv THREAT_INTEL_API_GUIDE.md docs/2025/11/21/ 2>/dev/null || true
mv OPERATIONS_GUIDE.md docs/2025/11/21/ 2>/dev/null || true
mv INTEGRATION_PLAN.md docs/2025/11/21/ 2>/dev/null || true
mv PHASE2_MULTI_MODEL_PLAN.md docs/2025/11/21/ 2>/dev/null || true
mv AI_DIAGNOSIS.md docs/2025/11/21/ 2>/dev/null || true

# 11/20 的文件
mv V4_UPGRADE_PLAN.md docs/2025/11/20/ 2>/dev/null || true
mv PROJECT_SUMMARY.md docs/2025/11/20/ 2>/dev/null || true
mv CHANGELOG.md docs/2025/11/20/ 2>/dev/null || true
mv RISK_SCORER_INTEGRATION_COMPLETE.md docs/2025/11/20/ 2>/dev/null || true
mv TELEGRAM_SETUP_GUIDE.md docs/2025/11/20/ 2>/dev/null || true

# 11/19 的文件
mv PHASE2_COMPLETION_REPORT.md docs/2025/11/19/ 2>/dev/null || true
mv PHASE2_AI_GUIDE.md docs/2025/11/19/ 2>/dev/null || true
mv MENU_GUIDE.md docs/2025/11/19/ 2>/dev/null || true
mv README_SECURITY_AI.md docs/2025/11/19/ 2>/dev/null || true

echo ✅ 文檔移動完成
echo 
echo 目錄結構：
tree docs/2025/ -L 3 || find docs/2025/ -type f | sort

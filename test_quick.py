#!/usr/bin/env python3
import sys
import os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from advanced_threat_analyzer import AdvancedThreatAnalyzer
import logging

logging.basicConfig(level=logging.INFO)

# 創建分析器並禁用威脅情報
analyzer = AdvancedThreatAnalyzer()
analyzer.threat_intel_enabled = False

# 快速測試
print("\n測試開始...\n")
report_file, json_file = analyzer.run_full_analysis(hours=24)
print(f"\n✅ 報告: {report_file}")
print(f"✅ JSON: {json_file}")

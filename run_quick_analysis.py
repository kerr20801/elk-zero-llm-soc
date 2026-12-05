#!/usr/bin/env python3
"""
Quick Threat Analyzer - 快速威脅分析（跳過威脅情報實時查詢）
v4.2: 優化版本，僅進行本地分析，不查詢外部 API
"""

from advanced_threat_analyzer import AdvancedThreatAnalyzer
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

if __name__ == "__main__":
    print("\n" + "="*60)
    print("🚀 快速威脅分析模式（跳過威脅情報查詢）")
    print("="*60 + "\n")
    
    analyzer = AdvancedThreatAnalyzer()
    
    # 禁用威脅情報查詢
    analyzer.threat_intel.enabled = False
    logger.info("⚡ 已禁用威脅情報實時查詢，加速分析")
    
    # 執行分析
    report_file, json_file = analyzer.run_full_analysis(hours=24)
    
    print(f"\n✅ 分析完成！")
    print(f"📄 報告: {report_file}")
    print(f"📊 數據: {json_file}\n")

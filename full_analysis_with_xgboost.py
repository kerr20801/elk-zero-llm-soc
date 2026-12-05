#!/usr/bin/env python3
"""
完整威脅分析 + XGBoost ML模型評分

功能：
1. 分析過去24小時的所有威脅數據
2. 使用訓練好的XGBoost模型進行風險評分
3. 生成完整報告（MD + JSON）
4. 發送郵件

作者：Security AI Platform Team
版本：v2.0 with ML
"""

import sys
import os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from advanced_threat_analyzer import AdvancedThreatAnalyzer
import subprocess
import logging

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

def main():
    try:
        # 初始化分析器
        logger.info("🚀 初始化威脅分析器（使用XGBoost ML模型）...")
        analyzer = AdvancedThreatAnalyzer('config/security_ai_config.yaml')

        # 執行完整分析
        logger.info("📊 開始24小時完整威脅分析...")
        logger.info("  ✓ XGBoost ML模型已啟用")

        # 1. IPS攻擊分析
        logger.info("🔍 分析 IPS 攻擊...")
        try:
            analyzer.analyze_ips_attacks(hours=24)
        except Exception as e:
            logger.error(f"❌ IPS分析失敗: {e}")

        # 2. VPN異常分析
        logger.info("🔍 分析 VPN 異常...")
        try:
            analyzer.analyze_vpn_anomalies(hours=24)
        except Exception as e:
            logger.error(f"❌ VPN分析失敗: {e}")

        # 3. 防火牆封鎖分析
        logger.info("🔍 分析防火牆封鎖...")
        try:
            analyzer.analyze_firewall_blocks(hours=24)
        except Exception as e:
            logger.error(f"❌ 防火牆分析失敗: {e}")

        # 4. Bot流量分析
        logger.info("🔍 分析 Bot 流量...")
        try:
            analyzer.analyze_bot_traffic(hours=24)
        except Exception as e:
            logger.error(f"❌ Bot分析失敗: {e}")

        # 5. 可疑出站流量
        logger.info("🔍 分析可疑出站流量...")
        try:
            analyzer.analyze_suspicious_outbound(hours=24)
        except Exception as e:
            logger.error(f"❌ 出站分析失敗: {e}")

        # 6. NGINX攻擊分析
        logger.info("🔍 分析 NGINX Web攻擊...")
        try:
            analyzer.analyze_nginx_attacks(hours=24)
        except Exception as e:
            logger.error(f"❌ NGINX分析失敗: {e}")

        # 7. Auditbeat安全事件
        logger.info("🔍 分析 Auditbeat 安全事件...")
        try:
            analyzer.analyze_auditbeat_security(hours=24)
        except Exception as e:
            logger.error(f"❌ Auditbeat分析失敗: {e}")

        # 8. 攻擊鏈分析
        logger.info("🔍 分析攻擊鏈...")
        try:
            analyzer.analyze_attack_chains()
        except Exception as e:
            logger.error(f"❌ 攻擊鏈分析失敗: {e}")

        # 生成報告
        logger.info("📝 生成完整報告...")
        report_file, json_file = analyzer.generate_reports(analyzer.analysis_results)

        logger.info("✅ 報告生成完成！")
        logger.info(f"  📄 Markdown: {report_file}")
        logger.info(f"  📦 JSON: {json_file}")

        # 發送郵件
        logger.info("📧 發送郵件...")
        try:
            result = subprocess.run(
                ['python3', 'send_report_email_v2.py', report_file, json_file],
                capture_output=True,
                text=True,
                timeout=60
            )

            if result.returncode == 0:
                logger.info("✅ 郵件發送成功！")
            else:
                logger.error(f"❌ 郵件發送失敗: {result.stderr}")

        except Exception as e:
            logger.error(f"❌ 郵件發送異常: {e}")

        logger.info("=" * 70)
        logger.info("🎉 完整分析流程完成！")
        logger.info("=" * 70)

        return report_file, json_file

    except Exception as e:
        logger.error(f"❌ 分析流程失敗: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()

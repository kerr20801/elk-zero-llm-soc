#!/usr/bin/env python3
"""
Security AI Platform - Interactive Menu System
分層式互動選單系統
"""

import os
import sys
import json
import logging
from datetime import datetime

# 導入分析器模組
from analyzers.nginx_analyzer import NginxAnalyzer
from analyzers.fortinet_analyzer import FortinetAnalyzer
from analyzers.fail2ban_analyzer import Fail2banAnalyzer
from analyzers.auditbeat_analyzer import AuditbeatAnalyzer


class SecurityAIMenu:
    """Security AI Platform 分層式選單系統"""

    def __init__(self):
        # 當前選擇狀態
        self.selected_source = None
        self.selected_source_name = None
        self.selected_timerange = None
        self.selected_timerange_minutes = None
        self.selected_mode = None

        # 分析器對應表
        self.analyzers = {
            '1': ('NGINX 日誌', NginxAnalyzer),
            '2': ('Fortinet 防火牆', FortinetAnalyzer),
            '3': ('Fail2ban 封鎖紀錄', Fail2banAnalyzer),
            '4': ('Auditbeat 系統事件', AuditbeatAnalyzer),
        }

        # 時間範圍對應表
        self.timeranges = {
            '1': ('最近 1 小時', 60),
            '2': ('最近 6 小時', 360),
            '3': ('最近 24 小時', 1440),
            '4': ('最近 7 天', 10080),
            '5': ('最近 30 天', 43200),
        }

        # 分析模式對應表
        self.analysis_modes = {
            '1': ('規則式檢測 (Phase 1 - 快速)', 'rules'),
            '2': ('AI 異常檢測 (Isolation Forest)', 'ai'),
            '3': ('AI 威脅預測 (LSTM) [未實作]', 'lstm'),
            '4': ('AI 綜合分析 (全部模型) [未實作]', 'full_ai'),
        }

        # 設置日誌
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s'
        )

    def clear_screen(self):
        """清除螢幕"""
        os.system('clear' if os.name == 'posix' else 'cls')

    def print_header(self):
        """顯示標頭"""
        print("\n" + "="*70)
        print("🛡️  Security AI Platform - 威脅分析平台")
        print("="*70)

    def print_current_settings(self):
        """顯示當前設定"""
        print("\n📋 當前設定:")
        print(f"   日誌源: {self.selected_source_name if self.selected_source_name else '未選擇 ⚠️'}")
        print(f"   時間範圍: {self.selected_timerange if self.selected_timerange else '未選擇 ⚠️'}")
        print(f"   分析模式: {self.selected_mode if self.selected_mode else '未選擇 ⚠️'}")

    def main_menu(self):
        """主選單"""
        while True:
            self.clear_screen()
            self.print_header()
            self.print_current_settings()

            print("\n【主選單】")
            print("  1. 日誌源選擇")
            print("  2. 時間範圍設定")
            print("  3. AI 分析模式")
            print("  4. 威脅查詢")
            print("  5. 系統管理")
            print("\n  99. 執行分析")
            print("  0. 退出")

            choice = input("\n請選擇 [0-5, 99]: ").strip()

            if choice == '1':
                self.source_menu()
            elif choice == '2':
                self.timerange_menu()
            elif choice == '3':
                self.analysis_mode_menu()
            elif choice == '4':
                self.threat_query_menu()
            elif choice == '5':
                self.system_management_menu()
            elif choice == '99':
                self.execute_analysis()
            elif choice == '0':
                print("\n👋 感謝使用 Security AI Platform！")
                break
            else:
                input("\n❌ 無效的選項，按 Enter 繼續...")

    def source_menu(self):
        """日誌源選擇子選單 (1-99)"""
        while True:
            self.clear_screen()
            self.print_header()

            print("\n【日誌源選擇】")
            print("-" * 70)
            for key, (name, _) in self.analyzers.items():
                indicator = "✅" if self.selected_source == key else "  "
                print(f"  {indicator} {key}. {name}")

            print("\n  0. 返回主選單")

            choice = input("\n請選擇 [0-99]: ").strip()

            if choice == '0':
                break
            elif choice in self.analyzers:
                self.selected_source = choice
                self.selected_source_name = self.analyzers[choice][0]
                print(f"\n✅ 已選擇: {self.selected_source_name}")
                input("\n按 Enter 繼續...")
                break
            else:
                input("\n❌ 無效的選項，按 Enter 繼續...")

    def timerange_menu(self):
        """時間範圍設定子選單 (1-99)"""
        while True:
            self.clear_screen()
            self.print_header()

            print("\n【時間範圍設定】")
            print("-" * 70)
            for key, (label, _) in self.timeranges.items():
                indicator = "✅" if self.selected_timerange == label else "  "
                print(f"  {indicator} {key}. {label}")

            print("\n  0. 返回主選單")

            choice = input("\n請選擇 [0-99]: ").strip()

            if choice == '0':
                break
            elif choice in self.timeranges:
                self.selected_timerange, self.selected_timerange_minutes = self.timeranges[choice]
                print(f"\n✅ 已選擇: {self.selected_timerange}")
                input("\n按 Enter 繼續...")
                break
            else:
                input("\n❌ 無效的選項，按 Enter 繼續...")

    def analysis_mode_menu(self):
        """AI 分析模式子選單 (1-99)"""
        while True:
            self.clear_screen()
            self.print_header()

            print("\n【AI 分析模式】")
            print("-" * 70)
            for key, (label, _) in self.analysis_modes.items():
                indicator = "✅" if self.selected_mode == label else "  "
                print(f"  {indicator} {key}. {label}")

            print("\n  0. 返回主選單")

            choice = input("\n請選擇 [0-99]: ").strip()

            if choice == '0':
                break
            elif choice in self.analysis_modes:
                label, mode = self.analysis_modes[choice]

                # 檢查是否為未實作功能
                if '[未實作]' in label:
                    print(f"\n⚠️  該功能尚未實作（Phase 2）")
                    input("\n按 Enter 繼續...")
                    continue

                self.selected_mode = label
                print(f"\n✅ 已選擇: {self.selected_mode}")
                input("\n按 Enter 繼續...")
                break
            else:
                input("\n❌ 無效的選項，按 Enter 繼續...")

    def threat_query_menu(self):
        """威脅查詢子選單"""
        while True:
            self.clear_screen()
            self.print_header()

            print("\n【威脅查詢】")
            print("-" * 70)
            print("  1. 查看最新分析報告")
            print("  2. 查看 Top 10 高風險 IP")
            print("  3. 查看攻擊類型統計")
            print("\n  0. 返回主選單")

            choice = input("\n請選擇 [0-99]: ").strip()

            if choice == '0':
                break
            elif choice == '1':
                self.view_latest_report()
            elif choice == '2':
                print("\n⚠️  功能開發中...")
                input("\n按 Enter 繼續...")
            elif choice == '3':
                print("\n⚠️  功能開發中...")
                input("\n按 Enter 繼續...")
            else:
                input("\n❌ 無效的選項，按 Enter 繼續...")

    def system_management_menu(self):
        """系統管理子選單"""
        while True:
            self.clear_screen()
            self.print_header()

            print("\n【系統管理】")
            print("-" * 70)
            print("  1. 查看系統狀態")
            print("  2. 清除當前設定")
            print("  3. 關於系統")
            print("\n  0. 返回主選單")

            choice = input("\n請選擇 [0-99]: ").strip()

            if choice == '0':
                break
            elif choice == '1':
                self.show_system_status()
            elif choice == '2':
                self.clear_settings()
            elif choice == '3':
                self.show_about()
            else:
                input("\n❌ 無效的選項，按 Enter 繼續...")

    def execute_analysis(self):
        """執行分析"""
        self.clear_screen()
        self.print_header()

        # 檢查必要設定
        if not self.selected_source:
            print("\n❌ 錯誤: 尚未選擇日誌源")
            input("\n按 Enter 返回...")
            return

        if not self.selected_timerange:
            print("\n❌ 錯誤: 尚未選擇時間範圍")
            input("\n按 Enter 返回...")
            return

        if not self.selected_mode:
            print("\n❌ 錯誤: 尚未選擇分析模式")
            input("\n按 Enter 返回...")
            return

        print("\n✅ 設定檢查通過，開始分析...")
        print(f"\n   日誌源: {self.selected_source_name}")
        print(f"   時間範圍: {self.selected_timerange}")
        print(f"   分析模式: {self.selected_mode}")
        print("\n" + "="*70)

        try:
            # 初始化分析器
            _, analyzer_class = self.analyzers[self.selected_source]
            analyzer = analyzer_class()

            # 執行分析
            result = analyzer.analyze(
                time_window_minutes=self.selected_timerange_minutes,
                analysis_mode='rules'
            )

            # 顯示報告
            report = analyzer.format_report(result)
            print(report)

            # 儲存報告
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            report_file = f"reports/report_{self.selected_source}_{timestamp}.json"

            os.makedirs('reports', exist_ok=True)
            with open(report_file, 'w', encoding='utf-8') as f:
                json.dump(result, f, indent=2, ensure_ascii=False)

            print(f"✅ 報告已儲存: {report_file}")

        except Exception as e:
            print(f"\n❌ 分析失敗: {e}")
            import traceback
            traceback.print_exc()

        input("\n\n按 Enter 返回主選單...")

    def view_latest_report(self):
        """查看最新報告"""
        self.clear_screen()
        self.print_header()

        print("\n【最新分析報告】")
        print("-" * 70)

        try:
            import glob
            reports = sorted(glob.glob('reports/report_*.json'), reverse=True)

            if not reports:
                print("\n⚠️  尚無分析報告")
                input("\n按 Enter 繼續...")
                return

            print(f"\n找到 {len(reports)} 個報告\n")
            for i, report in enumerate(reports[:10], 1):
                print(f"  {i}. {os.path.basename(report)}")

            print("\n  0. 返回")
            choice = input("\n請選擇要查看的報告 [0-10]: ").strip()

            if choice == '0':
                return

            try:
                idx = int(choice) - 1
                if 0 <= idx < min(len(reports), 10):
                    with open(reports[idx], 'r', encoding='utf-8') as f:
                        data = json.load(f)

                    print("\n" + "="*70)
                    print(json.dumps(data, indent=2, ensure_ascii=False))
                    print("="*70)
            except (ValueError, IndexError):
                print("\n❌ 無效的選項")

        except Exception as e:
            print(f"\n❌ 讀取報告失敗: {e}")

        input("\n\n按 Enter 繼續...")

    def show_system_status(self):
        """顯示系統狀態"""
        self.clear_screen()
        self.print_header()

        print("\n【系統狀態】")
        print("-" * 70)
        print(f"\n  🔹 可用日誌源: {len(self.analyzers)} 個")
        print(f"  🔹 可用時間範圍: {len(self.timeranges)} 個")
        print(f"  🔹 可用分析模式: {len(self.analysis_modes)} 個")

        # 檢查報告目錄
        import glob
        reports = glob.glob('reports/report_*.json')
        print(f"  🔹 歷史報告數: {len(reports)} 個")

        input("\n\n按 Enter 繼續...")

    def clear_settings(self):
        """清除當前設定"""
        self.selected_source = None
        self.selected_source_name = None
        self.selected_timerange = None
        self.selected_timerange_minutes = None
        self.selected_mode = None

        print("\n✅ 已清除所有設定")
        input("\n按 Enter 繼續...")

    def show_about(self):
        """關於系統"""
        self.clear_screen()
        self.print_header()

        print("\n【關於系統】")
        print("-" * 70)
        print("\n  Security AI Platform - Phase 1")
        print("  ES-Only Behavior Analysis（無 ML 的行為式威脅分析）")
        print("\n  版本: 1.0")
        print("  日期: 2025-11-19")
        print("\n  支援日誌源:")
        print("    - NGINX 日誌")
        print("    - Fortinet 防火牆")
        print("    - Fail2ban 封鎖紀錄")
        print("    - Auditbeat 系統事件")

        input("\n\n按 Enter 繼續...")


def main():
    """主程式入口"""
    menu = SecurityAIMenu()
    menu.main_menu()


if __name__ == '__main__':
    main()

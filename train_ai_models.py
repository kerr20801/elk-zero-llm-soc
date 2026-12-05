#!/usr/bin/env python3
"""
Security AI Platform - AI Model Training Script
訓練 AI 模型（Isolation Forest）
"""

import yaml
import logging
import argparse
from elasticsearch import Elasticsearch
from ai_models.isolation_forest_detector import IsolationForestDetector


def setup_logging():
    """設置日誌"""
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s'
    )


def connect_es(config_path='config/security_ai_config.yaml') -> Elasticsearch:
    """連接 Elasticsearch"""
    with open(config_path, 'r') as f:
        config = yaml.safe_load(f)

    es_config = config['elasticsearch']

    es_params = {
        'hosts': es_config['hosts']
    }

    if es_config.get('username'):
        es_params['basic_auth'] = (es_config['username'], es_config['password'])

    if es_config.get('ssl'):
        es_params['verify_certs'] = es_config.get('ssl_certificate_verification', True)

    es = Elasticsearch(**es_params)

    if es.ping():
        logging.info("✅ 已連接到 ES 集群")
        return es
    else:
        raise ConnectionError("無法連接到 ES 集群")


def main():
    """主程式"""
    parser = argparse.ArgumentParser(description='Security AI Platform - AI 模型訓練')
    parser.add_argument('--index', default='nginx-logs-*', help='索引模式 (預設: nginx-logs-*)')
    parser.add_argument('--hours', type=int, default=24, help='訓練數據時間範圍（小時，預設: 24）')
    parser.add_argument('--contamination', type=float, default=0.1, help='預期異常比例（預設: 0.1）')
    parser.add_argument('--model-path', default='ai_models/isolation_forest.pkl', help='模型儲存路徑')

    args = parser.parse_args()

    setup_logging()

    print("\n" + "="*70)
    print("🤖 Security AI Platform - AI 模型訓練")
    print("="*70)
    print(f"\n📊 訓練參數:")
    print(f"   索引模式: {args.index}")
    print(f"   時間範圍: 最近 {args.hours} 小時")
    print(f"   預期異常比例: {args.contamination*100}%")
    print(f"   模型儲存路徑: {args.model_path}")
    print("\n" + "="*70)

    try:
        # 連接 ES
        print("\n🔌 連接 Elasticsearch...")
        es = connect_es()

        # 初始化 Isolation Forest 檢測器
        print("\n🧠 初始化 Isolation Forest 檢測器...")
        detector = IsolationForestDetector(
            contamination=args.contamination,
            model_path=args.model_path
        )

        # 自動從 ES 訓練
        print(f"\n📚 從 ES 收集訓練數據並訓練模型...")
        success = detector.auto_train_from_es(
            es=es,
            index_pattern=args.index,
            hours=args.hours
        )

        if success:
            print("\n" + "="*70)
            print("✅ AI 模型訓練完成！")
            print("="*70)
            print(f"\n模型已儲存到: {args.model_path}")
            print("\n現在可以在選單中使用 'AI 異常檢測' 模式了！")
            print("\n使用方式:")
            print("  1. 啟動選單: python3 security_ai_menu.py")
            print("  2. 選擇日誌源")
            print("  3. 選擇時間範圍")
            print("  4. 選擇 'AI 異常檢測 (Isolation Forest)'")
            print("  5. 執行分析")
            print("\n" + "="*70 + "\n")
        else:
            print("\n" + "="*70)
            print("❌ AI 模型訓練失敗")
            print("="*70)
            print("\n可能原因:")
            print("  1. 訓練數據不足（需要至少 10 個樣本）")
            print("  2. ES 索引不存在或無數據")
            print("  3. 索引欄位名稱不匹配")
            print("\n建議:")
            print("  - 檢查索引模式是否正確")
            print("  - 增加時間範圍（--hours 參數）")
            print("  - 確認 ES 中有足夠的數據")
            print("\n" + "="*70 + "\n")

    except Exception as e:
        logging.error(f"❌ 訓練失敗: {e}")
        import traceback
        traceback.print_exc()


if __name__ == '__main__':
    main()

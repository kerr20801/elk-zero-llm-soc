#!/usr/bin/env python3
"""
Security AI Platform - Enhanced AI Model Training
強化版 AI 模型訓練 - 提高敏感度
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
    parser = argparse.ArgumentParser(description='Security AI Platform - 增強版 AI 模型訓練')
    parser.add_argument('--index', default='nginx-logs-*', help='索引模式 (預設: nginx-logs-*)')
    parser.add_argument('--hours', type=int, default=720, help='訓練數據時間範圍（小時，預設: 720=30天）')
    parser.add_argument('--contamination', type=float, default=0.15, help='預期異常比例（預設: 0.15=15%，越高越敏感）')
    parser.add_argument('--model-path', default='ai_models/isolation_forest_enhanced.pkl', help='模型儲存路徑')

    args = parser.parse_args()

    setup_logging()

    print("\n" + "="*70)
    print("🚀 Security AI Platform - 增強版 AI 模型訓練")
    print("="*70)
    print(f"\n📊 訓練參數 (Enhanced):" )
    print(f"   索引模式: {args.index}")
    print(f"   時間範圍: 最近 {args.hours} 小時 ({args.hours//24} 天)")
    print(f"   預期異常比例: {args.contamination*100}% ⬆️  (更敏感)")
    print(f"   模型儲存路徑: {args.model_path}")
    
    print("\n💡 與標準模型比較:")
    print(f"   標準模型 contamination: 0.1 (10%)")
    print(f"   增強模型 contamination: {args.contamination} ({args.contamination*100}%)")
    print(f"   敏感度提升: {(args.contamination/0.1 - 1)*100:.0f}%")
    
    print("\n" + "="*70)

    try:
        # 連接 ES
        print("\n🔌 連接 Elasticsearch...")
        es = connect_es()

        # 初始化 Isolation Forest 檢測器（使用更高的 contamination）
        print(f"\n🧠 初始化增強版 Isolation Forest 檢測器...")
        print(f"   ⚙️  Contamination: {args.contamination} (更敏感)")
        print(f"   ⚙️  N Estimators: 100")
        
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
            print("✅ 增強版 AI 模型訓練完成！")
            print("="*70)
            print(f"\n模型已儲存到: {args.model_path}")
            print("\n🎯 下一步 - 測試增強模型:")
            print("  1. 重命名模型文件:")
            print(f"     cp {args.model_path} ai_models/isolation_forest.pkl")
            print("\n  2. 或在選單中指定新模型:")
            print("     python3 security_ai_menu.py")
            print("\n  3. 比較結果:")
            print("     標準模型通常檢測較少威脅（精準度高）")
            print("     增強模型檢測較多威脅（覆蓋率高，可能有誤報）")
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

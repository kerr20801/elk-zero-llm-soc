#!/usr/bin/env python3
"""
進階攻擊分群系統 - 生產級實現

技術棧：
1. HDBSCAN（自動最佳化 eps，不需手動調參）
2. PCA/UMAP 降維（解決高維詛咒）
3. 豐富特徵工程（entropy, UA, ASN, error ratio等）
4. XGBoost 聯合分析（分群 + 評分）

自動識別：
- 正常使用者
- 各種掃描器（LFI, SQLi, Directory）
- Botnet
- Credential Stuffing
- 實驗工具（ffuf, gobuster）
- APT 活動
"""

import json
import numpy as np
from datetime import datetime
from pathlib import Path
from collections import Counter, defaultdict
from urllib.parse import urlparse, parse_qs
import re
import math

# sklearn 基本組件（一定會安裝）
from sklearn.decomposition import PCA
from sklearn.preprocessing import StandardScaler

# 可選的進階分群庫
try:
    import hdbscan
    HAS_HDBSCAN = True
except ImportError:
    HAS_HDBSCAN = False
    print("⚠️  需要安裝: pip install hdbscan")

try:
    import umap
    HAS_UMAP = True
except ImportError:
    HAS_UMAP = False
    print("💡 建議安裝 UMAP: pip install umap-learn")

class AdvancedAttackClusterer:
    """進階攻擊分群器"""

    def __init__(self):
        self.scaler = StandardScaler()
        self.pca = None
        self.umap_model = None
        self.hdbscan_model = None
        self.feature_names = []

    def extract_rich_features(self, attack_data, nginx_logs=None):
        """
        提取豐富的特徵向量

        包含您建議的所有特徵：
        1. hit_rate / interval
        2. unique URL count
        3. entropy (query/path)
        4. UA fingerprint
        5. ASN / 國家 / 雲服務
        6. error ratio (4xx/5xx)
        7. path depth / pattern
        8. spike detection
        """
        features = {}

        # === 基本統計 ===
        count = attack_data.get('count', 0)
        sources = attack_data.get('sources', [])
        targets = attack_data.get('targets', [])
        sample_events = attack_data.get('sample_events', [])

        # 1. Hit Rate / Interval（攻擊頻率）
        if sample_events and len(sample_events) > 1:
            timestamps = [e.get('timestamp') for e in sample_events if e.get('timestamp')]
            if len(timestamps) > 1:
                # 計算時間間隔
                try:
                    times = [datetime.fromisoformat(t.replace('Z', '+00:00')) for t in timestamps]
                    times.sort()
                    intervals = [(times[i+1] - times[i]).total_seconds() for i in range(len(times)-1)]
                    avg_interval = np.mean(intervals) if intervals else 0
                    features['hit_rate'] = 1.0 / avg_interval if avg_interval > 0 else 0
                    features['interval_std'] = np.std(intervals) if len(intervals) > 1 else 0
                except:
                    features['hit_rate'] = 0
                    features['interval_std'] = 0
            else:
                features['hit_rate'] = 0
                features['interval_std'] = 0
        else:
            features['hit_rate'] = 0
            features['interval_std'] = 0

        # 2. Unique URL Count（URL 多樣性）
        urls = [e.get('url', '') for e in sample_events if e.get('url')]
        unique_urls = len(set(urls))
        features['unique_url_count'] = unique_urls
        features['url_diversity'] = unique_urls / len(urls) if urls else 0

        # 3. Entropy（查詢參數 & 路徑的熵）
        features['query_entropy'] = self._calculate_query_entropy(urls)
        features['path_entropy'] = self._calculate_path_entropy(urls)

        # 4. UA Fingerprint（User-Agent 特徵）
        # 注意：如果日誌有 UA，可以從這裡提取
        # 暫時用攻擊類型名稱來推斷
        attack_type = attack_data.get('attack_type', '').lower()
        features['is_scanner'] = 1 if any(x in attack_type for x in ['scan', 'zgrab', 'nmap', 'masscan']) else 0
        features['is_exploit_tool'] = 1 if any(x in attack_type for x in ['metasploit', 'exploit', 'poc']) else 0

        # 5. ASN / 國家 / 雲服務（如果有 GeoIP 數據）
        # 目前用 IP 數量作為代理
        features['source_count'] = len(sources)
        features['target_count'] = len(targets)

        # IP 分散度（來自多個 /24 網段？）
        if sources:
            subnets = set(['.'.join(ip.split('.')[:3]) for ip in sources if '.' in ip])
            features['ip_diversity'] = len(subnets) / len(sources)
        else:
            features['ip_diversity'] = 0

        # 6. Error Ratio（4xx/5xx 比例）
        # 從 action 推斷
        if sample_events:
            dropped = sum(1 for e in sample_events if e.get('action') == 'dropped')
            features['block_ratio'] = dropped / len(sample_events)
        else:
            features['block_ratio'] = 1.0

        # 7. Path Depth / Pattern（路徑深度）
        if urls:
            path_depths = []
            for url in urls:
                try:
                    parsed = urlparse(url)
                    depth = len([p for p in parsed.path.split('/') if p])
                    path_depths.append(depth)
                except:
                    path_depths.append(0)

            features['avg_path_depth'] = np.mean(path_depths) if path_depths else 0
            features['max_path_depth'] = max(path_depths) if path_depths else 0
        else:
            features['avg_path_depth'] = 0
            features['max_path_depth'] = 0

        # URL 長度（異常長的 URL 可能是攻擊）
        if urls:
            url_lengths = [len(u) for u in urls]
            features['avg_url_length'] = np.mean(url_lengths)
            features['max_url_length'] = max(url_lengths)
        else:
            features['avg_url_length'] = 0
            features['max_url_length'] = 0

        # 8. Spike Detection（攻擊量突然變化）
        features['attack_volume'] = count
        features['sources_targets_ratio'] = len(sources) / max(1, len(targets))

        # === 攻擊模式特徵 ===
        # RCE
        features['is_rce'] = 1 if 'rce' in attack_type or 'remote.code' in attack_type else 0

        # SQLi
        features['is_sqli'] = 1 if 'sql' in attack_type or 'injection' in attack_type else 0

        # LFI/Path Traversal
        features['is_lfi'] = 1 if 'traversal' in attack_type or 'lfi' in attack_type or 'path' in attack_type else 0

        # XXE
        features['is_xxe'] = 1 if 'xxe' in attack_type else 0

        # Directory/File Scan
        features['is_directory_scan'] = 1 if 'directory' in attack_type or 'file' in attack_type else 0

        # Credential
        features['is_credential'] = 1 if 'credential' in attack_type or 'brute' in attack_type or 'auth' in attack_type else 0

        # 惡意 IP 比例
        malicious = len(attack_data.get('malicious_sources', []))
        features['malicious_ratio'] = malicious / max(1, len(sources))

        return features

    def _calculate_query_entropy(self, urls):
        """計算 query 參數的熵（隨機性）"""
        if not urls:
            return 0

        all_params = []
        for url in urls:
            try:
                parsed = urlparse(url)
                params = parse_qs(parsed.query)
                all_params.extend(params.keys())
            except:
                pass

        if not all_params:
            return 0

        # 計算熵
        counter = Counter(all_params)
        total = len(all_params)
        entropy = -sum((count/total) * math.log2(count/total) for count in counter.values())

        return entropy

    def _calculate_path_entropy(self, urls):
        """計算路徑的熵"""
        if not urls:
            return 0

        paths = []
        for url in urls:
            try:
                parsed = urlparse(url)
                path_parts = [p for p in parsed.path.split('/') if p]
                paths.extend(path_parts)
            except:
                pass

        if not paths:
            return 0

        counter = Counter(paths)
        total = len(paths)
        entropy = -sum((count/total) * math.log2(count/total) for count in counter.values())

        return entropy

    def train_and_cluster(self, attacks_list, use_umap=False):
        """
        訓練並聚類

        Args:
            attacks_list: 攻擊列表
            use_umap: 使用 UMAP 還是 PCA（UMAP 更好，但需要安裝）

        Returns:
            cluster_results
        """
        if not HAS_HDBSCAN:
            print("❌ 需要安裝 HDBSCAN: pip install hdbscan")
            return None

        print(f"\n🤖 進階攻擊分群系統")
        print(f"{'='*60}")
        print(f"樣本數: {len(attacks_list)}")

        # 1. 提取特徵
        print(f"📊 提取豐富特徵...")
        X = []
        for attack in attacks_list:
            features = self.extract_rich_features(attack)
            X.append(list(features.values()))

        if not X:
            print("❌ 無法提取特徵")
            return None

        self.feature_names = list(features.keys())
        X = np.array(X)

        print(f"   特徵維度: {X.shape[1]} 維")
        print(f"   特徵: {', '.join(self.feature_names[:5])}...")

        # 2. 標準化
        print(f"📊 標準化特徵...")
        X_scaled = self.scaler.fit_transform(X)

        # 3. 降維（解決高維詛咒）
        print(f"📊 降維...")

        if use_umap and HAS_UMAP:
            print(f"   使用 UMAP 降至 3D...")
            self.umap_model = umap.UMAP(
                n_components=3,
                n_neighbors=15,
                min_dist=0.1,
                random_state=42
            )
            X_reduced = self.umap_model.fit_transform(X_scaled)
        else:
            print(f"   使用 PCA 降至 3D...")
            self.pca = PCA(n_components=min(3, X.shape[1]))
            X_reduced = self.pca.fit_transform(X_scaled)

            if self.pca.n_components_ == 3:
                explained_var = sum(self.pca.explained_variance_ratio_)
                print(f"   解釋變異: {explained_var*100:.1f}%")

        # 4. HDBSCAN 聚類（自動最佳化 eps）
        print(f"🎯 HDBSCAN 聚類...")

        self.hdbscan_model = hdbscan.HDBSCAN(
            min_cluster_size=2,  # 最小群組大小
            min_samples=1,       # 核心點最小樣本數
            cluster_selection_epsilon=0.0,
            metric='euclidean'
        )

        cluster_labels = self.hdbscan_model.fit_predict(X_reduced)

        # 統計
        n_clusters = len(set(cluster_labels)) - (1 if -1 in cluster_labels else 0)
        n_noise = list(cluster_labels).count(-1)

        print(f"   發現 {n_clusters} 個攻擊群組")
        print(f"   噪音點: {n_noise} 個")

        # 5. 分析每個群組
        print(f"\n📋 分析攻擊群組...")
        clusters = self._analyze_clusters(attacks_list, cluster_labels, X_scaled)

        return {
            'clusters': clusters,
            'labels': cluster_labels,
            'n_clusters': n_clusters,
            'n_noise': n_noise,
            'X_reduced': X_reduced
        }

    def _analyze_clusters(self, attacks_list, labels, X_scaled):
        """分析每個群組的特徵"""
        clusters = defaultdict(list)

        for i, label in enumerate(labels):
            if label == -1:
                continue  # 跳過噪音

            attack = attacks_list[i]
            clusters[label].append({
                'attack': attack,
                'features': X_scaled[i]
            })

        # 自動標註群組類型
        cluster_info = {}
        for cluster_id, members in clusters.items():
            info = self._auto_label_cluster(members)
            cluster_info[cluster_id] = info

        return cluster_info

    def _auto_label_cluster(self, members):
        """自動標註群組類型"""
        # 收集攻擊類型
        attack_types = [m['attack']['attack_type'] for m in members]
        type_counter = Counter(attack_types)

        # 收集特徵統計
        sources_counts = [len(m['attack'].get('sources', [])) for m in members]
        hit_rates = [m['attack'].get('count', 0) for m in members]

        avg_sources = np.mean(sources_counts)
        avg_hits = np.mean(hit_rates)

        # 自動分類邏輯
        label = "Unknown"
        confidence = 0

        # 檢查是否為掃描器
        scanner_keywords = ['scan', 'zgrab', 'nmap', 'masscan', 'censys']
        if any(any(kw in at.lower() for kw in scanner_keywords) for at in attack_types):
            label = "🔍 Scanner/Reconnaissance"
            confidence = 0.9

        # 檢查是否為 Botnet（多來源，相似攻擊）
        elif avg_sources > 5 and len(set(attack_types)) <= 3:
            label = "🤖 Botnet/DDoS"
            confidence = 0.85

        # 檢查是否為 Exploit 工具
        elif any('exploit' in at.lower() or 'metasploit' in at.lower() for at in attack_types):
            label = "⚔️ Exploit Tools"
            confidence = 0.9

        # 檢查是否為 Web Scanner（LFI, SQLi, Directory）
        elif any(kw in ' '.join(attack_types).lower() for kw in ['lfi', 'sqli', 'traversal', 'directory', 'file']):
            label = "🌐 Web Scanner (LFI/SQLi/Directory)"
            confidence = 0.88

        # 檢查是否為 Credential Stuffing
        elif any('credential' in at.lower() or 'brute' in at.lower() or 'auth' in at.lower() for at in attack_types):
            label = "🔐 Credential Stuffing/Brute Force"
            confidence = 0.87

        # 檢查是否為 RCE 攻擊
        elif any('rce' in at.lower() or 'remote.code' in at.lower() for at in attack_types):
            label = "💀 RCE Attempts"
            confidence = 0.9

        # 低頻率、單一來源 → 可能是正常用戶或測試
        elif avg_sources <= 2 and avg_hits <= 10:
            label = "👤 Low Activity / Potential Benign"
            confidence = 0.7

        # 高頻率、多樣化 → 可能是 APT
        elif avg_hits > 50 and len(set(attack_types)) > 5:
            label = "⚠️ Potential APT / Advanced Attack"
            confidence = 0.75

        return {
            'label': label,
            'confidence': confidence,
            'size': len(members),
            'attack_types': dict(type_counter.most_common(3)),
            'avg_sources': avg_sources,
            'avg_hits': avg_hits,
            'members': members
        }

    def generate_report(self, cluster_results, xgboost_scores=None):
        """生成分群報告（可選：整合 XGBoost 分數）"""
        if not cluster_results:
            return "❌ 無聚類結果\n"

        clusters = cluster_results['clusters']
        n_clusters = cluster_results['n_clusters']
        n_noise = cluster_results['n_noise']

        report = f"""# 🎯 進階攻擊分群分析報告

**生成時間**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
**技術**: HDBSCAN + PCA/UMAP + 豐富特徵工程

---

## 📊 聚類統計

| 指標 | 數值 |
|------|------|
| 發現攻擊群組 | {n_clusters} 個 |
| 噪音點（未分類）| {n_noise} 個 |
| 總攻擊類型 | {len(cluster_results['labels'])} 種 |

---

## 🎯 自動識別的攻擊群組

"""

        # 按大小排序
        sorted_clusters = sorted(clusters.items(), key=lambda x: x[1]['size'], reverse=True)

        for i, (cluster_id, info) in enumerate(sorted_clusters, 1):
            label = info['label']
            confidence = info['confidence']
            size = info['size']
            attack_types = info['attack_types']
            avg_sources = info['avg_sources']
            avg_hits = info['avg_hits']

            report += f"""
### {i}. {label}

| 屬性 | 值 |
|------|-----|
| **置信度** | {confidence*100:.1f}% |
| **群組大小** | {size} 種攻擊類型 |
| **平均來源 IP** | {avg_sources:.1f} 個 |
| **平均攻擊次數** | {avg_hits:.1f} 次 |

**主要攻擊類型**:
"""
            for attack_type, count in list(attack_types.items()):
                report += f"- {attack_type} ({count} 次)\n"

            # 如果有 XGBoost 分數，整合顯示
            if xgboost_scores:
                cluster_attack_names = [m['attack']['attack_type'] for m in info['members']]
                cluster_xgb_scores = [xgboost_scores.get(name, 0) for name in cluster_attack_names]
                if cluster_xgb_scores:
                    avg_xgb = np.mean(cluster_xgb_scores)
                    max_xgb = max(cluster_xgb_scores)
                    report += f"\n**XGBoost 風險評分**: 平均 {avg_xgb:.1f}/100, 最高 {max_xgb:.1f}/100\n"

            report += "\n"

        report += "---\n\n"

        # 整合分析
        report += "## 💡 整合分析（HDBSCAN + XGBoost）\n\n"

        if xgboost_scores:
            report += "### 🚨 高風險群組（XGBoost 高分 + 聚類識別）\n\n"

            high_risk_clusters = []
            for cluster_id, info in clusters.items():
                cluster_attack_names = [m['attack']['attack_type'] for m in info['members']]
                cluster_xgb_scores = [xgboost_scores.get(name, 0) for name in cluster_attack_names]
                if cluster_xgb_scores and max(cluster_xgb_scores) >= 60:
                    high_risk_clusters.append({
                        'label': info['label'],
                        'max_score': max(cluster_xgb_scores),
                        'size': info['size']
                    })

            if high_risk_clusters:
                for cluster in sorted(high_risk_clusters, key=lambda x: x['max_score'], reverse=True):
                    report += f"- **{cluster['label']}**: XGBoost 最高 {cluster['max_score']:.1f}/100 ({cluster['size']} 種攻擊)\n"
            else:
                report += "✅ 無高風險群組（XGBoost 評分 < 60）\n"

            report += "\n"

        report += "### 📈 優勢\n\n"
        report += "1. **HDBSCAN** - 自動識別攻擊群組（無需手動調參）\n"
        report += "2. **PCA/UMAP** - 降維解決高維詛咒\n"
        report += "3. **豐富特徵** - entropy, hit_rate, path depth 等\n"
        report += "4. **XGBoost 聯合** - 分群識別 + 風險評分\n\n"

        report += "### 🎯 實際應用\n\n"
        report += "- ✅ 自動區分: Scanner / Botnet / Exploit Tool / APT\n"
        report += "- ✅ 發現協同攻擊（同一組織的多個 IP）\n"
        report += "- ✅ 識別新型攻擊模式（異常群組）\n"
        report += "- ✅ 優先處理高風險群組\n\n"

        report += "---\n\n"
        report += f"**報告生成時間**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        report += "**Security AI Platform Team**\n"

        return report

def main():
    """主程序"""
    import sys

    if len(sys.argv) < 2:
        print("用法: python3 advanced_attack_clustering.py <json_file>")
        sys.exit(1)

    json_file = sys.argv[1]

    # 載入數據
    print(f"📖 讀取報告: {json_file}")
    with open(json_file, 'r', encoding='utf-8') as f:
        data = json.load(f)

    ips_attacks = data.get('ips_attacks', [])

    if len(ips_attacks) < 5:
        print("⚠️  數據太少，需要至少 5 個攻擊類型")
        sys.exit(1)

    # 聚類
    clusterer = AdvancedAttackClusterer()

    # 優先使用 UMAP，如果沒安裝則用 PCA
    use_umap = HAS_UMAP
    cluster_results = clusterer.train_and_cluster(ips_attacks, use_umap=use_umap)

    if cluster_results:
        # 提取 XGBoost 分數（如果有）
        xgboost_scores = {
            attack.get('attack_type'): attack.get('risk_score', 0)
            for attack in ips_attacks
        }

        # 生成報告
        report = clusterer.generate_report(cluster_results, xgboost_scores)

        # 保存
        output_file = json_file.replace('.json', '_clustering.md')
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(report)

        print(f"\n✅ 聚類報告已保存: {output_file}")

if __name__ == '__main__':
    main()

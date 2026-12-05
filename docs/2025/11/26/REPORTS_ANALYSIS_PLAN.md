# Reports 歷史數據分析方案

**核心問題**: `/home/ubuntu/security-ai-platform/reports/` 累積的JSON報告如何有效利用？

**價值**:
- 每天生成1-2個JSON報告
- 一個月30-60個報告
- 一年365-730個報告
- 累積大量攻擊模式數據

---

## 🎯 方案對比

| 方案 | 複雜度 | 價值 | 實施時間 | 推薦度 |
|------|--------|------|---------|--------|
| 方案1: 趨勢分析 | ⭐ | ⭐⭐⭐⭐ | 2天 | ⭐⭐⭐⭐⭐ |
| 方案2: 異常檢測 | ⭐⭐ | ⭐⭐⭐⭐⭐ | 3-5天 | ⭐⭐⭐⭐⭐ |
| 方案3: 自動訓練 | ⭐⭐⭐ | ⭐⭐⭐⭐⭐ | 5-7天 | ⭐⭐⭐⭐ |
| 方案4: 預測模型 | ⭐⭐⭐⭐ | ⭐⭐⭐ | 2週 | ⭐⭐ |

---

## 📊 方案1: 歷史趨勢分析（推薦先做）

### 核心概念

```
讀取 reports/*.json
    ↓
提取關鍵指標（時間序列）
    ↓
生成趨勢圖表
    ↓
異常波動告警
```

### 具體實施

```python
# reports_trend_analyzer.py
import json
import glob
from datetime import datetime
from collections import defaultdict
import matplotlib.pyplot as plt

class ReportsTrendAnalyzer:
    """分析reports/目錄的歷史趨勢"""

    def __init__(self, reports_dir='reports'):
        self.reports_dir = reports_dir

    def load_all_reports(self):
        """載入所有歷史報告"""
        reports = []

        for json_file in sorted(glob.glob(f'{self.reports_dir}/*.json')):
            try:
                with open(json_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)

                # 提取關鍵資訊
                metadata = data.get('metadata', {})
                report_time = metadata.get('report_time')

                if report_time:
                    reports.append({
                        'timestamp': datetime.fromisoformat(report_time.replace('Z', '+00:00')),
                        'file': json_file,
                        'data': data
                    })
            except Exception as e:
                print(f"❌ 讀取失敗 {json_file}: {e}")

        return sorted(reports, key=lambda x: x['timestamp'])

    def extract_metrics(self, reports):
        """提取時間序列指標"""

        metrics = {
            'total_attacks': [],      # 總攻擊數
            'avg_risk_score': [],     # 平均風險分數
            'critical_count': [],     # Critical數量
            'high_count': [],         # High數量
            'unique_sources': [],     # 唯一來源IP數
            'unique_targets': [],     # 唯一目標IP數
            'attack_types': [],       # 攻擊類型數
        }

        timestamps = []

        for report in reports:
            data = report['data']
            ips_attacks = data.get('ips_attacks', [])

            # 時間戳
            timestamps.append(report['timestamp'])

            # 總攻擊數
            total = sum(a.get('count', 0) for a in ips_attacks)
            metrics['total_attacks'].append(total)

            # 平均風險分數
            if ips_attacks:
                scores = [a.get('risk_score', 0) for a in ips_attacks]
                avg_score = sum(scores) / len(scores)
                metrics['avg_risk_score'].append(avg_score)
            else:
                metrics['avg_risk_score'].append(0)

            # 等級統計
            critical = sum(1 for a in ips_attacks if a.get('risk_level') == 'Critical')
            high = sum(1 for a in ips_attacks if a.get('risk_level') == 'High')
            metrics['critical_count'].append(critical)
            metrics['high_count'].append(high)

            # 唯一來源IP
            all_sources = set()
            for attack in ips_attacks:
                all_sources.update(attack.get('sources', []))
            metrics['unique_sources'].append(len(all_sources))

            # 唯一目標IP
            all_targets = set()
            for attack in ips_attacks:
                all_targets.update(attack.get('targets', []))
            metrics['unique_targets'].append(len(all_targets))

            # 攻擊類型數
            metrics['attack_types'].append(len(ips_attacks))

        return timestamps, metrics

    def detect_anomalies(self, timestamps, metrics):
        """檢測異常趨勢"""

        anomalies = []

        for metric_name, values in metrics.items():
            if len(values) < 7:  # 至少7天數據
                continue

            # 計算7天移動平均
            window = 7
            moving_avg = []
            for i in range(len(values)):
                start = max(0, i - window + 1)
                window_values = values[start:i+1]
                moving_avg.append(sum(window_values) / len(window_values))

            # 檢測異常（超過2倍標準差）
            import statistics

            if len(values) >= 14:  # 需要足夠數據計算標準差
                mean = statistics.mean(values[-14:])  # 最近14天平均
                stdev = statistics.stdev(values[-14:])  # 標準差

                # 檢查最新值
                latest = values[-1]
                if stdev > 0:
                    z_score = abs((latest - mean) / stdev)

                    if z_score > 2:  # 超過2倍標準差
                        anomalies.append({
                            'metric': metric_name,
                            'value': latest,
                            'mean': mean,
                            'stdev': stdev,
                            'z_score': z_score,
                            'severity': 'High' if z_score > 3 else 'Medium'
                        })

        return anomalies

    def generate_trend_report(self):
        """生成趨勢分析報告"""

        # 1. 載入數據
        reports = self.load_all_reports()

        if len(reports) < 2:
            return "❌ 數據不足（需至少2個報告）"

        print(f"📊 載入 {len(reports)} 個歷史報告")
        print(f"   時間範圍: {reports[0]['timestamp']} ~ {reports[-1]['timestamp']}")

        # 2. 提取指標
        timestamps, metrics = self.extract_metrics(reports)

        # 3. 檢測異常
        anomalies = self.detect_anomalies(timestamps, metrics)

        # 4. 生成報告
        report = f"""# 📈 歷史趨勢分析報告

**分析時間**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
**報告數量**: {len(reports)} 個
**時間範圍**: {reports[0]['timestamp'].strftime('%Y-%m-%d')} ~ {reports[-1]['timestamp'].strftime('%Y-%m-%d')}

---

## 📊 最新指標（最近一天）

| 指標 | 數值 | 7日平均 | 變化 |
|------|------|--------|------|
"""

        # 計算變化
        for metric_name, values in metrics.items():
            if len(values) >= 7:
                latest = values[-1]
                avg_7d = sum(values[-7:]) / 7
                change = ((latest - avg_7d) / avg_7d * 100) if avg_7d > 0 else 0

                arrow = "🔺" if change > 10 else "🔻" if change < -10 else "➡️"

                report += f"| {metric_name} | {latest:.1f} | {avg_7d:.1f} | {arrow} {change:+.1f}% |\n"

        # 5. 異常告警
        if anomalies:
            report += f"\n## ⚠️ 異常檢測 ({len(anomalies)} 個異常)\n\n"

            for anomaly in anomalies:
                report += f"### {anomaly['metric']} - {anomaly['severity']}\n\n"
                report += f"- **當前值**: {anomaly['value']:.1f}\n"
                report += f"- **14日平均**: {anomaly['mean']:.1f}\n"
                report += f"- **標準差**: {anomaly['stdev']:.1f}\n"
                report += f"- **Z-Score**: {anomaly['z_score']:.2f}\n"
                report += f"- **判定**: {'顯著異常 (>3σ)' if anomaly['z_score'] > 3 else '中度異常 (>2σ)'}\n\n"
        else:
            report += "\n## ✅ 無異常\n\n所有指標在正常範圍內\n"

        return report

    def plot_trends(self, save_path='reports/trends.png'):
        """繪製趨勢圖"""

        reports = self.load_all_reports()
        if len(reports) < 2:
            return

        timestamps, metrics = self.extract_metrics(reports)

        # 創建子圖
        fig, axes = plt.subplots(3, 2, figsize=(15, 12))
        fig.suptitle('歷史攻擊趨勢分析', fontsize=16)

        plot_configs = [
            ('total_attacks', '總攻擊數', axes[0, 0]),
            ('avg_risk_score', '平均風險分數', axes[0, 1]),
            ('critical_count', 'Critical 等級數量', axes[1, 0]),
            ('unique_sources', '唯一來源 IP 數', axes[1, 1]),
            ('unique_targets', '唯一目標 IP 數', axes[2, 0]),
            ('attack_types', '攻擊類型數', axes[2, 1]),
        ]

        for metric_key, title, ax in plot_configs:
            ax.plot(timestamps, metrics[metric_key], marker='o')
            ax.set_title(title)
            ax.grid(True, alpha=0.3)
            ax.tick_params(axis='x', rotation=45)

        plt.tight_layout()
        plt.savefig(save_path, dpi=150, bbox_inches='tight')
        print(f"✅ 趨勢圖已保存: {save_path}")

# 使用範例
if __name__ == '__main__':
    analyzer = ReportsTrendAnalyzer()

    # 生成趨勢報告
    report = analyzer.generate_trend_report()

    # 保存
    with open('reports/trend_analysis.md', 'w', encoding='utf-8') as f:
        f.write(report)

    print(report)

    # 繪製圖表（需要matplotlib）
    # analyzer.plot_trends()
```

### 價值

✅ **立即發現異常** - 如果今天攻擊量是平時的3倍，立刻告警
✅ **趨勢洞察** - 看出攻擊是增加還是減少
✅ **基準建立** - 知道"正常"是什麼樣子

---

## 🔍 方案2: 異常檢測引擎（推薦）

### 核心概念

```
建立正常行為基準
    ↓
比對新報告 vs 歷史平均
    ↓
發現異常模式
    ↓
自動告警
```

### 具體實施

```python
# anomaly_detector.py
class AnomalyDetector:
    """基於歷史報告的異常檢測"""

    def __init__(self):
        self.baseline = None

    def build_baseline(self, historical_reports):
        """建立正常行為基準"""

        # 收集所有攻擊類型的歷史統計
        attack_stats = defaultdict(lambda: {
            'counts': [],
            'risk_scores': [],
            'source_ips': set(),
            'target_ips': set()
        })

        for report in historical_reports:
            for attack in report.get('ips_attacks', []):
                attack_type = attack.get('attack_type')

                attack_stats[attack_type]['counts'].append(attack.get('count', 0))
                attack_stats[attack_type]['risk_scores'].append(attack.get('risk_score', 0))
                attack_stats[attack_type]['source_ips'].update(attack.get('sources', []))
                attack_stats[attack_type]['target_ips'].update(attack.get('targets', []))

        # 計算基準
        self.baseline = {}

        for attack_type, stats in attack_stats.items():
            if len(stats['counts']) >= 3:  # 至少3次出現
                self.baseline[attack_type] = {
                    'avg_count': statistics.mean(stats['counts']),
                    'stdev_count': statistics.stdev(stats['counts']) if len(stats['counts']) > 1 else 0,
                    'avg_risk': statistics.mean(stats['risk_scores']),
                    'typical_sources': len(stats['source_ips']),
                    'typical_targets': len(stats['target_ips'])
                }

        print(f"✅ 建立基準: {len(self.baseline)} 種攻擊類型")

    def detect_anomalies(self, new_report):
        """檢測新報告的異常"""

        if not self.baseline:
            return []

        anomalies = []

        for attack in new_report.get('ips_attacks', []):
            attack_type = attack.get('attack_type')

            # 檢查1: 新型攻擊（歷史未見過）
            if attack_type not in self.baseline:
                anomalies.append({
                    'type': 'NEW_ATTACK_TYPE',
                    'severity': 'High',
                    'attack_type': attack_type,
                    'message': f'發現新型攻擊: {attack_type}'
                })
                continue

            baseline = self.baseline[attack_type]

            # 檢查2: 攻擊數量異常
            current_count = attack.get('count', 0)
            expected_count = baseline['avg_count']
            stdev = baseline['stdev_count']

            if stdev > 0:
                z_score = abs((current_count - expected_count) / stdev)

                if z_score > 2:  # 超過2倍標準差
                    anomalies.append({
                        'type': 'ABNORMAL_COUNT',
                        'severity': 'High' if z_score > 3 else 'Medium',
                        'attack_type': attack_type,
                        'current': current_count,
                        'expected': expected_count,
                        'z_score': z_score,
                        'message': f'{attack_type} 數量異常: {current_count} (平均: {expected_count:.0f})'
                    })

            # 檢查3: 風險分數突然升高
            current_risk = attack.get('risk_score', 0)
            expected_risk = baseline['avg_risk']

            if current_risk > expected_risk + 20:  # 分數升高20+
                anomalies.append({
                    'type': 'RISK_SPIKE',
                    'severity': 'High',
                    'attack_type': attack_type,
                    'current_risk': current_risk,
                    'expected_risk': expected_risk,
                    'message': f'{attack_type} 風險分數突增: {current_risk:.1f} (平均: {expected_risk:.1f})'
                })

            # 檢查4: 來源IP數量異常
            source_count = len(attack.get('sources', []))
            typical_sources = baseline['typical_sources']

            if source_count > typical_sources * 3:  # 超過3倍
                anomalies.append({
                    'type': 'SOURCE_SURGE',
                    'severity': 'Medium',
                    'attack_type': attack_type,
                    'current': source_count,
                    'typical': typical_sources,
                    'message': f'{attack_type} 來源IP激增: {source_count} (一般: {typical_sources})'
                })

        return anomalies

# 整合到每日分析
def daily_analysis_with_anomaly_detection():
    """每日分析時自動檢測異常"""

    # 1. 執行正常分析
    analyzer = AdvancedThreatAnalyzer('config/security_ai_config.yaml')
    report_file, json_file = analyzer.run_full_analysis(hours=24)

    # 2. 載入新報告
    with open(json_file, 'r') as f:
        new_report = json.load(f)

    # 3. 載入歷史報告
    historical_reports = []
    for old_json in sorted(glob.glob('reports/*.json'))[-30:]:  # 最近30天
        if old_json != json_file:
            with open(old_json, 'r') as f:
                historical_reports.append(json.load(f))

    # 4. 異常檢測
    detector = AnomalyDetector()
    detector.build_baseline(historical_reports)
    anomalies = detector.detect_anomalies(new_report)

    # 5. 如果有異常，立即告警
    if anomalies:
        alert_msg = f"🚨 **異常檢測告警** ({len(anomalies)} 個異常)\n\n"

        for anomaly in anomalies:
            alert_msg += f"• **{anomaly['severity']}**: {anomaly['message']}\n"

        # 發送Slack告警
        send_slack_alert(alert_msg)

        print(f"⚠️  發現 {len(anomalies)} 個異常")

    return report_file, json_file, anomalies
```

### 價值

✅ **自動學習** - 不需要手動設定閾值
✅ **發現新攻擊** - 歷史沒見過的攻擊類型
✅ **數量突增** - 某種攻擊突然激增
✅ **風險突變** - 原本低風險的攻擊變高危

---

## 🤖 方案3: 自動訓練優化（進階）

### 核心概念

```
歷史reports/*.json
    ↓
提取特徵 + 實際風險結果
    ↓
重新訓練XGBoost模型
    ↓
模型持續優化
```

### 價值

✅ **模型自我進化** - 隨時間越來越準確
✅ **減少誤報** - 學習什麼是真正的威脅
✅ **適應變化** - 攻擊模式改變，模型跟著調整

### 實施難度

較高，需要：
- 標註真實結果（哪些是真威脅）
- 特徵工程
- 模型訓練pipeline

建議: 先做方案1和2，累積更多數據後再考慮

---

## 🎯 推薦實施順序

### Week 1: 趨勢分析（方案1）

```bash
# 1. 實施 reports_trend_analyzer.py
# 2. 每日自動生成趨勢報告
# 3. 加入每日報告郵件
```

**產出**:
- `reports/trend_analysis.md` (每日趨勢報告)
- 知道攻擊是增是減
- 建立正常基準

### Week 2-3: 異常檢測（方案2）

```bash
# 1. 實施 anomaly_detector.py
# 2. 整合到每日分析流程
# 3. 異常時Slack告警
```

**產出**:
- 自動異常檢測
- 發現新型攻擊
- 數量/風險突變告警

### Month 2-3: 自動訓練（方案3，可選）

累積足夠數據後再考慮

---

## 📊 reports/ 目錄結構建議

```
reports/
├── 2025/
│   └── 11/
│       ├── 25/
│       │   ├── threat_report_*.json
│       │   ├── threat_report_*_enhanced_v2.md
│       │   └── trend_analysis.md (新增)
│       └── 26/
│           ├── threat_report_*.json
│           ├── threat_report_*_enhanced_v2.md
│           ├── trend_analysis.md (新增)
│           └── anomaly_report.md (新增)
└── trends.png (趨勢圖)
```

---

## ✅ 總結

您的想法非常好！reports/的歷史數據確實很有價值：

1. **立即做**: 趨勢分析（2天）
2. **接著做**: 異常檢測（1週）
3. **未來做**: 自動訓練（視情況）

**投資回報**:
- 時間投入: 1-2週
- 價值產出: 異常告警、趨勢洞察、基準建立
- 維護成本: 幾乎為0（自動運行）

要不要我現在就幫您實施方案1（趨勢分析）？

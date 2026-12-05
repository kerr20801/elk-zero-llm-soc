#!/usr/bin/env python3
'''
PDF 報告生成器
將 AI 威脅分析結果轉換成專業的 PDF 報告
'''
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib import colors
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from datetime import datetime
import json
import logging

logger = logging.getLogger(__name__)

class PDFReportGenerator:
    '''生成 AI 威脅分析 PDF 報告'''
    
    def __init__(self):
        self.styles = getSampleStyleSheet()
        self._setup_styles()
    
    def _setup_styles(self):
        '''設置 PDF 樣式'''
        # 標題樣式
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#1a1a1a'),
            spaceAfter=30,
            alignment=1  # 置中
        ))
        
        # 副標題樣式
        self.styles.add(ParagraphStyle(
            name='CustomHeading2',
            parent=self.styles['Heading2'],
            fontSize=16,
            textColor=colors.HexColor('#2c3e50'),
            spaceAfter=12,
            spaceBefore=12
        ))
        
        # 威脅項目樣式
        self.styles.add(ParagraphStyle(
            name='ThreatItem',
            parent=self.styles['Normal'],
            fontSize=10,
            leftIndent=20,
            spaceAfter=6
        ))
    
    def generate_pdf(self, data: dict, output_file: str) -> bool:
        '''
        生成 PDF 報告
        
        Args:
            data: AI 分析數據（從 JSON 載入）
            output_file: 輸出 PDF 檔案路徑
        
        Returns:
            bool: 成功返回 True
        '''
        try:
            # 創建 PDF 文檔
            doc = SimpleDocTemplate(
                output_file,
                pagesize=A4,
                rightMargin=2*cm,
                leftMargin=2*cm,
                topMargin=2*cm,
                bottomMargin=2*cm
            )
            
            # 內容容器
            story = []
            
            # 標題頁
            story.append(Paragraph('🛡️ AI 資安威脅分析報告', self.styles['CustomTitle']))
            story.append(Spacer(1, 0.5*cm))
            
            # 生成時間
            timestamp = datetime.now().strftime('%Y年%m月%d日 %H:%M:%S')
            story.append(Paragraph(f'<b>報告生成時間:</b> {timestamp}', self.styles['Normal']))
            story.append(Paragraph('<b>分析技術:</b> AI 機器學習 - Isolation Forest 異常檢測', self.styles['Normal']))
            story.append(Spacer(1, 1*cm))
            
            # 執行摘要
            story.append(Paragraph('📊 執行摘要', self.styles['CustomHeading2']))
            
            total_events = sum(src.get('statistics', {}).get('total_events', 0) for src in data.values())
            total_threats = sum(len(src.get('threats_detected', [])) for src in data.values())
            
            summary_data = [
                ['項目', '數值'],
                ['分析事件總數', f'{total_events:,} 筆'],
                ['檢測威脅總數', f'{total_threats} 個'],
                ['分析日誌源', f'{len(data)} 個'],
                ['分析時間範圍', '最近 24 小時']
            ]
            
            summary_table = Table(summary_data, colWidths=[8*cm, 8*cm])
            summary_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#3498db')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 12),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#ecf0f1')),
                ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#bdc3c7'))
            ]))
            
            story.append(summary_table)
            story.append(Spacer(1, 1*cm))
            
            # 日誌源統計
            story.append(Paragraph('日誌源統計', self.styles['CustomHeading2']))
            
            source_data = [['日誌源', '事件數', '威脅數']]
            for source_name, source_info in data.items():
                events = source_info.get('statistics', {}).get('total_events', 0)
                threats = len(source_info.get('threats_detected', []))
                source_data.append([source_name, f'{events:,}', str(threats)])
            
            source_table = Table(source_data, colWidths=[5*cm, 5.5*cm, 5.5*cm])
            source_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#e74c3c')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 11),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))
            
            story.append(source_table)
            story.append(PageBreak())
            
            # Fortinet 威脅詳情
            fortinet_data = data.get('Fortinet', {})
            fortinet_threats = fortinet_data.get('threats_detected', [])
            
            if fortinet_threats:
                story.append(Paragraph('🔥 Fortinet 防火牆 - AI 威脅檢測', self.styles['CustomHeading2']))
                story.append(Paragraph(f'<b>檢測到 {len(fortinet_threats)} 個異常行為</b>', self.styles['Normal']))
                story.append(Spacer(1, 0.5*cm))
                
                # 威脅等級分布
                severity_count = {}
                for threat in fortinet_threats:
                    severity = threat.get('severity', 'unknown')
                    severity_count[severity] = severity_count.get(severity, 0) + 1
                
                story.append(Paragraph('<b>威脅等級分布:</b>', self.styles['Normal']))
                for severity, count in severity_count.items():
                    story.append(Paragraph(f'• {severity.upper()}: {count} 個', self.styles['ThreatItem']))
                
                story.append(Spacer(1, 0.5*cm))
                
                # Top 15 威脅
                story.append(Paragraph('<b>Top 15 高風險來源 IP:</b>', self.styles['Normal']))
                story.append(Spacer(1, 0.3*cm))
                
                # 按事件數排序
                fortinet_threats.sort(key=lambda x: x.get('event_count', 0), reverse=True)
                
                threat_data = [['#', 'IP 地址', '事件數', '等級', '類型']]
                for i, threat in enumerate(fortinet_threats[:15], 1):
                    threat_data.append([
                        str(i),
                        threat.get('source_ip', 'N/A'),
                        f"{threat.get('event_count', 0):,}",
                        threat.get('severity', 'unknown').upper(),
                        threat.get('type', 'unknown')
                    ])
                
                threat_table = Table(threat_data, colWidths=[1*cm, 4*cm, 3.5*cm, 3*cm, 4.5*cm])
                threat_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#e67e22')),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, -1), 9),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#fef5e7')),
                    ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                    ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.HexColor('#fef5e7'), colors.white])
                ]))
                
                story.append(threat_table)
                story.append(PageBreak())
            
            # 其他服務分析
            for service in ['NGINX', 'Auditbeat', 'Fail2ban']:
                if service in data:
                    service_data = data[service]
                    service_threats = service_data.get('threats_detected', [])
                    
                    story.append(Paragraph(f'{service} 分析結果', self.styles['CustomHeading2']))
                    story.append(Paragraph(
                        f'<b>分析事件數:</b> {service_data.get("statistics", {}).get("total_events", 0):,}',
                        self.styles['Normal']
                    ))
                    story.append(Paragraph(
                        f'<b>檢測威脅數:</b> {len(service_threats)}',
                        self.styles['Normal']
                    ))
                    
                    if len(service_threats) == 0:
                        story.append(Paragraph('✅ <b>AI 分析結果:</b> 未檢測到異常行為模式', self.styles['Normal']))
                    
                    story.append(Spacer(1, 0.5*cm))
            
            story.append(PageBreak())
            
            # AI 技術說明
            story.append(Paragraph('🤖 AI 技術說明', self.styles['CustomHeading2']))
            
            tech_content = '''
            <b>Isolation Forest 異常檢測</b><br/><br/>
            
            本系統採用 <b>Isolation Forest</b> 機器學習演算法進行威脅檢測：<br/><br/>
            
            <b>1. 特徵提取:</b> 從日誌中提取行為特徵<br/>
            • 請求頻率<br/>
            • 錯誤率<br/>
            • 訪問模式<br/>
            • 時間分布<br/><br/>
            
            <b>2. 異常檢測:</b> AI 模型識別異常行為<br/>
            • 偏離正常基線的行為<br/>
            • 0-day 未知威脅<br/>
            • 複雜攻擊模式<br/><br/>
            
            <b>3. 檢測能力:</b><br/>
            ✅ SQL Injection、XSS、Path Traversal<br/>
            ✅ Brute Force 爆破攻擊<br/>
            ✅ 異常流量模式<br/>
            ✅ Bot 自動化攻擊<br/>
            ✅ APT 進階持續威脅<br/>
            '''
            
            story.append(Paragraph(tech_content, self.styles['Normal']))
            
            # 生成 PDF
            doc.build(story)
            
            logger.info(f'PDF report generated: {output_file}')
            return True
            
        except Exception as e:
            logger.error(f'Error generating PDF: {e}')
            return False


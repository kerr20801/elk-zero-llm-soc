#!/usr/bin/env python3
"""
Markdown 轉 HTML 工具

用途：將威脅報告轉成漂亮的 HTML 格式
- 支持表格、emoji
- 添加專業 CSS 樣式
- 郵件客戶端完美顯示
"""

import markdown
from pathlib import Path

def convert_markdown_to_html(md_file, output_html=None):
    """
    轉換 Markdown 到 HTML

    Args:
        md_file: Markdown 檔案路徑
        output_html: 輸出 HTML 路徑（可選）

    Returns:
        HTML 字串
    """
    # 讀取 Markdown
    with open(md_file, 'r', encoding='utf-8') as f:
        md_content = f.read()

    # 轉換為 HTML
    html_content = markdown.markdown(
        md_content,
        extensions=[
            'tables',      # 支持表格
            'fenced_code', # 支持代碼塊
            'nl2br'        # 換行轉 <br>
        ]
    )

    # 添加專業 CSS 樣式
    full_html = f"""
<!DOCTYPE html>
<html lang="zh-TW">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>威脅分析報告</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            line-height: 1.6;
            color: #333;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background-color: #f5f5f5;
        }}

        h1 {{
            color: #2c3e50;
            border-bottom: 3px solid #3498db;
            padding-bottom: 10px;
            font-size: 2em;
        }}

        h2 {{
            color: #34495e;
            border-bottom: 2px solid #95a5a6;
            padding-bottom: 8px;
            margin-top: 30px;
            font-size: 1.5em;
        }}

        h3 {{
            color: #2c3e50;
            margin-top: 20px;
            font-size: 1.2em;
        }}

        h4 {{
            color: #7f8c8d;
            font-size: 1em;
        }}

        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
            background-color: white;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}

        th {{
            background-color: #3498db;
            color: white;
            padding: 12px;
            text-align: left;
            font-weight: 600;
        }}

        td {{
            padding: 10px 12px;
            border-bottom: 1px solid #ecf0f1;
        }}

        tr:hover {{
            background-color: #f8f9fa;
        }}

        tr:nth-child(even) {{
            background-color: #fafafa;
        }}

        code {{
            background-color: #f4f4f4;
            padding: 2px 6px;
            border-radius: 3px;
            font-family: "Courier New", monospace;
            font-size: 0.9em;
            color: #e74c3c;
        }}

        pre {{
            background-color: #2c3e50;
            color: #ecf0f1;
            padding: 15px;
            border-radius: 5px;
            overflow-x: auto;
        }}

        pre code {{
            background-color: transparent;
            color: #ecf0f1;
            padding: 0;
        }}

        ul, ol {{
            padding-left: 30px;
        }}

        li {{
            margin: 8px 0;
        }}

        hr {{
            border: none;
            border-top: 2px solid #ecf0f1;
            margin: 30px 0;
        }}

        blockquote {{
            border-left: 4px solid #3498db;
            padding-left: 20px;
            margin: 20px 0;
            color: #7f8c8d;
            font-style: italic;
        }}

        /* 狀態標籤 */
        strong {{
            color: #2c3e50;
            font-weight: 600;
        }}

        /* 響應式設計 */
        @media (max-width: 768px) {{
            body {{
                padding: 10px;
            }}

            table {{
                font-size: 0.9em;
            }}

            th, td {{
                padding: 8px;
            }}
        }}

        /* 高亮框 */
        .highlight {{
            background-color: #fff3cd;
            border-left: 4px solid #ffc107;
            padding: 15px;
            margin: 15px 0;
            border-radius: 4px;
        }}

        /* 警告框 */
        .warning {{
            background-color: #f8d7da;
            border-left: 4px solid #dc3545;
            padding: 15px;
            margin: 15px 0;
            border-radius: 4px;
        }}

        /* 成功框 */
        .success {{
            background-color: #d4edda;
            border-left: 4px solid #28a745;
            padding: 15px;
            margin: 15px 0;
            border-radius: 4px;
        }}
    </style>
</head>
<body>
{html_content}
</body>
</html>
"""

    # 保存 HTML（如果指定）
    if output_html:
        with open(output_html, 'w', encoding='utf-8') as f:
            f.write(full_html)
        print(f"✅ HTML 已保存: {output_html}")

    return full_html

def main():
    """主程序"""
    import sys

    if len(sys.argv) < 2:
        print("用法: python3 markdown_to_html.py <markdown_file>")
        sys.exit(1)

    md_file = sys.argv[1]
    html_file = md_file.replace('.md', '.html')

    convert_markdown_to_html(md_file, html_file)

if __name__ == '__main__':
    main()

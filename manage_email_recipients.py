#!/usr/bin/env python3
"""
郵件收件人管理工具

功能：
1. 查看目前收件人列表
2. 新增收件人
3. 刪除收件人
4. 測試發送郵件

使用方法：
  python3 manage_email_recipients.py              # 查看目前收件人
  python3 manage_email_recipients.py add user@example.com  # 新增收件人
  python3 manage_email_recipients.py remove user@example.com  # 刪除收件人
  python3 manage_email_recipients.py test         # 測試發送郵件給所有收件人

作者：Security AI Platform Team
版本：v1.0
"""

import sys
import yaml
import re
from pathlib import Path

CONFIG_FILE = 'config/security_ai_config.yaml'


def load_config():
    """讀取配置文件"""
    with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
        return yaml.safe_load(f)


def save_config(config):
    """保存配置文件"""
    # 備份原檔案
    backup_file = f'{CONFIG_FILE}.backup'
    Path(CONFIG_FILE).rename(backup_file)
    print(f'✅ 已備份原配置: {backup_file}')

    # 保存新配置
    with open(CONFIG_FILE, 'w', encoding='utf-8') as f:
        yaml.dump(config, f, allow_unicode=True, default_flow_style=False, sort_keys=False)
    print(f'✅ 已保存新配置: {CONFIG_FILE}')


def validate_email(email):
    """驗證郵件地址格式"""
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None


def show_recipients(config):
    """顯示目前收件人列表"""
    recipients = config.get('email_notification', {}).get('to_addresses', [])

    print('=' * 70)
    print('📧 目前郵件收件人列表')
    print('=' * 70)

    if not recipients:
        print('⚠️  目前沒有設定收件人！')
    else:
        for i, email in enumerate(recipients, 1):
            print(f'  {i}. {email}')

    print('=' * 70)
    print(f'總計: {len(recipients)} 位收件人')
    return recipients


def add_recipient(config, email):
    """新增收件人"""
    if not validate_email(email):
        print(f'❌ 無效的郵件地址: {email}')
        return False

    recipients = config.get('email_notification', {}).get('to_addresses', [])

    if email in recipients:
        print(f'⚠️  {email} 已經在收件人列表中')
        return False

    recipients.append(email)
    config['email_notification']['to_addresses'] = recipients

    save_config(config)
    print(f'✅ 已新增收件人: {email}')
    print(f'📊 目前共有 {len(recipients)} 位收件人')

    return True


def remove_recipient(config, email):
    """刪除收件人"""
    recipients = config.get('email_notification', {}).get('to_addresses', [])

    if email not in recipients:
        print(f'⚠️  {email} 不在收件人列表中')
        return False

    recipients.remove(email)
    config['email_notification']['to_addresses'] = recipients

    save_config(config)
    print(f'✅ 已刪除收件人: {email}')
    print(f'📊 目前共有 {len(recipients)} 位收件人')

    return True


def test_send(config):
    """測試發送郵件"""
    recipients = config.get('email_notification', {}).get('to_addresses', [])

    if not recipients:
        print('❌ 沒有收件人，無法測試發送')
        return

    print('=' * 70)
    print('📧 測試發送郵件')
    print('=' * 70)
    print(f'收件人: {", ".join(recipients)}')
    print('主旨: [測試] Security AI Platform 郵件系統測試')
    print('內容: 這是一封測試郵件，確認收件人設定正確。')
    print('=' * 70)

    confirm = input('確認發送測試郵件？ (y/n): ')
    if confirm.lower() != 'y':
        print('❌ 已取消發送')
        return

    # 使用send_report_email_v2.py發送測試
    import subprocess
    from datetime import datetime

    # 創建測試報告
    test_md = f"""# 📧 郵件系統測試

**測試時間**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

## 收件人列表

"""
    for i, email in enumerate(recipients, 1):
        test_md += f'{i}. {email}\n'

    test_md += f"""
---

✅ 如果您收到這封郵件，表示郵件系統運作正常！

**Security AI Platform Team**
"""

    # 保存測試報告
    test_file = 'reports/email_test.md'
    with open(test_file, 'w', encoding='utf-8') as f:
        f.write(test_md)

    # 發送郵件
    try:
        result = subprocess.run(
            ['python3', 'send_report_email_v2.py', test_file],
            capture_output=True,
            text=True,
            timeout=30
        )

        if result.returncode == 0:
            print('✅ 測試郵件發送成功！')
            print(result.stdout)
        else:
            print(f'❌ 發送失敗: {result.stderr}')

    except Exception as e:
        print(f'❌ 發送異常: {e}')


def show_usage():
    """顯示使用說明"""
    print("""
📧 郵件收件人管理工具

使用方法：
  python3 manage_email_recipients.py                    # 查看目前收件人
  python3 manage_email_recipients.py list              # 查看目前收件人
  python3 manage_email_recipients.py add <email>       # 新增收件人
  python3 manage_email_recipients.py remove <email>    # 刪除收件人
  python3 manage_email_recipients.py test              # 測試發送郵件

範例：
  python3 manage_email_recipients.py add john@example.com
  python3 manage_email_recipients.py add mary@company.com
  python3 manage_email_recipients.py remove old@example.com
  python3 manage_email_recipients.py test
""")


def main():
    """主程序"""
    # 讀取配置
    try:
        config = load_config()
    except Exception as e:
        print(f'❌ 無法讀取配置文件: {e}')
        return 1

    # 解析命令
    if len(sys.argv) == 1 or sys.argv[1] == 'list':
        # 顯示收件人列表
        show_recipients(config)
        return 0

    elif sys.argv[1] == 'add':
        if len(sys.argv) < 3:
            print('❌ 請提供要新增的郵件地址')
            print('用法: python3 manage_email_recipients.py add <email>')
            return 1

        email = sys.argv[2]
        add_recipient(config, email)
        print('\n📋 更新後的收件人列表:')
        show_recipients(config)
        return 0

    elif sys.argv[1] == 'remove':
        if len(sys.argv) < 3:
            print('❌ 請提供要刪除的郵件地址')
            print('用法: python3 manage_email_recipients.py remove <email>')
            return 1

        email = sys.argv[2]
        remove_recipient(config, email)
        print('\n📋 更新後的收件人列表:')
        show_recipients(config)
        return 0

    elif sys.argv[1] == 'test':
        test_send(config)
        return 0

    elif sys.argv[1] in ['-h', '--help', 'help']:
        show_usage()
        return 0

    else:
        print(f'❌ 未知的命令: {sys.argv[1]}')
        show_usage()
        return 1


if __name__ == '__main__':
    sys.exit(main())

"""Read-only, literal Markdown transcript; never export private tool controls."""
import re


STATES = {'idle': '准备就绪', 'running': '正在生成', 'stopping': '正在停止',
          'completed': '回复完成', 'failed': '回复未完成', 'cancelled': '已停止',
          'interrupted': '上次回复已中断', 'awaiting_approval': '等待人工确认'}


def literal(text):
    # Even a message containing a fence must remain inside its transcript block.
    longest = max((len(part) for part in re.findall(r'`+', text)), default=0)
    fence = '`' * max(3, longest + 1)
    return f'{fence}text\n{text}\n{fence}\n'


def markdown_transcript(row):
    lines = ['# AgentGuard 对话记录', '', literal(row['title']),
             '模型：' + ('DeepSeek' if row['mode'] == 'deepseek' else '历史模型（已停用）'),
             '状态：' + STATES.get(row['state'], '未知状态'),
             '归档：' + ('是' if row.get('archived') else '否'), '',
             '以下内容为保存的对话原文；未完成的回复保留原状态。', '']
    for index, turn in enumerate(row['turns'], 1):
        lines += [f'## 第 {index} 轮', '', '### 用户', '', literal(turn['user']),
                  '### 助手', '', literal(turn['assistant']),
                  '回复状态：' + STATES.get(turn['status'], '未知状态'), '']
        for image in turn.get('images', []):
            lines += ['用户图片（原图保存在本机会话中）：', literal(
                f"{image['name']} / {image['width']}×{image['height']} / SHA256 {image['sha256']}")]
        if turn.get('error'):
            lines += ['提示：', literal(turn['error'])]
        for operation in turn.get('operations', []):
            details = ' / '.join(str(operation.get(key, '')) for key in ('tool', 'path', 'state'))
            lines += ['文件操作：', literal(details)]
        if turn.get('pending_tool'):
            lines += ['待确认操作：尚未执行本次审批后的派发。', '']
    return ('\n'.join(lines) + '\n').encode('utf-8')

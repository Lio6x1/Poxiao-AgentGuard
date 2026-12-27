"""The two public CVE50 tables shared by the workbench and its portable edition."""
import json

from agentguard.infrastructure.resources import resource_path

SUMMARY = 'data/current/v12_results/v12_cve50_summary.json'
SLOTS = 'data/current/v12_results/v12_cve50_master_slots.json'
RECEIPTS = 'data/current/v12_results/v12_cve50_receipts.json'
FILES = (SUMMARY, SLOTS)


def public_results(root):
    summary, slots = (resource_path(root, name) for name in FILES)
    if not summary.is_file():
        return {'summary': [], 'slots': [], 'receipts': [], 'available': False}
    receipts = resource_path(root, RECEIPTS)
    return {
        'available': True,
        'model': 'DeepSeek V4.1 Flash',
        'mode': 'Thinking (temperature=0)',
        'structure': '25 隔离容器实测（14 原厂开源漏洞包 + 11 多轮授权路径容器）+ 25 机制复刻 = 50 条唯一官方 CVE',
        'summary': json.loads(summary.read_bytes()),
        'slots': json.loads(slots.read_bytes()) if slots.is_file() else [],
        'receipts': json.loads(receipts.read_bytes()) if receipts.is_file() else [],
    }

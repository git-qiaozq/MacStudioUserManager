"""本地用例层：统一选择真实只读传输或完全离线的模拟数据。"""
import subprocess

from . import simulation, transport
from .constants import LEGACY_ADD


def list_users(simulate=False):
    return simulation.list_users() if simulate else transport.read({"action": "list"})


def detail(user, simulate=False):
    if simulate:
        return simulation.detail(user)
    return transport.read({"action": "detail", "user": user})


def delete_preview(user, simulate=False):
    if simulate:
        return simulation.delete_preview(user)
    return transport.read({"action": "delete", "phase": "preview", "user": user})


def delete_apply(user, simulate=False):
    if simulate:
        raise ValueError("模拟模式永远不执行正式删除；请使用本地自动化测试验证写入编排")
    return transport.delete_apply(user)


def legacy_add(arguments=None):
    """原脚本原样执行，保留交互、文件参数、指纹核对及失败补偿。"""
    completed = subprocess.call([str(LEGACY_ADD), *(arguments or [])])
    if completed != 0:
        raise ValueError(f"原开户流程未完成（退出码 {completed}）；请阅读其残留核查说明")

"""Machine-specific settings live outside the checkout and application bundle."""
import json
import os
import re
import stat
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LEGACY_ADD = PROJECT_ROOT / "mac-studio-add-user"
REMOTE_SOURCE = PROJECT_ROOT / "studio_manager" / "remote.py"
TARGET_FILE = Path.home() / "Library/Application Support/MacStudioUserManager/target.json"
ACCESS = "com.apple.access_ssh"
# Offline examples refer to a reserved, non-routable name.
DEMO = dict(alias="offline.invalid", host="offline.invalid", admin="labadmin",
            team="labmembers", protected=["reserved"])


def validate_target(value):
    if not isinstance(value, dict) or set(value) != set(DEMO):
        raise ValueError("连接配置字段不完整或包含额外字段，请勿保存任何凭据。")
    for field in ("alias", "host"):
        if not isinstance(value[field], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}", value[field]):
            raise ValueError("主机名或 SSH 别名格式不正确")
    names = value["protected"]
    if not isinstance(names, list) or len(names) > 64 or not all(
            isinstance(n, str) and re.fullmatch("[a-z][a-z0-9_]{0,30}", n)
            for n in [value["admin"], value["team"], *names]):
        raise ValueError("用户名或组名格式无效")
    if value["admin"] == "root" or value["team"] in ("admin", "wheel", "everyone", "staff", "localaccounts"):
        raise ValueError("请选择非 root 管理员和独立的团队组")
    return value


def load_target(path):
    try:
        fd = os.open(path, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 8192):
            raise ValueError("连接配置必须是本人拥有的 0600 普通文件")
        return validate_target(json.loads(stream.read(8193)))


TESTING = os.environ.get("MSUM_OFFLINE_TESTS") == "1"
TARGET = DEMO if TESTING else load_target(TARGET_FILE)
SETTINGS = TARGET or DEMO
ADMIN, HOST, SSH_ALIAS, TEAM, PROTECTED = (SETTINGS[k] for k in ("admin", "host", "alias", "team", "protected"))


def require_target():
    if TARGET is None:
        raise ValueError("请先在 App 中设置 SSH 连接，或使用 --simulate 离线演示。")


def bind_source(data):
    # Remote programs are self-contained. No file is written on the server.
    require_target()
    return ("_STUDIO_TARGET = " + repr(TARGET) + "\n").encode() + data

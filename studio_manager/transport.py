"""受信 SSH 传输：只发送固定引导程序、压缩源码和 JSON 请求，不写远端文件。"""
import base64
import json
import shlex
import subprocess
import sys
import zlib

from .constants import ADMIN, REMOTE_SOURCE, SSH_ALIAS, bind_source

ENV_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
BOOTSTRAP = (
    "import sys,zlib,base64;"
    "d={'__name__':'studio_remote'};"
    "exec(zlib.decompress(base64.b64decode(sys.argv[1])),d);"
    "d['entry']()"
)
PYTHON = ["/usr/bin/python3", "-I", "-B", "-S", "-c", BOOTSTRAP]
SSH_OPTIONS = [
    "-oStrictHostKeyChecking=yes",
    "-oUpdateHostKeys=no",
    "-oControlPath=none",
    "-oClearAllForwardings=yes",
    "-oForwardAgent=no",
    "-oForwardX11=no",
    "-oBatchMode=yes",
    "-oConnectTimeout=10",
    "-oPermitLocalCommand=no",
]


def encoded_request(request):
    return base64.b64encode(
        json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")


def remote_arguments(request):
    """参数可含用户名，但不能变成 shell 代码；远端会再次校验白名单。"""
    code = base64.b64encode(zlib.compress(bind_source(REMOTE_SOURCE.read_bytes()))).decode("ascii")
    command = shlex.join([*PYTHON, code, encoded_request(request)])
    return [
        "/usr/bin/ssh",
        *SSH_OPTIONS,
        "-l", ADMIN,
        SSH_ALIAS,
        command,
    ]


def read(request):
    """执行远端只读查询或预演，返回去敏后的字典。"""
    argv = ["/usr/bin/ssh", "-T", *remote_arguments(request)[1:]]
    try:
        completed = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=90,
        )
    except subprocess.TimeoutExpired:
        raise ValueError("SSH 只读核查超时，未确认结果；请稍后重试，不要执行写操作") from None
    if completed.returncode != 0:
        message = completed.stderr.decode("utf-8", "replace").strip()
        raise ValueError(message or f"SSH 只读核查失败（退出码 {completed.returncode}）")
    try:
        result = json.loads(completed.stdout.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise ValueError("远端返回格式异常，已停止；未执行写操作") from None
    if not isinstance(result, dict) or result.get("schema") != 1:
        raise ValueError("远端返回版本不符，已停止")
    return result


def delete_apply(user):
    """把交互终端交给远端：远端复核、精确确认，再由 sudo 隐藏认证。"""
    if not all(stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr)):
        raise ValueError("正式删除必须直接使用交互终端，不能通过管道或后台执行")
    argv = ["/usr/bin/ssh", "-t", *remote_arguments(
        {"action": "delete", "phase": "apply", "user": user}
    )[1:]]
    result = subprocess.call(argv)
    if result != 0:
        raise ValueError(
            f"删除未完成或结果未确认（SSH 退出码 {result}）。请先用本工具查看详情，"
            "不要重跑删除、终止会话或手工覆盖残留文件"
        )

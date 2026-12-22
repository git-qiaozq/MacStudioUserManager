"""App transport. Only the initial request goes through Python. For interactive
operations exec replaces this process with SSH before the first prompt."""
import base64
import json
import os
import runpy
import shlex
import subprocess
import sys
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE if (HERE / "studio_manager").is_dir() else HERE.parent
sys.path.insert(0, str(ROOT))
from studio_manager import transport
from studio_manager.constants import ADMIN, HOST, LEGACY_ADD, SSH_ALIAS, bind_source

add = runpy.run_path(str(LEGACY_ADD))
require = add["require"]

# Only the remote side needs a tty. Disable echo before the interactive script
# starts, including during transitions between confirmation, sudo and sysadminctl.
QUIET_TTY = (
    "import termios;"
    "m=termios.tcgetattr(0);"
    "m[3]&=~(termios.ECHO|termios.ECHONL);"
    "termios.tcsetattr(0,termios.TCSAFLUSH,m);"
)


def ssh_command(program, args, interactive):
    command = list(program)
    if interactive:
        command[-1] = QUIET_TTY + command[-1]
    return ["/usr/bin/ssh", "-tt" if interactive else "-T", "-e", "none",
            *transport.SSH_OPTIONS, "-l", ADMIN, SSH_ALIAS, shlex.join([*command, *args])]


def create_command(user, name, line, fingerprint, interactive):
    program = bind_source(LEGACY_ADD.read_bytes()) + b"\n" + (HERE / "create_home.py").read_bytes()
    source = base64.b64encode(zlib.compress(program)).decode()
    payload = transport.encoded_request([user, name, line.decode(), fingerprint])
    return ssh_command(add["PY"], [source, payload, "apply" if interactive else "preview"], interactive)


def preview(user, name, line, fp, demo):
    if not demo:
        result = subprocess.run(create_command(user, name, line, fp, False),
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=90)
        if result.returncode:
            message = result.stderr.decode("utf-8", "replace").strip()
            raise ValueError(message[:1000] or "远端预检失败，请检查 SSH 连接")
        require(f"{ADMIN}@{HOST} → 标准账户 {user}（{name}）".encode() in result.stdout
                and f"请与同事独立核对指纹 {fp}".encode() in result.stdout,
                "未收到预期的主机、账户和公钥指纹，已停止")
    return {"user": user, "name": name, "fingerprint": fp, "demo": demo, "host": HOST}


def restore_command(user, name, line, fp, receipt, token=None):
    # The audit backend is kept separate from the legacy provisioner's globals.
    program = (bind_source(LEGACY_ADD.read_bytes()) + b"\n" + (HERE / "create_home.py").read_bytes()
               + b"\naudit = {'__name__': 'studio_audit'}\nexec("
               + repr(bind_source(transport.REMOTE_SOURCE.read_bytes())).encode() + b", audit)\n"
               + (HERE / "restore.py").read_bytes())
    source = base64.b64encode(zlib.compress(program)).decode()
    payload = transport.encoded_request(dict(user=user, name=name, line=line.decode(),
                                             fingerprint=fp, receipt=receipt, token=token))
    phase = "apply" if token is not None else "preview"
    return ssh_command(add["PY"], [source, payload, phase], token is not None)


def development(request):
    action = request["action"]
    options = dict(request.get("development") or {})
    options["action"] = action
    python = ["/usr/bin/python3", "-I", "-B", "-S", "-c", transport.BOOTSTRAP]
    program = (b"audit = {'__name__': 'studio_audit'}\nexec("
               + repr(bind_source(transport.REMOTE_SOURCE.read_bytes())).encode() + b", audit)\n"
               + b"WORKER = " + repr((HERE / "dev_worker.py").read_text()).encode() + b"\n"
               + b"PYTHON = " + repr(python).encode() + b"\n"
               + (HERE / "dev_environment.py").read_bytes())
    source = base64.b64encode(zlib.compress(program)).decode()
    interactive = action in ("devApply", "devStatus")
    argv = ssh_command(python, [source, transport.encoded_request(options), "ssh"], interactive)
    if interactive:
        return argv
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=150)
    if result.returncode:
        for line in result.stdout.splitlines():
            if line.startswith(b"STUDIO_DEV "):
                raise ValueError(json.loads(line[11:]).get("message", "环境检查失败"))
        raise ValueError("无法检查开发环境，请确认 SSH 连接")
    return json.loads(result.stdout)


def prepare(request):
    action = request["action"]
    user = add["check_user"](request["user"])
    demo = request["demo"]
    require(type(demo) is bool, "缺少运行模式")
    if action in ("devInfo", "devUpdates", "devPlan", "devStatus", "devApply"):
        require(not demo and user == ADMIN, "仅支持管理员的真实连接")
        return development(request)
    if action == "verify":
        require(not demo, "演示模式不核验远端")
        operation = request["operation"]
        require(operation in ("cleanup", "delete", "create"), "核验类型不符")
        query = {"action": "verify", "operation": operation, "user": user}
        if operation == "create":
            query.update(name=request["name"], fingerprint=request["fingerprint"])
        else:
            query.update(uid=request["uid"], guid=request["guid"], home_digest=request["homeDigest"])
        return transport.read(query)
    if action in ("restorePreview", "restore"):
        require(not demo, "离线演示不允许恢复")
        receipt = request["receipt"]
        name = receipt["name"]
        require(receipt["user"] == user and receipt["host"] == HOST and request["name"] == name,
                "封存记录不匹配")
        line, fp = add["validate"](user, name, request["key"].encode())
        if action == "restore":
            token = request.get("snapshot")
            require(fp == request.get("fingerprint") and isinstance(token, str) and len(token) == 64,
                    "缺少恢复预演或指纹已变化")
            return restore_command(user, name, line, fp, receipt, token)
        result = subprocess.run(restore_command(user, name, line, fp, receipt),
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=90)
        if result.returncode:
            raise ValueError(result.stderr.decode("utf8", "replace").strip()[:1000] or "恢复预演失败")
        plan = json.loads(result.stdout)
        require(plan["fingerprint"] == fp and plan["user"] == user and plan["host"] == HOST
                and plan["oldUID"] == receipt["uid"] and plan["newUID"] > plan["oldUID"],
                "恢复预演身份异常")
        return plan
    if action in ("preview", "create"):
        name = request["name"] or user
        line, fp = add["validate"](user, name, request["key"].encode())
        if action == "preview":
            return preview(user, name, line, fp, demo)
        require(not demo and request["fingerprint"] == fp, "模拟模式或公钥指纹变化，已停止")
        return create_command(user, name, line, fp, True)
    require(action in ("delete", "cleanup", "cleanupPreview") and not demo, "无效的操作或模拟模式")
    receipt = None
    if action in ("cleanup", "cleanupPreview"):
        marker = Path.home() / "Library/Application Support/MacStudioUserManager/Incomplete" / user
        try:
            receipt = add["read_file"](marker, 64).decode("ascii")
        except FileNotFoundError:
            pass
        if action == "cleanupPreview":
            return transport.read({"action": "delete", "phase": "preview", "user": user,
                                   "failed_token": receipt})
        require(receipt and len(receipt) == 64, "无匹配的开户失败记录")
    token = request["snapshot"]
    require(isinstance(token, str) and len(token) == 64, "缺少删除预演快照")
    payload = {"action": "delete", "phase": "apply", "user": user, "preview_digest": token}
    if receipt:
        payload["failed_token"] = receipt
    source = base64.b64encode(zlib.compress(bind_source(transport.REMOTE_SOURCE.read_bytes()))).decode()
    return ssh_command(transport.PYTHON, [source, transport.encoded_request(payload)], True)


if __name__ == "__main__":
    try:
        result = prepare(json.loads(sys.stdin.buffer.readline(65536)))
        if isinstance(result, list):
            os.execv(result[0], result)
        print(json.dumps(result, ensure_ascii=False))
    except subprocess.TimeoutExpired:
        sys.exit("只读预检超时，请检查连接后重试。")
    except ValueError as exc:
        message = str(exc)
        if message.endswith("家目录或集中公钥路径已存在"):
            message = "HOME目录或集中公钥路径已存在。如需迁移已封存的数据，请使用「恢复账户」。"
        sys.exit(message if message.startswith("已停止：") else "已停止：" + message)
    except Exception:
        sys.exit("请求或工具运行异常，请检查输入和本机环境。")

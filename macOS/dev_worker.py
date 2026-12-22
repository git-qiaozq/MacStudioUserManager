"""Runs only as the target user. Never source an existing shell profile."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

PREFIX = Path('/opt/homebrew')
STATE = '.studio-dev'
SOURCE = b'[[ -r "$HOME/.studio-dev/env.zsh" ]] && source "$HOME/.studio-dev/env.zsh"'
HEADER = '# MacStudioUserManager v1: '


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def check_dir(path):
    s = path.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid() and not s.st_mode & 0o022,
            '目录属主、权限或链接异常')


def safe_folder(home, *parts):
    cur = home
    for part in parts:
        cur = cur / part
        cur.mkdir(mode=0o700, exist_ok=True)
        check_dir(cur)
    return cur


def read_owned(path, limit=65536):
    fd = os.open(path, os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and s.st_nlink == 1
                and not s.st_mode & 0o022 and s.st_size <= limit, '配置文件权限、类型或大小异常')
        data = stream.read(limit+1)
        require(len(data) <= limit, '配置文件过大')
        return data


def exists(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def profile(tools):
    lines = [HEADER + ','.join(sorted(tools)),
             'typeset -U path', 'path=(/opt/homebrew/bin /opt/homebrew/sbin $path)']
    if 'openjdk' in tools:
        lines.extend(['export JAVA_HOME=/opt/homebrew/opt/openjdk/libexec/openjdk.jdk/Contents/Home',
                      'path=("$JAVA_HOME/bin" $path)'])
    if 'go' in tools:
        lines.append('path=("$HOME/go/bin" $path)')
    if 'uv' in tools:
        lines.append('path=("$HOME/.local/bin" $path)')
    if 'fnm' in tools:
        lines.append('if [[ -o interactive && -x /opt/homebrew/bin/fnm ]]; then eval "$(/opt/homebrew/bin/fnm env --shell zsh)"; fi')
    if 'colima' in tools:
        lines.extend(['if [[ -z "${DOCKER_HOST:-}" && -z "${DOCKER_CONTEXT:-}" ]]; then',
                      '  export DOCKER_HOST="unix://$HOME/.colima/default/docker.sock"', 'fi'])
    lines.append('export PATH')
    return ('\n'.join(lines) + '\n').encode()


def installed(home, catalog):
    folder = home / STATE
    if not exists(folder):
        return set()
    check_dir(folder)
    path = folder / 'env.zsh'
    if not exists(path):
        return set()
    body = read_owned(path)
    names = set(body.split(b'\n', 1)[0].decode().removeprefix(HEADER).split(','))
    require(names <= set(catalog) and body == profile(names), '托管配置已被修改，未覆盖')
    return names


def attach(path):
    # Append a single fixed include. Never rewrite arbitrary shell configuration.
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_APPEND | os.O_NONBLOCK | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'r+b') as stream:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and s.st_nlink == 1
                and not s.st_mode & 0o022 and s.st_size <= 1048576, 'Shell 配置文件异常，已停止')
        body = stream.read(1048577)
        require(len(body) <= 1048576, 'Shell 配置文件过大')
        if SOURCE not in body.splitlines():
            stream.write(b'\n' + SOURCE + b'\n')
            stream.flush()
            os.fsync(fd)


def configure(home, tools, catalog):
    prior = installed(home, catalog)
    combined = prior | set(tools)
    for shell in ('.zprofile', '.zshrc'):
        if exists(home / shell):
            read_owned(home / shell, 1048576)
    plugins = combined & {'docker-compose', 'docker-buildx'}
    if plugins:
        folder = safe_folder(home, '.docker', 'cli-plugins')
        for name in sorted(plugins):
            target = PREFIX / 'opt' / name / 'bin' / name
            link = folder / name
            require(os.access(target, os.X_OK), 'Docker 插件不可用')
            if exists(link):
                require(link.is_symlink() and link.resolve() == target.resolve(), '已有其他 Docker 插件，未覆盖')
            else:
                link.symlink_to(target)
    folder = safe_folder(home, STATE)
    if prior != combined:
        with tempfile.NamedTemporaryFile(dir=folder, delete=False) as f:
            f.write(profile(combined))
            f.flush()
            os.fsync(f.fileno())
        os.replace(f.name, folder / 'env.zsh')
    for name in ('.zprofile', '.zshrc'):
        attach(home / name)
    require(installed(home, catalog) == combined and attached(home), '环境配置回读失败')


def attached(home):
    return all(exists(home / name) and SOURCE in read_owned(home / name, 1048576).splitlines()
               for name in ('.zprofile', '.zshrc'))


def vm_config(home):
    file = home / '.colima/default/colima.yaml'
    if not exists(file):
        return None
    check_dir(home / '.colima')
    check_dir(file.parent)
    raw = read_owned(file, 262144).decode('utf8')
    # Only inspect the top-level resource limits, never expose user YAML or env.
    return dict(re.findall(r'^(cpu|memory|disk|runtime):[ \t]*["\']?([A-Za-z0-9._-]+)', raw, re.M))


def docker_ready(home):
    sock = home / '.colima/default/docker.sock'
    if not exists(sock) or not stat.S_ISSOCK(sock.lstat().st_mode):
        return False
    exe = PREFIX / 'bin/docker'
    if not os.access(exe, os.X_OK):
        return False
    result = subprocess.run([str(exe), '--host', 'unix://' + str(sock), 'version',
                             '--format', '{{.Server.Version}}'], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=15)
    return result.returncode == 0 and bool(result.stdout.strip())


def start_vm(home, options):
    if docker_ready(home):
        return
    vm = vm_config(home)
    cmd = [str(PREFIX / 'bin/colima'), 'start', '--activate=false']
    if vm is None:
        require(not exists(home / '.colima' / 'default'), '已有 Colima 数据但配置缺失，未启动')
        cmd += ['--runtime', 'docker', '--vm-type', 'vz', '--cpu', str(options['cpu']),
                '--memory', str(options['memory']), '--disk', str(options['disk'])]
    else:
        require(vm.get('runtime') == 'docker', '已有非 Docker 实例，未更改')
    result = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=900)
    require(result.returncode == 0 and docker_ready(home), 'Colima 启动或 Docker 验证失败，请核查网络及虚拟化环境')


def inspect(home, catalog):
    tools = installed(home, catalog)
    vm = vm_config(home)
    resources = ''
    if vm:
        vals = [vm.get(k, '') for k in ('cpu', 'memory', 'disk')]
        if all(v.isdigit() and len(v) < 7 for v in vals):
            resources = f'{vals[0]} 核 · {vals[1]} GiB · {vals[2]} GiB'
    if docker_ready(home):
        state = '运行中'
    elif vm is None:
        state = '未初始化'
    elif vm.get('runtime') != 'docker':
        state = '其他运行时'
    else:
        state = '未运行或未响应'
    return dict(tools=sorted(tools), attached=bool(tools and attached(home)),
                docker=state, resources=resources)


def main(req):
    uid = req['uid']
    require(uid >= 501 and os.getuid() == os.geteuid() == uid and os.getgid() == 20, '运行身份不符')
    home = Path(os.environ['HOME'])
    require(home == Path('/Users') / req['user'], 'HOME目录不符')
    check_dir(home)
    require([home.stat().st_dev, home.stat().st_ino] == req['identity'], 'HOME目录身份已变化')
    os.umask(0o077)
    if req['apply']:
        for tool in req['tools']:
            binary = PREFIX / req['catalog'][tool]
            require(binary.is_file() and os.access(binary, os.X_OK), '当前用户无法执行 ' + tool)
        configure(home, req['tools'], req['catalog'])
        if req['start']:
            start_vm(home, req)
    result = inspect(home, req['catalog'])
    if req['apply']:
        require(result['attached'] and set(req['tools']) <= set(result['tools']), '用户配置复核失败')
        require(not req['start'] or result['docker'] == '运行中', 'Docker 启动后复核未通过')
    return result


if __name__ == '__main__':
    try:
        print(json.dumps(main(json.loads(sys.argv[1])), ensure_ascii=False))
    except ValueError as e:
        print(json.dumps({'error': str(e)}, ensure_ascii=False))
    except subprocess.TimeoutExpired:
        print(json.dumps({'error': '工具响应超时，请重新检查状态'}))
    except OSError:
        print(json.dumps({'error': '无法安全访问配置或执行程序，请检查权限与链接'}))

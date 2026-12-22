"""Remote developer environment manager. Only the fixed catalogue may be run."""
import base64
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys

if "audit" in globals():
    ADMIN, HOST = audit["ADMIN"], audit["HOST"]
else:
    from studio_manager.constants import ADMIN, HOST
PREFIX = Path('/opt/homebrew')
BREW = PREFIX / 'bin/brew'
# Formula to expected executable, relative to the Homebrew prefix.
TOOLS = {
    'git': 'bin/git', 'go': 'bin/go', 'openjdk': 'opt/openjdk/bin/java', 'maven': 'bin/mvn',
    'python': 'bin/python3', 'uv': 'bin/uv', 'node': 'bin/node', 'fnm': 'bin/fnm',
    'docker': 'bin/docker', 'docker-compose': 'opt/docker-compose/bin/docker-compose',
    'docker-buildx': 'opt/docker-buildx/bin/docker-buildx', 'colima': 'bin/colima'
}
DEPS = {'maven': 'openjdk', 'docker-compose': 'docker', 'docker-buildx': 'docker', 'colima': 'docker'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def version(value):
    return isinstance(value, str) and bool(re.fullmatch('[0-9][a-zA-Z0-9._+-]{0,48}', value))


def installed():
    result = {}
    for name, binary in TOOLS.items():
        p = PREFIX / binary
        if not p.is_file() or not os.access(p, os.X_OK):
            continue
        try:
            formula, release, *_ = p.resolve(strict=True).relative_to(PREFIX / 'Cellar').parts
        except (ValueError, OSError, RuntimeError):
            continue
        if (formula == name or (name == 'python' and formula.startswith('python@'))) and version(release):
            result[name] = release
    return result


def brew_uid():
    uid = pwd.getpwnam(ADMIN).pw_uid
    require(uid >= 501 and BREW.is_file() and os.access(BREW, os.X_OK), '未检测到管理员维护的 Homebrew')
    for p in (PREFIX, PREFIX / 'bin', BREW, PREFIX / 'Cellar'):
        s = p.lstat()
        require(s.st_uid == uid and not stat.S_ISLNK(s.st_mode) and not s.st_mode & 0o002
                and (not s.st_mode & 0o020 or s.st_gid == 80), 'Homebrew 属主或权限异常')
    return uid


def environment(user):
    return {'HOME': '/Users/' + user, 'USER': user, 'LOGNAME': user, 'SHELL': '/bin/zsh',
            'PATH': '/opt/homebrew/bin:/opt/homebrew/sbin:/usr/bin:/bin:/usr/sbin:/sbin',
            'LC_ALL': 'en_US.UTF-8', 'HOMEBREW_NO_AUTO_UPDATE': '1', 'HOMEBREW_NO_ANALYTICS': '1',
            'HOMEBREW_NO_INSTALL_UPGRADE': '1', 'HOMEBREW_NO_INSTALL_CLEANUP': '1',
            'HOMEBREW_NO_ENV_HINTS': '1', 'HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK': '1'}


def as_user(user, uid, argv, timeout):
    info = pwd.getpwnam(user)
    require(uid >= 501 and info.pw_uid == uid and pwd.getpwuid(uid).pw_name == user
            and info.pw_gid == 20 and info.pw_dir == '/Users/' + user, '用户身份或 HOME目录变化')
    opts = {}
    if os.geteuid() == 0:
        opts = dict(user=uid, group=20, extra_groups=os.getgrouplist(user, 20))
    else:
        require(os.getuid() == os.geteuid() == uid, '执行身份不符')
    return subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, cwd='/', env=environment(user),
                          start_new_session=True, timeout=timeout, **opts)


def brew(verb, packages):
    uid = brew_uid()
    require(verb in ('install', 'upgrade') and packages and
            set(packages) <= TOOLS.keys(), '无效软件包')
    return as_user(ADMIN, uid, [str(BREW), verb, '--formula', *packages], 1800)


def updates(current):
    if not current:
        return {}
    # No named arguments: brew outdated otherwise returns nonzero for available updates.
    result = as_user(ADMIN, brew_uid(), [str(BREW), 'outdated', '--formula', '--json=v2'], 120)
    require(result.returncode == 0, 'Homebrew 版本检查失败，请检查网络和软件源')
    result_map = {}
    for row in json.loads(result.stdout)['formulae']:
        name = row['name']
        if name.startswith('python@'):
            if current.get('python') not in row.get('installed_versions', []):
                continue
            name = 'python'
        if name in current and version(row['current_version']):
            result_map[name] = row['current_version']
    return result_map


def system_git():
    if os.geteuid() == 0:
        return None
    try:
        uid = os.getuid()
        if as_user(ADMIN, uid, ['/usr/bin/xcode-select', '-p'], 5).returncode == 0:
            result = as_user(ADMIN, uid, ['/usr/bin/git', '--version'], 5)
            parts = result.stdout.decode('ascii', 'replace').split()
            if result.returncode == 0 and len(parts) >= 3 and version(parts[2]):
                return parts[2]
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return None


def inventory(b, check_updates=False):
    b.check_admin()
    accounts = []
    groups = b.group_records()
    team = audit['group_by_name'](groups, audit['TEAM'])
    rows = b.all_user_records()
    for row in rows:
        names = row.get('RecordName', [])
        if not names or not row.get('UniqueID'):
            continue
        uid = int(row['UniqueID'][0])
        if uid < 501:
            continue
        user = ADMIN if ADMIN in names else names[0]
        guid = (row.get('GeneratedUID') or [''])[0].upper()
        if user != ADMIN and (user not in team['members'] and guid not in team['uuids']):
            continue
        try:
            audit['check_user'](user)
            require(guid and (user == ADMIN or names == [user]), '用户名存在别名')
            require(row.get('UserShell') == ['/bin/zsh'] and row.get('PrimaryGroupID') == ['20']
                    and row.get('NFSHomeDirectory') == ['/Users/' + user], '账户目录或登录 Shell 不符')
            require(sum(str(uid) in x.get('UniqueID', []) or guid in
                        [v.upper() for v in x.get('GeneratedUID', [])] for x in rows) == 1, '账户身份冲突')
            b.validate_pwd_identity(user, uid, 20, '/Users/' + user)
            if user != ADMIN:
                require(b.is_member(user, audit['TEAM']) and not b.is_member(user, 'admin'), '团队身份不符')
            h = b.home_info(user)
            require(h['uid'] == uid and h['gid'] == 20 and not h['mode'] & 0o022, 'HOME目录权限异常')
            accounts.append(dict(user=user, name=(row.get('RealName') or [user])[0], uid=uid, guid=guid,
                                 identity=[h['dev'], h['ino']]))
        except (OSError, ValueError):
            continue
    current = installed()
    try:
        brew_uid()
        ready = True
    except (ValueError, OSError, KeyError):
        ready = False
    return dict(host=HOST, tools=current, systemGit=system_git(), updates=updates(current) if check_updates else {},
                accounts=sorted(accounts, key=lambda x: x['uid']), ready=ready, cpu=os.cpu_count() or 1,
                memory=int(b.run('/usr/sbin/sysctl', '-n', 'hw.memsize')) // 1024**3)


def plan(data, info, status=False):
    tools, targets, upgrade, start = (data[k] for k in ('tools', 'users', 'upgrade', 'start'))
    require(isinstance(tools, list) and len(tools) == len(set(tools)) and set(tools) <= TOOLS.keys()
            and type(upgrade) is bool and type(start) is bool, '工具或选项无效')
    require(isinstance(targets, list) and len(targets) == len(set(targets)) <= 64, '用户列表无效')
    require(all(type(data[k]) is int and lo <= data[k] <= hi for k, lo, hi in
                [('cpu', 1, 16), ('memory', 1, 32), ('disk', 10, 500)]), '虚拟机资源参数超出范围')
    users = [item for item in info['accounts'] if item['user'] in targets]
    require(len(users) == len(targets) and data.get('identities') == [[a['user'], a['guid']] for a in users],
            '目标账户身份、组或 HOME目录有变化，请刷新')
    require(not status or (users and not tools and not start and not upgrade), '状态请求不能包含部署操作')
    require(status or (info['ready'] and tools), '请检查 Homebrew 状态并选择工具')
    require(not start or ('colima' in tools and users and data['cpu'] <= info['cpu']
                           and data['memory'] < info['memory']), '请核对 Colima、用户和资源配置')
    selected = sorted(set(tools) | {DEPS[k] for k in tools if k in DEPS})
    current = info['tools']
    missing = [k for k in selected if k not in current]
    upgrading = [k for k in selected if k in current and upgrade]
    plan = dict(host=HOST, tools=selected, accounts=users, install=missing, upgrade=upgrading, start=start,
                cpu=data['cpu'], memory=data['memory'], disk=data['disk'],
                versions={k: current[k] for k in selected if k in current})
    plan['token'] = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
    return plan


def event(kind, **extra):
    print('\nSTUDIO_DEV ' + json.dumps(dict(kind=kind, **extra), ensure_ascii=True), flush=True)


def checked_actor(b, target):
    user, uid = target['user'], target['uid']
    row = b.user_record(user)
    require(row.get('UniqueID') == [str(uid)] and row.get('GeneratedUID', [''])[0].upper() == target['guid']
            and row.get('UserShell') == ['/bin/zsh'] and row.get('NFSHomeDirectory') == ['/Users/' + user],
            '用户身份变化')
    b.validate_pwd_identity(user, uid, 20, '/Users/' + user)
    h = b.home_info(user)
    require([h['dev'], h['ino']] == target['identity'] and h['uid'] == uid and h['gid'] == 20
            and not h['mode'] & 0o022, 'HOME目录身份变化')
    if user != ADMIN:
        require(b.is_member(user, audit['TEAM']) and not b.is_member(user, 'admin')
                and audit['TEAM'] in audit['direct_groups'](user, target['guid'], b.group_records()),
                '团队身份变化')


def worker(b, account, spec, apply):
    checked_actor(b, account)
    args = {k: spec[k] for k in ('tools', 'cpu', 'memory', 'disk', 'start')}
    args.update(user=account['user'], uid=account['uid'], identity=account['identity'],
                catalog=TOOLS, apply=apply)
    result = as_user(account['user'], account['uid'],
                     ['/usr/bin/python3', '-I', '-B', '-S', '-c', WORKER, json.dumps(args)], 960)
    require(result.returncode == 0, '用户环境检查失败')
    state = json.loads(result.stdout)
    require('error' not in state, str(state.get('error', ''))[:120])
    require(set(state['tools']) <= TOOLS.keys() and state['docker'] in
            ('运行中','未初始化','未运行或未响应','其他运行时') and type(state['attached']) is bool
            and len(state['resources']) < 80, '环境状态格式异常')
    checked_actor(b, account)
    return {k: state[k] for k in ('tools','attached','docker','resources')}


def execute(b, spec, status):
    if not status:
        for verb, names in [('install', spec['install']), ('upgrade', spec['upgrade'])]:
            if not names:
                continue
            event('progress', message=('正在安装 ' if verb == 'install' else '正在升级 ') + ', '.join(names))
            result = brew(verb, names)
            require(result.returncode == 0, 'Homebrew 操作未完成，部分依赖可能已改变。请刷新核查')
        current = installed()
        require(all(k in current for k in spec['tools']), '部分工具未通过安装复核，未初始化用户')
        event('global', versions=current)
    errors = 0
    for account in spec['accounts']:
        user = account['user']
        event('progress', message=('正在检查 ' if status else '正在配置 ') + user)
        try:
            event('account', user=user, **worker(b, account, spec, not status))
        except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as e:
            errors += 1
            event('account', user=user, error=str(e) if type(e) is ValueError else '执行或回读失败，请核查环境')
    event('done', token=spec['token'], errors=errors)


def main():
    code, encoded, phase = sys.argv[1:]
    data = json.loads(base64.b64decode(encoded))
    b = audit['RealBackend']()
    require(b.hostname() == HOST, '主机身份不符')
    if phase == 'root':
        require(os.geteuid() == 0 and sys.stdin.isatty() and b.validate_sudo_identity() == ADMIN,
                '管理员验证失败')
    else:
        require(phase == 'ssh' and os.getuid() == os.geteuid() != 0, '连接身份不符')
    action = data['action']
    require(action in ('devInfo', 'devUpdates', 'devPlan', 'devStatus', 'devApply'), '无效操作')
    info = inventory(b, action == 'devUpdates')
    if action in ('devInfo','devUpdates'):
        print(json.dumps(info, ensure_ascii=False))
        return
    status = action == 'devStatus'
    spec = plan(data, info, status)
    if action == 'devPlan':
        print(json.dumps(spec, ensure_ascii=False))
        return
    require(sys.stdin.isatty(), '需要安全交互通道')
    if status and phase == 'ssh':
        data['token'] = spec['token']
    require(data.get('token') == spec['token'], '部署预演已过期，账户或软件版本有变化')
    if phase == 'ssh' and any(a['user'] != ADMIN for a in spec['accounts']):
        encoded = base64.b64encode(json.dumps(data).encode()).decode()
        event('auth')
        os.execv('/usr/bin/sudo', ['sudo', '-k', '-p', 'STUDIO_DEV_PASSWORD:', '--',
                                   *PYTHON, code, encoded, 'root'])
    execute(b, spec, status)


def entry():
    try:
        main()
    except (Exception, KeyboardInterrupt, EOFError) as error:
        message = str(error) if type(error) is ValueError else '远端检查超时或未完成，请核实连接及软件状态'
        event('error', message=message[:250])
        raise SystemExit(1)

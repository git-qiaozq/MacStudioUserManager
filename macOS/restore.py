"""App-only recovery extension. Loaded after the reviewed creation helpers.
audit is the existing remote read-only identity and path checker in an isolated
namespace. All paths, target UID and account settings are derived on the host.
"""
import ctypes

ARCHIVES = USERS / '.StudioRecovery'
WORK = 'Recovered Documents'
SKIP_NAMES = {'library', 'keychains', 'launchagents', 'launchdaemons', 'id_rsa',
              'id_ed25519', 'id_dsa', 'id_ecdsa', 'authorized_keys', 'credentials',
              'private keys', 'ssh', 'login items'}
SKIP_SUFFIXES = ('.app', '.key', '.pem', '.p12', '.pfx', '.ppk', '.keychain',
                 '.keychain-db', '.mobileconfig', '.kdbx', '.plugin', '.bundle')
FRAME = 'STUDIO_RESTORE_'


def progress(code):
    print('\n' + FRAME + code, flush=True)


def owner_stamp(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def inventory(root, old_uid, owner=0):
    """Only metadata during audit. No private file names cross the SSH boundary."""
    base = root.lstat()
    require(stat.S_ISDIR(base.st_mode) and base.st_uid == owner and
            stat.S_IMODE(base.st_mode) == 0o700, '旧目录封存状态已变化')
    entries, skipped, total = [], 0, 0
    stamp = hashlib.sha256()
    layout = hashlib.sha256()

    def visit(directory, relative, allowed):
        nonlocal skipped, total
        for leaf in sorted(os.listdir(directory)):
            rel = relative / leaf
            meta = os.stat(leaf, dir_fd=directory, follow_symlinks=False)
            require(meta.st_dev == base.st_dev, '旧目录包含其他挂载，请先人工核查')
            stamp.update(repr((str(rel), owner_stamp(meta))).encode('utf8', 'surrogateescape'))
            layout.update(repr((str(rel), meta.st_mode, meta.st_uid, meta.st_gid,
                                meta.st_size if stat.S_ISREG(meta.st_mode) else None)).encode('utf8', 'surrogateescape'))
            name = leaf.casefold()
            include = (allowed and meta.st_uid == old_uid and not name.startswith('.')
                       and name not in SKIP_NAMES and not name.endswith(SKIP_SUFFIXES))
            if stat.S_ISDIR(meta.st_mode):
                child = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                try:
                    require(owner_stamp(os.fstat(child)) == owner_stamp(meta), '目录身份变化')
                    visit(child, rel, include)
                    require(owner_stamp(os.fstat(child)) == owner_stamp(meta), '目录内容变化')
                finally:
                    os.close(child)
            elif stat.S_ISREG(meta.st_mode):
                total += meta.st_size
                if include and meta.st_nlink == 1 and not meta.st_mode & (stat.S_ISUID | stat.S_ISGID):
                    entries.append((rel, owner_stamp(meta)))
                else:
                    skipped += 1
            elif stat.S_ISLNK(meta.st_mode):
                skipped += 1
            else:
                raise ValueError('发现特殊设备、套接字或管道，无法完整备份')

    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        require(owner_stamp(os.fstat(fd)) == owner_stamp(base), '目录身份变化')
        visit(fd, Path(), True)
    finally:
        os.close(fd)
    require(owner_stamp(root.lstat()) == owner_stamp(base), '旧目录在检查期间发生变化')
    return dict(count=len(entries), size=sum(x[1][6] for x in entries), skipped=skipped,
                total=total, digest=stamp.hexdigest(), layout=layout.hexdigest()), entries


def native_call(name, source, target, flags):
    lib = ctypes.CDLL(None, use_errno=True)
    fn = getattr(lib, name)
    fn.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
    fn.restype = ctypes.c_int
    if fn(os.fsencode(source), os.fsencode(target), flags) != 0:
        raise OSError(ctypes.get_errno(), name + ' failed')


def move_exclusive(source, target):
    native_call('renamex_np', source, target, 4)  # RENAME_EXCL


def checked_copy(source, target, stamp, uid, gid):
    """Create a fresh private data file, never copy executable bits, ACL or xattrs."""
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as src:
        require(owner_stamp(os.fstat(fd)) == stamp, '源文件已变化')
        head = src.read(8192)
        if b'PRIVATE KEY' + b'-' * 5 in head or b'PuTTY-User-Key-File-' in head:
            return False
        src.seek(0)
        before = hashlib.sha256()
        after = hashlib.sha256()
        out = os.open(target, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(out, 'w+b') as dst:
            for block in iter(lambda: src.read(1024 * 1024), b''):
                before.update(block)
                dst.write(block)
            dst.flush()
            os.fsync(out)
            dst.seek(0)
            for block in iter(lambda: dst.read(1024 * 1024), b''):
                after.update(block)
            require(before.digest() == after.digest() and owner_stamp(os.fstat(fd)) == stamp
                    and os.fstat(out).st_size == stamp[6], '迁移文件核验失败')
            os.fchown(out, uid, gid)
            os.fchmod(out, 0o600)
            s = os.fstat(out)
            require((s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode)) == (uid, gid, 0o600),
                    '迁移文件权限核验失败')
    return True


def stage_files(source, target, entries, uid, gid):
    target.mkdir(mode=0o700)
    folders = {target}
    copied = 0
    for rel, stamp in entries:
        folder = target
        for part in rel.parts[:-1]:
            folder = folder / part
            if folder not in folders:
                folder.mkdir(mode=0o700)
                folders.add(folder)
        if checked_copy(source / rel, target / rel, stamp, uid, gid):
            copied += 1
    for folder in sorted(folders, key=lambda p: len(p.parts), reverse=True):
        os.chown(folder, uid, gid, follow_symlinks=False)
        s = folder.lstat()
        require(stat.S_ISDIR(s.st_mode) and (s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode)) ==
                (uid, gid, 0o700), '迁移目录权限异常')
    return copied


def allocate_uid(used, old_uid, output):
    busy = set()
    lines = output.splitlines()
    require(lines, '未取得进程身份')
    for line in lines:
        fields = line.split()
        require(len(fields) == 2 and all(f.isdigit() for f in fields), '无法核实进程身份')
        busy.update(map(int, fields))
    start = max([old_uid, 500] + [x for x in used if 501 <= x <= 60000]) + 1
    for uid in range(start, 60001):
        if uid in used or uid in busy:
            continue
        try:
            pwd.getpwuid(uid)
        except KeyError:
            return uid
    raise ValueError('未找到可用的新 UID')


def inspect_restore(b, data):
    u, name, fp = data['user'], data['name'], data['fingerprint']
    receipt = data['receipt']
    old = receipt['uid']
    guid = receipt['guid']
    require(b.hostname() == HOST == receipt['host'] and u == receipt['user']
            and name == receipt['name'] and u not in (ADMIN, 'root') and u not in PROTECTED
            and type(old) is int and 501 <= old < 60000
            and re.fullmatch('[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}', guid),
            '不符合恢复条件的账户或主机')
    b.check_admin()
    for directory in [*reversed(KEYS.parents), KEYS, USERS, POLICY.parent]:
        trusted(directory)
    require(not b.account_exists(u) and not b.uid_cached(old), '同名账户、原 UID 或其缓存仍存在')
    require(inspect_path(KEYS / u) is None, '集中公钥路径已存在')
    h = b.home_info(u)
    require((h['uid'], h['gid'], h['mode']) == (0, 0, 0o700)
            and h['dev'] == USERS.lstat().st_dev and audit['home_digest'](h) == receipt['homeDigest'],
            '旧 HOME目录身份、权限或 ACL 与封存记录不符')
    expected = {'user': {'RecordName': [u], 'GeneratedUID': [guid], 'UniqueID': [str(old)]}, 'home': h}
    audit['deleted_identity_matches'](b, expected)
    require(not audit['direct_groups'](u, guid, b.group_records()), '原身份仍有直接组关系')
    activity = b.activity(u, old)
    require(not audit['active_use'](activity), '原 UID 仍有会话、用户进程或未知活动')
    rows = b.all_user_records()
    used = {int(v) for row in rows for v in row.get('UniqueID', [])}
    for row in rows:
        require(not any(n.casefold() in (name.casefold(), u) for n in
                        row['RecordName'] + row.get('RealName', [])), '用户名或姓名已存在')
    for path in KEYS.iterdir():
        no_duplicate(path, fp, True)
    new = allocate_uid(used, old, run('/bin/ps', '-axo', 'uid=,ruid='))
    dest = ARCHIVES / (u + '-' + guid)
    if inspect_path(ARCHIVES) is not None:
        trusted(ARCHIVES)
        require(stat.S_IMODE(ARCHIVES.lstat().st_mode) == 0o700, '备份目录权限异常')
        # Non-root SSH sessions cannot traverse the private archive.
        if os.geteuid() == 0:
            require(inspect_path(dest) is None, '此封存记录已使用，请核查备份')
    plan = dict(user=u, name=name, fingerprint=fp, host=HOST, demo=False,
                oldUID=old, newUID=new, backup=str(dest), services=activity.get('system_processes', 0))
    plan['token'] = audit['snapshot_digest']([receipt, u, name, fp, new, str(dest), file_id(USERS.lstat())])
    return plan


def check_free(summary):
    disk = os.statvfs(USERS)
    require(disk.f_bavail * disk.f_frsize > summary['total'] + summary['size'] + 1024**3,
            '可用空间不足以完成备份和迁移')


def backup_and_stage(b, data, plan, summary):
    u = data['user']
    old = USERS / u
    dest = Path(plan['backup'])
    if inspect_path(ARCHIVES) is None:
        ARCHIVES.mkdir(mode=0o700)
    trusted(ARCHIVES)
    require(stat.S_IMODE(ARCHIVES.lstat().st_mode) == 0o700 and
            ARCHIVES.lstat().st_dev == USERS.lstat().st_dev, '备份根目录异常')
    dest.mkdir(mode=0o700)
    trusted(dest)
    clone = dest / 'Backup'
    native_call('clonefile', old, clone, 5)  # CLONE_NOFOLLOW | CLONE_ACL
    cloned, entries = inventory(clone, plan['oldUID'])
    require(all(cloned[k] == summary[k] for k in ('size', 'total', 'count', 'skipped', 'layout')),
            '备份与扫描结果不一致')
    copied = stage_files(clone, dest / 'Stage', entries, plan['newUID'], 20)
    require(inventory(old, plan['oldUID'])[0] == summary and
            audit['home_digest'](b.home_info(u)) == data['receipt']['homeDigest'],
            '源目录在备份期间变化，请重新核查')
    return copied


def archive_matches(b, user, archived, digest):
    old = b.home_info(user, str(archived))
    old['path'] = str(USERS / user)
    return (old['uid'] == old['gid'] == 0 and old['mode'] == 0o700
            and audit['home_digest'](old) == digest)


def verify_access(home, uid, count):
    # Run only fixed read checks with the new UID and no inherited admin groups.
    code = """
import os, stat, sys
root, expected, uid = sys.argv[1:]
if os.getuid() != int(uid) or os.geteuid() != int(uid) or os.getegid() != 20:
    sys.exit(1)
if not os.access(os.path.dirname(root), os.R_OK | os.W_OK | os.X_OK):
    sys.exit(1)
seen = 0
def failed(err):
    raise err
for base, dirs, files, fd in os.fwalk(root, onerror=failed, follow_symlinks=False):
    if os.fstat(fd).st_uid != int(uid):
        sys.exit(1)
    for leaf in files:
        f = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            s = os.fstat(f)
            if not stat.S_ISREG(s.st_mode) or s.st_uid != int(uid) or s.st_nlink != 1:
                sys.exit(1)
            os.read(f, 1)
            seen += 1
        finally:
            os.close(f)
sys.exit(0 if int(expected) == seen else 1)
"""
    result = subprocess.run(['/usr/bin/python3', '-I', '-B', '-S', '-c', code,
                             str(home / WORK), str(count), str(uid)],
                            user=uid, group=20, extra_groups=[], cwd='/', env=ENV,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=300)
    require(result.returncode == 0, '新账户读取工作文件失败')


def restore_account(b, data, plan, line, summary):
    u, name, fp = data['user'], data['name'], data['fingerprint']
    new_uid, dest = plan['newUID'], Path(plan['backup'])
    home, original = USERS / u, dest / 'Original'
    state = Attempt()
    state.parent = file_id(USERS.lstat())
    progress('STEP BACKUP')
    copied = backup_and_stage(b, data, plan, summary)
    progress('STEP ACCOUNT')
    require(not b.account_exists(u) and not b.uid_cached(new_uid) and not b.uid_cached(plan['oldUID'])
            and not audit['active_use'](b.activity(u, plan['oldUID'])), '账户或 UID 状态变化')
    audit['deleted_identity_matches'](b, {'user': {'RecordName': [u],
        'UniqueID': [str(plan['oldUID'])], 'GeneratedUID': [data['receipt']['guid']]}, 'home': b.home_info(u)})
    require(audit['home_digest'](b.home_info(u)) == data['receipt']['homeDigest'], '原目录已变化')
    try:
        move_exclusive(home, original)
        require(archive_matches(b, u, original, data['receipt']['homeDigest']), '原目录归档核验失败')
        uids, guids, groups = preflight(u, name, fp)
        require(new_uid not in uids and not b.uid_cached(new_uid) and
                not any(b.activity(u, new_uid).values()), '新 UID 状态变化')
        require(inspect_path(home) is None and file_id(USERS.lstat()) == state.parent, 'HOME路径变化')
        started = time.time()
        progress('PASSWORD')
        rc = subprocess.call(['/usr/sbin/sysadminctl', '-addUser', u, '-fullName', name,
                              '-UID', str(new_uid), '-GID', '20', '-shell', '/bin/zsh',
                              '-home', str(home), '-password', '-'], env=ENV)
        require(rc == 0, '恢复开户未完成')
        ident = identity(u)
        uid, gid, guid, path, shell = ident
        require(uid == str(new_uid) and gid == '20' and guid and guid.upper() not in guids
                and guid.upper() != data['receipt']['guid'] and path == str(home) and shell == '/bin/zsh',
                '新账户身份与预演不符')
        b.validate_pwd_identity(u, new_uid, 20, path)
        state.ident = ident
        verify_groups(u, ident, groups, False, False)
        state.home_id = check_home(u, ident, state.parent, started=started)
        progress('STEP MIGRATE')
        stage = dest / 'Stage'
        stage_id = file_id(stage.lstat())
        check_home(u, ident, state.parent, original=state.home_id)
        require(not audit['active_use'](b.activity(u, new_uid)), '新账户已有用户活动')
        # Pin the new home directory, and never overwrite an existing entry.
        fd = os.open(home, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            require(file_id(os.fstat(fd)) == state.home_id, '新目录发生变化')
            fn = ctypes.CDLL(None, use_errno=True).renameatx_np
            require(fn(-2, os.fsencode(stage), fd, os.fsencode(WORK), 4) == 0, '无法安全放入工作数据')
            require(file_id(os.stat(WORK, dir_fd=fd, follow_symlinks=False)) == stage_id, '迁移目录被替换')
        finally:
            os.close(fd)
        verify_access(home, new_uid, copied)
        progress('STEP ACCESS')
        policy(u, team=False)
        state.team_attempted = True
        edit(u, TEAM, '-a')
        verify_groups(u, ident, groups, True, False)
        policy(u)
        install(KEYS / u, line, state)
        for access in (False, True):
            verify_key(KEYS / u, state, line)
            verify_groups(u, ident, groups, True, access)
            check_home(u, ident, state.parent, original=state.home_id)
            require(file_id((home / WORK).lstat()) == stage_id and
                    archive_matches(b, u, original, data['receipt']['homeDigest']),
                    '迁移目录或封存目录核查失败')
            if not access:
                state.access_attempted = True
                edit(u, ACCESS, '-a')
        policy(u)
        progress(f"OK {u} {plan['token']} {copied}")
    except BaseException:
        for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, signal.SIG_IGN)
        if state.ident:
            recover(u, groups, state, line)
        elif (inspect_path(original) is not None and not b.account_exists(u) and inspect_path(home) is None and
              archive_matches(b, u, original, data['receipt']['homeDigest'])):
            move_exclusive(original, home)
        raise


def restore_entry():
    code, payload, phase = sys.argv[1:]
    data = json.loads(base64.b64decode(payload))
    u, name = data['user'], data['name']
    line, fp = validate(u, name, data['line'].encode())
    require(data['fingerprint'] == fp, '指纹变化')
    b = audit['RealBackend']()
    if phase == 'root':
        require(os.getuid() == os.geteuid() == 0 and sys.stdin.isatty(), '缺少管理员验证')
        ssh_connection = data['connection']
        require(b.validate_sudo_identity() == ADMIN, '管理员身份变化')
        os.environ['SSH_CONNECTION'] = ssh_connection
        connection()
        os.umask(0o077)
        for sig in (signal.SIGHUP, signal.SIGTERM):
            signal.signal(sig, signal.default_int_handler)
        progress('STEP AUDIT')
        plan = inspect_restore(b, data)
        require(data['token'] == plan['token'], '恢复预演已过期')
        run('/usr/sbin/sshd', '-t')
        summary, _ = inventory(USERS / u, plan['oldUID'])
        check_free(summary)
        progress('AUDIT ' + json.dumps({k: summary[k] for k in ('size','total','count','skipped')}, separators=(',', ':')))
        with private_terminal() as fd:
            reply = answer(fd, f'确认恢复请输入 RESTORE {u}（不回显），其他输入取消：')
            require(reply == ('RESTORE ' + u).encode(), '已取消')
        with b.lock():
            require(inspect_restore(b, data)['token'] == plan['token']
                    and inventory(USERS / u, plan['oldUID'])[0] == summary, '确认期间状态变化')
            check_free(summary)
            restore_account(b, data, plan, line, summary)
        return
    plan = inspect_restore(b, data)
    no_duplicate(USERS / ADMIN / '.ssh/authorized_keys', fp, False)
    connection()
    if phase == 'preview':
        print(json.dumps(plan, ensure_ascii=False))
        return
    require(phase == 'apply' and sys.stdin.isatty() and data['token'] == plan['token'],
            '恢复预演已过期，请重新核查')
    progress('ADMIN')
    # Forward connection information as data, not sudo environment overrides.
    data['connection'] = os.environ['SSH_CONNECTION']
    payload = base64.b64encode(json.dumps(data).encode()).decode()
    os.execv('/usr/bin/sudo', ['sudo', '-k', '-p', 'STUDIO_ADMIN_PASSWORD:', '--',
                              *PY, code, payload, 'root'])


def remote():
    try:
        restore_entry()
    except (Exception, KeyboardInterrupt, EOFError) as exc:
        if sys.argv[-1] == 'root':
            if isinstance(exc, PermissionError):
                progress("ERROR PERMISSION")
            elif isinstance(exc, FileExistsError):
                progress("ERROR EXISTS")
            elif isinstance(exc, ValueError) and '可用空间' in str(exc):
                progress("ERROR SPACE")
            elif isinstance(exc, ValueError) and '读取工作文件' in str(exc):
                progress("ERROR ACCESS")
            elif isinstance(exc, ValueError) and '变化' in str(exc):
                progress("ERROR CHANGED")
            progress('FAILED')
            raise ValueError('恢复已停止，请核查状态') from None
        raise

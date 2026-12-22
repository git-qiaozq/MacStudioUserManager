"""App extension loaded after the unmodified legacy code in the remote namespace.

The legacy provisioner calls check_home inside its lock, after establishing
that both UID and GUID are new and before granting any group or SSH access.
"""
import hashlib

_verify_home = check_home


def check_home(user, ident, parent, original=None, started=None):
    if original is None and started is not None:
        path = USERS / user
        if inspect_path(path) is None:
            uid, gid, guid, home, shell = ident
            trusted(USERS)
            require(file_id(USERS.lstat()) == parent and identity(user) == ident
                    and home == str(path) and gid == '20' and shell == '/bin/zsh'
                    and pwd.getpwnam(user).pw_uid == int(uid)
                    and pwd.getpwuid(int(uid)).pw_name == user,
                    '创建 HOME目录前账户或父目录发生变化')
            require(inspect_path(path) is None, 'HOME目录已出现，停止处理')
            try:
                run('/usr/sbin/createhomedir', '-c', '-l', '-u', user)
                require(inspect_path(path) is not None, '系统未创建 HOME目录')
            except Exception:
                if inspect_path(path) is None and identity(user) == ident:
                    digest = hashlib.sha256(f'{HOST}|{user}|{uid}|{guid.upper()}'.encode()).hexdigest()
                    print('HOME_CREATE_FAILED ' + digest, flush=True)
                raise
    return _verify_home(user, ident, parent, original=original, started=started)


_provision = provision


def provision(user, name, line, fp):
    _provision(user, name, line, fp)
    print(f"STUDIO_VERIFIED_V1 create {user} {fp}", flush=True)

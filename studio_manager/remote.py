"""在 Mac Studio 内存中执行的远端模块；不安装文件，不依赖项目路径。

本文件由本地客户端压缩后经受信 SSH 传输。查询和预演只调用只读命令。
只有 delete/root 阶段在 sudo 成功后调用组、账户、公钥和家目录封存写操作。
"""
import base64
import contextlib
import fcntl
import hashlib
import json
import os
import plistlib
import pwd
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import termios
import time
from pathlib import Path

if "_STUDIO_TARGET" in globals():
    ADMIN, HOST, TEAM, PROTECTED = (_STUDIO_TARGET[k] for k in ("admin", "host", "team", "protected"))
else:
    from .constants import ADMIN, HOST, TEAM, PROTECTED
ACCESS = "com.apple.access_ssh"
USERS = Path("/Users")
KEYS = Path("/private/etc/ssh/authorized_keys")
ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "en_US.UTF-8"}
BOOTSTRAP = (
    "import sys,zlib,base64;d={'__name__':'studio_remote'};"
    "exec(zlib.decompress(base64.b64decode(sys.argv[1])),d);d['entry']()"
)
PYTHON = ["/usr/bin/python3", "-I", "-B", "-S", "-c", BOOTSTRAP]

# Full kernel executable paths, never a basename, argv or directory prefix.
SYSTEM_SERVICES = frozenset({
    "/usr/sbin/distnoted",
    "/usr/sbin/cfprefsd",
    "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/"
    "Metadata.framework/Versions/A/Support/mdbulkimport",
    "/usr/libexec/pkd",
    "/usr/libexec/lsd",
    "/usr/libexec/trustd",
    "/usr/libexec/secd",
    "/usr/libexec/containermanagerd",
})


def require(ok, message):
    if not ok:
        raise ValueError(message)


def blocking_processes(activity):
    total = activity["processes"]
    background = activity.get("system_processes", 0)
    require(type(total) is int and type(background) is int and 0 <= background <= total,
            "进程统计异常，无法确认使用状态")
    return total - background


def active_use(activity):
    return bool(blocking_processes(activity) or activity["login_sessions"] or activity["console"])


def executable_path(pid):
    import ctypes
    lookup = ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidpath
    lookup.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
    lookup.restype = ctypes.c_int
    buf = ctypes.create_string_buffer(4096)
    size = lookup(pid, buf, len(buf))
    if size <= 0 or size != len(buf.value) or size >= len(buf) - 1:
        return None
    return os.fsdecode(buf.value)


def verified_service(pid):
    try:
        path = executable_path(pid)
        if path not in SYSTEM_SERVICES:
            return False
        info = os.lstat(path)
        return (stat.S_ISREG(info.st_mode) and info.st_uid == 0
                and not info.st_mode & 0o022 and bool(info.st_mode & 0o111)
                and bool(os.statvfs(path).f_flag & os.ST_RDONLY))
    except (OSError, AttributeError, ImportError, ValueError):
        # A vanished or inaccessible PID must never grant a deletion exception.
        return False


def check_user(user):
    require(isinstance(user, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,30}", user),
            "用户名须为 1–31 位小写字母、数字、下划线，字母开头")
    return user


def file_id(info):
    return info.st_dev, info.st_ino


def normalize(row):
    return {key.split(":")[-1]: value for key, value in row.items()}


def validate_pwd_records(user, uid, gid, home_path, forward, reverse):
    """目录记录必须与 pwd 的名称、UID、GID 和家目录正反映射一致。"""
    require(forward.pw_name == reverse.pw_name == user
            and forward.pw_uid == reverse.pw_uid == uid,
            "pwd 用户名或 UID 正反映射异常")
    require(forward.pw_gid == reverse.pw_gid == gid, "pwd 主组正反映射异常")
    require(os.path.normpath(forward.pw_dir) == os.path.normpath(reverse.pw_dir)
            == os.path.normpath(home_path), "pwd 家目录正反映射异常")


class DirectoryCacheMismatch(ValueError):
    """Directory Service and the user lookup cache disagree."""


class RealBackend:
    """macOS 系统适配器。所有命令均为固定 argv，不经过 shell。"""

    def __init__(self):
        self._validated_sudo_user = None

    def hostname(self):
        return socket.gethostname()

    def run(self, *args, **kwargs):
        data = kwargs.pop("data", b"")
        require(not kwargs, "内部命令参数异常")
        completed = subprocess.run(args, input=data, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, env=ENV, timeout=30)
        require(completed.returncode == 0,
                f"{args[0]} 检查或操作失败（退出码 {completed.returncode}）")
        return completed.stdout

    def records(self, table, *attrs):
        rows = plistlib.loads(self.run("/usr/bin/dscl", "-plist", ".", "-readall",
                                      "/" + table, "RecordName", *attrs))
        require(isinstance(rows, list), "无法读取本地目录服务")
        return [normalize(row) for row in rows]

    def all_user_records(self):
        return self.records("Users", "RealName", "UniqueID", "PrimaryGroupID",
                            "GeneratedUID", "NFSHomeDirectory", "UserShell")

    def user_record(self, user):
        row = plistlib.loads(self.run(
            "/usr/bin/dscl", "-plist", ".", "-read", "/Users/" + user,
            "RecordName", "RealName", "UniqueID", "PrimaryGroupID", "GeneratedUID",
            "NFSHomeDirectory", "UserShell"))
        row = normalize(row)
        require(user in row.get("RecordName", []), "本地账户名不符")
        return row

    def validate_pwd_identity(self, user, uid, gid, home_path):
        try:
            forward = pwd.getpwnam(user)
            reverse = pwd.getpwuid(uid)
        except KeyError:
            raise ValueError("pwd 正向或反向账户记录不存在") from None
        validate_pwd_records(user, uid, gid, home_path, forward, reverse)

    def directory_account_exists(self, user):
        return any(user in row.get("RecordName", []) for row in self.records("Users"))

    def uid_cached(self, uid):
        try:
            pwd.getpwuid(uid)
        except KeyError:
            return False
        return True

    def account_exists(self, user):
        directory = self.directory_account_exists(user)
        try:
            pwd.getpwnam(user)
            cached = True
        except KeyError:
            cached = False
        if directory != cached:
            raise DirectoryCacheMismatch("目录账户与系统缓存状态不一致，须人工核查")
        return directory

    def group_records(self):
        return self.records("Groups", "PrimaryGroupID", "GroupMembership",
                            "GroupMembers", "GeneratedUID", "NestedGroups")

    def effective_gids(self, user):
        return set(map(int, self.run("/usr/bin/id", "-G", user).split()))

    def is_member(self, user, group):
        output = self.run("/usr/bin/dsmemberutil", "checkmembership",
                          "-U", user, "-G", group).strip()
        require(output in (b"user is a member of the group",
                           b"user is not a member of the group"), "无法确认组成员身份")
        return output == b"user is a member of the group"

    def validate_sudo_identity(self):
        """只接受 sudo 直接启动后由 sudo 设置的双向可解析身份，再清环境。"""
        require(os.getuid() == os.geteuid() == 0, "需要 root 身份")
        user = os.environ.get("SUDO_USER", "")
        uid_text = os.environ.get("SUDO_UID", "")
        require(user and re.fullmatch(r"[0-9]+", uid_text),
                "缺少 sudo 提供的 SUDO_USER 或 SUDO_UID，拒绝提权后操作")
        uid = int(uid_text)
        require(uid <= 4294967294, "SUDO_UID 超出有效范围")
        try:
            forward = pwd.getpwnam(user)
            reverse = pwd.getpwuid(uid)
        except KeyError:
            raise ValueError("sudo 身份无法由 pwd 正反映射") from None
        require(forward.pw_name == reverse.pw_name == user
                and forward.pw_uid == reverse.pw_uid == uid,
                "SUDO_USER 与 SUDO_UID 的 pwd 正反映射不符")
        require(user == ADMIN, "sudo 前操作者不是指定管理员")
        self._validated_sudo_user = user
        os.environ.clear()
        os.environ.update({"HOME": "/var/root", **ENV})
        return user

    def invoking_user(self):
        if os.getuid() == os.geteuid() == 0:
            require(self._validated_sudo_user is not None,
                    "尚未完成 sudo 身份双向校验")
            return self._validated_sudo_user
        require(os.getuid() == os.geteuid(), "不接受 setuid 环境")
        return pwd.getpwuid(os.getuid()).pw_name

    def check_admin(self):
        require(self.invoking_user() == ADMIN and self.is_member(ADMIN, "admin"),
                "SSH 操作者不是指定管理员")

    def activity(self, user, uid):
        sessions = 0
        for line in self.run("/usr/bin/who").decode("utf-8", "replace").splitlines():
            fields = line.split()
            if fields and fields[0] == user:
                sessions += 1
        processes = system_processes = 0
        output = self.run("/bin/ps", "-axo", "uid=,ruid=,pid=,ppid=,pgid=,tty=")
        lines = [line for line in output.decode("utf-8", "strict").splitlines() if line.strip()]
        require(lines, "ps 未返回任何进程，无法确认活动状态")
        for line in lines:
            fields = line.split()
            require(len(fields) == 6 and all(re.fullmatch(r"[0-9]+", field) for field in fields[:5]),
                    "ps 进程身份输出格式异常，无法确认使用状态")
            effective_uid, real_uid, pid, parent, pgid = map(int, fields[:5])
            require(effective_uid <= 4294967294 and real_uid <= 4294967294,
                    "ps 返回超出范围的 UID")
            require(max(pid, parent, pgid) <= 2147483647, "ps 返回超出范围的进程编号")
            if effective_uid == uid or real_uid == uid:
                processes += 1
                if (effective_uid == real_uid == uid and parent == 1 and pid == pgid
                        and pid > 1 and fields[5] == "??" and verified_service(pid)):
                    system_processes += 1
        console = self.run("/usr/bin/stat", "-f", "%Su", "/dev/console").decode().strip()
        return {"login_sessions": sessions, "processes": processes, "system_processes": system_processes,
                "console": console == user}

    def read_key(self, path):
        fd = os.open(path, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_size <= 8192,
                    "集中公钥须为大小合规的普通文件")
            require(info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022
                    and info.st_nlink == 1, "集中公钥属主、权限或链接异常")
            data = stream.read(8193)
            require(len(data) <= 8192, "集中公钥文件过大")
            return data, info

    def key_info(self, user):
        path = KEYS / user
        try:
            path.lstat()
        except FileNotFoundError:
            return None
        data, info = self.read_key(path)
        lines = data.splitlines()
        require(len(lines) == 1 and lines[0] and not lines[0].lstrip().startswith(b"#"),
                "集中公钥须且仅须含一条授权")
        kind = lines[0].split()[0].decode("ascii", "replace")
        fields = self.run("/usr/bin/ssh-keygen", "-l", "-E", "sha256", "-f", "-",
                          data=lines[0] + b"\n").split()
        require(len(fields) >= 2 and fields[0].isdigit()
                and fields[1].startswith(b"SHA256:"), "无法解析集中公钥指纹")
        return {
            "path": str(path), "dev": info.st_dev, "ino": info.st_ino,
            "uid": info.st_uid, "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode),
            "nlink": info.st_nlink, "fingerprint": fields[1].decode("ascii"),
            "type": kind, "bits": int(fields[0]),
        }

    def missing_home_parent(self, user):
        # Only ENOENT on the final component under a verified /Users counts.
        self.trusted_directory(USERS)
        parent = file_id(USERS.lstat())
        try:
            (USERS / user).lstat()
        except FileNotFoundError:
            require(file_id(USERS.lstat()) == parent, "HOME目录父路径变化")
            return list(parent)
        return None

    def home_info(self, user, home_path=None):
        path = Path(home_path or (USERS / user))
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode), "家目录不是普通目录或存在符号链接")
        listing = self.run("/bin/ls", "-lde", str(path)).decode(
            "utf-8", "replace").splitlines()
        acl = [line.strip() for line in listing[1:]]
        require(acl in ([], ["0: group:everyone deny delete"]),
                "家目录含未知 ACL，停止处理")
        return {"path": str(path), "uid": info.st_uid, "gid": info.st_gid,
                "mode": stat.S_IMODE(info.st_mode), "dev": info.st_dev,
                "ino": info.st_ino, "acl": acl}

    def search_path(self, path):
        """按文件系统查找顺序累计所有依赖搜索权限的实际目录。"""
        require(isinstance(path, str) and path.startswith("/")
                and not path.startswith("//") and len(path) <= 4096,
                "家目录须为单斜杠开头、长度合规的绝对路径")
        traversed = {}

        def record(directory, info):
            key = (info.st_dev, info.st_ino)
            if key not in traversed:
                traversed[key] = {"path": directory, "dev": info.st_dev,
                                  "ino": info.st_ino, "symlink": False}

        try:
            record("/", os.stat("/"))
        except OSError as error:
            raise ValueError(f"无法确认根目录身份：{error}") from None
        current, pending = "/", path.split("/")
        seen_links, hops, steps, missing = set(), 0, 0, False
        while pending:
            component = pending.pop(0)
            if component in ("", "."):
                continue
            steps += 1
            require(steps <= 512, "家目录解析组件过多，停止")
            if component == "..":
                # 回退前的目录也是搜索依赖，不能先规范化消去。
                try:
                    record(current, os.stat(current))
                except OSError as error:
                    raise ValueError(f"家目录 .. 回退前目录读取失败 {current}：{error}") from None
                current = os.path.dirname(current) or "/"
                continue
            candidate = os.path.join(current, component)
            try:
                listed = os.lstat(candidate)
            except FileNotFoundError:
                missing = True
                break  # 查找在首个缺失组件停止，剩余组件不会被执行。
            except OSError as error:
                raise ValueError(f"家目录逐组件读取失败 {candidate}：{error}") from None
            if stat.S_ISLNK(listed.st_mode):
                hops += 1
                require(hops <= 32, "家目录符号链接跳数超限，可能循环")
                link_id = (listed.st_dev, listed.st_ino)
                require(link_id not in seen_links, "家目录符号链接重复或循环")
                seen_links.add(link_id)
                try:
                    target = os.readlink(candidate)
                    info = os.stat(candidate)
                except OSError as error:
                    raise ValueError(f"家目录符号链接解析失败 {candidate}：{error}") from None
                require(stat.S_ISDIR(info.st_mode), f"符号链接目标不是目录：{candidate}")
                require(len(target) <= 4096, "符号链接目标过长")
                if target.startswith("/"):
                    # 绝对链接重置当前位置，但重置前经过的目录仍保留在 traversed。
                    current = "/"
                pending = target.split("/") + pending
                continue
            require(stat.S_ISDIR(listed.st_mode), f"家目录路径组成不是目录：{candidate}")
            current = candidate
            record(current, listed)
        return {"resolved_entries": list(traversed.values()), "resolved_path": current,
                "missing": missing}

    def path_chain(self, path):
        """保留原路径检查，并累计真实查找顺序中的全部搜索权限依赖。"""
        search = self.search_path(path)
        current = Path(path)  # 不提前规范化；.. 由 search_path 逐项处理。
        entries, missing = [], False
        while True:
            try:
                listed = os.lstat(current)
            except FileNotFoundError:
                # 只有路径本身不存在才可继续核查已有祖先。
                missing = True
            except OSError as error:
                raise ValueError(f"家目录实际路径解析异常 {current}：{error}") from None
            else:
                try:
                    info = os.stat(current)  # 跟随符号链接，识别 firmlink/别名后的真实对象。
                except OSError as error:
                    raise ValueError(f"家目录链接或路径解析异常 {current}：{error}") from None
                require(stat.S_ISDIR(info.st_mode), f"家目录路径组成不是目录：{current}")
                entries.append({"path": str(current), "dev": info.st_dev, "ino": info.st_ino,
                                "symlink": stat.S_ISLNK(listed.st_mode)})
            if current.parent == current:
                break
            current = current.parent
        require(entries, f"家目录没有任何可确认的现存祖先：{path}")
        return {"entries": entries, "resolved_entries": search["resolved_entries"],
                "resolved_path": search["resolved_path"],
                "missing": missing or search["missing"]}

    def trusted_directory(self, path):
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0
                and not info.st_mode & 0o022
                and len(self.run("/bin/ls", "-lde", str(path)).splitlines()) == 1,
                f"目录非 root 管理、存在链接或附加 ACL：{path}")

    @contextlib.contextmanager
    def lock(self):
        for directory in [*reversed(KEYS.parents), KEYS, USERS]:
            self.trusted_directory(directory)
        require(KEYS.stat().st_gid == 0
                and os.path.realpath("/etc/ssh/authorized_keys") == str(KEYS),
                "集中公钥目录路径或属组异常")
        fd = os.open(KEYS, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            os.close(fd)

    def remove_group(self, user, group, definition):
        current = group_by_name(self.group_records(), group)
        require(current["gid"] == definition["gid"]
                and current["guid"] == definition["guid"], f"组标识变化：{group}")
        self.run("/usr/sbin/dseditgroup", "-o", "edit", "-n", ".", "-d",
                 user, "-t", "user", group)

    def remove_central_key(self, user, expected):
        self.trusted_directory(KEYS)
        require(self.key_info(user) == expected, "集中公钥已变化，拒绝删除")
        path = KEYS / user
        path.unlink()
        require(self.key_info(user) is None, "集中公钥路径仍存在")

    def validate_delete_account(self, user, expected):
        require(self.user_record(user) == expected, "最后读取时账户身份已变化或记录消失")

    def delete_account(self, user):
        # 最后读取已在 validate_delete_account 完成；此处不得再读取后再设置删除标记。
        # 只删除目录账户记录；不用可能连带移除家目录的删除命令。
        self.run("/usr/bin/dscl", ".", "-delete", "/Users/" + user)

    def seal_home(self, user, expected):
        # 目录记录才是删除依据；系统缓存短暂滞后不得妨碍 UID 复用防护。
        require(not self.directory_account_exists(user), "目录账户仍存在，不能封存其家目录")
        path = USERS / user
        require(str(path) == expected["path"], "家目录路径变化")
        self.trusted_directory(USERS)
        before = self.home_info(user)
        require(before == expected, "家目录身份、属主、权限或 ACL 已变化")
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            require(file_id(info) == (expected["dev"], expected["ino"])
                    and info.st_uid == expected["uid"] and info.st_gid == expected["gid"],
                    "家目录描述符身份异常")
            os.fchown(fd, 0, 0)
            os.fchmod(fd, 0o700)
            after = os.fstat(fd)
            require(file_id(path.lstat()) == file_id(after) == file_id(info)
                    and after.st_uid == after.st_gid == 0
                    and stat.S_IMODE(after.st_mode) == 0o700, "家目录封存复核失败")
        finally:
            os.close(fd)
        confirmed = self.home_info(user, expected["path"])
        require(sealed_home_matches(confirmed, expected),
                "封存后家目录属主、权限、ACL 或目录身份复核失败")


def same_home_identity(current, expected):
    return (current.get("path") == expected.get("path")
            and current.get("dev") == expected.get("dev")
            and current.get("ino") == expected.get("ino")
            and current.get("acl") == expected.get("acl"))


def sealed_home_matches(current, expected):
    return (same_home_identity(current, expected)
            and current.get("uid") == current.get("gid") == 0
            and current.get("mode") == 0o700)


def home_conflict_reason(backend, target_home, other_home, expected_home=None):
    """同时沿原路径及逐跳解析后路径比较实际对象，允许独立兄弟目录。"""
    target = backend.path_chain(target_home)
    other = backend.path_chain(other_home)
    require(not target["missing"], "目标家目录或其解析对象缺失")
    target_entry = target["entries"][0]
    if expected_home is not None:
        require(target_entry["dev"] == expected_home["dev"]
                and target_entry["ino"] == expected_home["ino"],
                "目标家目录实际 dev/inode 已变化")
    target_id = (target_entry["dev"], target_entry["ino"])

    def identities(chain):
        return {(entry["dev"], entry["ino"])
                for entry in chain["entries"] + chain["resolved_entries"]}

    other_ids = identities(other)
    alias = any(entry["symlink"] for entry in target["entries"] + other["entries"])
    prefix = "符号链接/别名" if alias else "实际目录"
    if target_id in other_ids:
        return f"{prefix}与目标家目录相同，或目标是其解析后现存祖先"
    if not other["missing"]:
        other_entry = other["entries"][0]
        other_id = (other_entry["dev"], other_entry["ino"])
        if other_id in identities(target) - {target_id}:
            return f"{prefix}登记的是目标家目录祖先"
    return None


def group_by_name(groups, name):
    matches = [row for row in groups if name in row.get("RecordName", [])]
    require(len(matches) == 1, f"用户组记录不存在或不唯一：{name}")
    row = matches[0]
    try:
        gid = int(row["PrimaryGroupID"][0])
        guid = row["GeneratedUID"][0].upper()
    except (KeyError, IndexError, TypeError, ValueError):
        raise ValueError(f"用户组标识异常：{name}") from None
    return {"name": name, "gid": gid, "guid": guid,
            "members": list(row.get("GroupMembership", [])),
            "uuids": [value.upper() for value in row.get("GroupMembers", [])]}


def direct_groups(user, guid, groups):
    result = {}
    for row in groups:
        names = row.get("RecordName", [])
        require(isinstance(names, list) and names, "发现无 RecordName 的组记录，停止核查")
        # 组也可能有别名；使用第一个名称定位同一条记录，不能漏掉其成员关系。
        name = names[0]
        definition = group_by_name(groups, name)
        if user in definition["members"] or guid.upper() in definition["uuids"]:
            result[name] = {"gid": definition["gid"], "guid": definition["guid"], "direct": True}
    return result


def group_catalog(groups):
    """固定组标识和 NestedGroups 图，不包含会随本次退组变化的成员列表。"""
    catalog = {}
    for row in groups:
        names = row.get("RecordName", [])
        require(isinstance(names, list) and names, "发现无 RecordName 的组记录")
        name = names[0]
        definition = group_by_name(groups, name)
        nested = row.get("NestedGroups", [])
        require(isinstance(nested, list), f"组 NestedGroups 属性异常：{name}")
        catalog[name] = {"gid": definition["gid"], "guid": definition["guid"],
                         "nested_groups": sorted(str(value).upper() for value in nested)}
    return catalog


def expected_group_closure(catalog, direct_names, primary_gid, implicit_names):
    """从直接组、主组和隐式 everyone 反向计算 NestedGroups 派生父组。"""
    names = set(direct_names) | set(implicit_names)
    names.update(name for name, definition in catalog.items() if definition["gid"] == primary_gid)
    changed = True
    while changed:
        changed = False
        selected_guids = {catalog[name]["guid"] for name in names}
        for name, definition in catalog.items():
            if name not in names and selected_guids.intersection(definition["nested_groups"]):
                names.add(name)
                changed = True
    gids = {primary_gid} | {catalog[name]["gid"] for name in names}
    return names, gids


def implicit_groups(backend, user, groups, effective):
    if not any("everyone" in row.get("RecordName", []) for row in groups):
        return []
    definition = group_by_name(groups, "everyone")
    member = backend.is_member(user, "everyone")
    require(member == (definition["gid"] in effective),
            "everyone 的 id 与 dsmemberutil 状态不一致")
    return ["everyone"] if member else []


def identity_snapshot(record, display_user=None):
    names = record.get("RecordName")
    require(isinstance(names, list) and names and all(isinstance(name, str) for name in names),
            "账户 RecordName 缺失或异常")
    if display_user is None:
        require(len(names) == 1, "账户 RecordName 不唯一，拒绝删除身份有歧义的记录")
        canonical = names[0]
    else:
        require(display_user in names, "本地账户名不符")
        canonical = display_user
    required = ["UniqueID", "PrimaryGroupID", "GeneratedUID", "NFSHomeDirectory", "UserShell"]
    for key in required:
        require(isinstance(record.get(key), list) and len(record[key]) == 1,
                f"账户属性缺失或不唯一：{key}")
    result = {key: list(record[key]) for key in required}
    result["RecordName"] = [canonical]
    real_name = record.get("RealName", [])
    require(isinstance(real_name, list), "账户姓名属性异常")
    result["RealName"] = list(real_name)
    return result


def public_key_summary(info):
    if info is None:
        return None
    return {"fingerprint": info["fingerprint"], "type": info["type"], "bits": info["bits"]}


def protection_reasons(user, uid, admin, team, invoking):
    reasons = []
    if uid < 501:
        reasons.append("系统或服务账户")
    if user == ADMIN:
        reasons.append("固定管理员")
    if user == invoking:
        reasons.append("当前操作者")
    if admin:
        reasons.append("管理员组")
    if user in PROTECTED:
        reasons.append("指定保护账户")
    if not team:
        reasons.append("不是独立团队账户")
    return reasons


def snapshot_digest(snapshot):
    data = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()


def failed_identity(user, uid, guid):
    return hashlib.sha256(f"{HOST}|{user}|{uid}|{guid.upper()}".encode()).hexdigest()


def home_digest(home):
    return snapshot_digest({k: home[k] for k in ("path", "dev", "ino", "acl")})


def build_delete_plan(backend, user, failed_token=None):
    check_user(user)
    require(backend.hostname() == HOST, "远端主机名与指定 Mac Studio 不符")
    record = backend.user_record(user)
    names = record.get("RecordName", [])
    if len(names) == 1:
        snapshot_user = identity_snapshot(record)
        identity_blockers = []
    else:
        snapshot_user = identity_snapshot(record, display_user=user)
        identity_blockers = ["账户 RecordName 不唯一，拒绝删除身份有歧义的记录"]
    uid = int(snapshot_user["UniqueID"][0])
    primary_gid = int(snapshot_user["PrimaryGroupID"][0])
    guid = snapshot_user["GeneratedUID"][0].upper()
    home_path = snapshot_user["NFSHomeDirectory"][0]
    missing_parent = (backend.missing_home_parent(user)
                      if home_path == str(USERS / user) else None)
    missing = missing_parent is not None
    if failed_token and not missing:
        raise ValueError("HOME目录已出现，不能按开户残留处理")
    all_records = backend.all_user_records()
    matching_records = [row for row in all_records if user in row.get("RecordName", [])]
    if len(matching_records) != 1:
        identity_blockers.append("目录中同名账户记录数量异常")
    elif matching_records[0] != record:
        identity_blockers.append("两次目录读取的账户身份不一致")
    for other in all_records:
        if len(matching_records) == 1 and other is matching_records[0]:
            continue
        other_names = other.get("RecordName", [])
        other_label = other_names[0] if other_names else "未知记录"
        try:
            other_uids = {int(value) for value in other.get("UniqueID", [])}
        except (TypeError, ValueError):
            other_uids = set()
        other_guids = {str(value).upper() for value in other.get("GeneratedUID", [])}
        if uid in other_uids:
            identity_blockers.append(f"UID 与其他账户记录重复：{other_label}")
        if guid in other_guids:
            identity_blockers.append(f"GUID 与其他账户记录重复：{other_label}")
        for other_home in other.get("NFSHomeDirectory", []):
            try:
                if missing:
                    other_path = os.path.normpath(other_home).casefold()
                    target = home_path.casefold()
                    if other_path == target or other_path.startswith(target + "/"):
                        identity_blockers.append("其他账户登记了相同或嵌套 HOME目录")
                    continue
                conflict = home_conflict_reason(backend, home_path, other_home)
            except ValueError as error:
                identity_blockers.append(f"家目录实际路径核查异常：{other_label}（{error}）")
                break
            if conflict:
                identity_blockers.append(f"家目录与其他账户共用或嵌套：{other_label}（{conflict}）")
                break
    try:
        backend.validate_pwd_identity(user, uid, primary_gid, home_path)
    except ValueError as error:
        identity_blockers.append(str(error))
    invoking = backend.invoking_user()
    groups = backend.group_records()
    direct = direct_groups(user, guid, groups)
    effective = backend.effective_gids(user)
    blockers = list(identity_blockers)
    catalog = group_catalog(groups)
    implicit = implicit_groups(backend, user, groups, effective)
    if "localaccounts" not in direct and any("localaccounts" in row.get("RecordName", []) for row in groups):
        local = group_by_name(groups, "localaccounts")
        if (local["gid"] == 61 and local["guid"] == "ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000003D"
                and 61 in effective and backend.is_member(user, "localaccounts")):
            implicit.append("localaccounts")
    expected_names, expected_effective = expected_group_closure(
        catalog, set(direct), primary_gid, implicit)
    if effective != expected_effective:
        blockers.append("有效 GID 与主组/直接组/NestedGroups 记录不一致，存在未知权限")
    if "everyone" in direct:
        blockers.append("账户被直接登记到 everyone，拒绝修改系统共享组")
    definitions = {}
    names = sorted(set(direct) | {"admin", "staff", TEAM, ACCESS})
    for name in names:
        definition = group_by_name(groups, name)
        definitions[name] = definition
        is_direct = name in direct
        is_effective = definition["gid"] in effective
        is_member = backend.is_member(user, name)
        primary_only = name == "staff" and definition["gid"] == primary_gid and not is_direct
        implicit_only = name in implicit and not is_direct
        if not primary_only and not implicit_only and not (is_direct == is_effective == is_member):
            blockers.append(f"组记录与有效权限不一致：{name}")
    for name in sorted(expected_names - set(direct) - set(implicit)):
        if catalog[name]["gid"] != primary_gid:
            require(backend.is_member(user, name),
                    f"NestedGroups 派生权限未获 dsmemberutil 确认：{name}")
    admin = definitions["admin"]["gid"] in effective or "admin" in direct
    team = TEAM in direct
    # A failed-create receipt never grants access to ordinary account deletion.
    if missing:
        if failed_token != failed_identity(user, uid, guid):
            blockers.append("缺少与当前身份匹配的开户失败记录，禁止清理")
        if team or direct or snapshot_user["UserShell"] != ["/bin/zsh"]:
            blockers.append("存在直接组关系或 Shell 异常，禁止清理")
        if backend.is_member(user, ACCESS) or backend.is_member(user, "admin") or backend.is_member(user, TEAM):
            blockers.append("仍有 SSH、管理员或团队权限，禁止清理")
    blockers.extend(protection_reasons(user, uid, admin, team or missing, invoking))
    require(snapshot_user["RecordName"] == [user] and guid, "账户身份异常")
    if primary_gid != 20:
        blockers.append("不是主组为 staff(20) 的独立标准账户")
    if home_path != str(USERS / user):
        blockers.append("家目录不是独立的 /Users/用户名")
    key = backend.key_info(user)
    home = None if missing else backend.home_info(user, home_path)
    if missing and key is not None:
        blockers.append("仍存在集中公钥，禁止清理")
    if not missing and (home["uid"] != uid or home["gid"] != primary_gid):
        blockers.append("家目录属主或属组与账户身份不符")
    activity = backend.activity(user, uid)
    if activity["login_sessions"]:
        blockers.append(f"仍有 {activity['login_sessions']} 个登录会话，禁止自动终止")
    blocking = blocking_processes(activity)
    if blocking:
        blockers.append(f"仍有 {blocking} 个用户进程或未核实的进程使用该 UID")
    if activity["console"]:
        blockers.append("该账户仍占用本机控制台")
    snapshot = {"user": snapshot_user, "groups": direct, "key": key, "home": home,
                "group_catalog": catalog, "implicit_groups": implicit,
                "effective_groups": sorted(expected_names)}
    if missing:
        snapshot.update({"missing_parent": missing_parent, "failed_token": failed_token})
    # 保持顺序且去重，便于操作者阅读。
    blockers = list(dict.fromkeys(blockers))
    return {
        "schema": 1, "action": "delete_preview", "host": HOST, "user": user,
        "preview_digest": snapshot_digest(snapshot), "cleanup": missing,
        "home_digest": snapshot_digest(missing_parent) if missing else home_digest(home),
        "uid": uid, "guid": guid, "home": home_path,
        "groups": sorted(direct), "central_key": public_key_summary(key),
        "activity": activity, "blockers": blockers, "eligible": not blockers,
        "consequences": [
            "仅删除核验过的未完成开户记录，不创建、删除或封存任何目录。",
            "不会处理其他位置的文件。复用 UID 前仍需核查外部文件归属。",
        ] if missing else [
            "先撤销 com.apple.access_ssh，再删除集中公钥，随后撤销其他直接组及团队组",
            "删除本地目录账户记录；不使用会连带删除家目录的命令",
            "保留 /Users/" + user + " 内的数据，不递归改属主或删除内容",
            "账户删除后将家目录本身封存为 root:wheel、0700，防止 UID 复用后直接访问",
            "不会自动终止会话或进程；外部卷、共享文件、备份和其他 ACL 不保证清理",
        ],
        "snapshot": snapshot,
    }


def ssh_access_state(backend, user, groups, effective):
    """列表和详情统一以 id 与 dsmemberutil 一致确认的有效权限为准。"""
    access_gid = group_by_name(groups, ACCESS)["gid"]
    id_allowed = access_gid in effective
    dsmember_allowed = backend.is_member(user, ACCESS)
    consistent = id_allowed == dsmember_allowed
    allowed = consistent and id_allowed
    return {"allowed": allowed,
            "status": ("放行" if allowed else "禁止") if consistent else "异常",
            "id_allowed": id_allowed, "dsmember_allowed": dsmember_allowed}


def list_users(backend):
    require(backend.hostname() == HOST, "远端主机名与指定 Mac Studio 不符")
    backend.check_admin()
    records = backend.all_user_records()
    groups = backend.group_records()
    invoking = backend.invoking_user()
    users, warnings = [], []
    for record in records:
        try:
            names = record.get("RecordName", [])
            if not names:
                continue
            uid = int(record.get("UniqueID", ["0"])[0])
            if uid < 501:
                continue
            # 只读列表兼容 macOS 自动附加的 RecordName 别名；删除仍要求唯一名。
            user = ADMIN if ADMIN in names else names[0]
            guid = record.get("GeneratedUID", [""])[0].upper()
            direct = direct_groups(user, guid, groups)
            effective = backend.effective_gids(user)
            ssh = ssh_access_state(backend, user, groups, effective)
            admin_gid = group_by_name(groups, "admin")["gid"]
            admin = admin_gid in effective or "admin" in direct
            team = TEAM in direct
            try:
                key_status = "已配置" if backend.key_info(user) else "未配置"
            except Exception:
                key_status = "异常，须人工核查"
                warnings.append(f"{user} 的集中公钥状态异常")
            users.append({
                "user": user, "uid": uid,
                "real_name": (record.get("RealName") or [user])[0],
                "home": (record.get("NFSHomeDirectory") or [""])[0],
                "shell": (record.get("UserShell") or [""])[0],
                "team": team, "ssh_access": ssh["allowed"], "ssh_status": ssh["status"],
                "admin": admin, "central_key": key_status,
                "protected": protection_reasons(user, uid, admin, team, invoking),
            })
            if ssh["status"] == "异常":
                warnings.append(f"{user} 的 id 与 dsmemberutil SSH 状态不一致")
        except Exception as error:
            warnings.append(f"一条账户记录未完整显示：{error}")
    users.sort(key=lambda item: (item["uid"], item["user"]))
    return {"schema": 1, "action": "list", "host": HOST,
            "users": users, "warnings": warnings}


def user_detail(backend, user):
    check_user(user)
    require(backend.hostname() == HOST, "远端主机名与指定 Mac Studio 不符")
    backend.check_admin()
    record = backend.user_record(user)
    snapshot = identity_snapshot(record, display_user=user)
    uid = int(snapshot["UniqueID"][0])
    guid = snapshot["GeneratedUID"][0].upper()
    groups = backend.group_records()
    direct = direct_groups(user, guid, groups)
    effective = backend.effective_gids(user)
    ssh = ssh_access_state(backend, user, groups, effective)
    invoking = backend.invoking_user()
    admin = group_by_name(groups, "admin")["gid"] in effective or "admin" in direct
    team = TEAM in direct
    items = []
    for name in sorted(set(direct) | {"admin", "staff", TEAM, ACCESS}):
        definition = group_by_name(groups, name)
        items.append({"name": name, "gid": definition["gid"], "direct": name in direct,
                      "effective": definition["gid"] in effective})
    key = backend.key_info(user)
    key_summary = public_key_summary(key)
    if key_summary:
        key_summary.update({"mode": f"{key['mode']:04o}", "owner": "root:wheel"})
    path = snapshot["NFSHomeDirectory"][0]
    missing = path == str(USERS / user) and backend.missing_home_parent(user) is not None
    home = None if missing else backend.home_info(user, path)
    home_summary = None if missing else {"path": home["path"], "uid": home["uid"], "gid": home["gid"],
                    "mode": f"{home['mode']:04o}"}
    return {"schema": 1, "action": "detail", "host": HOST, "user": {
        "user": user, "uid": uid, "real_name": (snapshot["RealName"] or [user])[0],
        "home": snapshot["NFSHomeDirectory"][0], "shell": snapshot["UserShell"][0],
        "guid": guid, "primary_gid": int(snapshot["PrimaryGroupID"][0]),
        "team": team, "ssh_access": ssh["allowed"], "ssh_status": ssh["status"],
        "admin": admin, "groups": items, "central_key": key_summary,
        "home_info": home_summary, "home_missing": missing, "activity": backend.activity(user, uid),
        "delete_protection": protection_reasons(user, uid, admin, team, invoking),
    }}


def assert_stable(backend, snapshot):
    user = snapshot["user"]["RecordName"][0]
    uid = int(snapshot["user"]["UniqueID"][0])
    gid = int(snapshot["user"]["PrimaryGroupID"][0])
    guid = snapshot["user"]["GeneratedUID"][0].upper()
    home_path = snapshot["user"]["NFSHomeDirectory"][0]
    require(backend.hostname() == HOST, "写前主机名变化")
    require(backend.user_record(user) == snapshot["user"], "写前账户身份已变化")
    records = backend.all_user_records()
    matching = [row for row in records if user in row.get("RecordName", [])]
    require(len(matching) == 1 and matching[0] == snapshot["user"],
            "写前同名目录记录数量或身份快照异常")
    for other in records:
        if other is matching[0]:
            continue
        other_uids = {int(value) for value in other.get("UniqueID", []) if str(value).isdigit()}
        other_guids = {str(value).upper() for value in other.get("GeneratedUID", [])}
        require(uid not in other_uids and guid not in other_guids,
                "写前发现其他账户复用目标 UID 或 GUID")
        for other_home in other.get("NFSHomeDirectory", []):
            conflict = home_conflict_reason(backend, home_path, other_home, snapshot["home"])
            require(conflict is None,
                    f"写前发现其他账户家目录冲突：{conflict}")
    backend.validate_pwd_identity(user, uid, gid, home_path)
    activity = backend.activity(user, uid)
    require(not active_use(activity), "写前发现活跃会话、进程或控制台占用，已安全停止")
    require(backend.home_info(user, home_path) == snapshot["home"],
            "写前家目录身份或属性已变化")


def assert_group_state(backend, snapshot, remaining):
    """每次写前后核对完整直接组、有效 GID 及关键组的 dsmemberutil 结果。"""
    user = snapshot["user"]["RecordName"][0]
    guid = snapshot["user"]["GeneratedUID"][0].upper()
    primary_gid = int(snapshot["user"]["PrimaryGroupID"][0])
    groups = backend.group_records()
    catalog = group_catalog(groups)
    require(catalog == snapshot["group_catalog"],
            "组标识或 NestedGroups 图在删除期间变化")
    direct = direct_groups(user, guid, groups)
    require(set(direct) == set(remaining),
            "直接组关系与本次剩余计划不符：" + ", ".join(sorted(direct)))
    expected_names, expected_gids = expected_group_closure(
        catalog, set(remaining), primary_gid, snapshot["implicit_groups"])
    effective = backend.effective_gids(user)
    require(effective == expected_gids,
            "有效 GID 与固定组图的剩余权限不符，可能有新增或未知权限")
    admin = group_by_name(groups, "admin")
    require("admin" not in direct and admin["gid"] not in effective
            and admin["gid"] not in expected_gids and not backend.is_member(user, "admin"),
            "检测到新增或残留管理员权限，停止删除")
    check_names = (set(snapshot["effective_groups"]) | expected_names
                   | set(snapshot["groups"]) | {ACCESS, TEAM, "admin"})
    for name in sorted(check_names):
        wanted = name in expected_names
        require(backend.is_member(user, name) == wanted,
                f"dsmemberutil 与固定组图的剩余权限不符：{name}")
    if ACCESS not in remaining:
        access = group_by_name(groups, ACCESS)
        require(ACCESS not in direct and access["gid"] not in effective
                and access["gid"] not in expected_gids
                and not backend.is_member(user, ACCESS),
                "SSH 放行仍存在，禁止继续删除")


def verify_result(backend, request):
    """Fresh, read-only connection. No mutation or retry path from this endpoint."""
    user, operation = request["user"], request["operation"]
    check_user(user)
    require(operation in ("cleanup", "delete", "create"), "核验类型不符")
    require(backend.hostname() == HOST, "远端主机名不符")
    backend.check_admin()

    def outcome(state):
        return {"schema": 1, "host": HOST, "action": "verify", "operation": operation,
                "user": user, "state": state}

    if operation == "create":
        if not backend.account_exists(user):
            return outcome("noRecord")
        detail = user_detail(backend, user)["user"]
        if detail["real_name"] != request["name"] or detail["home"] != str(USERS / user):
            return outcome("identityChanged")
        if detail["home_missing"]:
            return outcome("homeMissing")
        key = detail["central_key"]
        if not key or key["fingerprint"] != request["fingerprint"]:
            return outcome("keyMismatch")
        if (not detail["team"] or detail["admin"] or not detail["ssh_access"]
                or detail["home_info"]["uid"] != detail["uid"]
                or detail["home_info"]["gid"] != 20 or detail["home_info"]["mode"] != "0700"):
            return outcome("incomplete")
        # These checks cannot establish that the final privileged sshd checks ran.
        return outcome("present")

    uid, guid = request["uid"], request["guid"]
    require(type(uid) is int and uid >= 501 and isinstance(guid, str) and guid,
            "缺少原账户身份")
    guid = guid.upper()
    # Only repeat the read-only lookup on an explicit directory/cache mismatch.
    # Never delay sealing, retry a mutation or accept an inconsistent result.
    for delay in (0, 0.25, 0.75):
        if delay:
            time.sleep(delay)
        try:
            if not backend.account_exists(user):
                break
        except DirectoryCacheMismatch:
            continue
        row = backend.user_record(user)
        original = (row.get("UniqueID") == [str(uid)] and
                    [g.upper() for g in row.get("GeneratedUID", [])] == [guid])
        return outcome("stillPresent" if original else "identityChanged")
    else:
        return outcome("cachePending")
    for row in backend.all_user_records():
        if (user in row.get("RecordName", []) or str(uid) in row.get("UniqueID", [])
                or guid in [g.upper() for g in row.get("GeneratedUID", [])]):
            return outcome("identityChanged")
    if backend.uid_cached(uid) or active_use(backend.activity(user, uid)):
        return outcome("uidInUse")
    if backend.key_info(user) is not None or direct_groups(user, guid, backend.group_records()):
        return outcome("accessRemains")
    parent = backend.missing_home_parent(user)
    if operation == "cleanup":
        if parent is None or snapshot_digest(parent) != request["home_digest"]:
            return outcome("homeChanged")
    else:
        if parent is not None:
            return outcome("sealUnknown")
        home = backend.home_info(user)
        if (home_digest(home) != request["home_digest"] or home["uid"] != 0
                or home["gid"] != 0 or home["mode"] != 0o700):
            return outcome("sealUnknown")
        deleted_identity_matches(backend, {"user": {"RecordName": [user], "UniqueID": [str(uid)],
                                                   "GeneratedUID": [guid]}, "home": home})
    return outcome("absent")


def execute_cleanup(backend, expected):
    """A separate write path with no group, key, or filesystem mutations."""
    user = expected["user"]["RecordName"][0]
    guid = expected["user"]["GeneratedUID"][0].upper()
    uid = int(expected["user"]["UniqueID"][0])
    backend.check_admin()
    with backend.lock():
        fresh = build_delete_plan(backend, user, expected["failed_token"])
        require(fresh["cleanup"] and fresh["eligible"] and fresh["snapshot"] == expected,
                "开户残留与预演不符，已停止")
        require(backend.missing_home_parent(user) == expected["missing_parent"]
                and backend.key_info(user) is None and not active_use(backend.activity(user, uid)),
                "HOME目录、公钥或使用状态变化，已停止")
        backend.validate_delete_account(user, expected["user"])
        backend.delete_account(user)
        require(not backend.account_exists(user) and backend.key_info(user) is None
                and backend.missing_home_parent(user) == expected["missing_parent"]
                and not direct_groups(user, guid, backend.group_records()),
                "清理结果未确认，请重新核查")
        for row in backend.all_user_records():
            require(str(uid) not in row.get("UniqueID", []) and
                    guid not in [g.upper() for g in row.get("GeneratedUID", [])],
                    "原 UID 或 GUID 已被复用，请核查")
    print(f"已清理未完成开户记录 {user}（原 UID {uid}），未操作 HOME目录。", flush=True)


def execute_delete(backend, expected):
    """真实删除编排。仅在 root 阶段调用；异常时撤权不自动回滚。"""
    user = expected["user"]["RecordName"][0]
    guid = expected["user"]["GeneratedUID"][0].upper()
    state = {"removed_groups": [], "key_removed": False,
             "delete_attempted": False, "account_deleted": False, "home_sealed": False}
    try:
        require(backend.invoking_user() == ADMIN and backend.is_member(ADMIN, "admin"),
                "sudo 前操作者或管理员身份不符")
        with backend.lock():
            fresh = build_delete_plan(backend, user)
            require(fresh["eligible"], "；".join(fresh["blockers"]) or "删除预检未通过")
            require(fresh["snapshot"] == expected, "sudo 前后账户、组、公钥或家目录快照变化")
            remaining_groups = set(expected["groups"])

            def verify_account_and_groups():
                assert_stable(backend, expected)
                assert_group_state(backend, expected, remaining_groups)

            def remove_group(name):
                verify_account_and_groups()
                require(name in remaining_groups, f"组关系已变化：{name}")
                definition = expected["groups"][name]
                backend.remove_group(user, name, definition)
                remaining_groups.remove(name)
                verify_account_and_groups()
                state["removed_groups"].append(name)

            if ACCESS in remaining_groups:
                remove_group(ACCESS)
            # 撤 SSH 后，每个后续写步骤都必须确认没有新增 admin 或残留 SSH。
            verify_account_and_groups()
            if expected["key"] is not None:
                backend.remove_central_key(user, expected["key"])
                state["key_removed"] = True
            verify_account_and_groups()
            for name in sorted(remaining_groups - {ACCESS, TEAM}):
                remove_group(name)
            if TEAM in remaining_groups:
                # 退团队组 前再次复核管理/SSH 权限和活跃状态。
                verify_account_and_groups()
                remove_group(TEAM)
            # 删记录前最后一轮完整直接组、有效 GID、dsmemberutil 和活动核查。
            verify_account_and_groups()
            require(not remaining_groups, "仍有计划内直接组关系")
            require(backend.key_info(user) is None, "集中公钥仍有残留")
            assert_stable(backend, expected)
            backend.validate_delete_account(user, expected["user"])
            # 标记必须紧邻实际删除调用；最后读取失败时仍不得补封。
            state["delete_attempted"] = True
            backend.delete_account(user)
            require(not backend.account_exists(user), "账户目录记录或系统缓存仍存在")
            state["account_deleted"] = True
            require(backend.home_info(user, expected["home"]["path"]) == expected["home"],
                    "账户删除后家目录发生变化，停止自动处理")
            deleted_identity_matches(backend, expected)
            backend.seal_home(user, expected["home"])
            confirmed_home = backend.home_info(user, expected["home"]["path"])
            require(sealed_home_matches(confirmed_home, expected["home"]),
                    "封存后属主、权限、ACL 或目录身份不符")
            deleted_identity_matches(backend, expected)
            state["home_sealed"] = True
            require(not backend.account_exists(user) and backend.key_info(user) is None,
                    "最终账户或集中公钥复核失败")
            final_home = backend.home_info(user, expected["home"]["path"])
            require(sealed_home_matches(final_home, expected["home"]), "最终家目录封存复核失败")
            deleted_identity_matches(backend, expected)
            final_groups = direct_groups(user, guid, backend.group_records())
            require(not final_groups, "最终组关系复核失败")
        print(f"已删除独立团队账户 {user}（原 UID {expected['user']['UniqueID'][0]}）。")
        print("已撤销集中 SSH 授权及全部直接组关系，并逐项复核。")
        print(f"家目录 {expected['home']['path']} 数据保留，目录已非递归封存为 root:wheel、0700。")
        print("目录内文件未删除、未递归改属主。恢复时须由管理员先审计，再显式调整属主/权限并重新授权。")
        print("外部 UID 文件、硬链接、共享位置、备份和其他 ACL 不在清理范围；复用原 UID 前仍须全面审计。")
    except BaseException:
        for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, signal.SIG_IGN)
        recover_delete(backend, expected, state)
        raise


def deleted_identity_matches(backend, expected):
    """确认原目录对象已消失，且没有新记录复用其名称、UID、GUID 或家目录。"""
    user = expected["user"]["RecordName"][0]
    uid = expected["user"]["UniqueID"][0]
    guid = expected["user"]["GeneratedUID"][0].upper()
    home_path = expected["home"]["path"]
    for row in backend.all_user_records():
        require(user not in row.get("RecordName", []), "同名目录账户已重新出现，拒绝补封")
        require(uid not in [str(value) for value in row.get("UniqueID", [])],
                "原 UID 已被其他目录记录复用，拒绝补封")
        require(guid not in {str(value).upper() for value in row.get("GeneratedUID", [])},
                "原 GUID 已被其他目录记录复用，拒绝补封")
        for other_home in row.get("NFSHomeDirectory", []):
            conflict = home_conflict_reason(backend, home_path, other_home, expected["home"])
            require(conflict is None,
                    f"原家目录实际对象已被其他账户接管或嵌套：{conflict}")
    return True


def recover_delete(backend, expected, state):
    user = expected["user"]["RecordName"][0]
    guid = expected["user"]["GeneratedUID"][0].upper()
    lines = ["删除未完成或结果不明，已停止；不会自动恢复授权、重跑删除或终止会话。"]
    account_absent = False
    try:
        exists = backend.directory_account_exists(user)
        account_absent = not exists
        lines.append("目录账户记录：" + ("仍存在" if exists else "已不存在"))
    except Exception:
        lines.append("账户记录：状态未知，须人工核查")
    try:
        current = direct_groups(user, guid, backend.group_records())
        lines.append("仍登记的直接组：" + (", ".join(sorted(current)) if current else "无"))
    except Exception:
        lines.append("直接组：状态未知，须人工核查")
    try:
        key = backend.key_info(user)
        lines.append("集中公钥：" + (f"仍存在（{key['fingerprint']}）" if key else "已不存在"))
    except Exception:
        lines.append("集中公钥：状态未知，须人工核查")
    if account_absent and state["delete_attempted"]:
        try:
            # execute_delete 退出原 with 后才进入这里；补封和最终读回必须重新持锁。
            with backend.lock():
                deleted_identity_matches(backend, expected)
                current_home = backend.home_info(user, expected["home"]["path"])
                if not sealed_home_matches(current_home, expected["home"]):
                    require(current_home == expected["home"],
                            "家目录不是本次原对象，或属主/权限/ACL 已发生未知变化")
                    backend.seal_home(user, expected["home"])
                    current_home = backend.home_info(user, expected["home"]["path"])
                    require(sealed_home_matches(current_home, expected["home"]),
                            "补封后属主、权限、ACL 或目录身份不符")
                # 无论本次补封还是确认既有封存，最终读回后都再次排除身份/家目录接管。
                deleted_identity_matches(backend, expected)
                state["home_sealed"] = True
            lines.append("家目录：本次删除已尝试且原身份已消失，已持锁确认完整封存状态")
        except Exception as error:
            state["home_sealed"] = False
            lines.append(f"严重：家目录封存未确认，原 UID 复用可能暴露数据：{error}")
    elif account_absent:
        state["home_sealed"] = False
        lines.append("家目录：账户记录消失但本次未尝试删除记录，不补封、不改变属主")
    else:
        lines.append("家目录：账户仍存在或状态未知，不补封，保留原状")
    lines.append("已确认步骤：" + json.dumps(state, ensure_ascii=False))
    lines.append("请由管理员只读核查 dscl、id、dsmemberutil、集中公钥指纹和家目录属主；不要盲目重跑。")
    print("\n".join(lines), file=sys.stderr, flush=True)


def format_delete_plan(plan):
    lines = [
        f"删除预演 · {plan['host']} · {plan['user']}（UID {plan['uid']}）",
        f"GUID：{plan['guid']}",
        f"HOME目录：{plan['home']}（不存在）" if plan.get("cleanup") else
        f"家目录：{plan['home']}（保留数据，成功后封存目录本身）",
        "直接组：" + (", ".join(plan["groups"]) or "无"),
        "集中公钥：" + (plan["central_key"]["fingerprint"] if plan["central_key"] else "不存在"),
        "活动状态：" + json.dumps(plan["activity"], ensure_ascii=False),
        "后果：",
    ]
    lines.extend("  - " + item for item in plan["consequences"])
    lines.append("保护/阻止条件：" + ("；".join(plan["blockers"]) if plan["blockers"] else "无"))
    lines.append("当前仅预演，未提权、未写文件、未修改账户或组。" if not plan["eligible"]
                 else "预检通过。正式执行仍会重新预检，并要求精确确认和 sudo 认证。")
    return "\n".join(lines)


@contextlib.contextmanager
def private_terminal():
    require(all(stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr)),
            "正式删除需要交互终端")
    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    mode = termios.tcgetattr(fd)
    mode[3] &= ~(termios.ECHO | termios.ECHONL | termios.ICANON | termios.IEXTEN)
    mode[6][termios.VMIN], mode[6][termios.VTIME] = 1, 0
    try:
        termios.tcsetattr(fd, termios.TCSAFLUSH, mode)
        yield fd
    finally:
        termios.tcsetattr(fd, termios.TCSAFLUSH, saved)


def confirmation(fd, expected):
    termios.tcflush(fd, termios.TCIFLUSH)
    print(f"确认永久删除账户请输入 {expected}（不回显），其他输入取消：", end="", flush=True)
    buffer = bytearray()
    while True:
        chunk = os.read(fd, 4096)
        if not chunk or b"\x04" in chunk:
            raise EOFError
        if b"\x03" in chunk:
            raise KeyboardInterrupt
        buffer.extend(chunk)
        require(len(buffer) <= 256, "确认输入过长，已取消")
        raw = bytes(buffer).replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        if b"\n" not in raw:
            continue
        if select.select([fd], [], [], 0.15)[0]:
            continue
        print(flush=True)
        require(raw.count(b"\n") == 1 and raw.endswith(b"\n"),
                "检测到多行或粘贴确认，已取消")
        require(raw[:-1] == expected.encode(), "确认文字不符，已取消")
        return


def delete_apply(backend, request):
    require(all(stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr)),
            "正式删除需要交互终端")
    backend.check_admin()
    token = request.get("failed_token")
    if token:
        require(request.get("preview_digest"), "清理必须先核对预演结果")
    plan = build_delete_plan(backend, request["user"], token)
    if "preview_digest" in request:
        require(request["preview_digest"] == plan["preview_digest"],
                "账户、组、公钥或家目录与 App 预演不符，请刷新后重新预演")
    print(format_delete_plan(plan), flush=True)
    require(plan["eligible"], "存在保护条件或异常，未请求 sudo，未执行写操作")
    with private_terminal() as fd:
        confirmation(fd, "DELETE " + request["user"])
    # 确认后、申请 sudo 前再次核查，避免沿用旧快照。
    latest = build_delete_plan(backend, request["user"], token)
    require(latest["eligible"] and latest["snapshot"] == plan["snapshot"],
            "确认期间状态变化，已取消")
    root_request = {"action": "delete", "phase": "root", "user": request["user"],
                    "expected": latest["snapshot"]}
    encoded = base64.b64encode(json.dumps(
        root_request, ensure_ascii=False, separators=(",", ":")).encode()).decode()
    print(f"接下来由 sudo 隐藏提示验证 {ADMIN} 管理员密码；不会记录密码。", flush=True)
    os.execv("/usr/bin/sudo", [
        "sudo", "-k", "--", *PYTHON, sys.argv[1], encoded,
    ])


def delete_root(backend, request):
    require(os.getuid() == os.geteuid() == 0 and sys.stdin.isatty(),
            "需要 sudo 交互终端")
    require(backend.hostname() == HOST, "远端主机名与指定 Mac Studio 不符")
    # sudo 直接启动可信绝对路径 Python；身份只取 sudo 环境并双向查 pwd，随后清空环境。
    require(backend.validate_sudo_identity() == ADMIN, "sudo 前操作者不是指定管理员")
    expected = request.get("expected")
    require(isinstance(expected, dict), "缺少删除前身份快照")
    check_user(request["user"])
    require(expected.get("user", {}).get("RecordName") == [request["user"]],
            "删除目标与身份快照不符")
    # SSH 断连或终止信号必须进入残留核查，不能在撤权途中直接退出解释器。
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, signal.default_int_handler)
    if "missing_parent" in expected:
        execute_cleanup(backend, expected)
    else:
        execute_delete(backend, expected)
    kind = "cleanup" if "missing_parent" in expected else "delete"
    print(f"STUDIO_VERIFIED_V1 {kind} {request['user']} {snapshot_digest(expected)}", flush=True)


def emit(result):
    print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))


def entry():
    """SSH 引导入口；错误不包含公钥、密码或命令行中的敏感内容。"""
    try:
        request = json.loads(base64.b64decode(sys.argv[2]).decode("utf-8"))
        require(isinstance(request, dict), "请求格式异常")
        backend = RealBackend()
        action = request.get("action")
        if action == "verify":
            emit(verify_result(backend, request))
        elif action == "list":
            emit(list_users(backend))
        elif action == "detail":
            emit(user_detail(backend, request.get("user", "")))
        elif action == "delete" and request.get("phase") == "preview":
            backend.check_admin()
            emit(build_delete_plan(backend, request.get("user", ""), request.get("failed_token")))
        elif action == "delete" and request.get("phase") == "apply":
            delete_apply(backend, request)
        elif action == "delete" and request.get("phase") == "root":
            delete_root(backend, request)
        else:
            raise ValueError("未知管理请求")
    except (KeyboardInterrupt, EOFError):
        sys.exit("\n操作中断；如已写入，请阅读上方残留核查说明")
    except Exception as error:
        sys.exit(f"已停止：{error}")

"""内存 macOS 后端：只修改 Python 字典，不调用任何系统管理命令。"""
import contextlib
import copy
import os
from types import SimpleNamespace

from studio_manager import remote


def user_record(user, uid, guid, home=None, gid=20, real_name=None):
    return {
        "RecordName": [user], "RealName": [real_name or user],
        "UniqueID": [str(uid)], "PrimaryGroupID": [str(gid)],
        "GeneratedUID": [guid], "NFSHomeDirectory": [home or "/Users/" + user],
        "UserShell": ["/bin/zsh"],
    }


def group(name, gid, guid, members=(), uuids=()):
    return {"RecordName": [name], "PrimaryGroupID": [str(gid)],
            "GeneratedUID": [guid], "GroupMembership": list(members),
            "GroupMembers": list(uuids)}


def key(user, uid=7103):
    return {"path": "/private/etc/ssh/authorized_keys/" + user,
            "dev": 1, "ino": 1000 + uid, "uid": 0, "gid": 0, "mode": 0o644,
            "nlink": 1, "fingerprint": "SHA256:FAKE-" + user,
            "type": "ssh-ed25519", "bits": 256}


def home(user, uid, gid=20):
    return {"path": "/Users/" + user, "uid": uid, "gid": gid, "mode": 0o700,
            "dev": 1, "ino": 2000 + uid, "acl": ["0: group:everyone deny delete"]}


class FakeBackend:
    def __init__(self):
        self.users = {
            "labadmin": user_record("labadmin", 7101, "GUID-ADMIN", real_name="管理员"),
            "reserved": user_record("reserved", 7102, "GUID-RESERVED", real_name="受保护示例"),
            "demo": user_record("demo", 7103, "GUID-DEMO", real_name="演示成员"),
        }
        self.groups = [
            group("admin", 80, "GROUP-ADMIN", ["labadmin"], ["GUID-ADMIN"]),
            group("staff", 20, "GROUP-STAFF"),
            group(remote.TEAM, 1001, "GROUP-TEAM", ["reserved", "demo"], ["GUID-RESERVED", "GUID-DEMO"]),
            group(remote.ACCESS, 1002, "GROUP-ACCESS", ["reserved", "demo"], ["GUID-RESERVED", "GUID-DEMO"]),
            group("projectgroup", 1003, "GROUP-PROJECT", ["demo"], ["GUID-DEMO"]),
        ]
        self.keys = {"demo": key("demo"), "reserved": key("reserved", 7102)}
        self.homes = {name: home(name, int(record["UniqueID"][0]))
                      for name, record in self.users.items()}
        self.activity_data = {}
        self.files = {"/Users/demo/重要资料.txt": "原始内容保持不动"}
        self.operations = []
        self.fail_at = None
        self.fail_after_write = False
        self.host = remote.HOST
        self.member_overrides = {}
        self.effective_overrides = {}
        self.pwd_forward_overrides = {}
        self.pwd_reverse_overrides = {}
        self.invoking_name = remote.ADMIN
        self.lock_depth = 0
        self.after_group_change = None
        self.seal_mode = 0o700
        self.seal_acl = None
        self.before_validate_delete = None
        self.after_account_delete = None
        self.after_seal = None
        self.home_aliases = {"/System/Volumes/Data/Users": "/Users"}
        self.home_symlinks = {}
        self.home_path_errors = {}

    def maybe_fail(self, operation):
        if self.fail_at == operation and not self.fail_after_write:
            self.fail_at = None
            raise ValueError("模拟故障：" + operation)

    def maybe_fail_after(self, operation):
        if self.fail_at == operation and self.fail_after_write:
            self.fail_at = None
            raise ValueError("模拟写入后故障：" + operation)

    def hostname(self):
        return self.host

    def all_user_records(self):
        return copy.deepcopy(list(self.users.values()))

    def user_record(self, user):
        if user not in self.users:
            raise ValueError("账户不存在")
        return copy.deepcopy(self.users[user])

    def directory_account_exists(self, user):
        return any(user in row["RecordName"] for row in self.users.values())

    def uid_cached(self, uid):
        return any(str(uid) in row.get("UniqueID", []) for row in self.users.values())

    def account_exists(self, user):
        return self.directory_account_exists(user)

    def validate_pwd_identity(self, user, uid, gid, home_path):
        record = self.users.get(user)
        if record is None:
            raise ValueError("pwd 正向或反向账户记录不存在")
        forward = self.pwd_forward_overrides.get(user, SimpleNamespace(
            pw_name=user, pw_uid=int(record["UniqueID"][0]),
            pw_gid=int(record["PrimaryGroupID"][0]),
            pw_dir=record["NFSHomeDirectory"][0]))
        reverse_record = next((row for row in self.users.values()
                               if int(row["UniqueID"][0]) == uid), None)
        if reverse_record is None:
            raise ValueError("pwd 正向或反向账户记录不存在")
        reverse_name = reverse_record["RecordName"][0]
        reverse = self.pwd_reverse_overrides.get(uid, SimpleNamespace(
            pw_name=reverse_name, pw_uid=uid,
            pw_gid=int(reverse_record["PrimaryGroupID"][0]),
            pw_dir=reverse_record["NFSHomeDirectory"][0]))
        remote.validate_pwd_records(user, uid, gid, home_path, forward, reverse)

    def group_records(self):
        return copy.deepcopy(self.groups)

    def effective_gids(self, user):
        if user in self.effective_overrides:
            return set(self.effective_overrides[user])
        record = self.users[user]
        primary_gid = int(record["PrimaryGroupID"][0])
        guid = record["GeneratedUID"][0]
        direct = remote.direct_groups(user, guid, self.groups)
        catalog = remote.group_catalog(self.groups)
        implicit = ["everyone"] if any("everyone" in row["RecordName"]
                                      for row in self.groups) else []
        _, result = remote.expected_group_closure(catalog, set(direct), primary_gid, implicit)
        return result

    def is_member(self, user, group_name):
        if (user, group_name) in self.member_overrides:
            return self.member_overrides[(user, group_name)]
        definition = remote.group_by_name(self.groups, group_name)
        return definition["gid"] in self.effective_gids(user)

    def invoking_user(self):
        return self.invoking_name

    def check_admin(self):
        remote.require(self.invoking_user() == remote.ADMIN
                       and self.is_member(remote.ADMIN, "admin"),
                       "SSH 操作者不是指定管理员")

    def activity(self, user, uid):
        return copy.deepcopy(self.activity_data.get(
            user, {"login_sessions": 0, "processes": 0, "console": False}))

    def key_info(self, user):
        return copy.deepcopy(self.keys.get(user))

    def missing_home_parent(self, user):
        return None if user in self.homes or "/Users/" + user in self.home_symlinks else [1, 100]

    def home_info(self, user, home_path=None):
        if user not in self.homes:
            raise ValueError("家目录不存在")
        result = copy.deepcopy(self.homes[user])
        if home_path is not None and result["path"] != home_path:
            raise ValueError("家目录路径异常")
        return result

    def virtual_home_objects(self):
        objects = {info["path"]: info for info in self.homes.values()}
        objects["/"] = {"dev": 1, "ino": 1}
        objects["/Users"] = {"dev": 1, "ino": 100}
        return objects

    def resolve_virtual_home(self, path, visited=None):
        if visited is None:
            visited = []
        def append_components(start, raw):
            current = start
            for component in raw.split("/"):
                if component in ("", "."):
                    continue
                if component == "..":
                    visited.append(current)
                    current = os.path.dirname(current) or "/"
                else:
                    current = os.path.join(current, component)
                    visited.append(current)
            if len(visited) > 512:
                raise ValueError("家目录虚拟解析组件过多")
            return current
        current = append_components("/", path)
        aliases = {**self.home_aliases, **self.home_symlinks}
        symlink_targets, changed = [], True
        rounds = 0
        while changed:
            changed = False
            rounds += 1
            if rounds > 16:
                raise ValueError("家目录符号链接或别名解析循环")
            for base in sorted(aliases, key=len, reverse=True):
                if current == base or current.startswith(base.rstrip("/") + "/"):
                    suffix = current[len(base):]
                    target = aliases[base]
                    start = "/" if os.path.isabs(target) else os.path.dirname(base)
                    resolved_target = append_components(start, target)
                    if base in self.home_symlinks:
                        symlink_targets.append(resolved_target)
                    current = append_components(resolved_target, suffix)
                    changed = True
                    break
        objects = self.virtual_home_objects()
        for target in symlink_targets:
            if target not in objects and not any(
                    target == base or target.startswith(base.rstrip("/") + "/")
                    for base in aliases):
                raise ValueError("家目录存在悬空符号链接")
        return current

    def path_chain(self, path):
        if not isinstance(path, str) or not os.path.isabs(path):
            raise ValueError("家目录须为绝对路径")
        current = path
        entries, missing = [], False
        while True:
            resolved = self.resolve_virtual_home(current)
            if current in self.home_path_errors or resolved in self.home_path_errors:
                raise ValueError(self.home_path_errors.get(current)
                                 or self.home_path_errors[resolved])
            objects = self.virtual_home_objects()
            info = objects.get(resolved)
            if info is not None:
                entries.append({"path": current, "dev": info["dev"], "ino": info["ino"],
                                "symlink": resolved != current})
            else:
                missing = True
            if current == "/":
                break
            current = os.path.dirname(current)
        if not entries:
            raise ValueError("家目录没有可确认的现存祖先")
        visited = []
        resolved_current = self.resolve_virtual_home(path, visited)
        resolved_entries, seen = [], set()
        objects = self.virtual_home_objects()
        for candidate in visited + [resolved_current]:
            current_resolved = candidate
            while True:
                if current_resolved in self.home_path_errors:
                    raise ValueError(self.home_path_errors[current_resolved])
                info = objects.get(current_resolved)
                if info is not None:
                    identity = (info["dev"], info["ino"])
                    if identity not in seen:
                        seen.add(identity)
                        resolved_entries.append({"path": current_resolved, "dev": info["dev"],
                                                 "ino": info["ino"], "symlink": False})
                if current_resolved == "/":
                    break
                current_resolved = os.path.dirname(current_resolved)
        if not resolved_entries:
            raise ValueError("家目录解析后没有可确认祖先")
        return {"entries": entries, "resolved_entries": resolved_entries,
                "resolved_path": resolved_current,
                "missing": missing or resolved_current not in objects}

    @contextlib.contextmanager
    def lock(self):
        self.maybe_fail("lock")
        self.operations.append("lock")
        self.lock_depth += 1
        try:
            yield
        finally:
            self.lock_depth -= 1

    def remove_group(self, user, group_name, definition):
        self.maybe_fail("group:" + group_name)
        self.operations.append("group:" + group_name)
        guid = self.users[user]["GeneratedUID"][0]
        for row in self.groups:
            if group_name in row["RecordName"]:
                row["GroupMembership"] = [item for item in row["GroupMembership"] if item != user]
                row["GroupMembers"] = [item for item in row["GroupMembers"] if item != guid]
        if self.after_group_change is not None:
            self.after_group_change(self, group_name)
        self.maybe_fail_after("group:" + group_name)

    def remove_central_key(self, user, expected):
        self.maybe_fail("key")
        assert self.keys.get(user) == expected
        self.operations.append("key")
        del self.keys[user]
        self.maybe_fail_after("key")

    def validate_delete_account(self, user, expected):
        if self.before_validate_delete is not None:
            self.before_validate_delete(self)
        self.maybe_fail("validate_account")
        if self.users.get(user) != expected:
            raise ValueError("最后读取时账户身份已变化或记录消失")

    def delete_account(self, user):
        self.maybe_fail("account")
        self.operations.append("account")
        if user not in self.users:
            raise ValueError("实际删除时记录已消失")
        del self.users[user]
        if self.after_account_delete is not None:
            self.after_account_delete(self)
        self.maybe_fail_after("account")

    def seal_home(self, user, expected):
        self.maybe_fail("seal")
        assert self.lock_depth > 0, "补封必须持锁"
        assert not self.directory_account_exists(user)
        assert self.homes[user] == expected
        self.operations.append("seal")
        self.homes[user]["uid"] = 0
        self.homes[user]["gid"] = 0
        self.homes[user]["mode"] = self.seal_mode
        if self.seal_acl is not None:
            self.homes[user]["acl"] = list(self.seal_acl)
        if self.after_seal is not None:
            self.after_seal(self)
        self.maybe_fail_after("seal")

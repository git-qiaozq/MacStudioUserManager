"""完全本地的演示数据；不会调用 SSH，也永远拒绝正式写入。"""
import copy

from .constants import HOST

USERS = {
    "demo": {
        "user": "demo", "uid": 7103, "real_name": "演示成员", "home": "/Users/demo",
        "shell": "/bin/zsh", "team": True, "ssh_access": True, "admin": False,
        "central_key": "已配置", "protected": [],
    },
    "reserved": {
        "user": "reserved", "uid": 7102, "real_name": "指定保护账户", "home": "/Users/reserved",
        "shell": "/bin/zsh", "team": True, "ssh_access": True, "admin": False,
        "central_key": "已配置", "protected": ["指定保护账户"],
    },
    "labadmin": {
        "user": "labadmin", "uid": 7101, "real_name": "管理员", "home": "/Users/labadmin",
        "shell": "/bin/zsh", "team": False, "ssh_access": True, "admin": True,
        "central_key": "未配置", "protected": ["固定管理员", "当前操作者", "管理员组"],
    },
}


def list_users():
    users = copy.deepcopy(list(USERS.values()))
    for item in users:
        item["ssh_status"] = "放行" if item["ssh_access"] else "禁止"
    return {"schema": 1, "action": "list", "host": HOST,
            "simulation": True, "users": users, "warnings": []}


def detail(user):
    if user not in USERS:
        raise ValueError("模拟账户不存在；可选 demo、reserved、labadmin")
    item = copy.deepcopy(USERS[user])
    item["ssh_status"] = "放行" if item["ssh_access"] else "禁止"
    item.update({
        "guid": "SIMULATION-" + user.upper(), "primary_gid": 20,
        "groups": [
            {"name": "labmembers", "gid": 1001, "direct": item["team"], "effective": item["team"]},
            {"name": "com.apple.access_ssh", "gid": 1002, "direct": item["ssh_access"],
             "effective": item["ssh_access"]},
        ],
        "central_key": ({"fingerprint": "SHA256:SIMULATION-NOT-A-REAL-KEY", "type": "ssh-ed25519",
                         "bits": 256, "mode": "0644", "owner": "root:wheel"}
                        if item["central_key"] == "已配置" else None),
        "home_info": {"path": item["home"], "uid": item["uid"], "gid": 20, "mode": "0700"},
        "activity": {"login_sessions": 0, "processes": 0, "console": False},
        "delete_protection": item["protected"],
    })
    return {"schema": 1, "action": "detail", "host": HOST,
            "simulation": True, "user": item}


def delete_preview(user):
    info = detail(user)["user"]
    blockers = list(info["protected"])
    if not info["team"]:
        blockers.append("不是独立团队账户")
    if user == "demo":
        key = {"fingerprint": "SHA256:SIMULATION-NOT-A-REAL-KEY", "dev": 1, "ino": 100}
    else:
        key = None
    snapshot = {
        "user": {"RecordName": [user], "UniqueID": [str(info["uid"])],
                 "PrimaryGroupID": ["20"], "GeneratedUID": [info["guid"]],
                 "NFSHomeDirectory": [info["home"]], "UserShell": ["/bin/zsh"],
                 "RealName": [info["real_name"]]},
        "groups": {}, "key": key,
        "home": {"path": info["home"], "uid": info["uid"], "gid": 20,
                 "mode": 448, "dev": 1, "ino": 200, "acl": []},
    }
    return {
        "schema": 1, "action": "delete_preview", "host": HOST, "simulation": True,
        "user": user, "uid": info["uid"], "guid": info["guid"], "home": info["home"],
        "groups": ["labmembers", "com.apple.access_ssh"] if info["team"] else [],
        "central_key": {"fingerprint": key["fingerprint"]} if key else None,
        "activity": info["activity"], "blockers": blockers, "eligible": not blockers,
        "consequences": [
            "撤销 com.apple.access_ssh、labmembers 及其他直接组关系",
            "删除集中公钥，不显示或备份公钥原文",
            "删除本地目录账户记录，不删除家目录中的数据",
            "将家目录非递归封存为 root:wheel、0700，防止 UID 复用后直接访问",
        ],
        "snapshot": snapshot,
    }

"""中文命令行与主菜单。默认查询或预演，不隐式执行写操作。"""
import argparse
import json
import sys

from . import __version__, client


def print_json(value):
    print(json.dumps(value, ensure_ascii=False, indent=2))


def show_list(result):
    if result.get("simulation"):
        print("【本地模拟】未连接 Mac Studio，以下均为演示数据。")
    print(f"Mac Studio 用户列表 · {result['host']}（UID < 501 的系统账户不列出）")
    print(f"{'用户名':<16} {'UID':>5}  {'姓名':<18} {'团队':<6} {'SSH':<6} {'公钥':<8} 保护")
    for item in result["users"]:
        print(f"{item['user']:<16} {item['uid']:>5}  {item['real_name']:<18} "
              f"{'是' if item['team'] else '否':<6} "
              f"{item.get('ssh_status', '放行' if item['ssh_access'] else '禁止'):<6} "
              f"{item['central_key']:<8} {'、'.join(item['protected']) or '—'}")
    for warning in result.get("warnings", []):
        print("警告：" + warning, file=sys.stderr)


def activity_summary(activity):
    count = activity.get("system_processes", 0)
    note = f"（含 {count} 个已核实的系统后台进程，不阻止删除）" if count else ""
    return (f"登录会话 {activity['login_sessions']}；UID 进程 {activity['processes']}{note}；"
            f"控制台占用：{'是' if activity['console'] else '否'}")


def show_detail(result):
    item = result["user"]
    if result.get("simulation"):
        print("【本地模拟】未连接 Mac Studio，以下均为演示数据。")
    print(f"用户详情 · {result['host']} · {item['user']}")
    print(f"姓名：{item['real_name']}；UID：{item['uid']}；主组 GID：{item['primary_gid']}")
    print(f"GUID：{item['guid']}")
    print(f"家目录：{item['home']}；Shell：{item['shell']}")
    print("团队账户：{0}；管理员：{1}；SSH 状态：{2}".format(
        "是" if item["team"] else "否", "是" if item["admin"] else "否",
        item.get("ssh_status", "放行" if item["ssh_access"] else "禁止")))
    print("组状态（名称 / GID / 直接登记 / 有效权限）：")
    for group in item["groups"]:
        print(f"  {group['name']} / {group['gid']} / "
              f"{'是' if group['direct'] else '否'} / {'是' if group['effective'] else '否'}")
    key = item["central_key"]
    if key:
        print(f"集中公钥：{key['type']} {key['bits']} 位；指纹 {key['fingerprint']}；"
              f"{key['owner']}；{key['mode']}（不显示原文）")
    else:
        print("集中公钥：不存在")
    home = item["home_info"]
    if home is None:
        print("HOME目录状态：不存在")
    else:
        print(f"家目录状态：UID {home['uid']}，GID {home['gid']}，权限 {home['mode']}")
    print("使用状态：" + activity_summary(item["activity"]))
    print("删除保护：" + ("、".join(item["delete_protection"]) or "无"))


def show_delete_plan(result):
    if result.get("simulation"):
        print("【本地模拟】仅为演示预演，不能进入正式删除。")
    print(f"删除预演 · {result['host']} · {result['user']}（UID {result['uid']}）")
    print(f"GUID：{result['guid']}")
    if result.get("cleanup"):
        print(f"HOME目录：{result['home']}（不存在）")
    else:
        print(f"家目录：{result['home']}（明确保留数据）")
    print("直接组：" + ("、".join(result["groups"]) or "无"))
    key = result["central_key"]
    print("集中公钥：" + (key["fingerprint"] if key else "不存在"))
    print("活动状态：" + activity_summary(result["activity"]))
    print("正式删除的后果：")
    for consequence in result["consequences"]:
        print("  - " + consequence)
    print("保护/阻止条件：" + ("；".join(result["blockers"]) if result["blockers"] else "无"))
    if result["eligible"]:
        print("预检通过；正式执行会再次核查，并要求精确 DELETE 用户名及管理员 sudo 认证。")
    else:
        print("预检未通过；不会申请提权或写入。")


def interactive_menu(simulate=False):
    while True:
        print("\n=== Mac Studio 用户管理 ===")
        if simulate:
            print("当前：本地模拟模式（不连接远端、不写入）")
        else:
            print("当前：已配置的 SSH 目标；查询和预演只读，写入必须显式确认")
        print("1. 查看用户列表")
        print("2. 查看指定用户详情、SSH 授权与使用状态")
        print("3. 新增团队账户（沿用原开户交互）")
        print("4. 删除独立团队账户（先只读预演）")
        print("0. 退出")
        choice = input("请选择：").strip()
        if choice == "0":
            return
        if choice == "1":
            show_list(client.list_users(simulate))
        elif choice == "2":
            user = input("用户名：").strip()
            show_detail(client.detail(user, simulate))
        elif choice == "3":
            if simulate:
                print("模拟模式不启动原开户流程；请直接运行 ./mac-studio-add-user --dry-run。")
            else:
                client.legacy_add()
        elif choice == "4":
            user = input("要预演删除的用户名：").strip()
            plan = client.delete_preview(user, simulate)
            show_delete_plan(plan)
            if not plan["eligible"] or simulate:
                continue
            choice = input("输入 y 进入正式删除（远端还会要求精确 DELETE 和 sudo），其他输入取消：")
            if choice == "y":
                client.delete_apply(user, False)
            else:
                print("已取消，仅完成预演。")
        else:
            print("无效选择，请输入 0–4。")


def parser():
    result = argparse.ArgumentParser(
        prog="mac-studio-user", allow_abbrev=False,
        description="Mac Studio 团队用户管理：中文菜单、只读查询、兼容开户及受保护删除。",
        epilog="原文件参数和交互请直接使用 ./mac-studio-add-user；默认查询/预演不写入。")
    result.add_argument("--simulate", action="store_true", help="完全本地演示，不调用 SSH，禁止正式写入")
    result.add_argument("--version", action="version", version=__version__)
    commands = result.add_subparsers(dest="command")
    list_parser = commands.add_parser("list", allow_abbrev=False, help="查看非系统用户及团队、SSH 状态")
    list_parser.add_argument("--json", action="store_true", help="输出去敏 JSON")
    detail_parser = commands.add_parser("detail", allow_abbrev=False, help="查看指定用户详情和公钥指纹")
    detail_parser.add_argument("user")
    detail_parser.add_argument("--json", action="store_true", help="输出去敏 JSON")
    delete_parser = commands.add_parser("delete", allow_abbrev=False, help="默认只读预演；--apply 才进入受保护删除")
    delete_parser.add_argument("user")
    delete_parser.add_argument("--apply", action="store_true", help="远端复核、精确确认和 sudo 后真实删除")
    delete_parser.add_argument("--json", action="store_true", help="预演输出去敏 JSON")
    add_parser = commands.add_parser("add", allow_abbrev=False, help="把开户参数交给旧兼容入口")
    add_mode = add_parser.add_mutually_exclusive_group()
    add_mode.add_argument("--dry-run", action="store_true", help="转交旧入口的只读预演")
    add_mode.add_argument("--apply", action="store_true", help="转交旧入口的正式开户")
    add_parser.add_argument("legacy_args", nargs=argparse.REMAINDER,
                            metavar="用户名 公钥.pub [姓名]", help="同 mac-studio-add-user 的原始位置参数")
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command is None:
            interactive_menu(args.simulate)
        elif args.command == "list":
            result = client.list_users(args.simulate)
            print_json(result) if args.json else show_list(result)
        elif args.command == "detail":
            result = client.detail(args.user, args.simulate)
            print_json(result) if args.json else show_detail(result)
        elif args.command == "delete":
            if args.apply:
                if args.json:
                    raise ValueError("--json 仅用于删除预演，不能与 --apply 合用")
                client.delete_apply(args.user, args.simulate)
            else:
                result = client.delete_preview(args.user, args.simulate)
                print_json(result) if args.json else show_delete_plan(result)
        elif args.command == "add":
            if args.simulate:
                raise ValueError("模拟模式不启动开户；请使用原脚本的 --dry-run 做远端只读预演")
            mode = ["--dry-run"] if args.dry_run else (["--apply"] if args.apply else [])
            client.legacy_add([*mode, *args.legacy_args])
    except (KeyboardInterrupt, EOFError):
        raise SystemExit("\n操作中断；默认查询和预演均未写入") from None
    except ValueError as error:
        message = str(error)
        raise SystemExit(message if message.startswith("已停止：") else f"已停止：{message}") from None


if __name__ == "__main__":
    main()

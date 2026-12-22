import AppKit
import SwiftUI

@main
struct StudioSmoke {
    static func testPrompts() throws {
        let token = String(repeating: "b", count: 64)
        var dialog = Dialogue(Request(action: "delete", user: "demo", demo: false, snapshot: token))
        dialog.consume(Data("Password:".utf8))
        precondition(dialog.prompt == nil)
        for b in "确认永久删除账户请输入 DELETE demo（不回显），其他输入取消：".utf8 {
            dialog.consume(Data([b]))
        }
        precondition(dialog.prompt == .confirm)
        precondition((try? dialog.submit("DELETE demo\n")) == nil)
        precondition((try? dialog.submit("DELETE reserved")) == nil)
        try dialog.submit("DELETE demo")
        precondition(dialog.prompt == nil)
        dialog.consume(Data("接下来由 sudo 隐藏提示验证 labadmin 管理员密码；不会记录密码。\r\nPassword: ".utf8))
        precondition(dialog.prompt == .admin)
        precondition((try? dialog.submit("a\rb")) == nil)
        try dialog.submit("test")
        precondition(!dialog.verified)
        dialog.consume(Data("已删除独立团队账户 demo（原 UID 7103）。\r\n家目录 /Users/demo 数据保留，目录已非递归封存为 root:wheel、0700。".utf8))
        precondition(!dialog.verified)
        dialog.consume(Data("\r\nSTUDIO_VERIFIED_V1 delete demo wrong\r\n".utf8))
        precondition(!dialog.verified)
        for b in "STUDIO_VERIFIED_V1 delete demo \(token)\r\n".utf8 { dialog.consume(Data([b])) }
        precondition(dialog.verified)

        var cleanup = Dialogue(Request(action: "cleanup", user: "sample", demo: false, snapshot: token))
        cleanup.consume(Data("确认永久删除账户请输入 DELETE sample（不回显），其他输入取消：".utf8))
        try cleanup.submit("DELETE sample")
        cleanup.consume(Data("接下来由 sudo 隐藏提示验证 labadmin 管理员密码。\nPassword: ".utf8))
        try cleanup.submit("test")
        precondition(!cleanup.verified)
        cleanup.consume(Data("已清理未完成开户记录 sample（原 UID 7105），未操作 HOME目录。".utf8))
        precondition(!cleanup.verified)
        cleanup.consume(Data("\r\nSTUDIO_VERIFIED_V1 cleanup sample \(token)\r\n".utf8))
        precondition(cleanup.verified)

        var create = Dialogue(Request(action: "create", user: "sample", demo: false))
        create.consume(Data("确认新建请输入 CREATE sample（不回显），其他输入取消：".utf8))
        try create.submit("CREATE sample")
        create.consume(Data("接下来由 sudo 验证 labadmin 管理员密码。\nPassword: ".utf8))
        try create.submit("test")
        create.consume(Data("请在系统隐藏提示中输入新账户的独立强密码。\nPassword: ".utf8))
        try create.submit("test-new")
        let digest = String(repeating: "a", count: 64)
        create.consume(Data(("HOME_CREATE_FAILED " + digest + "\r\n失败阶段：核验新账户和家目录").utf8))
        precondition(create.failureID == digest && !create.verified)
    }

    @MainActor static func waitFor(_ condition: () -> Bool) async throws {
        for _ in 0..<300 {
            if condition() { return }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        throw StudioError("模拟交互超时")
    }

    @MainActor static func testSession(_ enrollment: Enrollment) async throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? fm.removeItem(at: root) }
        let stub = #"""
        import sys, json
        r = json.loads(sys.stdin.readline())
        assert r["action"] == "create"
        assert input("确认新建请输入 CREATE sample（不回显），其他输入取消：") == "CREATE sample"
        print("接下来由 sudo 验证 labadmin 管理员密码，之后按提示设置新账户密码。")
        assert input("Password: ") == "mock1"
        assert input("Sorry, try again.\nPassword: ") == "mock2"
        print("请在系统隐藏提示中输入新账户的独立强密码，勿使用管理员密码。")
        assert input("New password: ") == "mock3"
        assert input("Verify password: ") == "mock3"
        print("已核验标准账户 sample，家目录 /Users/sample，集中公钥 " + r["fingerprint"] + "，SSH 已放行。")
        print("STUDIO_VERIFIED_V1 create sample " + r["fingerprint"])
        """#
        try Data(stub.utf8).write(to: root.appendingPathComponent("app_bridge.py"))
        let source = Studio(resources: root, demo: false)
        let session = Session(recordsFolder: root)
        session.preview = Enrollment(user: "sample", name: "测试", fingerprint: enrollment.fingerprint,
                                     host: Studio.host, demo: false)
        session.create(source)
        precondition(!session.active)
        session.reviewed = true
        session.create(source)
        let steps: [(Dialogue.Prompt, String)] = [(.confirm, "CREATE sample"), (.admin, "mock1"),
            (.admin, "mock2"), (.newPassword, "mock3"), (.repeatPassword, "mock3")]
        for (prompt, reply) in steps {
            try await waitFor { session.prompt == prompt }
            session.answer = reply
            session.send()
            precondition(session.answer.isEmpty)
        }
        try await waitFor { session.result != nil }
        precondition(session.result == true)
        for end in ["raise SystemExit(0)", "print('sudo: 3 incorrect password attempts'); raise SystemExit(1)"] {
            let interrupted = stub.components(separatedBy: "assert input(\"Sorry,")[0] + end
            try Data(interrupted.utf8).write(to: root.appendingPathComponent("app_bridge.py"))
            let failed = Session()
            failed.preview = session.preview
            failed.reviewed = true
            failed.create(source)
            for (prompt, reply) in steps.prefix(2) {
                try await waitFor { failed.prompt == prompt }
                failed.answer = reply
                failed.send()
            }
            try await waitFor { failed.result != nil }
            precondition(failed.result == false && failed.answer.isEmpty && !failed.status.contains("mock"))
            if end.contains("incorrect") { precondition(failed.status.contains("管理员验证失败")) }
        }
        print("模拟交互、密码重试、独立密码、结果回传、异常退出和验证失败检查通过")
    }

    @MainActor static func testReadback(cleanup: Bool) async throws {
        let operation = cleanup ? "cleanup" : "delete"
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = Studio(resources: root, demo: false)
        let activity = Activity(loginSessions: 0, processes: 8, console: false, systemProcesses: 8)
        precondition(activity.idleForDeletion && activity.summary.contains("系统后台 8 个"))
        precondition(!Activity(loginSessions: 0, processes: 9, console: false, systemProcesses: 8).idleForDeletion)
        precondition(!Activity(loginSessions: 1, processes: 8, console: false, systemProcesses: 8).idleForDeletion)
        precondition(!Activity(loginSessions: 0, processes: 8, console: true, systemProcesses: 8).idleForDeletion)
        precondition(!Activity(loginSessions: 0, processes: 8, console: false).idleForDeletion)
        let info = Details(user: "sample", realName: "Test", guid: "OLD", home: "/Users/sample",
                           shell: "/bin/zsh", sshStatus: cleanup ? "禁止" : "放行", uid: 7105, primaryGid: 20,
                           admin: false, team: !cleanup, groups: [], activity: activity,
                           homeInfo: cleanup ? nil : Details.Home(uid: 7105, gid: 20, mode: "0700"), homeMissing: cleanup, centralKey: nil, deleteProtection: [])
        let plan = Plan(user: info.user, guid: info.guid, home: info.home, uid: info.uid,
                        groups: [], consequences: [], blockers: [], centralKey: nil, activity: activity,
                        eligible: true, cleanup: cleanup, previewDigest: String(repeating: "1", count: 64),
                        homeDigest: String(repeating: "2", count: 64), simulation: false)
        let stub = #"""
        import sys, json
        r = json.loads(sys.stdin.readline())
        with open("calls", "a") as stream:
            print(r["action"], file=stream)
        if r["action"] == "verify":
            assert set(r) == {"action", "operation", "user", "uid", "guid", "homeDigest", "demo"}
            assert r["operation"] == "OPERATION" and r["uid"] == 7105 and r["guid"] == "OLD"
            print(json.dumps(dict(schema=1, host="offline.invalid", action="verify",
                                  operation="OPERATION", user="sample", state="STATE")))
        else:
            assert r["action"] == "OPERATION"
            assert input("确认永久删除账户请输入 DELETE sample（不回显），其他输入取消：") == "DELETE sample"
            print("接下来由 sudo 隐藏提示验证 labadmin 管理员密码。")
            assert input("Password: ") == "dummy"
            if r["action"] == "delete":
                print("目录账户记录：已不存在")
                print("仍登记的直接组：无")
                print("集中公钥：已不存在")
                if "STATE" == "severe":
                    print("严重：家目录封存未确认，原 UID 复用可能暴露数据")
                else:
                    print("家目录：本次删除已尝试且原身份已消失，已持锁确认完整封存状态")
                sys.exit(1)
            sys.exit(255)
        """#
        let states = ["absent", "identityChanged", "stillPresent", "accessRemains", "cachePending", "unexpected"]
        for result in states + (cleanup ? ["homeChanged"] : ["sealUnknown", "severe"]) {
            let calls = root.appendingPathComponent("calls")
            try Data().write(to: calls)
            let script = stub.replacingOccurrences(of: "OPERATION", with: operation)
                .replacingOccurrences(of: "STATE", with: result)
            try Data(script.utf8)
                .write(to: root.appendingPathComponent("app_bridge.py"))
            let session = Session(recordsFolder: root)
            session.delete(source, plan: plan, info: info)
            try await waitFor { session.prompt == .confirm }
            session.answer = "DELETE sample"
            session.send()
            try await waitFor { session.prompt == .admin }
            session.answer = "dummy"
            session.send()
            try await waitFor { session.result != nil }
            precondition(session.result == (result == "absent"))
            let history = try String(contentsOf: calls, encoding: .utf8)
            precondition(history == operation + (result == "severe" ? "\n" : "\nverify\n"))
            if result == "absent" { precondition(session.rechecked) }
            if result == "severe" { precondition(session.status.contains("封存未确认")) }
            if result == "sealUnknown" { precondition(session.status.contains("正确封存")) }
            if result == "cachePending" { precondition(session.status.contains("缓存")) }
        }
        print("\(operation) 复核通过，未重复写入，身份复用、残留、目录变化和异常响应均未误报成功")
    }

    static func testRestore() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let r = DeletedAccount(host: Studio.host, user: "sample", name: "演示",
                               uid: 7105, guid: UUID().uuidString, homeDigest: String(repeating: "a", count: 64))
        try r.save(in: root)
        precondition(DeletedAccount.records(in: root) == [r])
        let plan = RestorePlan(host: r.host, name: r.name, user: r.user, fingerprint: "SHA256:test",
                               backup: "backup", token: "token", oldUID: 7105, newUID: 7106, services: 8, demo: false)
        var d = RestoreDialogue(plan: plan)
        d.consume(Data("Password:".utf8))
        precondition(d.prompt == nil)
        d.consume(Data("\r\nSTUDIO_RESTORE_ADMIN\r\nSTUDIO_ADMIN_PASSWORD:".utf8))
        precondition(d.prompt == .admin)
        try d.submit("dummy")
        precondition(!d.confirmed)
        let audit = "\r\nSTUDIO_RESTORE_STEP AUDIT\r\nSTUDIO_RESTORE_AUDIT {\"count\":2,\"size\":123,\"total\":456,\"skipped\":3}\r\n"
        let prompt = "\u{1B}[?2004h确认恢复请输入 RESTORE sample（不回显），其他输入取消："
        for byte in (audit + prompt).utf8 { d.consume(Data([byte])) }
        precondition(d.prompt == .confirm && d.audit?.count == 2)
        precondition((try? d.submit("RESTORE other")) == nil)
        precondition((try? d.submit("RESTORE sample\n")) == nil)
        try d.submit("RESTORE sample")
        d.consume(Data("\r\nSTUDIO_RESTORE_STEP BACKUP\r\nPassword:".utf8))
        precondition(d.prompt == nil)
        d.consume(Data("\r\nSTUDIO_RESTORE_PASSWORD\r\nNew password: ".utf8))
        precondition(d.prompt == .password)
        try d.submit("mockNew")
        d.consume(Data("\r\nVerify password: ".utf8))
        precondition(d.prompt == .repeatPassword)
        try d.submit("mockNew")
        d.consume(Data("\r\nSTUDIO_RESTORE_STEP ACCESS\r\nSTUDIO_RESTORE_OK sample stale 2\r\n".utf8))
        precondition(d.copied == nil)
        d.consume(Data("STUDIO_RESTORE_OK sample token 2\r\n".utf8))
        precondition(d.copied == 2 && !d.failed)
        print("恢复记录、授权扫描、分段提示、重复密码、确认和回执检查通过")
    }

    @MainActor static func testDevelopment() throws {
        var stream = DevStream()
        let auth = "STUDIO_DEV_PASSWORD:"
        _ = try stream.consume(Data(auth.utf8))
        precondition(!stream.asking)
        let text = "\r\nSTUDIO_DEV {\"kind\":\"auth\"}\r\n" + auth
        for b in text.utf8 { _ = try stream.consume(Data([b])) }
        precondition(stream.asking && (try? stream.reply("bad\nline")) == nil)
        let response = try stream.reply("mock")
        precondition(response == Data("mock\n".utf8) && !stream.asking)
        let final = "\r\nSTUDIO_DEV {\"kind\":\"account\",\"user\":\"demo\"}\r\nSTUDIO_DEV {\"kind\":\"done\",\"errors\":0}\r\n"
        _ = try stream.consume(Data(final.utf8))
        precondition(stream.done?.errors == 0 && stream.received == ["demo"])
        let model = Development()
        model.selection = ["maven", "colima"]
        precondition(model.effectiveTools == ["maven","openjdk","colima","docker"])
        model.applyTemplate(DevTemplate.builtins[1])
        let status = model.makeOptions(status: true)
        precondition(!status.start && status.tools.isEmpty && !status.upgrade)
        let name = UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        defer { defaults.removePersistentDomain(forName: name) }
        let t = DevTemplate(name:"团队测试",tools:["go","git"])
        try DevTemplate.store([t],defaults)
        precondition(DevTemplate.all(defaults).last == t)
        let demo = Studio(resources: Bundle.main.bundleURL, demo:true)
        precondition((try? demo.development("devApply")) == nil)
        print("开发环境模板、依赖、分段回执、安全输入和离线保护通过")
    }

    @MainActor static func main() async throws {
        let resources = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
        let offline = Studio(resources: resources, demo: true)
        let directory = try offline.list()
        precondition(directory.users.count == 3)
        precondition(!Studio.validName("demo\n") && !Studio.validName("--apply"))
        let key = try Workflow.readKey(URL(fileURLWithPath: ProcessInfo.processInfo.environment["MSUM_TEST_SAMPLE"]!))
        let draft = Request(action: "preview", user: "sample", demo: true, name: "", key: key)
        let enrollment = try offline.enroll(draft)
        precondition(enrollment.name == "sample" && enrollment.demo)
        precondition((try? offline.process(Request(action: "create", user: "sample", demo: true))) == nil)
        precondition(accountMessage("家目录已封存") == "HOME目录已封存")
        try testPrompts()
        try testRestore()
        try testDevelopment()
        try await testSession(enrollment)
        try await testReadback(cleanup: true)
        try await testReadback(cleanup: false)
        let live = Studio(resources: resources, demo: false)
        _ = NSApplication.shared
        for account in directory.users {
            let info = try offline.detail(account)
            let plan = try offline.preview(info)
            precondition(plan.eligible == (account.user == "demo"))
            precondition(!offline.canContinue(plan, for: info))
            precondition(!live.canContinue(plan, for: info))
            let view = PreviewView(plan: plan, demo: true, allowed: false) { fatalError() }
            let host = NSHostingView(rootView: view.background(Color(nsColor: .windowBackgroundColor)))
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 620, height: 610),
                                  styleMask: [.borderless], backing: .buffered, defer: false)
            window.contentView = host
            host.layoutSubtreeIfNeeded()
            guard let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { fatalError() }
            host.cacheDisplay(in: host.bounds, to: bitmap)
            if CommandLine.arguments.count == 3 {
                let png = bitmap.representation(using: .png, properties: [:])!
                try png.write(to: URL(fileURLWithPath: CommandLine.arguments[2]).appendingPathComponent(account.user + ".png"))
            }
            print("\(account.user) 预演通过检查，eligible=\(plan.eligible)")
        }
    }
}

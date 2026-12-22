import AppKit
import Combine

struct Enrollment: Decodable {
    let user, name, fingerprint, host: String
    let demo: Bool
}

struct Request: Encodable {
    let action, user: String
    let demo: Bool
    var name: String?
    var key: String?
    var fingerprint: String?
    var snapshot: String?
    var operation: String?
    var uid: Int?
    var guid: String?
    var homeDigest: String?
    var receipt: DeletedAccount?
    var development: DevOptions?

    var creating: Bool { action == "create" }
    var phrase: String { (creating ? "CREATE " : "DELETE ") + user }
}

struct Verification: Decodable {
    let schema: Int
    let host, user, action, operation: String
    let state: State

    enum State: String, Decodable {
        case absent, stillPresent, identityChanged, uidInUse, cachePending, accessRemains, homeChanged, sealUnknown
        case noRecord, homeMissing, keyMismatch, incomplete, present

        var message: String {
            switch self {
            case .absent: return "原账户、组关系和集中公钥已清除。"
            case .stillPresent: return "原账户仍存在，部分授权可能已撤销。"
            case .identityChanged: return "账户身份已变化或已被复用，请核对用户名、UID 和 GUID。"
            case .uidInUse: return "原 UID 仍有缓存或活动，请勿复用。"
            case .cachePending: return "目录记录与系统账户缓存仍不一致，请稍后刷新列表并核查，勿再次删除。"
            case .accessRemains: return "账户记录已不存在，但仍有组关系或集中公钥残留。"
            case .homeChanged: return "账户记录已不存在，但 HOME目录状态有变化。"
            case .sealUnknown: return "账户记录已不存在，无法确认原 HOME目录已经正确封存。"
            case .noRecord: return "未查到同名账户。请核查 HOME目录及集中公钥是否残留。"
            case .homeMissing: return "账户记录已创建，HOME目录不存在。请查看该账户的残留记录。"
            case .keyMismatch: return "账户记录已存在，但集中公钥缺失或指纹与预演不符。"
            case .incomplete: return "账户记录已存在，但团队权限、SSH 授权或 HOME目录权限未通过复核。"
            case .present: return "账户、HOME目录权限、团队授权和公钥指纹已匹配，尚未确认最终 SSH 策略核验结果。"
            }
        }
    }
}

extension Studio {
    func verify(_ original: Request) throws -> Verification.State {
        guard !demo, !original.demo, ["create", "delete", "cleanup"].contains(original.action) else {
            throw StudioError("无法核验该操作。")
        }
        // Never reuse the write request or send confirmation, password or public key.
        let query = Request(action: "verify", user: original.user, demo: false,
                            name: original.creating ? original.name : nil, fingerprint: original.fingerprint,
                            operation: original.action, uid: original.uid, guid: original.guid,
                            homeDigest: original.homeDigest)
        let response = try JSONDecoder().decode(Verification.self, from: readResponse(query))
        guard response.schema == 1, response.host == Self.host, response.action == "verify",
              response.operation == original.action, response.user == original.user,
              response.state != .absent || (!original.creating && original.uid != nil &&
                  original.guid != nil && original.homeDigest?.count == 64)
        else { throw StudioError("复核响应与操作不一致。") }
        return response.state
    }

    func process(_ request: Request) throws -> (Process, FileHandle, FileHandle) {
        guard Self.validName(request.user), request.demo == demo,
              request.action == "preview" || (!demo && ["delete", "create", "cleanup", "cleanupPreview", "verify", "restorePreview", "restore", "devInfo", "devUpdates", "devPlan", "devApply", "devStatus"].contains(request.action))
        else { throw StudioError("操作或用户名无效，已停止。") }
        var data = try JSONEncoder().encode(request)
        guard data.count < 65535 else { throw StudioError("公钥输入过长。") }
        data.append(10)
        let process = Process()
        let input = Pipe(), output = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        process.arguments = ["-I", "-B", resources.appendingPathComponent("app_bridge.py").path]
        process.currentDirectoryURL = resources
        process.standardInput = input
        process.standardOutput = output
        process.standardError = output
        let writer = input.fileHandleForWriting
        guard fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1) == 0 else {
            throw StudioError("无法初始化输入通道。")
        }
        try process.run()
        do { try writer.write(contentsOf: data) } catch {
            try? writer.close()
            if process.isRunning { process.terminate() }
            throw error
        }
        return (process, writer, output.fileHandleForReading)
    }

    func readResponse(_ request: Request) throws -> Data {
        guard ["preview", "cleanupPreview", "verify", "restorePreview", "devInfo", "devUpdates", "devPlan"].contains(request.action) else { throw StudioError("只能执行只读预演。") }
        let (task, input, output) = try process(request)
        try input.close()
        let data = output.readDataToEndOfFile()
        task.waitUntilExit()
        guard task.terminationStatus == 0 else {
            throw StudioError(String(decoding: data.prefix(1500), as: UTF8.self))
        }
        return data
    }

    func enroll(_ request: Request) throws -> Enrollment {
        guard request.action == "preview" else { throw StudioError("开户预演请求无效。") }
        let result = try JSONDecoder().decode(Enrollment.self, from: readResponse(request))
        guard result.host == Self.host, result.demo == demo, result.user == request.user,
              result.name == (request.name == "" ? request.user : request.name),
              result.fingerprint.hasPrefix("SHA256:") else {
            throw StudioError("预演信息与请求不一致，已停止。")
        }
        return result
    }
}

// Remote output is never presented as a terminal. Only known prompts in the
// current phase can enable a field. Only an explicit submit sends one line.
struct Dialogue {
    enum Prompt: Equatable { case confirm, admin, newPassword, repeatPassword }
    let request: Request
    private(set) var prompt: Prompt?
    private(set) var confirmed = false
    private(set) var administratorStage = false
    private(set) var creatingAccount = false
    private(set) var newPasswordSent = false
    private(set) var verified = false
    private(set) var reportedAbsent = false
    private(set) var adminAttempts = 0
    private(set) var reason: String?
    private(set) var failureID: String?
    private var pending = Data()

    init(_ request: Request) { self.request = request }

    mutating func consume(_ data: Data) {
        pending.append(data)
        if pending.count > 32768 { pending = pending.suffix(32768) }
        let text = String(decoding: pending, as: UTF8.self)
        if !confirmed {
            let start = request.creating ? "确认新建请输入 " : "确认永久删除账户请输入 "
            if text.contains(start + request.phrase + "（不回显），其他输入取消：") {
                prompt = .confirm
            }
            if let line = text.components(separatedBy: .newlines).last(where: { $0.hasPrefix("已停止：") }) {
                reason = String(line.prefix(500))
            }
            return
        }
        let marker = request.creating ? "接下来由 sudo 验证 \(Studio.admin) 管理员密码" : "接下来由 sudo 隐藏提示验证 \(Studio.admin) 管理员密码"
        if text.contains(marker) { administratorStage = true }
        // Report fixed, actionable messages only. Never surface raw session output
        // after confirmation, even if the host returns unexpected data.
        if request.creating && creatingAccount && newPasswordSent,
           let line = text.components(separatedBy: .newlines).first(where: {
               $0.range(of: #"^HOME_CREATE_FAILED [a-f0-9]{64}$"#, options: .regularExpression) != nil
           }) {
            failureID = String(line.suffix(64))
            reason = "系统未能创建 HOME目录。请刷新并查看该账户的残留记录，勿直接重复开户。"
        } else if text.contains("确认期间状态变化") {
            reason = "确认期间账户状态已变化，已停止。"
        } else if text.contains("incorrect password attempt") || text.contains("密码尝试失败") {
            reason = "管理员验证失败，请核对 Mac Studio 管理员密码。"
        } else if text.contains("严重：家目录封存未确认") {
            reason = "家目录封存未确认，请立即核查目录权限，切勿复用原 UID。"
        } else if text.contains("本次公钥仍残留") {
            reason = "开户失败，集中公钥仍有残留，请立即核查 SSH 授权。"
        } else if text.contains("失败阶段：") {
            reason = "开户未完成，账户或家目录可能已创建，请检查 SSH 放行情况。"
        } else if text.contains("目录账户记录：仍存在") {
            reason = "账户记录仍存在，部分授权可能已经撤销。"
        }
        // Recovery can finish sealing the original directory after a failed
        // post-delete check. Absence alone is neither an error nor proof of success.
        if request.action == "delete" && text.contains("目录账户记录：已不存在") {
            reportedAbsent = true
        }
        guard administratorStage else { return }
        if request.creating && text.contains("请在系统隐藏提示中输入新账户的独立强密码") {
            creatingAccount = true
        }
        // The remote program emits a complete line only after all checks pass.
        if let identity = request.creating ? request.fingerprint : request.snapshot,
           !request.creating || (creatingAccount && newPasswordSent) {
            let expected = "STUDIO_VERIFIED_V1 \(request.action) \(request.user) \(identity)"
            if text.components(separatedBy: .newlines).contains(expected) { verified = true }
        }
        guard prompt == nil, !verified else { return }
        let last = (text.components(separatedBy: .newlines).last ?? "").trimmingCharacters(in: .whitespaces).lowercased()
        guard last.hasSuffix(":") || last.hasSuffix("："),
              last.contains("password") || last.contains("密码") || last.contains("口令") else { return }
        if creatingAccount {
            prompt = newPasswordSent ? .repeatPassword : .newPassword
        } else {
            prompt = .admin
        }
    }

    mutating func submit(_ value: String) throws {
        guard let prompt, !value.isEmpty, value.utf8.count <= 512,
              !value.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
        else { throw StudioError("请输入单行内容，不可包含换行或控制字符。") }
        if prompt == .confirm {
            guard value == request.phrase else { throw StudioError("确认文字不一致，请核对账户名和大小写。") }
            confirmed = true
        }
        if prompt == .admin { adminAttempts += 1 }
        if prompt == .newPassword { newPasswordSent = true }
        self.prompt = nil
        pending.removeAll(keepingCapacity: false)
    }
}

@MainActor
final class Session: ObservableObject {
    @Published var user = ""
    @Published var name = ""
    @Published var key = ""
    @Published var preview: Enrollment?
    @Published var checking = false
    @Published var restoring = false
    @Published var preset = ""
    @Published var setup = false
    @Published var reviewed = false
    private let recordsFolder: URL
    init(recordsFolder: URL = DeletedAccount.folder) { self.recordsFolder = recordsFolder }
    @Published var problem: String?
    @Published var active = false
    @Published var prompt: Dialogue.Prompt?
    @Published var answer = ""
    @Published var status = ""
    @Published var result: Bool?
    @Published var didConfirm = false
    @Published var rechecked = false
    private var dialogue: Dialogue?
    private var process: Process?
    private var input: FileHandle?
    private var watchdog: Task<Void, Never>?

    var request: Request? { dialogue?.request }
    var started: Bool { active || result != nil }

    func previewAdd(_ studio: Studio) {
        guard !checking && !started else { return }
        guard Studio.validName(user) else {
            problem = "用户名应以小写字母开头，限 1–31 位小写字母、数字和下划线。"
            return
        }
        let request = Request(action: "preview", user: user, demo: studio.demo, name: name, key: key)
        problem = nil
        checking = true
        Task {
            defer { checking = false }
            do { preview = try await Task.detached { try studio.enroll(request) }.value }
            catch { problem = error.localizedDescription }
        }
    }

    func create(_ studio: Studio) {
        guard let preview, !studio.demo, !preview.demo, reviewed else { return }
        begin(studio, Request(action: "create", user: preview.user, demo: false,
                              name: preview.name, key: key, fingerprint: preview.fingerprint))
    }

    func delete(_ studio: Studio, plan: Plan, info: Details) {
        guard studio.canContinue(plan, for: info) else { return }
        begin(studio, Request(action: plan.cleanup == true ? "cleanup" : "delete",
                              user: plan.user, demo: false, name: info.realName, snapshot: plan.previewDigest,
                              uid: plan.uid, guid: plan.guid, homeDigest: plan.homeDigest))
    }

    private func begin(_ studio: Studio, _ request: Request) {
        guard !started && !checking && !studio.demo else { return }
        problem = nil
        status = "正在重新核对远端账户与权限…"
        do {
            let (task, writer, reader) = try studio.process(request)
            process = task
            input = writer
            dialogue = Dialogue(request)
            active = true
            setDeadline()
            Task.detached {
                while true {
                    let data = reader.availableData
                    if data.isEmpty { break }
                    await self.receive(data)
                }
                task.waitUntilExit()
                await self.finish(task.terminationStatus, studio: studio)
            }
        } catch { status = error.localizedDescription; result = false }
    }

    private func setDeadline() {
        watchdog?.cancel()
        watchdog = Task { [weak self] in
            do { try await Task.sleep(nanoseconds: 300_000_000_000) } catch { return }
            self?.stop("等待超时，连接已停止。")
        }
    }

    private func receive(_ data: Data) {
        guard active else { return }
        dialogue?.consume(data)
        if let next = dialogue?.prompt, prompt == nil {
            prompt = next
            answer = ""
            problem = next == .admin && (dialogue?.adminAttempts ?? 0) > 0
                ? "管理员验证未通过，请重新输入。" : nil
            setDeadline()
        }
    }

    func send() {
        guard active, let input, let prompt, prompt == dialogue?.prompt else { return }
        defer { answer = "" }
        do { try dialogue?.submit(answer) }
        catch { problem = error.localizedDescription; return }
        problem = nil
        self.prompt = nil
        didConfirm = true
        status = prompt == .confirm ? "正在复核，等待系统验证…" : "正在验证并核查执行结果…"
        do {
            var bytes = Data(answer.utf8)
            bytes.append(10)
            defer { bytes.resetBytes(in: 0..<bytes.count) }
            try input.write(contentsOf: bytes)
            setDeadline()
        } catch { stop("连接已中断。") }
    }

    func stop(_ message: String = "已取消。") {
        guard active else { return }
        status = message
        prompt = nil
        answer = ""
        problem = nil
        watchdog?.cancel()
        try? input?.close()
        if let process, process.isRunning { process.terminate() }
        active = false
        result = false
    }

    private func finish(_ code: Int32, studio: Studio) async {
        watchdog?.cancel()
        try? input?.close()
        input = nil
        process = nil
        guard active, let dialogue else { return }
        prompt = nil
        answer = ""
        problem = nil
        defer { active = false }
        let request = dialogue.request
        var success = code == 0 && dialogue.verified && !dialogue.reportedAbsent && dialogue.reason == nil
        if !success && didConfirm && dialogue.reason == nil {
            status = "正在只读复核远端状态，不会重复执行操作…"
            do {
                let state = try await Task.detached { try studio.verify(request) }.value
                guard active else { return }
                rechecked = true
                success = state == .absent && !request.creating
                status = state.message
            } catch {
                guard active else { return }
                status = dialogue.reportedAbsent
                    ? "远端报告账户记录已不存在，但独立复核未完成。请检查连接并核查 SSH 授权及 HOME目录封存状态。"
                    : "未收到完整的成功回执，独立复核也未完成。请检查连接并核对账户状态。"
            }
        } else if !success {
            status = dialogue.reason ?? "远端未通过复核或连接失败，请刷新后重新预演。"
        }
        if success {
            switch request.action {
            case "cleanup":
                status = "未完成的开户记录已删除，集中公钥和直接组无残留，HOME目录不存在。"
            case "delete":
                status = "SSH 授权和直接组关系已撤销，HOME目录内容保留，目录已封存。"
                if let uid = request.uid, let guid = request.guid, let digest = request.homeDigest,
                   let name = request.name {
                    let record = DeletedAccount(host: Studio.host, user: request.user, name: name,
                                                uid: uid, guid: guid, homeDigest: digest)
                    do { try record.save(in: recordsFolder) }
                    catch { status += " 无法保存本机恢复记录，请保留原账户资料。" }
                }
            default:
                status = "标准账户、HOME目录及集中公钥已核验，SSH 已放行。"
            }
        } else if let digest = dialogue.failureID {
            do { try saveFailure(digest, for: request.user) }
            catch { status = "HOME目录创建失败，无法保存本机核对记录。请人工核查账户，勿重复开户。" }
        }
        result = success
    }

    private func saveFailure(_ digest: String, for user: String) throws {
        let base = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/MacStudioUserManager/Incomplete")
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        try Data(digest.utf8).write(to: base.appendingPathComponent(user), options: .atomic)
    }
}

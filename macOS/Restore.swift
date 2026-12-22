import SwiftUI
import UniformTypeIdentifiers

struct DeletedAccount: Codable, Identifiable, Equatable {
    let host, user, name: String
    let uid: Int
    let guid, homeDigest: String
    var id: String { guid }

    static var folder: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/MacStudioUserManager/Deleted")
    }

    static func records(in folder: URL = folder) -> [DeletedAccount] {
        let files = (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)) ?? []
        return files.compactMap { url -> DeletedAccount? in
            guard url.pathExtension == "json",
                  let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
                  attrs[.type] as? FileAttributeType == .typeRegular, (attrs[.size] as? Int ?? 9999) < 4096,
                  let data = try? Data(contentsOf: url),
                  let r = try? JSONDecoder().decode(Self.self, from: data),
                  r.host == Studio.host, Studio.validName(r.user), r.user + ".json" == url.lastPathComponent,
                  r.uid >= 501, UUID(uuidString: r.guid) != nil, r.homeDigest.count == 64,
                  !Studio.protectedUsers.contains(r.user) else { return nil }
            return r
        }.sorted { $0.user < $1.user }
    }

    func save(in folder: URL = Self.folder) throws {
        guard Studio.validName(user) else { throw StudioError("用户名无效") }
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let url = folder.appendingPathComponent(user + ".json")
        try JSONEncoder().encode(self).write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
}

struct RestorePlan: Decodable {
    let host, name, user, fingerprint, backup, token: String
    let oldUID, newUID, services: Int
    let demo: Bool
}

struct RestoreAudit: Decodable {
    let count, skipped: Int
    let size, total: Int64
}

extension Studio {
    func restorePreview(_ record: DeletedAccount, key: String) throws -> RestorePlan {
        guard !demo else { throw StudioError("离线演示不能恢复账户。") }
        let request = Request(action: "restorePreview", user: record.user, demo: false,
                              name: record.name, key: key, receipt: record)
        let plan = try JSONDecoder().decode(RestorePlan.self, from: readResponse(request))
        guard !plan.demo, plan.host == Self.host, plan.user == record.user, plan.name == record.name,
              plan.oldUID == record.uid, plan.newUID > plan.oldUID, plan.newUID <= 60000,
              plan.fingerprint.hasPrefix("SHA256:"), plan.token.count == 64,
              plan.backup == "/Users/.StudioRecovery/" + record.user + "-" + record.guid
        else { throw StudioError("恢复计划与本机记录不匹配。") }
        return plan
    }

    func verifyRestored(_ plan: RestorePlan, original: DeletedAccount) throws {
        guard !demo, let item = try list().users.first(where: { $0.user == plan.user && $0.uid == plan.newUID })
        else { throw StudioError("新账户尚未通过复核。") }
        let d = try detail(item)
        guard d.guid != original.guid, d.realName == plan.name, d.team, !d.admin, d.sshStatus == "放行",
              d.centralKey?.fingerprint == plan.fingerprint, d.home == "/Users/" + plan.user,
              d.homeInfo?.mode == "0700", d.homeInfo?.uid == plan.newUID, d.homeInfo?.gid == 20
        else { throw StudioError("账户权限或公钥指纹与预演不一致。") }
    }
}

// Restore is a separate protocol: authenticate to read the sealed directory,
// show the inventory, then require an explicit user-entered RESTORE phrase.
struct RestoreDialogue {
    enum Prompt: Hashable { case admin, confirm, password, repeatPassword }
    let plan: RestorePlan
    private(set) var prompt: Prompt?
    private(set) var audit: RestoreAudit?
    private(set) var confirmed = false
    private(set) var copied: Int?
    private(set) var stage = "正在复核封存记录…"
    private(set) var failed = false
    private(set) var failureReason: String?
    private var adminReady = false
    private var passwordReady = false
    private var sentPassword = false
    private var access = false
    private var pending = Data()

    init(plan: RestorePlan) { self.plan = plan }

    mutating func consume(_ chunk: Data) {
        pending.append(chunk)
        if pending.count > 65536 { pending = pending.suffix(65536) }
        let text = String(decoding: pending, as: UTF8.self)
        let lines = text.components(separatedBy: .newlines)
        let last = (lines.last ?? "").trimmingCharacters(in: .whitespaces)
        if lines.contains("STUDIO_RESTORE_ERROR PERMISSION") { failureReason = "系统拒绝访问，请核查封存目录读取权限。" }
        if lines.contains("STUDIO_RESTORE_ERROR SPACE") { failureReason = "可用空间不足，未开始迁移。" }
        if lines.contains("STUDIO_RESTORE_ERROR EXISTS") { failureReason = "目标路径已存在，已停止以避免覆盖。" }
        if lines.contains("STUDIO_RESTORE_ERROR CHANGED") { failureReason = "核查期间账户或目录已变化。" }
        if lines.contains("STUDIO_RESTORE_ERROR ACCESS") { failureReason = "新 UID 读取工作文件的验证失败，未放行 SSH。" }
        if lines.contains("STUDIO_RESTORE_FAILED") { failed = true; prompt = nil; return }
        if lines.contains("STUDIO_RESTORE_ADMIN") { adminReady = true }
        guard adminReady && !failed else { return }
        if !confirmed {
            if lines.contains("STUDIO_RESTORE_STEP AUDIT") { stage = "正在只读检查文件、权限和可用空间…" }
            if let line = lines.last(where: { $0.hasPrefix("STUDIO_RESTORE_AUDIT ") }),
               let report = try? JSONDecoder().decode(RestoreAudit.self, from: Data(line.dropFirst("STUDIO_RESTORE_AUDIT ".count).utf8)),
               report.count >= 0, report.skipped >= 0, report.size >= 0, report.total >= report.size {
                audit = report
            }
            if audit != nil && last.hasSuffix("确认恢复请输入 RESTORE \(plan.user)（不回显），其他输入取消：") {
                prompt = .confirm
            } else if last.hasSuffix("STUDIO_ADMIN_PASSWORD:") && audit == nil {
                prompt = .admin
            }
            return
        }
        if lines.contains("STUDIO_RESTORE_STEP BACKUP") { stage = "正在备份、复制并校验文件…" }
        if lines.contains("STUDIO_RESTORE_STEP ACCOUNT") { stage = "正在核对新 UID 并创建账户…" }
        if lines.contains("STUDIO_RESTORE_PASSWORD") { passwordReady = true }
        if lines.contains("STUDIO_RESTORE_STEP MIGRATE") { stage = "正在迁移工作文件…" }
        if lines.contains("STUDIO_RESTORE_STEP ACCESS") { access = true; stage = "正在核验团队权限与 SSH 策略…" }
        if passwordReady && !access && (last.hasSuffix(":") || last.hasSuffix("：")) &&
            (last.lowercased().contains("password") || last.contains("密码") || last.contains("口令")) {
            prompt = sentPassword ? .repeatPassword : .password
        }
        let prefix = "STUDIO_RESTORE_OK \(plan.user) \(plan.token) "
        if access && sentPassword, let audit,
           let line = lines.dropLast().first(where: { $0.hasPrefix(prefix) }),
           let count = Int(line.dropFirst(prefix.count)), count >= 0 && count <= audit.count {
            copied = count
        }
    }

    mutating func submit(_ value: String) throws {
        guard let prompt, !value.isEmpty, value.utf8.count <= 512,
              !value.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains)
        else { throw StudioError("请输入单行内容。") }
        if prompt == .confirm {
            guard value == "RESTORE " + plan.user else { throw StudioError("确认文字有误，请核对用户名。") }
            confirmed = true
        }
        if prompt == .password { sentPassword = true }
        self.prompt = nil
        pending.removeAll(keepingCapacity: false)
        stage = "正在验证…"
    }
}

@MainActor
final class RestoreSession: ObservableObject {
    @Published var selected = ""
    @Published var key = ""
    @Published var reviewed = false
    @Published var plan: RestorePlan?
    @Published var issue: String?
    @Published var checking = false
    @Published var running = false
    @Published var answer = ""
    @Published var dialogue: RestoreDialogue?
    @Published var result: Bool?
    @Published var records: [DeletedAccount] = []
    var record: DeletedAccount? { records.first { $0.guid == selected } }
    private var task: Process?
    private var input: FileHandle?
    private var timer: Task<Void, Never>?

    func preview(_ studio: Studio) {
        guard let record, !checking, !running && !studio.demo else { return }
        let entry = key
        checking = true
        issue = nil
        Task {
            defer { checking = false }
            do { plan = try await Task.detached { try studio.restorePreview(record, key: entry) }.value }
            catch { issue = error.localizedDescription }
        }
    }

    func start(_ studio: Studio) {
        guard !studio.demo, !running, result == nil, reviewed, let record, let plan,
              record.user == plan.user, record.uid == plan.oldUID else { return }
        issue = nil
        do {
            let request = Request(action: "restore", user: plan.user, demo: false, name: plan.name,
                                  key: key, fingerprint: plan.fingerprint, snapshot: plan.token, receipt: record)
            let (proc, writer, reader) = try studio.process(request)
            task = proc
            input = writer
            dialogue = RestoreDialogue(plan: plan)
            running = true
            deadline()
            Task.detached {
                while true {
                    let chunk = reader.availableData
                    if chunk.isEmpty { break }
                    await self.receive(chunk)
                }
                proc.waitUntilExit()
                await self.finish(proc.terminationStatus, studio: studio, record: record)
            }
        } catch { issue = error.localizedDescription }
    }

    private func deadline() {
        timer?.cancel()
        timer = Task { [weak self] in
            do { try await Task.sleep(nanoseconds: 300_000_000_000) } catch { return }
            self?.cancel("等待超时。")
        }
    }

    private func receive(_ data: Data) {
        guard running else { return }
        let previous = dialogue?.prompt
        dialogue?.consume(data)
        if previous == nil && dialogue?.prompt != nil { deadline() }
    }

    func send() {
        guard running, let input, dialogue?.prompt != nil else { return }
        defer { answer = "" }
        do { try dialogue?.submit(answer) }
        catch { issue = error.localizedDescription; return }
        issue = nil
        do {
            var bytes = Data(answer.utf8)
            bytes.append(10)
            defer { bytes.resetBytes(in: 0..<bytes.count) }
            try input.write(contentsOf: bytes)
            if dialogue?.confirmed == true { timer?.cancel() } else { deadline() }
        } catch { cancel("连接中断。") }
    }

    func cancel(_ message: String = "已取消。") {
        guard running else { return }
        timer?.cancel()
        answer = ""
        try? input?.close()
        if let task, task.isRunning { task.terminate() }
        running = false
        issue = message
        result = false
    }

    private func finish(_ code: Int32, studio: Studio, record: DeletedAccount) async {
        timer?.cancel()
        try? input?.close()
        answer = ""
        guard running, let dialogue else { return }
        defer { running = false }
        guard code == 0 && dialogue.copied != nil && !dialogue.failed else {
            issue = dialogue.failureReason ?? (dialogue.confirmed ? dialogue.stage + " 未收到完整的恢复回执。" : "身份、权限或目录复核未通过，未执行恢复。")
            result = false
            return
        }
        do {
            try await Task.detached { try studio.verifyRestored(dialogue.plan, original: record) }.value
            result = true
        } catch { issue = "恢复回执已收到，但独立复核失败。"; result = false }
    }
}

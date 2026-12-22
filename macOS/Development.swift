import Foundation
import Combine

struct DevTemplate: Codable, Identifiable, Equatable {
    let name: String
    var tools: [String]
    var cpu = 2
    var memory = 4
    var disk = 40
    var start = false
    var id: String { name }
    static let catalog = ["git", "go", "openjdk", "maven", "python", "uv", "node", "fnm",
                          "docker", "docker-compose", "docker-buildx", "colima"]
    static let labels = ["Git", "Go", "OpenJDK", "Maven", "Python 3", "uv", "Node.js", "fnm",
                         "Docker CLI", "Docker Compose", "Docker Buildx", "Colima"]
    static let builtins = [
        DevTemplate(name: "基础开发", tools: ["git", "python", "uv", "node"]),
        DevTemplate(name: "Docker 开发", tools: ["docker", "docker-compose", "docker-buildx", "colima"]),
        DevTemplate(name: "Java 开发", tools: ["git", "openjdk", "maven"]),
        DevTemplate(name: "Go 开发", tools: ["git", "go"]),
        DevTemplate(name: "全栈开发", tools: catalog)
    ]
    static let storageKey = "DevelopmentTemplates.v1"
    static func all(_ defaults: UserDefaults = .standard) -> [DevTemplate] {
        let custom = defaults.data(forKey: storageKey).flatMap { try? JSONDecoder().decode([DevTemplate].self, from: $0) } ?? []
        return builtins + custom
    }
    static func store(_ templates: [DevTemplate], _ defaults: UserDefaults = .standard) throws {
        let custom = templates.filter { !builtins.map(\.name).contains($0.name) }
        defaults.set(try JSONEncoder().encode(custom), forKey: storageKey)
    }
    static func title(_ tool: String) -> String {
        catalog.firstIndex(of: tool).map { labels[$0] } ?? tool
    }
}

struct DevAccount: Codable, Identifiable, Equatable {
    let user, name, guid: String
    let uid: Int
    let identity: [UInt64]
    var id: String { user }
}

struct DevInfo: Decodable {
    let host: String
    var tools, updates: [String:String]
    let accounts: [DevAccount]
    let ready: Bool
    let systemGit: String?
    let cpu, memory: Int
}

struct DevOptions: Codable {
    let tools, users: [String]
    let identities: [[String]]
    let upgrade, start: Bool
    let cpu, memory, disk: Int
    var token: String?
}

struct DevPlan: Decodable {
    let host, token: String
    let tools, install, upgrade: [String]
    let accounts: [DevAccount]
    let start: Bool
    let cpu, memory, disk: Int
    let versions: [String:String]
}

struct DevEvent: Decodable {
    let kind: String
    let message, user, docker, resources, error, token: String?
    let tools: [String]?
    let versions: [String:String]?
    let attached: Bool?
    let errors: Int?
    var summary: String {
        if let error { return error }
        let count = tools?.count ?? 0
        let config = count == 0 ? "未初始化" : attached == true ? "已配置 \(count) 项" : "Shell 配置待检查"
        return [config, "Docker " + (docker ?? "未知"), resources ?? ""].filter { !$0.isEmpty }.joined(separator: " · ")
    }
}

struct DevStream {
    private var buffer = Data()
    private var authorizedPrompt = false
    private(set) var asking = false
    private(set) var done: DevEvent?
    private(set) var received = Set<String>()

    mutating func consume(_ data: Data) throws -> [DevEvent] {
        buffer.append(data)
        guard buffer.count < 262144 else { throw StudioError("环境响应过长，已停止。") }
        var events: [DevEvent] = []
        while let cut = buffer.firstIndex(of: 10) {
            let line = String(decoding: buffer[..<cut], as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            buffer.removeSubrange(...cut)
            guard line.hasPrefix("STUDIO_DEV ") else { continue }
            let event = try JSONDecoder().decode(DevEvent.self, from: Data(line.dropFirst(11).utf8))
            switch event.kind {
            case "auth": authorizedPrompt = true
            case "done": done = event
            case "account": if let user = event.user { received.insert(user) }
            case "progress", "global", "error": authorizedPrompt = false
            default: throw StudioError("开发环境响应异常。")
            }
            events.append(event)
        }
        if authorizedPrompt && String(decoding: buffer, as: UTF8.self).hasSuffix("STUDIO_DEV_PASSWORD:") {
            asking = true
            buffer.removeAll()
        }
        return events
    }

    mutating func reply(_ value: String) throws -> Data {
        guard asking && !value.isEmpty && value.utf8.count <= 512,
              !value.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else {
            throw StudioError("请输入单行管理员密码。")
        }
        asking = false
        return Data((value + "\n").utf8)
    }
}

extension Studio {
    func development(_ action: String, _ options: DevOptions? = nil) throws -> Request {
        guard !demo && ["devInfo","devUpdates","devPlan","devStatus","devApply"].contains(action)
        else { throw StudioError("离线演示不会连接或修改开发环境。") }
        return Request(action: action, user: Studio.admin, demo: false, development: options)
    }
    func devInfo(updates: Bool = false) throws -> DevInfo {
        let data = try readResponse(development(updates ? "devUpdates" : "devInfo"))
        let info = try JSONDecoder().decode(DevInfo.self, from: data)
        guard info.host == Self.host, Set(info.accounts.map(\.user)).count == info.accounts.count else {
            throw StudioError("设备或账户列表不匹配。")
        }
        return info
    }
    func devPlan(_ options: DevOptions, accounts: [DevAccount]) throws -> DevPlan {
        let data = try readResponse(development("devPlan", options))
        let plan = try JSONDecoder().decode(DevPlan.self, from: data)
        guard plan.host == Self.host, plan.token.count == 64, plan.accounts == accounts,
              Set(plan.tools) == Set(options.tools), plan.start == options.start,
              options.upgrade || plan.upgrade.isEmpty,
              plan.cpu == options.cpu, plan.memory == options.memory, plan.disk == options.disk else {
            throw StudioError("预演与所选账户或工具不一致，请刷新。")
        }
        return plan
    }
}

@MainActor
final class Development: ObservableObject {
    @Published var info: DevInfo?
    @Published var templates = DevTemplate.all()
    @Published var selection = Set<String>()
    @Published var targets = Set<String>()
    @Published var cpu = 2
    @Published var memory = 4
    @Published var disk = 40
    @Published var start = false
    @Published var upgrade = false
    @Published var editing = false
    @Published var templateName = ""
    @Published var templateTitle = "选择模板"
    @Published var busy: String?
    @Published var error: String?
    @Published var notice: String?
    @Published var plan: DevPlan?
    @Published var states: [String:DevEvent] = [:]
    @Published var answer = ""
    @Published var asking = false
    @Published var running = false
    @Published var finished = false
    @Published var log: [String] = []
    private var stream = DevStream()
    private var process: Process?
    private var writer: FileHandle?
    private var deployed = false
    private var options: DevOptions?
    private var timer: Task<Void,Never>?

    var chosen: [DevAccount] { info?.accounts.filter { targets.contains($0.user) } ?? [] }
    var working: Bool { busy != nil || running }
    var effectiveTools: Set<String> {
        var tools = selection
        if tools.contains("maven") { tools.insert("openjdk") }
        if !tools.isDisjoint(with: ["docker-compose","docker-buildx","colima"]) { tools.insert("docker") }
        return tools
    }

    func applyTemplate(_ t: DevTemplate) {
        templateTitle = t.name
        selection = Set(t.tools)
        cpu = t.cpu; memory = t.memory; disk = t.disk
        start = t.start && t.tools.contains("colima")
        upgrade = false
        editing = false
        error = nil
    }

    func saveTemplate() {
        let name = templateName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name.count <= 24, !templates.contains(where: { $0.name == name }) else {
            error = "模板名称须为 1–24 个字且不能重复。"; return
        }
        let item = DevTemplate(name: name, tools: effectiveTools.sorted(), cpu: cpu, memory: memory,
                               disk: disk, start: start && selection.contains("colima"))
        do {
            try DevTemplate.store(templates + [item])
            templates.append(item)
            applyTemplate(item)
            templateName = ""
        } catch { self.error = "保存模板失败。" }
    }

    func removeTemplate(_ item: DevTemplate) {
        guard !DevTemplate.builtins.contains(item) else { return }
        let next = templates.filter { $0.name != item.name }
        do { try DevTemplate.store(next); templates = next; templateTitle = "自定义" }
        catch { self.error = "移除模板失败。" }
    }

    func reload(_ studio: Studio, initial: String? = nil, updates: Bool = false) {
        guard !working else { return }
        error = nil; notice = nil
        busy = updates ? "正在查询 Homebrew 可更新版本…" : "正在读取 Mac Studio 开发工具…"
        Task {
            defer { busy = nil }
            do {
                let fresh = try await Task.detached { try studio.devInfo(updates: updates) }.value
                if fresh.accounts != info?.accounts { states = [:] }
                info = fresh
                targets.formIntersection(fresh.accounts.map(\.user))
                if let initial {
                    if fresh.accounts.contains(where: { $0.user == initial }) { targets = [initial] }
                    else { self.error = "该账户暂不满足初始化条件，请核对团队身份和 HOME目录。" }
                }
                if updates { notice = fresh.updates.isEmpty ? "Homebrew 暂未报告可更新的工具。" : "有 \(fresh.updates.count) 项可更新。" }
            } catch { self.error = error.localizedDescription }
        }
    }

    func makeOptions(status: Bool) -> DevOptions {
        DevOptions(tools: status ? [] : effectiveTools.sorted(), users: chosen.map(\.user),
                   identities: chosen.map { [$0.user,$0.guid] }, upgrade: !status && upgrade,
                   start: !status && start && selection.contains("colima") && !chosen.isEmpty,
                   cpu: cpu, memory: memory, disk: disk)
    }

    func preview(_ studio: Studio) {
        guard !working, !selection.isEmpty else { return }
        busy = "正在核对目标账户、版本和依赖…"
        error = nil; notice = nil
        let data = makeOptions(status: false), accounts = chosen
        Task {
            defer { busy = nil }
            do {
                let p = try await Task.detached { try studio.devPlan(data, accounts: accounts) }.value
                plan = p
                options = data
                options?.token = p.token
            } catch { self.error = error.localizedDescription }
        }
    }

    func run(_ studio: Studio, status: Bool) {
        guard !working, !studio.demo, status ? !chosen.isEmpty : plan != nil else { return }
        if status { options = makeOptions(status: true) }
        guard let data = options, status || data.token == plan?.token else { return }
        error = nil; notice = nil; log = []; stream = DevStream()
        deployed = !status
        do {
            let request = try studio.development(status ? "devStatus" : "devApply", data)
            let (proc, input, output) = try studio.process(request)
            process = proc; writer = input
            running = true
            busy = "正在核实远端身份…"
            Task.detached {
                while true {
                    let bytes = output.availableData
                    if bytes.isEmpty { break }
                    await self.receive(bytes)
                }
                proc.waitUntilExit()
                await self.finish(proc.terminationStatus)
            }
        } catch { self.error = error.localizedDescription }
    }

    private func receive(_ data: Data) {
        guard running else { return }
        do {
            for e in try stream.consume(data) {
                switch e.kind {
                case "progress": busy = e.message
                case "global":
                    info?.tools = e.versions ?? [:]
                    info?.updates = [:]
                    log.append("共享工具已复核")
                case "account":
                    if let user = e.user, options?.users.contains(user) == true {
                        states[user] = e
                        log.append(user + " · " + e.summary)
                    }
                case "error": error = e.message
                default: break
                }
            }
            if stream.asking && !asking {
                asking = true
                busy = nil
                timer?.cancel()
                timer = Task { [weak self] in
                    do { try await Task.sleep(nanoseconds: 300_000_000_000) } catch { return }
                    self?.cancel()
                }
            }
        } catch { cancel(); self.error = "无法核实环境响应，已停止。请先刷新检查。" }
    }

    func send() {
        guard running && asking, let writer else { return }
        defer { answer = "" }
        do {
            var bytes = try stream.reply(answer)
            defer { bytes.resetBytes(in: 0..<bytes.count) }
            try writer.write(contentsOf: bytes)
            error = nil
            timer?.cancel(); asking = false; busy = "正在验证管理员身份…"
        } catch { if !stream.asking { cancel() }; self.error = "验证输入未完成，请检查连接及输入。" }
    }

    func cancel() {
        timer?.cancel()
        answer = ""; asking = false
        try? writer?.close()
        if let process, process.isRunning { process.terminate() }
        error = "验证已取消。"
    }

    private func finish(_ code: Int32) {
        timer?.cancel()
        try? writer?.close()
        writer = nil; process = nil
        answer = ""; asking = false; busy = nil; running = false
        let ok = code == 0 && stream.done?.errors == 0 && stream.received == Set(options?.users ?? [])
            && (!deployed || stream.done?.token == options?.token)
        if ok && error == nil {
            notice = deployed ? "部署完成。用户重新登录 SSH 后加载环境配置。" : "已读取所选账户的环境状态。"
        } else if error == nil {
            error = stream.done == nil ? "未收到完整回执，请核对管理员验证及连接，刷新后再检查。" : "部分账户未完成，请查看逐项结果。"
        }
        plan = nil
        finished = deployed
    }
}

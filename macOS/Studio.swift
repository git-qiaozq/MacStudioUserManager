import Foundation

struct Account: Decodable, Identifiable, Hashable {
    let user, realName, sshStatus, centralKey: String
    let uid: Int
    let admin, team: Bool
    let protected: [String]
    var id: String { user }
    var role: String { admin ? "管理员" : team ? "团队成员" : "本地用户" }
}

struct DirectoryList: Decodable {
    let users: [Account]
    let warnings: [String]
}

struct Activity: Decodable {
    let loginSessions, processes: Int
    let console: Bool
    var systemProcesses: Int?
    var idleForDeletion: Bool {
        loginSessions == 0 && !console && processes >= 0 && processes == (systemProcesses ?? 0)
    }
    var summary: String {
        let background = systemProcesses ?? 0
        let counts = background > 0 ? "\(processes) 个进程（系统后台 \(background) 个）" : "\(processes) 个进程"
        return "\(loginSessions) 个会话  ·  \(counts)  ·  控制台\(console ? "已占用" : "空闲")"
    }
}

struct Details: Decodable {
    struct Group: Decodable {
        let name: String
        let gid: Int
        let direct, effective: Bool
    }
    struct Key: Decodable {
        let fingerprint, type, mode, owner: String
        let bits: Int
    }
    struct Home: Decodable {
        let uid, gid: Int
        let mode: String
    }
    let user, realName, guid, home, shell, sshStatus: String
    let uid, primaryGid: Int
    let admin, team: Bool
    let groups: [Group]
    let activity: Activity
    let homeInfo: Home?
    let homeMissing: Bool?
    let centralKey: Key?
    let deleteProtection: [String]
}

struct Plan: Decodable, Identifiable {
    struct Key: Decodable { let fingerprint: String }
    let user, guid, home: String
    let uid: Int
    let groups, consequences, blockers: [String]
    let centralKey: Key?
    let activity: Activity
    let eligible: Bool
    let cleanup: Bool?
    let previewDigest: String?
    let homeDigest: String?
    let simulation: Bool?
    var id: String { guid }
}

struct StudioError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

struct Studio {
    static var host: String { Connection.current?.host ?? "offline.invalid" }
    static var admin: String { Connection.current?.admin ?? "labadmin" }
    static var team: String { Connection.current?.team ?? "labmembers" }
    static var protectedUsers: Set<String> {
        Set(Connection.current?.protected ?? ["reserved"]).union([admin, "root"])
    }
    let resources: URL
    let demo: Bool

    private struct Header: Decodable {
        let schema: Int
        let action, host: String
        let simulation: Bool?
    }
    private struct DetailResult: Decodable { let user: Details }

    private func query<T: Decodable>(_ action: String, _ name: String? = nil) throws -> T {
        if let name, !Self.validName(name) { throw StudioError("此用户名不符合管理工具的格式要求。") }
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        task.arguments = ["-I", "-B", resources.appendingPathComponent("mac-studio-user").path]
            + (demo ? ["--simulate"] : []) + [action] + (name.map { [$0] } ?? []) + ["--json"]
        task.currentDirectoryURL = resources
        task.standardInput = FileHandle.nullDevice
        let pipe = Pipe()
        task.standardOutput = pipe
        task.standardError = pipe
        try task.run()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        task.waitUntilExit()
        guard task.terminationStatus == 0 else {
            let reason = String(decoding: data.prefix(2000), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            throw StudioError(reason.isEmpty ? "读取失败，请重试。" : reason)
        }
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let header = try decoder.decode(Header.self, from: data)
        guard header.host == Self.host, header.schema == 1, (header.simulation ?? false) == demo,
              header.action == (action == "delete" ? "delete_preview" : action) else {
            throw StudioError("主机、操作或数据模式不匹配，已停止。")
        }
        return try decoder.decode(T.self, from: data)
    }

    func list() throws -> DirectoryList {
        let result: DirectoryList = try query("list")
        guard Set(result.users.map(\.user)).count == result.users.count else {
            throw StudioError("列表存在同名账户，已停止。")
        }
        return result
    }

    func detail(_ account: Account) throws -> Details {
        let result: DetailResult = try query("detail", account.user)
        guard result.user.user == account.user, result.user.uid == account.uid else {
            throw StudioError("账户身份已变化，请刷新列表。")
        }
        return result.user
    }

    func preview(_ details: Details) throws -> Plan {
        let plan: Plan
        if details.homeMissing == true && !demo {
            let request = Request(action: "cleanupPreview", user: details.user, demo: false)
            let data = try readResponse(request)
            let decoder = JSONDecoder()
            decoder.keyDecodingStrategy = .convertFromSnakeCase
            let header = try decoder.decode(Header.self, from: data)
            plan = try decoder.decode(Plan.self, from: data)
            guard header.host == Self.host, header.schema == 1, header.action == "delete_preview",
                  header.simulation != true, plan.cleanup == true else {
                throw StudioError("账户状态已变化，请刷新列表。")
            }
        } else {
            plan = try query("delete", details.user)
        }
        guard plan.user == details.user, plan.uid == details.uid, plan.guid == details.guid,
              plan.home == details.home else { throw StudioError("账户身份或家目录已变化，请刷新列表。") }
        return plan
    }

    static func validName(_ name: String) -> Bool {
        name.range(of: #"\A[a-z][a-z0-9_]{0,30}\z"#, options: .regularExpression) != nil
    }

    func canContinue(_ plan: Plan, for details: Details) -> Bool {
        guard !demo, plan.simulation != true, plan.previewDigest?.count == 64,
              plan.eligible, plan.blockers.isEmpty, plan.activity.idleForDeletion, !details.admin, plan.user == details.user,
              plan.uid == details.uid, plan.guid == details.guid, plan.home == details.home,
              Self.validName(plan.user), plan.uid >= 501, !Self.protectedUsers.contains(plan.user)
        else { return false }
        if plan.cleanup == true {
            return details.homeMissing == true && details.homeInfo == nil && !details.team
                && details.centralKey == nil && details.sshStatus == "禁止"
                && plan.groups.isEmpty && plan.centralKey == nil && plan.home == "/Users/" + plan.user
        }
        return details.team && details.homeInfo != nil && details.homeMissing != true && details.deleteProtection.isEmpty
    }
}

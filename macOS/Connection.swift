import SwiftUI

struct Connection: Codable {
    var alias = ""
    var host = ""
    var admin = ""
    var team = ""
    var protected: [String] = []

    static let file = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/MacStudioUserManager/target.json")
    static var current: Connection? = {
        guard ProcessInfo.processInfo.environment["MSUM_OFFLINE_TESTS"] != "1",
              let data = try? Data(contentsOf: file),
              let value = try? JSONDecoder().decode(Self.self, from: data), value.valid else { return nil }
        return value
    }()

    var valid: Bool {
        [alias, host].allSatisfy {
            $0.range(of: #"\A[A-Za-z0-9][A-Za-z0-9._-]{0,252}\z"#, options: .regularExpression) != nil
        } && protected.count <= 64 && ([admin, team] + protected).allSatisfy(Studio.validName)
          && admin != "root" && !["admin", "staff", "wheel", "everyone", "localaccounts"].contains(team)
    }

    func save() throws {
        guard valid else { throw StudioError("请检查主机名、SSH 别名、短用户名及专用团队组名。") }
        let dir = Self.file.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        try JSONEncoder().encode(self).write(to: Self.file, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: Self.file.path)
        Self.current = self
    }
}

private final class TargetForm: ObservableObject {
    @Published var target = Connection.current ?? Connection()
    @Published var excluded = Connection.current?.protected.joined(separator: ", ") ?? ""
    @Published var issue: String?
}

struct ConnectionView: View {
    @StateObject private var form = TargetForm()
    @Environment(\.dismiss) private var dismiss
    let connect: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label("连接 Mac Studio", systemImage: "macstudio").font(.title2.bold())
            Text("请先在本机配置 SSH 并核对主机密钥。这里只填写连接信息，不要输入密码或密钥。")
                .foregroundStyle(.secondary)
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 12) {
                GridRow { Text("SSH 别名"); TextField("本机 SSH 配置中的 Host", text: $form.target.alias) }
                GridRow { Text("目标主机名"); TextField("远端 hostname 的完整输出", text: $form.target.host) }
                GridRow { Text("管理员"); TextField("远端非 root 管理员短用户名", text: $form.target.admin) }
                GridRow { Text("团队组"); TextField("远端已有的专用本地组", text: $form.target.team) }
                GridRow { Text("受保护账户"); TextField("禁止删除的其他用户名，逗号分隔", text: $form.excluded) }
            }.textFieldStyle(.roundedBorder)
            if let issue = form.issue { Text(issue).foregroundStyle(.red) }
            HStack {
                Button(Connection.current == nil ? "离线演示" : "取消") { dismiss() }
                Spacer()
                Button("保存并读取账户") {
                    form.target.protected = form.excluded.split { ",， ".contains($0) }.map(String.init)
                    do {
                        try form.target.save()
                        dismiss()
                        connect()
                    } catch { form.issue = error.localizedDescription }
                }.buttonStyle(.borderedProminent)
            }
        }.padding(24).frame(width: 540)
    }
}

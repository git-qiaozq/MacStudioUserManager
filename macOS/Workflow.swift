import SwiftUI
import UniformTypeIdentifiers

struct Workflow: View {
    let studio: Studio
    var deletion: (Plan, Details)?
    let refresh: () -> Void
    @StateObject private var session = Session()
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Group {
            if session.setup {
                DevelopmentView(studio: studio, initialUser: session.user, initialTemplate: session.preset)
            } else if session.restoring {
                RestoreView(studio: studio, initialUser: session.user, initialKey: session.key, refresh: refresh)
            } else if session.started {
                interaction
            } else if let (plan, account) = deletion {
                PreviewView(plan: plan, demo: studio.demo, allowed: studio.canContinue(plan, for: account)) {
                    session.delete(studio, plan: plan, info: account)
                }
            } else {
                enrollment
            }
        }
        .interactiveDismissDisabled(session.active || session.checking)
        .onDisappear {
            if session.active { session.stop() }
            if session.didConfirm { refresh() }
        }
    }

    private var enrollment: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label(session.preview == nil ? "新增团队账户" : "开户预演", systemImage: "person.badge.plus")
                .font(.title2.bold())
            Text(studio.demo ? "离线演示 · 仅校验本地输入，不连接设备或创建账户。" : Studio.host)
                .foregroundStyle(.secondary)
            if let preview = session.preview {
                Card(passed: studio.demo ? "本地校验通过" : "只读预演通过") {
                    field("用户名", preview.user)
                    field("姓名", preview.name)
                    field("HOME目录", "/Users/" + preview.user)
                    field("用户组", "\(Studio.team)、com.apple.access_ssh")
                }
                Card("SSH 公钥指纹", "key") {
                    Text(preview.fingerprint).font(.body.monospaced()).textSelection(.enabled)
                    Text(studio.demo ? "仅展示指纹，未检查远端冲突。" : "仅安装集中公钥，核验后放行 SSH。").foregroundStyle(.secondary)
                }
                if !studio.demo {
                    Toggle("我已与账户使用者独立核对指纹", isOn: $session.reviewed)
                        .toggleStyle(.checkbox)
                }
            } else {
                Grid(alignment: .leading, horizontalSpacing: 15, verticalSpacing: 14) {
                    GridRow {
                        Text("用户名")
                        TextField("以小写字母开头，可含数字和下划线", text: $session.user)
                    }
                    GridRow {
                        Text("姓名")
                        TextField("选填，留空沿用用户名", text: $session.name)
                    }
                }.textFieldStyle(.roundedBorder).controlSize(.large)
                HStack {
                    Text("SSH 公钥").font(.headline)
                    Spacer()
                    Button("选择 .pub 文件…", action: importKey)
                }
                TextEditor(text: $session.key)
                    .font(.body.monospaced()).disableAutocorrection(true)
                    .padding(6).background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 7))
                    .overlay(RoundedRectangle(cornerRadius: 7).stroke(.quaternary))
                    .frame(height: 116)
                    .accessibilityLabel("单行 SSH 公钥")
                Text("可粘贴单行 OpenSSH 公钥。请勿输入私钥或密码。")
                    .font(.callout).foregroundStyle(.secondary)
            }
            if !studio.demo {
                Picker("开户后配置开发环境", selection: $session.preset) {
                    Text("暂不配置").tag("")
                    ForEach(DevTemplate.all()) { Text($0.name).tag($0.name) }
                }
            }
            Spacer(minLength: 0)
            if let error = session.problem {
                ScrollView { Text(accountMessage(error)).foregroundStyle(.red).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }
                    .frame(height: 55)
            }
            Divider()
            HStack {
                Button("关闭") { dismiss() }.keyboardShortcut(.cancelAction)
                Spacer()
                if session.preview != nil {
                    Button("返回修改") { session.reviewed = false; session.preview = nil }
                    if !studio.demo {
                        Button("继续开户") { session.create(studio) }
                            .buttonStyle(.borderedProminent).disabled(!session.reviewed)
                    }
                } else if session.checking {
                    ProgressView().controlSize(.small)
                    Text(studio.demo ? "正在校验…" : "正在执行只读预检…")
                } else {
                    if !studio.demo && DeletedAccount.records().contains(where: { $0.user == session.user }) {
                        Button("恢复账户…") { session.restoring = true }
                    }
                    Button(studio.demo ? "校验并预演" : "只读预演") { session.previewAdd(studio) }
                        .buttonStyle(.borderedProminent).disabled(session.user.isEmpty || session.key.isEmpty)
                }
            }
        }.padding(24).frame(width: 600, height: 570).disabled(session.checking)
    }

    private func importKey() {
        let panel = NSOpenPanel()
        panel.title = "选择单行 OpenSSH 公钥"
        panel.allowsMultipleSelection = false
        panel.resolvesAliases = false
        if let type = UTType(filenameExtension: "pub") { panel.allowedContentTypes = [type] }
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            session.key = try Self.readKey(url)
            session.problem = nil
        } catch { session.problem = error.localizedDescription }
    }

    static func readKey(_ url: URL) throws -> String {
        let failure = StudioError("请选择不超过 8 KB 的普通 .pub 公钥文件，不接受私钥或符号链接。")
        guard url.pathExtension == "pub" else { throw failure }
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw failure }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? file.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_size <= 8192,
              let data = try file.read(upToCount: 8193), data.count <= 8192,
              let key = String(data: data, encoding: .utf8), !key.contains("PRIVATE KEY"),
              key.hasPrefix("ssh-") || key.hasPrefix("ecdsa-") else { throw failure }
        return key
    }

    private var interaction: some View {
        VStack(alignment: .leading, spacing: 18) {
            let create = deletion == nil
            let user = deletion?.0.user ?? session.user
            let deleting = deletion?.0.cleanup == true ? "删除残留记录 · " : "删除账户 · "
            Label((create ? "新增账户 · " : deleting) + user,
                  systemImage: create ? "person.badge.plus" : "person.badge.minus")
                .font(.title2.bold())
            Text(Studio.host).foregroundStyle(.secondary)
            Divider()
            if let success = session.result {
                let uncertain = !success && session.didConfirm
                let title = success ? (session.rechecked ? "已复核，删除完成" : "操作成功")
                    : uncertain ? (session.rechecked ? "已复核，仍需检查" : "请核查账户状态") : "操作未执行"
                if success {
                    SuccessLabel(title: title)
                } else {
                    Label(title, systemImage: "info.circle").font(.headline).foregroundStyle(.orange)
                }
                ScrollView {
                    VStack(alignment: .leading, spacing: 10) {
                        Text(accountMessage(session.status))
                        if uncertain {
                            Text("请勿直接重试。关闭后请核对账户、UID、组、SSH 授权、公钥指纹及HOME目录。")
                            if create, let fingerprint = session.preview?.fingerprint {
                                Text(fingerprint).font(.callout.monospaced())
                            } else if let plan = deletion?.0 {
                                Text("原 UID " + String(plan.uid) + " · " + plan.home)
                            }
                        }
                    }.frame(maxWidth: .infinity, alignment: .leading).textSelection(.enabled)
                }
                HStack {
                    Spacer()
                    if success && create && !session.preset.isEmpty {
                        Button("关闭并刷新列表") { dismiss() }
                        Button("配置开发环境 · " + session.preset) { session.setup = true }.buttonStyle(.borderedProminent)
                    } else {
                        Button(session.didConfirm ? "关闭并刷新列表" : "关闭") { dismiss() }.buttonStyle(.borderedProminent)
                    }
                }
            } else {
                if let prompt = session.prompt {
                    inputView(prompt).id(prompt)
                } else {
                    HStack { ProgressView().controlSize(.small); Text(session.status) }
                }
                if let problem = session.problem { Text(problem).foregroundStyle(.red) }
                Spacer()
                Divider()
                HStack {
                    if !session.didConfirm || session.prompt != nil {
                        Button("取消") { session.stop() }.keyboardShortcut(.cancelAction)
                    }
                    Spacer()
                    if let prompt = session.prompt {
                        Button(prompt == .confirm ? (create ? "确认开户" : "确认删除") : "提交验证") { session.send() }
                            .buttonStyle(.borderedProminent)
                            .tint(prompt == .confirm && !create ? Color.red : Color.accentColor)
                            .disabled(session.answer.isEmpty)
                    }
                }
            }
        }.padding(24).frame(width: 540, height: 365)
    }

    @ViewBuilder
    private func inputView(_ prompt: Dialogue.Prompt) -> some View {
        if prompt == .confirm {
            Text("请输入以下文字确认操作").font(.headline)
            Text(session.request?.phrase ?? "").font(.title3.monospaced())
            SecureField("确认文字（输入时隐藏）", text: $session.answer)
                .textFieldStyle(.roundedBorder).controlSize(.large)
        } else {
            let admin = prompt == .admin
            let label = admin ? "Mac Studio 管理员密码" : prompt == .newPassword ? "设置新账户密码" : "再次输入新账户密码"
            Text(label).font(.headline)
            Text(admin ? "请使用远端管理员 \(Studio.admin) 的登录密码。" : "请为新账户设置独立密码，不要使用管理员密码。")
                .foregroundStyle(.secondary)
            SecureField(label, text: $session.answer, onCommit: session.send)
                .textFieldStyle(.roundedBorder).controlSize(.large)
        }
    }
}

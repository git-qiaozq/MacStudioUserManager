import SwiftUI
import UniformTypeIdentifiers

struct RestoreView: View {
    let studio: Studio
    var initialUser = ""
    var initialKey = ""
    let refresh: () -> Void
    @StateObject private var flow = RestoreSession()
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 15) {
            Label("恢复账户", systemImage: "arrow.counterclockwise.circle")
                .font(.title2.bold())
            Text(Studio.host).foregroundStyle(.secondary)
            Divider()
            if let plan = flow.plan {
                if let result = flow.result {
                    completion(plan, success: result)
                } else if let d = flow.dialogue {
                    interaction(d)
                } else {
                    review(plan)
                }
            } else {
                form
            }
            if let issue = flow.issue {
                Text(accountMessage(issue)).foregroundStyle(.red).textSelection(.enabled)
                    .lineLimit(4).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            Divider()
            controls
        }
        .padding(24).frame(width: 620, height: 584)
        .interactiveDismissDisabled(flow.running || flow.checking)
        .onAppear {
            flow.records = DeletedAccount.records()
            flow.selected = flow.records.first { $0.user == initialUser }?.guid ?? flow.records.first?.guid ?? ""
            flow.key = flow.record?.user == initialUser ? initialKey : ""
        }
        .onDisappear {
            if flow.running { flow.cancel() }
            if flow.dialogue?.confirmed == true { refresh() }
        }
    }

    @ViewBuilder private var form: some View {
        if flow.records.isEmpty {
            Label("这台 Mac 上没有可用的封存记录", systemImage: "archivebox")
                .font(.headline)
            Text("只能恢复已核对原身份和 HOME目录的团队账户。请先核查删除记录，不要直接修改旧目录权限。")
        } else {
            Group {
                Picker("封存记录", selection: Binding(get: { flow.selected }, set: { value in
                    flow.selected = value
                    flow.issue = nil
                    flow.key = ""
                })) {
                    ForEach(flow.records) { r in
                        Text("\(r.name)（\(r.user)） · 原 UID \(r.uid)").tag(r.guid)
                    }
                }
                if let r = flow.record {
                    field("旧目录", "/Users/" + r.user)
                }
                HStack {
                    Text("重新授权的 SSH 公钥").font(.headline)
                    Spacer()
                    Button("选择 .pub 文件…") {
                        let panel = NSOpenPanel()
                        panel.resolvesAliases = false
                        if let type = UTType(filenameExtension: "pub") { panel.allowedContentTypes = [type] }
                        guard panel.runModal() == .OK, let url = panel.url else { return }
                        do { flow.key = try Workflow.readKey(url); flow.issue = nil }
                        catch { flow.issue = error.localizedDescription }
                    }
                }
                TextEditor(text: $flow.key).disableAutocorrection(true).font(.body.monospaced())
                    .padding(6).frame(height: 100).background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                    .accessibilityLabel("单行 SSH 公钥")
                Text("先只读核查。恢复时沿用用户名，分配新的 UID，保留封存原件和同卷备份。只迁移普通工作文件，不沿用旧密码或登录配置。")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }.disabled(flow.checking)
        }
    }

    private func review(_ plan: RestorePlan) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            Card(passed: "只读预演通过") {
                field("账户", "\(plan.name)（\(plan.user)）")
                field("UID", "\(plan.oldUID)  →  \(plan.newUID)（新账户）")
                field("原 UID", "已核实系统后台进程 \(plan.services) 个")
                field("备份位置", plan.backup)
                field("迁移到", "/Users/\(plan.user)/Recovered Documents")
                field("公钥指纹", plan.fingerprint).font(.callout.monospaced())
            }
            Toggle("已核实是原使用者本人，并已独立核对公钥指纹", isOn: $flow.reviewed).toggleStyle(.checkbox)
            Text("下一步需验证远端管理员密码，才能检查封存目录内的文件和可用空间。看到检查结果后仍可取消。")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }

    private func size(_ bytes: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
    }

    @ViewBuilder private func interaction(_ d: RestoreDialogue) -> some View {
        Text("\(d.plan.name)（\(d.plan.user)） · 新 UID \(d.plan.newUID)").font(.headline)
        if let prompt = d.prompt {
            switch prompt {
            case .confirm:
                if let a = d.audit {
                    Card(passed: "文件核查完成") {
                        field("原目录", size(a.total))
                        field("候选文件", "\(a.count) 个 · \(size(a.size))")
                        field("仅保留原件", "\(a.skipped) 项")
                    }
                }
                Text("保留旧目录和同卷备份。隐藏项、Library、密钥、链接及非原用户文件不自动迁移。确认后将创建同名新账户并重新授权 SSH。")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Text("输入 RESTORE \(d.plan.user) 确认恢复").font(.headline)
                SecureField("确认文字（输入时隐藏）", text: $flow.answer)
                    .textFieldStyle(.roundedBorder).controlSize(.large)
            case .admin, .password, .repeatPassword:
                let label = prompt == .admin ? "远端管理员密码" : prompt == .password ? "设置新账户密码" : "再次输入新账户密码"
                Text(prompt == .admin ? "只读检查封存目录，尚未执行恢复。" : "请为新账户设置独立密码，不使用管理员密码。")
                SecureField(label, text: $flow.answer, onCommit: flow.send)
                    .textFieldStyle(.roundedBorder).controlSize(.large).id(prompt)
            }
        } else {
            HStack { ProgressView().controlSize(.small); Text(d.stage) }
        }
    }

    @ViewBuilder private func completion(_ plan: RestorePlan, success: Bool) -> some View {
        let started = flow.dialogue?.confirmed == true
        if success {
            SuccessLabel(title: "恢复完成，权限已复核")
        } else {
            Label(started ? "请核查恢复状态" : "未执行恢复", systemImage: "info.circle")
                .font(.headline).foregroundStyle(.orange)
        }
        field("账户", plan.user)
        if started {
            field("计划 UID", String(plan.newUID))
            field("备份位置", plan.backup).textSelection(.enabled)
            if success {
                field("工作文件", "已迁移 \(flow.dialogue?.copied ?? 0) 个至 /Users/\(plan.user)/Recovered Documents")
                Text("未迁移的内容仍保留在原件中。请由使用者用自己的私钥测试登录并确认文件可用。")
            } else {
                Text("请勿直接重试。先检查原目录、备份位置、新账户、组和 SSH 授权。")
            }
        }
    }

    private var controls: some View {
        HStack {
            if flow.result != nil {
                Spacer()
                Button(flow.dialogue?.confirmed == true ? "关闭并刷新列表" : "关闭") { dismiss() }
            } else if let d = flow.dialogue {
                if !d.confirmed || d.prompt != nil {
                    Button("取消") { flow.cancel() }.keyboardShortcut(.cancelAction)
                }
                Spacer()
                if let p = d.prompt {
                    Button(p == .confirm ? "确认恢复" : "提交验证") { flow.send() }
                        .buttonStyle(.borderedProminent).disabled(flow.answer.isEmpty)
                }
            } else {
                Button("关闭") { dismiss() }.keyboardShortcut(.cancelAction).disabled(flow.checking)
                Spacer()
                if flow.checking {
                    ProgressView().controlSize(.small)
                    Text("正在核查封存记录…")
                } else if flow.plan != nil {
                    Button("返回修改") { flow.reviewed = false; flow.plan = nil; flow.issue = nil }
                    Button("授权检查文件") { flow.start(studio) }.buttonStyle(.borderedProminent).disabled(!flow.reviewed)
                } else if !flow.records.isEmpty {
                    Button("只读预演") { flow.preview(studio) }.buttonStyle(.borderedProminent)
                        .disabled(flow.key.isEmpty || flow.record == nil || studio.demo)
                }
            }
        }
    }
}

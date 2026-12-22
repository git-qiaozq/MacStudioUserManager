import SwiftUI

struct DevelopmentView: View {
    let studio: Studio
    var initialUser: String?
    var initialTemplate = ""
    @StateObject private var model = Development()
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            header
            Divider()
            if model.running || model.finished {
                results
            } else if let plan = model.plan {
                review(plan)
            } else if let info = model.info {
                HStack(alignment: .top, spacing: 18) {
                    tools(info).frame(width: 362)
                    Divider()
                    users(info)
                }.disabled(model.working)
            } else {
                Spacer()
                if model.busy == nil {
                    Label("暂时无法读取 Mac Studio", systemImage: "exclamationmark.triangle")
                        .frame(maxWidth: .infinity)
                }
                Spacer()
            }
            if let error = model.error {
                Text(error).foregroundStyle(.red).lineLimit(3).textSelection(.enabled)
            } else if let notice = model.notice {
                SuccessLabel(title: notice)
            }
            Divider()
            footer
        }
        .padding(22).frame(width: 814, height: 640)
        .interactiveDismissDisabled(model.working)
        .onAppear {
            if let t = model.templates.first(where: { $0.name == initialTemplate }) { model.applyTemplate(t) }
            model.reload(studio, initial: initialUser)
        }
    }

    private var header: some View {
        HStack {
            VStack(alignment: .leading, spacing: 4) {
                Label("开发环境", systemImage: "chevron.left.forwardslash.chevron.right").font(.title2.bold())
                Text(Studio.host).font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
            if let info = model.info {
                Text("\(info.cpu) 核 · \(info.memory) GiB").monospacedDigit().foregroundStyle(.secondary)
            }
            if !model.running && !model.finished && model.plan == nil {
                Button { model.reload(studio) } label: { Label("刷新工具", systemImage: "arrow.clockwise") }
                    .disabled(model.working)
            }
        }
    }

    private func tools(_ info: DevInfo) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("共享工具", systemImage: "shippingbox").font(.headline)
                Spacer()
                Button("检查更新") { model.reload(studio, updates: true) }.disabled(!info.ready)
            }
            HStack {
                Menu(model.templateTitle) {
                    ForEach(model.templates) { item in
                        Button(item.name) { model.applyTemplate(item) }
                    }
                    Divider()
                    Button("清空选择") {
                        model.selection = []; model.templateTitle = "选择模板"
                        model.start = false; model.upgrade = false
                    }
                    let custom = model.templates.filter { !DevTemplate.builtins.contains($0) }
                    if !custom.isEmpty {
                        Menu("移除自定义模板") {
                            ForEach(custom) { item in
                                Button(item.name, role: .destructive) { model.removeTemplate(item) }
                            }
                        }
                    }
                }
                Button("保存模板…") { model.editing.toggle() }.disabled(model.selection.isEmpty)
            }
            if model.editing {
                HStack {
                    TextField("新模板名称", text: $model.templateName).textFieldStyle(.roundedBorder)
                    Button("保存") { model.saveTemplate() }
                    Button("取消") { model.editing = false }
                }
            }
            ScrollView {
                VStack(spacing: 0) {
                    ForEach(DevTemplate.catalog, id: \.self) { tool in
                        toolRow(tool, info)
                    }
                }.padding(.horizontal, 10).padding(.vertical, 4)
            }.background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
            Toggle("升级所选工具的已有版本", isOn: $model.upgrade).toggleStyle(.checkbox)
            Text(info.ready ? "勾选项由 Homebrew 管理，安装和升级会影响全机。" : "未检测到受支持的管理员 Homebrew 环境。")
                .font(.caption).foregroundStyle(info.ready ? Color.secondary : Color.orange)
        }
    }

    private func toolRow(_ tool: String, _ info: DevInfo) -> some View {
        let required = model.effectiveTools.contains(tool) && !model.selection.contains(tool)
        return HStack {
            Toggle(DevTemplate.title(tool), isOn: Binding(
                get: { model.effectiveTools.contains(tool) },
                set: { value in
                    if value { model.selection.insert(tool) } else { model.selection.remove(tool) }
                    if tool == "colima" && !value { model.start = false }
                    model.templateTitle = "自定义"
                }
            )).toggleStyle(.checkbox).disabled(required)
            if required { Text("依赖").font(.caption).foregroundStyle(.secondary) }
            Spacer()
            if let installed = info.tools[tool] {
                Image(systemName: "checkmark.circle").foregroundStyle(.green)
                Text(installed).font(.callout.monospacedDigit())
                if let update = info.updates[tool] {
                    Text("→ " + update).foregroundStyle(.orange).font(.caption)
                }
            } else {
                if tool == "git", let apple = info.systemGit {
                    Text("系统版 " + apple).font(.callout).foregroundStyle(.secondary)
                        .help("勾选后安装 Homebrew 版 Git")
                } else {
                    Text("未安装").font(.callout).foregroundStyle(.secondary)
                }
            }
        }.frame(height: 28)
    }

    private func users(_ info: DevInfo) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("用户环境", systemImage: "person.2").font(.headline)
                Spacer()
                Button(model.targets.count == info.accounts.count ? "清空" : "全选") {
                    model.targets = model.targets.count == info.accounts.count ? [] : Set(info.accounts.map(\.user))
                }
                Button("检查状态") { model.run(studio, status: true) }
                    .disabled(model.chosen.isEmpty).help("按用户检查配置及 Docker 状态，跨账户需管理员验证")
            }
            Text("未选用户时只管理共享工具。跨账户操作需管理员验证。")
                .font(.caption).foregroundStyle(.secondary)
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(info.accounts) { account in
                        let result = model.states[account.user]
                        Toggle(isOn: Binding(get: { model.targets.contains(account.user) }, set: { value in
                            if value { model.targets.insert(account.user) } else { model.targets.remove(account.user) }
                        })) {
                            VStack(alignment: .leading, spacing: 3) {
                                HStack {
                                    Text(account.name).fontWeight(.medium).lineLimit(1)
                                    if account.name != account.user { Text(account.user).foregroundStyle(.secondary) }
                                    Spacer()
                                    Text("UID \(account.uid)").font(.caption).foregroundStyle(.secondary)
                                }
                                Text(result?.summary ?? "尚未检查").font(.caption)
                                    .foregroundStyle(result?.error == nil ? Color.secondary : Color.orange)
                                    .fixedSize(horizontal: false, vertical: true)
                                if let tools = result?.tools, !tools.isEmpty {
                                    Text(tools.map(DevTemplate.title).joined(separator: " · "))
                                        .font(.caption2).foregroundStyle(.secondary)
                                }
                            }.frame(maxWidth: .infinity, alignment: .leading)
                        }.toggleStyle(.checkbox).padding(.vertical, 8)
                    }
                }.padding(.horizontal, 12)
            }.background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
            if model.selection.contains("colima") {
                Toggle("为所选用户初始化并启动 Colima", isOn: $model.start)
                    .toggleStyle(.checkbox)
                if model.start {
                    Stepper("CPU　\(model.cpu) 核", value: $model.cpu, in: 1...16)
                    Stepper("内存　\(model.memory) GiB", value: $model.memory, in: 1...32)
                    Stepper("磁盘　\(model.disk) GiB", value: $model.disk, in: 10...500, step: 10)
                }
                Text("资源设置仅用于新虚拟机。已有默认实例沿用原配置。")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func review(_ plan: DevPlan) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Card(passed: "部署预演通过") {
                    field("安装", list(plan.install))
                    field("尝试升级", list(plan.upgrade))
                    field("现有版本", plan.versions.keys.sorted().map { DevTemplate.title($0) + " " + (plan.versions[$0] ?? "") }.joined(separator: "、").nonempty)
                    field("初始化用户", plan.accounts.map { "\($0.user)（UID \($0.uid)）" }.joined(separator: "、").nonempty)
                    if !plan.accounts.isEmpty { field("用户工具", list(plan.tools)) }
                    if plan.start {
                        field("Colima", "按用户启动默认实例。新建时每人 \(plan.cpu) 核、\(plan.memory) GiB 内存、\(plan.disk) GiB 磁盘。")
                    }
                }
                Label("执行前请核对", systemImage: "info.circle").font(.headline)
                Text("Homebrew 可能下载依赖并调整关联版本。共享工具对所有账户生效。")
                if !plan.accounts.isEmpty {
                    Text("以每个用户的身份更新 ~/.studio-dev/env.zsh，并在 .zprofile 和 .zshrc 追加加载行。已有配置保留，下一次 SSH 登录生效。")
                    if plan.tools.contains("docker-compose") || plan.tools.contains("docker-buildx") {
                        Text("在各自 ~/.docker/cli-plugins 中建立插件链接，不覆盖冲突项。")
                    }
                    if plan.tools.contains("colima") {
                        Text("各用户使用自己的 Colima 默认 Docker 接口，保留已有的 DOCKER_HOST 和 DOCKER_CONTEXT 设置。")
                    }
                    if plan.start {
                        Text("首次启动会下载虚拟机镜像，可能需要几分钟。请留意总内存和端口冲突。").foregroundStyle(.orange)
                    }
                }
            }.frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func list(_ names: [String]) -> String {
        names.map(DevTemplate.title).joined(separator: "、").nonempty
    }

    private var results: some View {
        VStack(alignment: .leading, spacing: 15) {
            if model.asking {
                Label("管理员验证", systemImage: "lock").font(.headline)
                Text("使用 Mac Studio 管理员 \(Studio.admin) 的登录密码，无需目标用户的私钥或密码。")
                SecureField("远端管理员密码", text: $model.answer, onCommit: model.send)
                    .textFieldStyle(.roundedBorder).controlSize(.large)
            } else if model.running {
                Label("正在处理，请勿重复提交", systemImage: "hourglass")
            } else if model.error == nil {
                SuccessLabel(title: "部署结果")
            } else {
                Label("请核查执行结果", systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    ForEach(model.log.indices, id: \.self) { i in
                        Text(model.log[i]).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            }
        }
    }

    @ViewBuilder private var footer: some View {
        HStack {
            if model.running {
                if model.asking {
                    Button("取消") { model.cancel() }
                    Spacer()
                    Button("验证") { model.send() }.buttonStyle(.borderedProminent).disabled(model.answer.isEmpty)
                } else {
                    spinner
                    Spacer()
                }
            } else if model.finished {
                Button("返回配置") { model.finished = false }
                Spacer()
                Button("完成") { dismiss() }.buttonStyle(.borderedProminent)
            } else if model.plan != nil {
                Button("返回修改") { model.plan = nil }
                Spacer()
                Button("确认部署") { model.run(studio, status: false) }.buttonStyle(.borderedProminent)
            } else {
                Button("关闭") { dismiss() }.keyboardShortcut(.cancelAction).disabled(model.working)
                Spacer()
                if model.working { spinner }
                else {
                    Text("\(model.effectiveTools.count) 项工具 · \(model.chosen.count) 个用户").foregroundStyle(.secondary)
                    Button("部署预演") { model.preview(studio) }.buttonStyle(.borderedProminent)
                        .disabled(model.info?.ready != true || model.selection.isEmpty || (model.start && model.chosen.isEmpty))
                }
            }
        }
    }

    private var spinner: some View {
        HStack { ProgressView().controlSize(.small); Text(model.busy ?? "正在等待回执…") }
    }
}

private extension String {
    var nonempty: String { isEmpty ? "无" : self }
}

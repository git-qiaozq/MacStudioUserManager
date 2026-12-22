import SwiftUI

@MainActor
final class Manager: ObservableObject {
    @Published var search = ""
    @Published var adding = false
    @Published var development = false
    @Published var restoring = false
    @Published var configure = Connection.current == nil && !CommandLine.arguments.contains("--simulate")
    @Published var demo = Connection.current == nil || CommandLine.arguments.contains("--simulate")
    @Published var directory: DirectoryList?
    @Published var selected: Account?
    @Published var details: Details?
    @Published var plan: Plan?
    @Published var busy: String?
    @Published var failure: String?
    var studio: Studio { Studio(resources: Bundle.main.resourceURL!, demo: demo) }

    private func read<T>(_ title: String, _ query: @escaping (Studio) throws -> T,
                         _ accept: @escaping (T) -> Void) {
        guard busy == nil else { return }
        busy = title
        failure = nil
        let source = studio
        Task {
            defer { busy = nil }
            do {
                let result = try await Task.detached { try query(source) }.value
                accept(result)
            } catch { failure = error.localizedDescription }
        }
    }

    func refresh(simulate: Bool) {
        guard busy == nil else { return }
        demo = simulate
        directory = nil
        selected = nil
        details = nil
        plan = nil
        read("正在读取账户列表…", { try $0.list() }) { [self] in directory = $0 }
    }

    func select(_ account: Account) {
        guard busy == nil else { return }
        selected = account
        details = nil
        read("正在核查账户与授权…", { try $0.detail(account) }) { [self] in details = $0 }
    }

    func preview(_ account: Details) {
        read("正在检查删除条件…", { try $0.preview(account) }) { [self] in plan = $0 }
    }
}

@main
struct StudioApp: App {
    var body: some Scene {
        Window("Mac Studio 用户管理", id: "manager") {
            MainView()
        }.defaultSize(width: 960, height: 690)
    }
}

private struct AddAccountButton: View {
    private final class Hover: ObservableObject {
        @Published var inside = false
    }

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isEnabled) private var enabled
    @StateObject private var hover = Hover()
    let action: () -> Void

    var body: some View {
        let highlighted = hover.inside && enabled
        Button(action: action) {
            HStack(spacing: 6) {
                Image(systemName: "plus")
                Text("新增账户")
            }
            .fontWeight(.semibold)
        }
        .accessibilityLabel("新增账户")
        .buttonStyle(.borderedProminent)
        .tint(.blue)
        .overlay {
            Capsule()
                .strokeBorder(
                    LinearGradient(colors: [.white, .cyan, .blue, .cyan],
                                   startPoint: .topLeading, endPoint: .bottomTrailing),
                    lineWidth: 1.2
                )
                .shadow(color: .cyan.opacity(0.75), radius: 3)
                .opacity(highlighted ? 0.9 : 0)
                .animation(reduceMotion ? nil : .easeOut(duration: 0.2), value: highlighted)
                .allowsHitTesting(false)
        }
        .overlay {
            if !reduceMotion {
                GeometryReader { bounds in
                    let width = bounds.size.width
                    LinearGradient(stops: [
                        .init(color: .clear, location: 0),
                        .init(color: .cyan.opacity(0.28), location: 0.32),
                        .init(color: .white.opacity(0.46), location: 0.54),
                        .init(color: .clear, location: 0.72),
                        .init(color: .white.opacity(0.24), location: 0.81),
                        .init(color: .clear, location: 1)
                    ], startPoint: .leading, endPoint: .trailing)
                    .frame(width: width * 0.44, height: bounds.size.height * 2)
                    .rotationEffect(.degrees(22))
                    .position(x: highlighted ? width * 1.4 : -width * 0.4,
                              y: bounds.size.height / 2)
                    // Reset outside the button immediately on exit, without a reverse sweep.
                    .animation(highlighted ? .easeInOut(duration: 0.62) : nil, value: highlighted)
                }
                .clipShape(Capsule())
                .allowsHitTesting(false)
            }
        }
        .padding(.horizontal, 3)
        .contentShape(Capsule())
        .onHover { hover.inside = $0 }
    }
}

struct MainView: View {
    @StateObject private var model = Manager()

    var matches: [Account] {
        (model.directory?.users ?? []).filter {
            model.search.isEmpty || $0.user.localizedCaseInsensitiveContains(model.search)
                || $0.realName.localizedCaseInsensitiveContains(model.search) || String($0.uid).contains(model.search)
        }
    }

    func refresh(_ demo: Bool) {
        if !demo && Connection.current == nil {
            model.configure = true
            return
        }
        model.search = ""
        model.refresh(simulate: demo)
    }

    var body: some View {
        HStack(spacing: 0) {
            sidebar.frame(width: 250)
            Divider()
            VStack(spacing: 0) {
                if let warnings = model.directory?.warnings, !warnings.isEmpty {
                    ScrollView { Text(warnings.joined(separator: "\n")).textSelection(.enabled) }
                        .frame(maxWidth: .infinity, maxHeight: 60).padding(8).background(.orange.opacity(0.12))
                }
                if let failure = model.failure {
                    errorView(failure)
                } else if let busy = model.busy {
                    ProgressView(busy).frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if let details = model.details {
                    AccountView(info: details) { model.preview(details) }
                } else if let directory = model.directory {
                    overview(directory)
                } else {
                    ProgressView("正在读取账户列表…")
                }
            }.frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(minWidth: 825, minHeight: 560)
        .toolbar {
            ToolbarItemGroup {
                Button { model.configure = true } label: {
                    Label("连接设置", systemImage: "gearshape").labelStyle(.iconOnly)
                }.disabled(model.busy != nil).help("连接设置")
                Button { model.development = true } label: {
                    Label("开发环境", systemImage: "chevron.left.forwardslash.chevron.right")
                        .labelStyle(.iconOnly).foregroundStyle(.secondary)
                }.disabled(model.busy != nil || model.demo)
                .help("管理开发工具、用户环境和 Docker")
                Button { refresh(model.demo) } label: {
                    Label("刷新", systemImage: "arrow.clockwise")
                        .labelStyle(.iconOnly).foregroundStyle(.secondary)
                }
                .help("刷新账户列表（⌘R）")
                .keyboardShortcut("r").disabled(model.busy != nil || model.adding || model.development || model.restoring || model.plan != nil)
                Button { model.restoring = true } label: {
                    Label("恢复账户", systemImage: "clock.arrow.circlepath")
                        .labelStyle(.iconOnly).foregroundStyle(.secondary)
                }
                .help("恢复已删除的账户")
                .disabled(model.busy != nil || model.demo)
            }
            if #available(macOS 26, *) {
                ToolbarSpacer(.fixed)
            }
            ToolbarItem {
                AddAccountButton { model.adding = true }
                    .disabled(model.busy != nil)
            }
        }
        .sheet(isPresented: $model.configure) {
            ConnectionView { refresh(false) }
        }
        .sheet(isPresented: $model.development) {
            DevelopmentView(studio: model.studio, initialUser: model.selected?.user)
        }
        .sheet(isPresented: $model.restoring) {
            RestoreView(studio: model.studio) { refresh(false) }
        }
        .sheet(isPresented: $model.adding) {
            Workflow(studio: model.studio) { refresh(false) }
        }
        .sheet(item: $model.plan) { plan in
            if let account = model.details {
                Workflow(studio: model.studio, deletion: (plan, account)) { refresh(false) }
            }
        }
        .onAppear {
            if model.directory == nil && model.busy == nil && model.failure == nil {
                refresh(model.demo)
            }
        }
    }

    var sidebar: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label(model.demo ? "离线演示" : "Mac Studio", systemImage: model.demo ? "play.circle" : "macstudio")
                .font(.title3.bold()).padding(.top, 18)
            TextField("搜索姓名、用户名或 UID", text: $model.search)
                .textFieldStyle(.roundedBorder).disabled(model.directory == nil || model.busy != nil)
            Text(model.directory == nil ? "账户" : "账户  \(matches.count)")
                .font(.subheadline.weight(.medium)).foregroundStyle(.secondary)
            ScrollView {
                LazyVStack(spacing: 4) {
                    ForEach(matches) { item in
                        Button { model.select(item) } label: {
                            HStack(spacing: 10) {
                                Image(systemName: item.admin ? "person.crop.circle.badge.checkmark" : "person.crop.circle")
                                    .font(.title).foregroundStyle(Color.accentColor)
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(item.realName).fontWeight(.medium)
                                    Text("\(item.user)  ·  \(item.uid)").font(.caption).foregroundStyle(.secondary)
                                }.lineLimit(1)
                                Spacer()
                                if !item.protected.isEmpty { Image(systemName: "lock.fill").foregroundStyle(.secondary) }
                            }
                            .padding(10).contentShape(Rectangle())
                            .background(model.selected == item ? Color.accentColor.opacity(0.15) : .clear,
                                        in: RoundedRectangle(cornerRadius: 9))
                        }.buttonStyle(.plain).disabled(model.busy != nil)
                    }
                    if !model.search.isEmpty && matches.isEmpty { Text("没有匹配的账户").foregroundStyle(.secondary) }
                }
            }
            Divider()
            Toggle("离线演示", isOn: Binding(get: { model.demo }, set: { refresh($0) }))
                .toggleStyle(.switch).controlSize(.small).disabled(model.busy != nil).padding(.bottom, 16)
        }.padding(.horizontal, 14).background(.regularMaterial)
    }

    func overview(_ directory: DirectoryList) -> some View {
        VStack(spacing: 14) {
            Image(nsImage: NSApplication.shared.applicationIconImage).resizable().frame(width: 100, height: 100)
            Text(model.demo ? "离线演示" : "Mac Studio").font(.title2.bold())
            Text(model.demo ? "仅显示演示数据，无法开户或正式删除。" : Studio.host).foregroundStyle(.secondary)
            HStack(spacing: 32) {
                metric("全部账户", directory.users.count)
                metric("团队成员", directory.users.filter(\.team).count)
                metric("SSH 放行", directory.users.filter { $0.sshStatus == "放行" }.count)
            }.padding()
            Text("从左侧选择账户，查看权限、指纹和使用状态。").foregroundStyle(.secondary)
        }.padding()
    }

    func metric(_ label: String, _ count: Int) -> some View {
        VStack(spacing: 5) {
            Text(String(count)).font(.largeTitle.weight(.medium))
            Text(label).foregroundStyle(.secondary)
        }
    }

    func errorView(_ failure: String) -> some View {
        VStack(spacing: 16) {
            Label("操作未完成", systemImage: "exclamationmark.triangle").font(.title2)
            ScrollView { Text(accountMessage(failure)).textSelection(.enabled) }.frame(maxHeight: 150)
            Button("重新读取列表") { refresh(model.demo) }
        }.padding(32)
    }
}

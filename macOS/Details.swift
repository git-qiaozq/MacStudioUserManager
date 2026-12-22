import SwiftUI

// Keep remote messages unchanged for protocol matching. Only adapt displayed prose.
func accountMessage(_ message: String) -> String {
    message.replacingOccurrences(of: "家目录", with: "HOME目录")
}

struct SuccessLabel: View {
    let title: String

    var body: some View {
        Label(title, systemImage: "checkmark.circle")
            .font(.headline)
            .foregroundStyle(.green)
    }
}

struct Card<Header: View, Content: View>: View {
    let header: Header
    @ViewBuilder let content: Content

    init(_ title: String, _ symbol: String, @ViewBuilder content: () -> Content)
    where Header == Label<Text, Image> {
        header = Label(title, systemImage: symbol)
        self.content = content()
    }

    init(passed title: String, @ViewBuilder content: () -> Content) where Header == SuccessLabel {
        header = SuccessLabel(title: title)
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 11) {
            header.font(.headline)
            Divider()
            content
        }.textSelection(.enabled).padding(16).frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
    }
}

func field(_ name: String, _ value: String) -> some View {
    HStack(alignment: .firstTextBaseline, spacing: 10) {
        Text(name).foregroundStyle(.secondary).frame(width: 80, alignment: .leading)
        Text(value).fixedSize(horizontal: false, vertical: true)
    }
}

struct AccountView: View {
    let info: Details
    let preview: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(spacing: 14) {
                    Image(systemName: "person.crop.circle.fill").font(.system(size: 52)).foregroundStyle(Color.accentColor)
                    VStack(alignment: .leading, spacing: 5) {
                        Text(info.realName).font(.title.bold())
                        Text("\(info.user)  ·  UID \(info.uid)  ·  \(info.admin ? "管理员" : info.team ? "团队成员" : "本地用户")")
                            .foregroundStyle(.secondary)
                    }.textSelection(.enabled)
                    Spacer()
                    Button(info.homeMissing == true ? "删除残留记录…" : "删除预演…", action: preview)
                }
                if info.homeMissing == true {
                    Label("HOME目录不存在。删除残留记录前会先做只读核查，只有与开户失败记录匹配时才能继续。",
                          systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                } else if !info.deleteProtection.isEmpty {
                    Label(info.deleteProtection.joined(separator: "、"), systemImage: "lock.shield")
                        .foregroundStyle(.secondary)
                }
                Card("登录与 SSH 授权", "key") {
                    field("使用状态", info.activity.summary)
                    field("SSH 访问", info.sshStatus)
                    if let key = info.centralKey {
                        field("集中公钥", "\(key.type)  ·  \(key.bits) 位  ·  \(key.owner)  ·  \(key.mode)")
                        field("指纹", key.fingerprint).font(.callout.monospaced())
                    } else { field("集中公钥", "未配置") }
                }
                Card("账户信息", "person.text.rectangle") {
                    field("GUID", info.guid)
                    field("HOME目录", info.home)
                    if let home = info.homeInfo {
                        field("目录权限", "\(home.mode)  ·  UID \(home.uid)  ·  GID \(home.gid)")
                    } else {
                        field("目录状态", info.homeMissing == true ? "不存在" : "未确认")
                    }
                    field("Shell", info.shell)
                    field("主组 GID", String(info.primaryGid))
                }
                Card("用户组", "person.2") {
                    Grid(alignment: .leading, horizontalSpacing: 26, verticalSpacing: 9) {
                        GridRow {
                            Text("组名").frame(maxWidth: .infinity, alignment: .leading)
                            Text("GID")
                            Text("直接登记")
                            Text("有效权限")
                        }.foregroundStyle(.secondary)
                        ForEach(info.groups, id: \.name) { group in
                            GridRow {
                                Text(group.name)
                                Text(String(group.gid))
                                Text(group.direct ? "是" : "否")
                                Text(group.effective ? "是" : "否")
                            }
                        }
                    }
                }
            }.padding(24)
        }
    }
}

struct PreviewView: View {
    let plan: Plan
    let demo, allowed: Bool
    let proceed: () -> Void
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text((plan.cleanup == true ? "删除残留记录预演 · " : "删除预演 · ") + plan.user).font(.title2.bold())
            Text(demo ? "离线演示，未连接设备，不能执行删除。" : "只读预演，尚未修改任何账户。")
                .foregroundStyle(.secondary)
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if plan.eligible && plan.blockers.isEmpty {
                        SuccessLabel(title: "预检通过")
                    } else {
                        Label("已阻止删除", systemImage: "lock.fill").foregroundStyle(.orange)
                        ForEach(plan.blockers, id: \.self) { line in Text(accountMessage(line)) }
                    }
                    if let count = plan.activity.systemProcesses, count > 0 {
                        Text("已核实 \(count) 个系统后台进程，不阻止删除，也不会被自动终止。")
                            .foregroundStyle(.secondary)
                    }
                    Card("目标账户", "person") {
                        field("主机", demo ? "本地模拟" : Studio.host)
                        field("UID", String(plan.uid))
                        field("GUID", plan.guid)
                        field("HOME目录", plan.home + (plan.cleanup == true ? "（不存在）" : ""))
                        field("直接组", plan.groups.isEmpty ? "无" : plan.groups.joined(separator: "、"))
                        field("公钥指纹", plan.centralKey?.fingerprint ?? "未配置")
                        field("使用状态", plan.activity.summary)
                    }
                    Card("正式删除的影响", "exclamationmark.triangle") {
                        ForEach(plan.consequences, id: \.self) { line in Text("•  " + accountMessage(line)) }
                    }

                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            Divider()
            HStack {
                Button("关闭") { dismiss() }.keyboardShortcut(.cancelAction)
                Spacer()
                if allowed {
                    Text("下一步核对身份并手动确认").font(.caption).foregroundStyle(.secondary)
                    Button("继续删除…", role: .destructive, action: proceed)
                }
            }
        }.padding(22).frame(width: 620, height: 610)
    }
}

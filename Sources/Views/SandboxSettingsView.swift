// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 huamidev
import SwiftUI

/// App Group 选择与沙盒授权诊断。全部使用原生 Form，不引入自定义卡片。
struct SandboxSettingsView: View {
    @EnvironmentObject private var store: WCLabStore
    @Environment(\.dismiss) private var dismiss
    @State private var customGroup = ""
    @State private var diagnostics: String?
    @State private var isRunning = false
    @State private var copied = false

    var body: some View {
        Form {
            Section {
                LabeledContent("状态", value: store.sandboxStatusText)
                LabeledContent("使用中", value: store.appGroupName)
                LabeledContent("微信容器") {
                    Text(store.containerPath.map { ($0 as NSString).lastPathComponent } ?? "未定位")
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            } header: {
                Text("当前")
            }

            Section {
                ForEach(store.appGroupCandidates, id: \.self) { group in
                    Button {
                        customGroup = group
                        store.applyAppGroup(group)
                    } label: {
                        HStack(alignment: .firstTextBaseline) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(group)
                                    .foregroundStyle(Color(uiColor: .label))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Text(containerExists(group) ? "容器可用" : "容器不存在")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if group == store.appGroupName {
                                Image(systemName: "checkmark")
                                    .foregroundStyle(.tint)
                            }
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(store.isBusy || isRunning)
                }
            } header: {
                Text("候选")
            } footer: {
                Text("按顺序包含：手动指定、本次成功过的、签名里的。点一项即切换并重新检测。")
            }

            Section {
                TextField("group.com.example", text: $customGroup)
                    .font(.callout.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.done)
                Button("应用并重新检测") {
                    store.applyAppGroup(customGroup.trimmingCharacters(in: .whitespacesAndNewlines))
                }
                .disabled(store.isBusy || isRunning || customGroup.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                Button("清除手动指定", role: .destructive) {
                    customGroup = ""
                    store.applyAppGroup(nil)
                }
                .disabled(store.isBusy || isRunning || store.appGroupOverride == nil)
            } header: {
                Text("手动指定")
            } footer: {
                Text("签名工具改写或补签 Group 时，把证书里实际生效的 Group 填到这里。")
            }

            Section {
                Button(isRunning ? "正在自检…" : "运行沙盒自检") { runDiagnostics() }
                    .disabled(isRunning || store.isBusy)
                if let diagnostics {
                    NavigationLink("查看诊断文本") {
                        DiagnosticsTextView(text: diagnostics)
                    }
                    Button(copied ? "已复制" : "复制诊断文本") {
                        UIPasteboard.general.string = diagnostics
                        copied = true
                        Task {
                            try? await Task.sleep(nanoseconds: 1_200_000_000)
                            copied = false
                        }
                    }
                }
            } header: {
                Text("诊断")
            } footer: {
                Text("自检会尝试定位微信，再对微信数据容器申请扩展，输出每个 Group、每种 flag 的结果。")
            }
        }
        .navigationTitle("App Group")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button("完成") { dismiss() }
            }
        }
        .onAppear {
            customGroup = store.appGroupOverride ?? ""
            store.refreshAppGroupCandidates()
        }
    }

    private func containerExists(_ group: String) -> Bool {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) != nil
    }

    private func runDiagnostics() {
        isRunning = true
        Task.detached(priority: .userInitiated) {
            let text = WCAppGroupDiagnostics()
            await MainActor.run {
                diagnostics = text
                isRunning = false
            }
        }
    }
}

struct DiagnosticsTextView: View {
    let text: String

    var body: some View {
        ScrollView {
            Text(text)
                .font(.footnote.monospaced())
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
        }
        .navigationTitle("诊断")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button {
                    UIPasteboard.general.string = text
                } label: {
                    Image(systemName: "doc.on.doc")
                }
            }
        }
    }
}

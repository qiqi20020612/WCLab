// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 huamidev
import SwiftUI
import UniformTypeIdentifiers
import UIKit

struct ShareURLItem: Identifiable {
    let id = UUID()
    let url: URL
}

struct ShareSheet: UIViewControllerRepresentable {
    let url: URL
    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: [url], applicationActivities: nil)
    }
    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}

/// 首页上用半屏弹出的选择器。
enum PickerSheet: String, Identifiable {
    case container, account
    var id: String { rawValue }
}

struct ContentView: View {
    @StateObject private var store = WCLabStore()
    @State private var selectedTab = 0
    @State private var didStart = false
    @State private var shareItem: ShareURLItem?
    @State private var manualAccountPath = ""
    @State private var picker: PickerSheet?
    @State private var showsConfigManager = false
    @AppStorage("wclab.guideShown") private var guideShown = false

    var body: some View {
        TabView(selection: $selectedTab) {
            NavigationStack {
                #if targetEnvironment(simulator)
                if ProcessInfo.processInfo.arguments.contains("--preview-containers") {
                    ContainerPickerView()
                } else if ProcessInfo.processInfo.arguments.contains("--preview-accounts") {
                    AccountPickerView()
                } else {
                    home
                }
                #else
                home
                #endif
            }
                .tabItem { Label("实验室", systemImage: "square.grid.2x2") }
                .tag(0)

            NavigationStack { KeyExplorerView() }
                .tabItem { Label("键值", systemImage: "slider.horizontal.3") }
                .tag(1)

            NavigationStack { BackupsView() }
                .tabItem { Label("备份", systemImage: "clock.arrow.circlepath") }
                .tag(2)

            NavigationStack {
                #if targetEnvironment(simulator)
                if ProcessInfo.processInfo.arguments.contains("--preview-credits") {
                    CreditsView()
                } else {
                    AboutView()
                }
                #else
                AboutView()
                #endif
            }
                .tabItem { Label("关于", systemImage: "info.circle") }
                .tag(3)
        }
        .environmentObject(store)
        .onOpenURL { url in
            // 从其它 App 分享进来的配置：载入后直接打开灰度配置页确认写入。
            selectedTab = 0
            store.importConfigFile(from: url)
            if store.stagedPack != nil { showsConfigManager = true }
        }
        .fullScreenCover(isPresented: Binding(
            get: { shouldShowGuide },
            set: { if !$0 { guideShown = true } }
        ), onDismiss: startIfNeeded) {
            OnboardingView { guideShown = true }
        }
        .sheet(item: $shareItem) { ShareSheet(url: $0.url) }
        .alert("WCLab", isPresented: Binding(
            get: { store.message != nil },
            set: { if !$0 { store.message = nil } }
        )) {
            Button("好的", role: .cancel) { store.message = nil }
        } message: {
            Text(store.message ?? "")
        }
        .task { startIfNeeded() }
    }

    private func startIfNeeded() {
        guard !didStart, !shouldShowGuide else { return }
        didStart = true
        #if targetEnvironment(simulator)
        let args = ProcessInfo.processInfo.arguments
        if let idx = args.firstIndex(of: "--preview-tab"), args.indices.contains(idx + 1),
           let tab = Int(args[idx + 1]) {
            selectedTab = tab
        }
        if args.contains("--preview-demo") {
            store.loadSimulatorPreviewData()
            return
        }
        #endif
        store.bootstrapEnvironment(showError: false)
        store.syncCatalog()
    }

    /// 首次启动弹安装引导；模拟器预览流程不弹。
    private var shouldShowGuide: Bool {
        #if targetEnvironment(simulator)
        if ProcessInfo.processInfo.arguments.contains(where: { $0.hasPrefix("--preview") }) { return false }
        #endif
        return !guideShown
    }

    private var currentContainerBundleID: String {
        if let path = store.selectedContainerPath,
           let app = store.wechatApps.first(where: { $0.containerPath == path }) {
            return app.shortName
        }
        return store.wechatApps.first?.shortName ?? "未定位"
    }

    private var home: some View {
        Form {
            Section("微信环境") {
                LabeledContent("状态", value: store.isBusy ? "检测中…" : store.sandboxStatusText)
                if store.wechatApps.isEmpty {
                    // 有些签名环境下枚举不到已安装的 App，但兜底路径仍能定位到容器，这时显示容器目录名。
                    LabeledContent("微信容器") {
                        Text(store.containerPath.map { ($0 as NSString).lastPathComponent } ?? "未定位")
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                } else {
                    pickerRow("微信容器", value: currentContainerBundleID) { picker = .container }
                        .disabled(store.isBusy)
                }
                if store.accounts.isEmpty {
                    LabeledContent("账号", value: "未定位")
                } else {
                    pickerRow("账号", value: store.accountSelectionLabel) { picker = .account }
                        .disabled(store.isBusy)
                }
                if store.accounts.isEmpty {
                    TextField("微信容器或 mmexpt 目录", text: $manualAccountPath)
                        .font(.footnote.monospaced())
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    Button("添加这个目录") {
                        store.addManualAccount(manualAccountPath)
                    }
                    .disabled(store.isBusy || manualAccountPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
                if !store.allEntries.isEmpty {
                    LabeledContent("实验键", value: String(store.allEntries.count))
                }
                LabeledContent("配置来源", value: store.appliedSource)
            }

            Section {
                Button {
                    store.reloadActiveSnapshot()
                } label: {
                    Label(store.isBusy ? "读取中…" : (store.sandboxReady ? "重新读取缓存" : "检测并读取缓存"),
                          systemImage: "arrow.clockwise")
                }
                .disabled(store.isBusy)

                Toggle(isOn: Binding(
                    get: { store.lockAfterWrite },
                    set: { store.setLockAfterWrite($0) }
                )) {
                    Label("写入后锁定缓存（防微信写回）", systemImage: "lock")
                }

                if store.cacheLocked {
                    Button {
                        store.unlockCache()
                    } label: {
                        Label("缓存已锁定 · 点此解锁", systemImage: "lock.open")
                    }
                    .disabled(store.isBusy)
                }
            } footer: {
                Text("写入前请先彻底退出微信，写入后启动微信生效。\n开启锁定可防止微信把实验表写回，确认功能生效后建议解锁，让微信恢复正常同步。")
            }

            Section {
                NavigationLink {
                    TopMenuOrderView()
                } label: {
                    Label("加号菜单", systemImage: "plus.circle")
                }
                .disabled(!store.sandboxReady || store.isBusy || store.dynaCfg == nil)
            } header: {
                Text("动态配置")
            } footer: {
                Text("调整首页右上角加号菜单的顺序和显示项。")
            }

            Section {
                NavigationLink {
                    WCSoundView()
                } label: {
                    Label("通知铃声", systemImage: "bell.badge")
                }
                .disabled(store.containerPath == nil || store.isBusy)
                NavigationLink {
                    WCLaunchView()
                } label: {
                    Label("启动图", systemImage: "photo")
                }
                .disabled(store.containerPath == nil || store.isBusy)
                NavigationLink {
                    WCEggView()
                } label: {
                    Label("聊天彩蛋", systemImage: "sparkles")
                }
                .disabled(store.containerPath == nil || store.isBusy)
            } header: {
                Text("个性化")
            } footer: {
                Text("替换微信的通知提示音和启动图，修改聊天彩蛋。")
            }

            Section("精选实验") {
                ForEach(store.categories) { category in
                    NavigationLink {
                        ExperimentCategoryView(category: category)
                    } label: {
                        Label(category.title, systemImage: category.symbol)
                    }
                    .disabled(store.isBusy)
                }
            }

            Section("灰度配置") {
                NavigationLink {
                    ConfigManagerView(onShare: { shareItem = ShareURLItem(url: $0) })
                } label: {
                    Label("远程与本地配置", systemImage: "arrow.down.doc")
                }
                .disabled(store.isBusy)

                NavigationLink {
                    BatchDescFilterView()
                } label: {
                    HStack {
                        Label("单项开关过滤", systemImage: "checklist")
                        Spacer()
                        if !store.disabledFeatureIDs.isEmpty {
                            Text("排除 \(store.disabledFeatureIDs.count)")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .disabled(store.isBusy)
            }

            Section("热更新") {
                NavigationLink {
                    HotUpdateView(onShare: { shareItem = ShareURLItem(url: $0) })
                } label: {
                    HStack {
                        Label("热更新管理", systemImage: "arrow.triangle.2.circlepath")
                        Spacer()
                        if let ver = store.hotUpdate?.versionHex {
                            Text(ver)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .disabled(store.isBusy)
            }

            Section {
                NavigationLink {
                    SessionLogView()
                } label: {
                    Label("日志", systemImage: "text.alignleft")
                }
            }
        }
        .navigationTitle("WCLab")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                if store.showsActivity { ProgressView() }
            }
        }
        .navigationDestination(isPresented: $showsConfigManager) {
            ConfigManagerView(onShare: { shareItem = ShareURLItem(url: $0) })
        }
        .sheet(item: $picker) { sheet in
            NavigationStack {
                switch sheet {
                case .container: ContainerPickerView()
                case .account: AccountPickerView()
                }
            }
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
        }
    }

    /// 和 NavigationLink 一样的外观，点开的是半屏选择器。
    private func pickerRow(_ title: String, value: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 12) {
                Text(title)
                Spacer(minLength: 0)
                Text(value)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Image(systemName: "chevron.up.chevron.down")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.tertiary)
            }
            // 不设的话 .secondary 会跟着按钮染成蓝色。
            .foregroundStyle(Color(uiColor: .label))
            .contentShape(Rectangle())
        }
        .disabled(store.isBusy)
    }
}

// MARK: - 加号菜单

struct TopMenuOrderView: View {
    @EnvironmentObject private var store: WCLabStore
    @State private var shown: [String] = []
    @State private var loaded = false

    private var hidden: [TopMenuEntry] {
        TopMenuEntry.all.filter { !shown.contains($0.id) }
    }

    var body: some View {
        List {
            Section {
                ForEach(shown, id: \.self) { id in
                    if let entry = TopMenuEntry.entry(id) {
                        row(entry)
                    }
                }
                .onMove { from, to in
                    shown.move(fromOffsets: from, toOffset: to)
                    store.saveTopMenu(order: shown)
                }
                .onDelete { offsets in
                    guard shown.count > offsets.count else { return }
                    shown.remove(atOffsets: offsets)
                    store.saveTopMenu(order: shown)
                }
            } header: {
                Text("显示")
            } footer: {
                Text("拖动调整顺序，点减号移到下面，至少留一项。重新打开微信生效。")
            }

            if !hidden.isEmpty {
                Section("不显示") {
                    ForEach(hidden) { entry in
                        Button {
                            shown.append(entry.id)
                            store.saveTopMenu(order: shown)
                        } label: {
                            HStack {
                                row(entry)
                                Spacer(minLength: 8)
                                Image(systemName: "plus.circle.fill")
                                    .foregroundStyle(.tint)
                            }
                        }
                        .foregroundStyle(Color(uiColor: .label))
                    }
                }
            }
        }
        .environment(\.editMode, .constant(.active))
        .navigationTitle("加号菜单")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button("还原默认") {
                    store.restoreTopMenu { shown = store.topMenuOrder }
                }
                .disabled(!store.topMenuModified || store.isBusy)
            }
        }
        .onAppear {
            guard !loaded else { return }
            loaded = true
            shown = store.topMenuOrder
        }
    }

    private func row(_ entry: TopMenuEntry) -> some View {
        Label {
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.title)
                if let note = entry.note {
                    Text(note)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        } icon: {
            Image(systemName: entry.symbol)
        }
    }
}

// MARK: - 分类实验列表

struct ExperimentCategoryView: View {
    let category: LabCategory
    @EnvironmentObject private var store: WCLabStore
    @State private var inspected: LabExperiment?

    private var items: [LabExperiment] {
        store.experiments(in: category)
    }

    var body: some View {
        Form {
            Section {
                ForEach(items) { exp in
                    VStack(alignment: .leading, spacing: 6) {
                        Toggle(exp.title, isOn: Binding(
                            get: { store.isExperimentEnabled(exp) },
                            set: { store.setExperiment(exp, enabled: $0) }
                        ))
                        .disabled(!store.sandboxReady || store.isBusy)

                        if let desc = exp.desc, !desc.isEmpty {
                            Text(desc)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }

                        HStack(alignment: .firstTextBaseline) {
                            VStack(alignment: .leading, spacing: 2) {
                                ForEach(exp.keys, id: \.key) { kv in
                                    HStack(alignment: .firstTextBaseline) {
                                        Text(kv.key)
                                            .foregroundStyle(.tertiary)
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                        Spacer(minLength: 8)
                                        if let cur = store.keyValues[kv.key] {
                                            Text("值: \(cur)")
                                                .foregroundStyle(.secondary)
                                        }
                                    }
                                    .font(.system(.caption2, design: .monospaced))
                                }
                            }
                            Button("详情") { inspected = exp }
                                .font(.caption)
                                .buttonStyle(.borderless)
                        }
                    }
                    .padding(.vertical, 3)
                }
            } footer: {
                Text("关闭开关时会自动还原为首次修改前的原始状态。")
            }
        }
        .navigationTitle(category.title)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                if store.showsActivity { ProgressView() }
            }
        }
        .sheet(item: $inspected) { exp in
            ExperimentDetailSheet(experiment: exp)
                .environmentObject(store)
        }
    }
}

struct ExperimentDetailSheet: View {
    let experiment: LabExperiment
    @EnvironmentObject private var store: WCLabStore
    @Environment(\.dismiss) private var dismiss
    @State private var customValue = ""
    @State private var verifyReport: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("实验信息") {
                    LabeledContent("名称", value: experiment.title)
                    ForEach(experiment.keys, id: \.key) { kv in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(kv.key)
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                            Text("推荐值 \(kv.value) · 当前值 \(store.keyValues[kv.key] ?? "未设置")")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                if let single = experiment.keys.first, experiment.keys.count == 1 {
                    Section("自定义写入") {
                        TextField("输入目标值", text: $customValue)
                            .font(.system(.body, design: .monospaced))
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        Button("写入微信缓存") {
                            store.writeCustomKey(key: single.key, value: customValue)
                            dismiss()
                        }
                        .disabled(customValue.trimmingCharacters(in: .whitespaces).isEmpty || !store.sandboxReady)
                    }
                }

                Section("操作") {
                    Button("校验条目结构") {
                        verifyReport = experiment.keys
                            .map { store.verifyKeyReport($0.key) }
                            .joined(separator: "\n\n")
                    }
                    .disabled(store.displayDirectory == nil)

                    Button("还原 / 移除", role: .destructive) {
                        store.restoreKeys(experiment.keys.map(\.key), onlyModified: true)
                        dismiss()
                    }
                    .disabled(!store.sandboxReady)
                }

                if let verifyReport {
                    Section("校验结果") {
                        Text(verifyReport)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
            }
            .navigationTitle("实验详情")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("完成") { dismiss() }
                }
            }
            .onAppear {
                if let single = experiment.keys.first {
                    customValue = store.keyValues[single.key] ?? single.value
                }
            }
        }
    }
}

// MARK: - 远程与本地灰度配置管理（兼容 WCCC）

struct ConfigManagerView: View {
    let onShare: (URL) -> Void
    @EnvironmentObject private var store: WCLabStore
    @State private var showFileImporter = false
    @State private var showExportDialog = false
    @State private var showURLSheet = false
    @State private var urlDraft = ""
    @State private var asksApply = false

    private var diffSummary: (added: Int, updated: Int, skipped: Int) {
        guard let pack = store.stagedPack else { return (0, 0, 0) }
        let filtered = store.filteredEntries(of: pack)
        var a = 0, u = 0
        for k in filtered.keys {
            if store.keyValues[k] != nil { u += 1 } else { a += 1 }
        }
        return (a, u, pack.entries.count - filtered.count)
    }

    var body: some View {
        Form {
            Section {
                Picker("写入模式", selection: Binding(
                    get: { store.applyMode },
                    set: { store.updateApplyMode($0) }
                )) {
                    ForEach(ConfigApplyMode.allCases) { mode in
                        Text(mode.title).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
            } header: {
                Text("模式")
            } footer: {
                Text(store.applyMode.subtitle)
            }

            if let pack = store.stagedPack {
                let d = diffSummary
                Section("待写入配置") {
                    LabeledContent("来源", value: pack.sourceName)
                    if pack.isRemote {
                        LabeledContent("功能数量", value: String(pack.featureCount))
                    }
                    LabeledContent("键值数量", value: String(pack.entries.count))
                    LabeledContent("预计变更", value: "新增 \(d.added) / 更新 \(d.updated)")
                    if d.skipped > 0 {
                        LabeledContent("已排除", value: String(d.skipped))
                    }
                    Button {
                        asksApply = true
                    } label: {
                        Label("写入微信缓存", systemImage: "checkmark")
                    }
                    .disabled(!store.sandboxReady)

                    Button("清除待写入配置", role: .destructive) {
                        store.stagedPack = nil
                    }
                }
            }

            Section {
                LabeledContent("当前来源", value: store.appliedSource)
                LabeledContent("配置版本", value: store.remoteTimestamp ?? "未同步")
                Button {
                    store.syncCatalog(stageForWrite: true)
                } label: {
                    Label("同步远程配置", systemImage: "icloud.and.arrow.down")
                }
                .disabled(store.isBusy)

                Button {
                    urlDraft = store.remoteURL
                    showURLSheet = true
                } label: {
                    Label("配置远程地址", systemImage: "link")
                }
            } header: {
                Text("远程配置")
            } footer: {
                Text("只拉功能清单，写入时只改清单里列出的键，始终按覆写处理。")
            }

            Section("本地文件") {
                Button {
                    showFileImporter = true
                } label: {
                    Label("导入灰度配置", systemImage: "square.and.arrow.down")
                }
                .disabled(store.isBusy)

                Button {
                    showExportDialog = true
                } label: {
                    Label("导出灰度配置", systemImage: "square.and.arrow.up")
                }
                .disabled(store.allEntries.isEmpty || store.isBusy)
                // 选择框挂在按钮上，iOS 26 的气泡才会指向它。
                .confirmationDialog("导出格式", isPresented: $showExportDialog, titleVisibility: .visible) {
                    Button("WCCC 加密格式 (*_ABTestConfig_New.json)") {
                        if let url = store.exportCurrentConfig(encrypted: true) { onShare(url) }
                    }
                    Button("明文 JSON") {
                        if let url = store.exportCurrentConfig(encrypted: false) { onShare(url) }
                    }
                    Button("取消", role: .cancel) {}
                }
            }
        }
        .navigationTitle("灰度配置")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                if store.showsActivity { ProgressView() }
            }
        }
        .documentPicker(isPresented: $showFileImporter, types: [.json, .plainText, .data]) { url in
            store.importConfigFile(from: url)
        }
        .sheet(isPresented: $showURLSheet) {
            NavigationStack {
                Form {
                    Section {
                        TextField("https://...", text: $urlDraft, axis: .vertical)
                            .font(.system(.footnote, design: .monospaced))
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    } header: {
                        Text("远程 JSON 地址")
                    } footer: {
                        Text("留空保存将恢复默认地址。")
                    }
                    Section {
                        Button("恢复默认地址") {
                            urlDraft = WCLabStore.defaultRemoteURL
                        }
                    }
                }
                .navigationTitle("远程地址")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("取消") { showURLSheet = false }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("保存") {
                            store.updateRemoteURL(urlDraft)
                            showURLSheet = false
                        }
                        .fontWeight(.semibold)
                    }
                }
            }
        }
        .alert("写入微信缓存？", isPresented: $asksApply) {
            Button("取消", role: .cancel) {}
            Button("写入", role: store.applyMode == .replace && store.stagedPack?.isRemote != true ? .destructive : nil) {
                store.applyStagedPack()
            }
        } message: {
            Text(store.applyMode == .replace && store.stagedPack?.isRemote != true
                 ? "替换模式将全量重建本地实验缓存，写入前会自动备份原文件。"
                 : "覆写模式将保留原有键并写入配置包中的新值，请确认微信已退出后台。")
        }
    }
}

// MARK: - 批量写入单项过滤

struct BatchDescFilterView: View {
    @EnvironmentObject private var store: WCLabStore
    @State private var search = ""

    private var items: [LabExperiment] {
        guard !search.isEmpty else { return store.experiments }
        return store.experiments.filter { exp in
            exp.title.localizedCaseInsensitiveContains(search)
                || (exp.desc ?? "").localizedCaseInsensitiveContains(search)
                || exp.keys.contains { $0.key.localizedCaseInsensitiveContains(search) }
        }
    }

    var body: some View {
        List {
            Section {
                ForEach(items) { exp in
                    VStack(alignment: .leading, spacing: 4) {
                        Toggle(exp.title, isOn: Binding(
                            get: { !store.disabledFeatureIDs.contains(exp.id) },
                            set: { _ in store.toggleDisabledFeature(exp.id) }
                        ))
                        if let desc = exp.desc, !desc.isEmpty {
                            Text(desc)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        ForEach(exp.keys, id: \.key) { kv in
                            Text(kv.key)
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.tertiary)
                        }
                    }
                    .padding(.vertical, 3)
                }
            } footer: {
                Text("关闭的功能在批量写入时整组跳过。")
            }
        }
        .navigationTitle("单项开关过滤")
        .navigationBarTitleDisplayMode(.inline)
        .searchable(text: $search, prompt: "搜索功能或 Key")
    }
}

// MARK: - 热更新管理（移植自 WCCC）

struct HotUpdateView: View {
    let onShare: (URL) -> Void
    @EnvironmentObject private var store: WCLabStore
    @State private var showPicker = false
    @State private var asksClear = false

    var body: some View {
        Form {
            Section("当前状态") {
                LabeledContent("版本", value: store.hotUpdate?.versionHex ?? "无热更新")
                LabeledContent("哈希", value: store.hotUpdate?.md5Short ?? "无")
                if let hu = store.hotUpdate, hu.zipSize > 0 {
                    LabeledContent("大小", value: ByteCountFormatter.string(fromByteCount: Int64(hu.zipSize), countStyle: .file))
                }
                LabeledContent("解压目录", value: (store.hotUpdate?.hasExtractedDir == true) ? "存在" : "无")
            }

            Section {
                Button {
                    store.refreshHotUpdateStatus()
                } label: {
                    Label("重新检测", systemImage: "arrow.clockwise")
                }
                .disabled(store.containerPath == nil || store.isBusy)

                Button {
                    if let url = store.backupHotUpdate() { onShare(url) }
                } label: {
                    Label("备份热更新", systemImage: "square.and.arrow.up")
                }
                .disabled(store.hotUpdate?.zipFileName == nil || store.isBusy)

                Button {
                    showPicker = true
                } label: {
                    Label("恢复热更新", systemImage: "arrow.down.doc")
                }
                .disabled(store.containerPath == nil || store.isBusy)

                Button(role: .destructive) {
                    asksClear = true
                } label: {
                    Label("清空热更新", systemImage: "trash")
                }
                .disabled(store.hotUpdate?.hasUpdate != true || store.isBusy)
            } header: {
                Text("操作")
            } footer: {
                Text("直接操作微信容器下 Library/Caches/Moss/WCUpdate 目录，重启微信后生效。")
            }
        }
        .navigationTitle("热更新管理")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                if store.showsActivity { ProgressView() }
            }
        }
        .documentPicker(isPresented: $showPicker, types: [.zip]) { url in
            store.restoreHotUpdate(from: url)
        }
        .alert("清空热更新？", isPresented: $asksClear) {
            Button("取消", role: .cancel) {}
            Button("清空", role: .destructive) { store.clearHotUpdate() }
        } message: {
            Text("将删除 Moss/WCUpdate 目录，微信下次启动后会重新检查下发。")
        }
    }
}

// MARK: - 日志与诊断

struct SessionLogView: View {
    @EnvironmentObject private var store: WCLabStore
    @State private var copied = false

    private var text: String {
        store.activityLogs.isEmpty ? "暂无操作日志。" : store.activityLogs.joined(separator: "\n")
    }

    var body: some View {
        ScrollView {
            Text(text)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
        }
        .navigationTitle("日志")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button {
                    UIPasteboard.general.string = text
                    copied = true
                    Task {
                        try? await Task.sleep(nanoseconds: 1_200_000_000)
                        copied = false
                    }
                } label: {
                    Image(systemName: copied ? "checkmark" : "doc.on.doc")
                }
                .disabled(store.activityLogs.isEmpty)
            }
            ToolbarItem(placement: .topBarTrailing) {
                ShareLink(item: text) {
                    Image(systemName: "square.and.arrow.up")
                }
                .disabled(store.activityLogs.isEmpty)
            }
            ToolbarItem(placement: .topBarLeading) {
                Button("清空") { store.clearLog() }
                    .disabled(store.activityLogs.isEmpty)
            }
        }
    }
}

// MARK: - 微信容器选择（多开）

struct ContainerPickerView: View {
    @EnvironmentObject private var store: WCLabStore
    @Environment(\.dismiss) private var dismiss
    @State private var manualPath = ""

    var body: some View {
        List {
            Section {
                ForEach(store.wechatApps) { app in
                    Button {
                        store.selectContainer(app.containerPath)
                        dismiss()
                    } label: {
                        HStack(alignment: .firstTextBaseline, spacing: 10) {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(app.uuid)
                                    .font(.callout.monospaced())
                                    .foregroundStyle(Color(uiColor: .label))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Text(app.bundleID.isEmpty ? "手动添加" : "(\(app.bundleID))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                            Spacer(minLength: 8)
                            if store.selectedContainerPath == app.containerPath {
                                Image(systemName: "checkmark")
                                    .foregroundStyle(.tint)
                            }
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            } footer: {
                Text("多开时分身各自一个容器，切换只影响当前操作的缓存目录。")
            }

            Section {
                TextField("/private/var/mobile/Containers/Data/Application/…/mmexpt", text: $manualPath, axis: .vertical)
                    .font(.footnote.monospaced())
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button("添加") {
                    store.addManualAccount(manualPath)
                    dismiss()
                }
                .disabled(manualPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || store.isBusy)
            } header: {
                Text("手动添加 mmexpt 目录")
            }
        }
        .navigationTitle("微信容器")
        .navigationBarTitleDisplayMode(.inline)
    }
}

// MARK: - 账号选择（All / 单账号）

struct AccountPickerView: View {
    @EnvironmentObject private var store: WCLabStore
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        List {
            Section {
                Button {
                    store.selectAccount(nil)
                    dismiss()
                } label: {
                    HStack(alignment: .firstTextBaseline, spacing: 10) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("All")
                            Text("修改同时写入 \(store.accounts.count) 个账号")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer(minLength: 8)
                        if store.selectedAccountPath == nil {
                            Image(systemName: "checkmark")
                                .foregroundStyle(.tint)
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                ForEach(store.accounts) { account in
                    Button {
                        store.selectAccount(account.path)
                        dismiss()
                    } label: {
                        HStack(alignment: .firstTextBaseline, spacing: 10) {
                            Text(account.hashLabel)
                                .font(.callout.monospaced())
                                .foregroundStyle(Color(uiColor: .label))
                                .lineLimit(1)
                            Spacer(minLength: 8)
                            if store.selectedAccountPath == account.path {
                                Image(systemName: "checkmark")
                                    .foregroundStyle(.tint)
                            }
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            } footer: {
                Text("默认 All：多账号时每个开关都会写入所有账号的缓存；选单个账号则只改那一个。")
            }
        }
        .navigationTitle("账号")
        .navigationBarTitleDisplayMode(.inline)
    }
}

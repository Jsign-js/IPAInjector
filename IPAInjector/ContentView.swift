//
//  ContentView.swift
//  IPAInjector
//
//  主界面：导入 -> 配置 -> 处理 -> 导出。
//

import SwiftUI
import UniformTypeIdentifiers

struct ContentView: View {
    @State private var ipaURL: URL?
    @State private var dylibURL: URL?
    @State private var options = InjectOptions()
    @State private var isProcessing = false
    @State private var progress = ProcessProgress(stage: .preparing, fraction: 0, detail: "")
    @State private var logLines: [String] = []
    @State private var outputURL: URL?
    @State private var showError = false
    @State private var errorText = ""

    @State private var showIPAPicker = false
    @State private var showDylibPicker = false
    @State private var showShare = false
    @State private var showRedeem = false

    // 计费账户状态
    @State private var currentUser: APIUser?
    @State private var currentTicket: String?
    @State private var buyURL = "https://iossk.cn"   // 内置默认购卡地址，服务端返回后覆盖

    // v2.3：公告 + 在线购买配置
    @State private var injNotice: ApiService.InjectorNotice?
    @State private var purchasePackages: [ApiService.PurchasePackage] = []
    @State private var purchaseChannels: ApiService.PurchaseChannels?
    @State private var showPurchase = false
    @State private var showProbe = false   // dlopen 自检页

    @Environment(\.openURL) private var openURL

    var body: some View {
        // 未登录：先显示登录页
        if currentUser == nil {
            NavigationView {
                LoginView { user in
                    self.currentUser = user
                }
                .navigationTitle("登录")
                .navigationBarTitleDisplayMode(.inline)
            }
        } else {
            mainContent
        }
    }

    /// 登录后的主界面（原注入界面）
    private var mainContent: some View {
        NavigationView {
            ScrollView {
                VStack(spacing: 20) {
                    header
                    contactSection
                    fileSection
                    configSection
                    actionSection
                    if isProcessing { progressSection }
                    if !logLines.isEmpty { logSection }
                    if outputURL != nil { exportSection }
                    disclaimer
                }
                .padding()
            }
            .navigationTitle("Dylib注入器")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("退出") { ApiService.shared.logout(); currentUser = nil }
                        .font(.caption)
                }
            }
        }
        .sheet(isPresented: $showIPAPicker) {
            DocumentPicker(contentTypes: [.data]) { url in
                self.handlePickedURL(url, expectedExt: "ipa") { self.ipaURL = $0 }
            }
        }
        .sheet(isPresented: $showDylibPicker) {
            DocumentPicker(contentTypes: [.data]) { url in
                self.handlePickedURL(url, expectedExt: "dylib") { self.dylibURL = $0 }
            }
        }
        .sheet(isPresented: $showShare) {
            if let url = outputURL {
                ActivityShareView(items: [url])
            }
        }
        .sheet(isPresented: $showProbe) {
            DyldProbeView()
        }
        .overlay {
            if showRedeem {
                RedeemDialog(buyURL: buyURL,
                             onDone: { user in self.currentUser = user },
                             onDismiss: { self.showRedeem = false })
            }
            if showPurchase {
                PurchaseDialog(packages: purchasePackages,
                               channels: purchaseChannels,
                               onDone: { user in self.currentUser = user },
                               onDismiss: { self.showPurchase = false })
            }
        }
        .onAppear { loadConfig(); loadInjectorConfig() }
        .alert("处理失败", isPresented: $showError) {
            Button("知道了", role: .cancel) {}
        } message: {
            Text(errorText)
        }
    }

    // MARK: 头部

    private var header: some View {
        VStack(spacing: 6) {
            Image(systemName: "shield.lefthalf.filled")
                .font(.system(size: 44))
                .foregroundColor(.blue)
            Text("极速云 · 本地 IPA 授权加固")
                .font(.headline)
            Text("全程在本机处理，不上传任何文件")
                .font(.caption)
                .foregroundColor(.secondary)
            if let ver = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String {
                Text("极速云出品 · 当前版本 \(ver)")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
            // 账户余额卡片
            if let user = currentUser {
                // v2.3：首页公告（后台实时配置，位于免费/金币/兑换/购买上方）
                if let notice = injNotice, notice.enabled, !notice.content.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 6) {
                            Image(systemName: "megaphone.fill").foregroundColor(.orange)
                            Text(notice.title.isEmpty ? "公告" : notice.title)
                                .font(.subheadline.weight(.semibold))
                        }
                        Text(notice.content)
                            .font(.caption)
                            .foregroundColor(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
                    .background(Color.orange.opacity(0.08))
                    .cornerRadius(12)
                }

                HStack(spacing: 12) {
                    balanceBadge(icon: "ticket", title: "免费", value: "\(user.free_left) 次", color: .blue)
                    balanceBadge(icon: "bitcoinsign.circle", title: "金币", value: "\(user.coins)", color: .orange)
                    Button {
                        showRedeem = true
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "plus.circle.fill")
                            Text("兑换").font(.caption.weight(.semibold))
                        }
                        .font(.caption)
                        .padding(.horizontal, 10).padding(.vertical, 8)
                        .background(Color.green.opacity(0.15))
                        .foregroundColor(.green)
                        .cornerRadius(10)
                    }
                    // v2.3：在线购买（弹窗选套餐 + 双通道支付）；无可用套餐时回退外部购卡页
                    Button {
                        if purchasePackages.contains(where: { $0.enabled }) {
                            showPurchase = true
                        } else if !buyURL.isEmpty, let url = URL(string: buyURL) {
                            openURL(url)
                        }
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "cart.fill")
                            Text("购买").font(.caption.weight(.semibold))
                        }
                        .font(.caption)
                        .padding(.horizontal, 10).padding(.vertical, 8)
                        .background(Color.orange.opacity(0.15))
                        .foregroundColor(.orange)
                        .cornerRadius(10)
                    }
                }
                .padding(.top, 4)
            }
        }
        .padding(.top, 8)
    }

    private func balanceBadge(icon: String, title: String, value: String, color: Color) -> some View {
        HStack(spacing: 6) {
            Image(systemName: icon).font(.caption)
            Text("\(title) \(value)").font(.caption).fontWeight(.semibold)
        }
        .padding(.horizontal, 10).padding(.vertical, 8)
        .background(color.opacity(0.15))
        .foregroundColor(color)
        .cornerRadius(10)
    }

    // MARK: 联系方式卡片（选择文件上方 / 版本描述下方）

    private var contactSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                ContactCard(icon: "message.fill", color: .green,
                            title: "微信公众号", value: "极速云IOS") {
                    copyToPasteboard("极速云IOS")
                }
                ContactCard(icon: "bubble.left.and.bubble.right.fill", color: .blue,
                            title: "作者 QQ", value: "35671081") {
                    copyToPasteboard("35671081")
                }
            }
            HStack(spacing: 10) {
                ContactCard(icon: "person.3.fill", color: .orange,
                            title: "交流群", value: "692397089") {
                    copyToPasteboard("692397089")
                }
                ContactCard(icon: "globe", color: .purple,
                            title: "官网", value: "iossk.cn") {
                    if let url = URL(string: "https://iossk.cn") { openURL(url) }
                }
            }
        }
    }

    private func copyToPasteboard(_ text: String) {
        UIPasteboard.general.string = text
    }

    // MARK: 文件选择

    private var fileSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            SectionCard(title: "1. 选择文件") {
                FileRow(icon: "doc.zipper", title: "原版 IPA",
                        name: ipaURL?.lastPathComponent) {
                    showIPAPicker = true
                }
                FileRow(icon: "puzzlepiece.extension", title: "授权 dylib",
                        name: dylibURL?.lastPathComponent) {
                    showDylibPicker = true
                }
            }
        }
    }

    // MARK: 配置

    private var configSection: some View {
        SectionCard(title: "2. 注入配置") {
            HStack {
                Text("dylib 文件名")
                Spacer()
                TextField("Guard.dylib", text: $options.dylibFileName)
                    .textFieldStyle(.roundedBorder)
                    .font(.subheadline)
                    .frame(maxWidth: 180)
            }
            Toggle("入口守卫（防移除，推荐开启）", isOn: $options.installGuard)
                .font(.subheadline)
            Text("守卫会在主程序植入自检：启动时若发现 dylib 被删除，App 立即闪退。全程不依赖加载命令残留。")
                .font(.caption2)
                .foregroundColor(.secondary)
            Toggle("超大包守卫（微信等 >120MB 需开启）", isOn: $options.largePackageGuard)
                .font(.subheadline)
            Text("超大主程序默认跳过入口守卫以保证稳定；如需对微信等大包防移除，请单独打开此开关。")
                .font(.caption2)
                .foregroundColor(.secondary)
            Toggle("是否隐藏（签名工具移除列表看不到）", isOn: $options.hideDylib)
                .font(.subheadline)
            Text("开启后 dylib 以 REEXPORT 方式加载，dyld 照常加载不影响功能，但签名工具的「移除第三方库」列表通常看不到它。库被删不会崩，请保持入口守卫开启。")
                .font(.caption2)
                .foregroundColor(.secondary)
            Text("请勿修改文件名以外的选项，错误配置会导致 App 无法启动。")
                .font(.caption2)
                .foregroundColor(.orange)

            // 【诊断】dlopen 自检入口
            Button {
                showProbe = true
            } label: {
                HStack {
                    Image(systemName: "stethoscope")
                    Text("dlopen 兼容性自检（诊断用）")
                }
                .font(.caption)
                .foregroundColor(.purple)
            }
            .padding(.top, 4)
        }
    }

    // MARK: 操作

    private var actionSection: some View {
        Button {
            startProcess()
        } label: {
            HStack {
                Image(systemName: "bolt.fill")
                Text("开始注入")
            }
            .frame(maxWidth: .infinity)
            .padding()
            .background(isReady && !isProcessing ? Color.blue : Color.gray)
            .foregroundColor(.white)
            .cornerRadius(12)
        }
        .disabled(!isReady || isProcessing)
    }

    private var isReady: Bool { ipaURL != nil && dylibURL != nil }

    // MARK: 进度

    private var progressSection: some View {
        SectionCard(title: "处理进度") {
            ProgressView(value: progress.fraction)
            HStack {
                Text(progress.stage.rawValue).fontWeight(.semibold)
                Spacer()
                Text("\(Int(progress.fraction * 100))%")
            }
            .font(.caption)
            Text(progress.detail).font(.caption2).foregroundColor(.secondary)
        }
    }

    // MARK: 日志

    private var logSection: some View {
        SectionCard(title: "诊断日志") {
            ScrollView {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(logLines, id: \.self) { line in
                        Text(line).font(.system(size: 10, design: .monospaced))
                    }
                }
            }
            .frame(maxHeight: 160)
        }
    }

    // MARK: 导出

    private var exportSection: some View {
        Button {
            showShare = true
        } label: {
            HStack {
                Image(systemName: "square.and.arrow.up")
                Text("导出加固 IPA")
            }
            .frame(maxWidth: .infinity)
            .padding()
            .background(Color.green)
            .foregroundColor(.white)
            .cornerRadius(12)
        }
    }

    // MARK: 声明

    private var disclaimer: some View {
        Text("本工具仅用于处理自有版权的 iOS 应用，禁止用于第三方应用。使用者须遵守所在地法律法规。")
            .font(.caption2)
            .foregroundColor(.secondary)
            .multilineTextAlignment(.center)
            .padding(.top)
    }

    // MARK: 逻辑

    private func handlePickedURL(_ url: URL,
                                 expectedExt: String,
                                 assign: (URL) -> Void) {
        // asCopy:true 已由系统把文件复制到沙盒临时目录，url 可直接读取
        let ext = url.pathExtension.lowercased()
        guard ext == expectedExt.lowercased() else {
            errorText = "文件类型不对：请选择 .\(expectedExt) 文件，但你选的是 .\(ext.isEmpty ? "无扩展名" : ext)"
            showError = true
            return
        }
        let fm = FileManager.default
        let temp = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent(UUID().uuidString + "." + ext)
        do {
            try fm.copyItem(at: url, to: temp)
            assign(temp)
        } catch {
            errorText = "导入失败：\(error.localizedDescription)"
            showError = true
        }
    }

    private func startProcess() {
        guard let ipa = ipaURL, let dylib = dylibURL else { return }
        // ===== 第一步：服务端预检扣费（免费次数或金币），拿到一次性票据才开始注入 =====
        isProcessing = true
        outputURL = nil
        logLines = []
        logLines.append("[预检] 正在向服务器校验使用次数...")

        Task {
            do {
                let check = try await ApiService.shared.injectCheck()
                await MainActor.run {
                    self.currentTicket = check.ticket
                    self.currentUser = APIUser(
                        id: self.currentUser?.id ?? 0,
                        username: self.currentUser?.username ?? "",
                        free_left: check.free_left,
                        coins: check.coins,
                        total_injects: (self.currentUser?.total_injects ?? 0) + 1,
                        email: self.currentUser?.email,
                        email_verified: self.currentUser?.email_verified
                    )
                    self.logLines.append("[预检] 扣费成功，已获得注入许可")
                }
                await runInjection(ipa: ipa, dylib: dylib)
            } catch {
                await MainActor.run {
                    self.isProcessing = false
                    self.errorText = error.localizedDescription
                    self.showError = true
                    self.logLines.append("错误：\(error.localizedDescription)")
                }
            }
        }
    }

    /// 真正的注入流程（预检通过后调用）；失败时凭票据回滚扣费
    private func runInjection(ipa: URL, dylib: URL) async {
        do {
            let result = try IPAProcessor.process(
                ipaURL: ipa, dylibURL: dylib, options: options
            ) { p in
                DispatchQueue.main.async {
                    self.progress = p
                    self.logLines.append("[\(p.stage.rawValue)] \(p.detail)")
                }
            }
            DispatchQueue.main.async {
                self.outputURL = result
                self.isProcessing = false
                self.currentTicket = nil
                self.refreshBalance()
            }
        } catch let err as ProcessError {
            await handleInjectionError(err.description)
        } catch {
            await handleInjectionError(error.localizedDescription)
        }
    }

    private func handleInjectionError(_ msg: String) async {
        // 注入失败：回滚本次扣费
        if let ticket = currentTicket {
            await ApiService.shared.injectRollback(ticket: ticket, reason: "注入失败")
        }
        DispatchQueue.main.async {
            self.currentTicket = nil
            self.errorText = msg + "\n（本次消耗已自动返还）"
            self.showError = true
            self.isProcessing = false
            self.logLines.append("错误：\(msg)")
        }
        refreshBalance()
    }

    private func refreshBalance() {
        Task {
            if let user = try? await ApiService.shared.me() {
                await MainActor.run { self.currentUser = user }
            }
        }
    }

    /// 读取服务端公开配置（购卡地址等）
    /// - 服务端明确返回 buy_url（含空串，表示后台清空）→ 以后台为准
    /// - 服务端未返回该字段（旧版后端）或请求失败 → 保留内置默认地址，保证购买按钮可用
    private func loadConfig() {
        Task {
            if let c = try? await ApiService.shared.serverConfig(), let u = c.buy_url {
                await MainActor.run { self.buyURL = u }
            }
        }
    }

    /// v2.3：拉取首页公告 + 在线购买套餐 + 支付通道
    private func loadInjectorConfig() {
        Task {
            if let c = try? await ApiService.shared.injectorConfig() {
                await MainActor.run {
                    self.injNotice = c.notice
                    self.purchasePackages = c.packages.filter { $0.enabled }
                    self.purchaseChannels = c.channels
                }
            }
        }
    }
}

// MARK: - 组件

struct SectionCard<Content: View>: View {
    let title: String
    let content: Content
    init(title: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.content = content()
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title).font(.headline)
            content
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding()
        .background(Color(.secondarySystemBackground))
        .cornerRadius(12)
    }
}

struct ContactCard: View {
    let icon: String
    let color: Color
    let title: String
    let value: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 10) {
                Image(systemName: icon)
                    .font(.system(size: 20))
                    .foregroundColor(color)
                    .frame(width: 28)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.caption2)
                        .foregroundColor(.secondary)
                    Text(value)
                        .font(.subheadline)
                        .fontWeight(.semibold)
                        .foregroundColor(.primary)
                        .lineLimit(1)
                }
                Spacer(minLength: 0)
            }
            .padding(12)
            .frame(maxWidth: .infinity, minHeight: 62, alignment: .leading)
            .background(Color(.secondarySystemBackground))
            .cornerRadius(12)
        }
        .buttonStyle(.plain)
    }
}

// MARK: - 卡密兑换弹窗

/// 紧凑型兑换弹窗（居中卡片 + 半透明遮罩，替代原先的大 sheet）
struct RedeemDialog: View {
    var buyURL: String
    @State private var code = ""
    @State private var isLoading = false
    @State private var message = ""
    @State private var messageOK = false
    @Environment(\.openURL) private var openURL
    var onDone: (APIUser) -> Void
    var onDismiss: () -> Void

    var body: some View {
        ZStack {
            Color.black.opacity(0.35).ignoresSafeArea()
                .onTapGesture { onDismiss() }

            VStack(spacing: 14) {
                HStack {
                    Text("兑换金币").font(.headline)
                    Spacer()
                    Button { onDismiss() } label: {
                        Image(systemName: "xmark.circle.fill").foregroundColor(.secondary)
                    }
                }

                Text("输入卡密兑换金币")
                    .font(.caption).foregroundColor(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)

                TextField("XXXX-XXXX", text: $code)
                    .textFieldStyle(.roundedBorder)
                    .autocapitalization(.allCharacters)
                    .disableAutocorrection(true)

                if !message.isEmpty {
                    Text(message).font(.footnote)
                        .foregroundColor(messageOK ? .green : .red)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: .infinity)
                }

                HStack(spacing: 10) {
                    Button {
                        redeem()
                    } label: {
                        if isLoading { ProgressView().tint(.white).frame(maxWidth: .infinity) }
                        else { Text("确认兑换").font(.subheadline.weight(.semibold)).frame(maxWidth: .infinity) }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(code.isEmpty || isLoading)

                    if !buyURL.isEmpty, let url = URL(string: buyURL) {
                        Button {
                            openURL(url)
                        } label: {
                            Text("购买").font(.subheadline.weight(.semibold))
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .tint(.orange)
                    }
                }
            }
            .padding(20)
            .frame(maxWidth: 340)
            .background(Color(uiColor: .secondarySystemGroupedBackground))
            .cornerRadius(18)
            .shadow(color: .black.opacity(0.2), radius: 20, y: 8)
            .padding(.horizontal, 32)
        }
    }

    private func redeem() {
        isLoading = true; message = ""
        Task {
            do {
                let r = try await ApiService.shared.redeem(code: code)
                await MainActor.run {
                    messageOK = true
                    message = "兑换成功 +\(r.coins_added) 金币"
                    isLoading = false
                    onDone(r.user)
                }
                // 成功提示短暂停留后自动关闭
                try? await Task.sleep(nanoseconds: 900_000_000)
                await MainActor.run { onDismiss() }
            } catch {
                await MainActor.run {
                    messageOK = false
                    message = error.localizedDescription
                    isLoading = false
                }
            }
        }
    }
}

struct FileRow: View {
    let icon: String
    let title: String
    let name: String?
    let action: () -> Void
    var body: some View {
        Button(action: action) {
            HStack {
                Image(systemName: icon).foregroundColor(.blue)
                VStack(alignment: .leading) {
                    Text(title).font(.subheadline)
                    Text(name ?? "未选择").font(.caption).foregroundColor(name == nil ? .secondary : .primary)
                }
                Spacer()
                Image(systemName: "chevron.right").foregroundColor(.secondary)
            }
        }
    }
}

struct ActivityShareView: UIViewControllerRepresentable {
    let items: [Any]
    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }
    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}

/// 用系统原生 UIDocumentPickerViewController 选择文件。
/// - 采用 asCopy:true：系统自动把选中文件复制到 App 临时目录，返回的 URL 可直接读取，
///   无需 security scope，规避 .fileImporter 在部分 iOS 版本上类型匹配失效的问题。
/// - contentTypes 用 public.data：匹配所有普通文件（含 .ipa / .dylib），再由回调按扩展名校验。
struct DocumentPicker: UIViewControllerRepresentable {
    @Environment(\.dismiss) private var dismiss
    let contentTypes: [UTType]
    let onPick: (URL) -> Void

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: contentTypes, asCopy: true)
        picker.delegate = context.coordinator
        picker.allowsMultipleSelection = false
        return picker
    }

    func updateUIViewController(_ uiViewController: UIDocumentPickerViewController, context: Context) {}

    func makeCoordinator() -> Coordinator {
        Coordinator(onPick: onPick, dismiss: { self.dismiss() })
    }

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onPick: (URL) -> Void
        let dismiss: () -> Void
        init(onPick: @escaping (URL) -> Void, dismiss: @escaping () -> Void) {
            self.onPick = onPick
            self.dismiss = dismiss
        }

        func documentPicker(_ controller: UIDocumentPickerViewController,
                            didPickDocumentsAt urls: [URL]) {
            if let url = urls.first { onPick(url) }
            // 必须主动关闭 sheet，否则选完文件后界面卡住
            dismiss()
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            dismiss()
        }
    }
}

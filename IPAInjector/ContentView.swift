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

    @Environment(\.openURL) private var openURL

    var body: some View {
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
            Text("v1.8 · 全程在本机处理，不上传任何文件")
                .font(.caption)
                .foregroundColor(.secondary)
            if let ver = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String {
                Text("极速云出品 · 当前版本 \(ver)")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
        }
        .padding(.top, 8)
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
            Text("请勿修改文件名以外的选项，错误配置会导致 App 无法启动。")
                .font(.caption2)
                .foregroundColor(.orange)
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
        isProcessing = true
        outputURL = nil
        logLines = []

        DispatchQueue.global(qos: .userInitiated).async {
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
                }
            } catch let err as ProcessError {
                DispatchQueue.main.async {
                    self.errorText = err.description
                    self.showError = true
                    self.isProcessing = false
                    self.logLines.append("错误：\(err.description)")
                }
            } catch {
                DispatchQueue.main.async {
                    self.errorText = error.localizedDescription
                    self.showError = true
                    self.isProcessing = false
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

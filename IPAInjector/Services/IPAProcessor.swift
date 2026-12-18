//
//  IPAProcessor.swift
//  IPAInjector
//
//  业务编排：解包 -> 定位主程序 -> 准备 dylib -> 注入 -> 重打包。
//  所有失败都抛出带阶段的 ProcessError，UI 直接显示。
//

import Foundation

// MARK: - 错误模型

enum ProcessError: LocalizedError, CustomStringConvertible {
    case fileNotFound(String)
    case invalidIPA(String)
    case engineError(stage: String, code: Int32, message: String)
    case ioError(String)
    case mainExecutableNotFound

    var description: String {
        switch self {
        case .fileNotFound(let p): return "文件不存在：\(p)"
        case .invalidIPA(let m): return "IPA 结构非法：\(m)"
        case .engineError(let stage, let code, let msg):
            return "[\(stage)] 失败（码 \(code)）：\(msg)"
        case .ioError(let m): return "文件操作失败：\(m)"
        case .mainExecutableNotFound: return "未找到主程序可执行文件（Payload/*.app/同名文件）"
        }
    }

    var errorDescription: String? { description }
}

// MARK: - 进度模型

enum ProcessStage: String {
    case preparing   = "准备"
    case unzipping   = "解包"
    case locating    = "定位主程序"
    case preparingLib = "处理 dylib"
    case injecting   = "注入加载命令"
    case rezipping   = "重打包"
    case done        = "完成"
}

struct ProcessProgress {
    let stage: ProcessStage
    let fraction: Double   // 0.0 ~ 1.0
    let detail: String
}

// MARK: - 配置

struct InjectOptions {
    // 单条标准 LC_LOAD_DYLIB：删掉 dylib 文件即闪退，且不会因重复/特殊命令导致启动崩溃
    var redundantCount: Int32 = 1
    var useDisguisedPath: Bool = false
    var dylibFileName: String = "Guard.dylib"      // 放入 App 根目录的文件名
    // 用短路径：dylib 放在 App 根目录，@executable_path 即指向该目录。
    // 27 字节，可写入绝大多数 dylib 的 LC_ID_DYLIB（原空间通常 >= 32 字节）。
    var installName: String = "@executable_path/Guard.dylib"

    var disguisedPath: String = "@rpath/Frameworks/UIKit.framework/UIKit"

    // 入口守卫：篡改主程序 LC_MAIN，启动时检查授权 dylib 是否存在。
    // 这是"移除库后闪退"的核心机制，默认开启。
    var installGuard: Bool = true

    // 超大包守卫：主程序 > 120MB（如微信）时，必须单独打开此开关才植入入口守卫。
    // 原因：超大 Mach-O 的 LC_MAIN 回跳距离极远，虽已支持 ±4GB 长跳转桩，
    // 但超大 App 结构复杂，默认不改动入口以求稳妥；用户明确需要防移除时再开启。
    var largePackageGuard: Bool = false

    // 是否隐藏 dylib：开启后加载命令改用 LC_LOAD_UPWARD_DYLIB，
    // 让签名工具的「移除第三方库」列表看不到本库（dyld 照常加载）。
    // 默认关闭，走标准 LC_LOAD_DYLIB。防移除依赖入口守卫，建议与守卫同开。
    var hideDylib: Bool = false
}

// MARK: - 处理器

final class IPAProcessor {

    // MARK: 主入口
    /// - Parameters:
    ///   - ipaURL: 原版 IPA
    ///   - dylibURL: 授权平台生成的 dylib
    ///   - options: 注入选项
    ///   - progress: 进度回调（主线程）
    /// - Returns: 输出 IPA 的 URL
    static func process(
        ipaURL: URL,
        dylibURL: URL,
        options: InjectOptions,
        progress: @escaping (ProcessProgress) -> Void
    ) throws -> URL {

        let fm = FileManager.default

        guard fm.fileExists(atPath: ipaURL.path) else {
            throw ProcessError.fileNotFound(ipaURL.path)
        }
        guard fm.fileExists(atPath: dylibURL.path) else {
            throw ProcessError.fileNotFound(dylibURL.path)
        }

        // 建立工作目录
        let workDir = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("IPAInjector-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: workDir, withIntermediateDirectories: true)

        let payloadDir = workDir.appendingPathComponent("Payload", isDirectory: true)

        do {
            // 1) 解包
            progress(ProcessProgress(stage: .unzipping, fraction: 0.05, detail: "正在解压 IPA…"))
            var errBuf = [CChar](repeating: 0, count: 512)
            let unzipResult = errBuf.withUnsafeMutableBufferPointer { buf -> ZEResult in
                ze_unzip(ipaURL.path, workDir.path, buf.baseAddress, 512)
            }
            guard unzipResult == ZE_OK else {
                let msg = String(cString: errBuf)
                throw ProcessError.engineError(stage: "解包", code: Int32(unzipResult.rawValue), message: msg)
            }
            guard fm.fileExists(atPath: payloadDir.path) else {
                throw ProcessError.invalidIPA("解压后未找到 Payload 目录")
            }

            // 2) 定位 .app 与主程序
            progress(ProcessProgress(stage: .locating, fraction: 0.35, detail: "正在定位主程序…"))
            let appBundle = try locateAppBundle(in: payloadDir)
            let executable = try locateExecutable(in: appBundle)
            progress(ProcessProgress(stage: .locating, fraction: 0.42,
                                     detail: "主程序：\(executable.lastPathComponent)"))

            // 3) 准备 dylib：改 install name + 剥离签名，放入 App 根目录
            //    放根目录可让 @executable_path/<文件名> 直接定位，路径更短更稳。
            progress(ProcessProgress(stage: .preparingLib, fraction: 0.5, detail: "正在处理 dylib…"))
            let dylibDest = appBundle.appendingPathComponent(options.dylibFileName)

            if fm.fileExists(atPath: dylibDest.path) {
                try fm.removeItem(at: dylibDest)
            }
            try fm.copyItem(at: dylibURL, to: dylibDest)

            var dylibDiag = MEDiagnostic()
            let prepResult = withUnsafeMutablePointer(to: &dylibDiag) { diagPtr -> MEResult in
                options.installName.withCString { namePtr in
                    me_prepare_dylib_file(dylibDest.path, namePtr, diagPtr)
                }
            }
            guard prepResult == ME_OK else {
                throw ProcessError.engineError(stage: "处理 dylib",
                                               code: Int32(prepResult.rawValue),
                                               message: String(cString: me_diag_message(&dylibDiag)))
            }

            // 4) 注入主程序
            // v2.3：超大主程序（>120MB，如微信）默认不植入入口守卫，
            // 必须单独打开「超大包守卫」开关才启用，避免改动超大 App 入口带来的风险。
            let largeThreshold: UInt64 = 120 * 1024 * 1024
            var exeSize: UInt64 = 0
            if let attr = try? fm.attributesOfItem(atPath: executable.path),
               let n = attr[.size] as? NSNumber {
                exeSize = n.uint64Value
            }
            let isLarge = exeSize > largeThreshold
            let effectiveGuard = options.installGuard && (!isLarge || options.largePackageGuard)
            if isLarge && options.installGuard && !options.largePackageGuard {
                progress(ProcessProgress(stage: .injecting, fraction: 0.65,
                                         detail: "超大主程序（\(exeSize / 1024 / 1024)MB），未开启超大包守卫，跳过入口守卫"))
            }

            progress(ProcessProgress(stage: .injecting, fraction: 0.65, detail: "正在注入加载命令…"))
            var cfg = MEInjectConfig()
            me_default_config(&cfg)
            let loadPath = "@executable_path/\(options.dylibFileName)"

            var injectDiag = MEDiagnostic()
            let injectResult = loadPath.withCString { lp -> MEResult in
                options.disguisedPath.withCString { dp -> MEResult in
                    var localCfg = cfg
                    localCfg.loadPath = lp
                    localCfg.redundantCount = options.redundantCount
                    localCfg.useDisguisedPath = options.useDisguisedPath ? 1 : 0
                    localCfg.disguisedPath = dp
                    localCfg.installGuard = effectiveGuard ? 1 : 0
                    localCfg.hideDylib = options.hideDylib ? 1 : 0
                    return withUnsafeMutablePointer(to: &injectDiag) { diagPtr in
                        me_inject_file(executable.path, &localCfg, diagPtr)
                    }
                }
            }
            guard injectResult == ME_OK else {
                throw ProcessError.engineError(stage: "注入",
                                               code: Int32(injectResult.rawValue),
                                               message: String(cString: me_diag_message(&injectDiag)))
            }

            // 5) 重打包
            progress(ProcessProgress(stage: .rezipping, fraction: 0.8, detail: "正在生成 IPA…"))
            let outputURL = workDir.appendingPathComponent("未签名_加固版.ipa")
            var zipErr = [CChar](repeating: 0, count: 512)
            let zipResult = zipErr.withUnsafeMutableBufferPointer { buf -> ZEResult in
                ze_zip_directory(workDir.path, outputURL.path, 6, buf.baseAddress, 512)
            }
            guard zipResult == ZE_OK else {
                let msg = String(cString: zipErr)
                throw ProcessError.engineError(stage: "重打包",
                                               code: Int32(zipResult.rawValue), message: msg)
            }

            progress(ProcessProgress(stage: .done, fraction: 1.0,
                                     detail: "完成：\(injectDiag.cmdCountAfter) 条加载命令"))
            return outputURL

        } catch {
            // 失败时保留工作目录便于排查，但通常清理
            // try? fm.removeItem(at: workDir)
            throw error
        }
    }

    // MARK: 辅助

    private static func locateAppBundle(in payloadDir: URL) throws -> URL {
        let fm = FileManager.default
        let contents = try fm.contentsOfDirectory(at: payloadDir, includingPropertiesForKeys: nil)
        guard let app = contents.first(where: { $0.pathExtension == "app" }) else {
            throw ProcessError.invalidIPA("Payload 下未找到 .app 目录")
        }
        return app
    }

    private static func locateExecutable(in appBundle: URL) throws -> URL {
        let fm = FileManager.default
        let appName = appBundle.deletingPathExtension().lastPathComponent
        let candidate = appBundle.appendingPathComponent(appName)
        if fm.fileExists(atPath: candidate.path) {
            return candidate
        }
        // 兜底：读 Info.plist 的 CFBundleExecutable
        let plistURL = appBundle.appendingPathComponent("Info.plist")
        if fm.fileExists(atPath: plistURL.path),
           let dict = NSDictionary(contentsOf: plistURL),
           let exe = dict["CFBundleExecutable"] as? String {
            let exeURL = appBundle.appendingPathComponent(exe)
            if fm.fileExists(atPath: exeURL.path) { return exeURL }
        }
        throw ProcessError.mainExecutableNotFound
    }
}

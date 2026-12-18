//
//  DyldProbeView.swift
//  IPAInjector
//
//  【诊断专用】在真机上验证 dlopen 地址定位链路。
//  把每一步数据显示在界面上，方便截图反馈，用于确认 iOS 系统兼容性。
//

import SwiftUI

struct DyldProbeView: View {
    @Environment(\.presentationMode) var presentationMode
    @State private var result: DyldProbeResult?
    @State private var trieDump = ""
    @State private var candidates = ""
    @State private var dlPath = ""
    @State private var gotScan = ""
    @State private var scanningGot = false
    @State private var rawTaskInfo = ""
    @State private var testingRaw = false
    @State private var busy = false
    @State private var copied = false

    private func hex(_ v: UInt64) -> String {
        String(format: "0x%llx", v)
    }

    private var report: String {
        guard let r = result else { return "" }
        var lines: [String] = []
        lines.append("=== dlopen 探测结果 ===")
        lines.append("步数: \(r.step)/6 (走到第\(r.step)步)")
        lines.append("task_info 返回码: \(r.kr)")
        lines.append("image 数量: \(r.imageCount)")
        lines.append("all_info 地址: \(hex(r.allInfoAddr))")
        lines.append("libSystem 基址: \(hex(r.libsysBase))")
        lines.append("TEXT vmaddr: \(hex(r.textVMAddr)) fileoff: \(hex(r.textFileOff))")
        lines.append("LINKEDIT vmaddr: \(hex(r.linkVMAddr)) fileoff: \(hex(r.linkFileOff))")
        lines.append("exports dataoff: \(hex(r.exportsCmdOff))")
        lines.append("exports datasize: \(r.exportsCmdSize)")
        lines.append("trie 运行时地址: \(hex(r.trieRuntimeAddr))")
        lines.append("trie 头前8字节: \(hex(r.trieHeadLo))")
        lines.append("trie 头后8字节: \(hex(r.trieHeadHi))")
        lines.append("_dlopen 偏移: \(hex(r.dlopenOffset))")
        lines.append("dlopen 绝对地址: \(hex(r.dlopenAddr))")
        lines.append("对照(dlsym真实值): \(hex(r.selfDlopenAddr))")
        lines.append("dladdr基址: \(hex(r.dladdrBase)) 符号地址: \(hex(r.dladdrAddr))")
        lines.append("dlopen所属路径: \(dlPath)")
        lines.append("路径匹配基址: \(hex(r.dlMatchedBase)) 偏移: \(hex(r.dlOffset))")
        lines.append("复现地址: \(hex(r.dlVerifyAddr)) \(r.dlVerifyAddr == r.selfDlopenAddr ? "✅匹配" : "❌不匹配")")
        lines.append("--- dlopen所属image ---")
        lines.append("序号: \(r.ownerIndex) 基址: \(hex(r.ownerBase))")
        lines.append("其 TEXT vmaddr: \(hex(r.ownerTextVM)) fileoff: \(hex(r.ownerTextFO))")
        lines.append("其 exports off: \(hex(r.ownerExpOff)) size: \(r.ownerExpSize)")
        lines.append("其 trie 地址: \(hex(r.ownerTrieAddr))")
        lines.append("查到符号偏移: \(hex(r.ownerSymOff))")
        if !candidates.isEmpty {
            lines.append("--- 6候选解析 ---")
            lines.append(candidates)
        }
        if !trieDump.isEmpty {
            lines.append("--- trie根64字节 ---")
            lines.append(trieDump)
        }
        let tips = ["", "task_info 失败", "all_info 地址为空", "没找到 libSystem",
                    "解析 load commands 失败", "trie 地址换算/解析失败", "trie 未查到符号"]
        let idx = Int(r.step) < tips.count ? Int(r.step) : 0
        lines.append("说明: \(tips[idx])")
        return lines.joined(separator: "\n")
    }

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    Text("dlopen 定位自检")
                        .font(.headline)
                    Text("用于验证当前系统能否定位 dlopen。点下面按钮运行，把结果截图发我。此功能不影响注入，仅诊断用。")
                        .font(.caption).foregroundColor(.secondary)

                    Button {
                        busy = true
                        DispatchQueue.global(qos: .userInitiated).async {
                            let r = dp_run_probe()
                            let dump = String(cString: dp_trie_dump_hex())
                            let cands = String(cString: dp_candidates_text())
                            let path = String(cString: dp_dlopen_path())
                            DispatchQueue.main.async {
                                self.result = r
                                self.trieDump = dump
                                self.candidates = cands
                                self.dlPath = path
                                self.busy = false
                            }
                        }
                    } label: {
                        HStack {
                            if busy { ProgressView().tint(.white) }
                            Text(busy ? "检测中…" : "运行检测")
                                .fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .background(Color.blue).foregroundColor(.white).cornerRadius(10)
                    }
                    .disabled(busy)

                    // 【方案B】扫描 GOT 里是否有 dlopen 现成指针
                    Button {
                        scanningGot = true
                        DispatchQueue.global(qos: .userInitiated).async {
                            let txt = String(cString: dp_scan_got_dlopen())
                            DispatchQueue.main.async {
                                self.gotScan = txt
                                self.scanningGot = false
                            }
                        }
                    } label: {
                        HStack {
                            if scanningGot { ProgressView().tint(.white) }
                            Text(scanningGot ? "扫描中…" : "方案B：扫描 GOT 里的 dlopen 指针")
                                .fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .background(Color.orange).foregroundColor(.white).cornerRadius(10)
                    }
                    .disabled(scanningGot)

                    // 【方案A验证】纯 syscall task_info
                    Button {
                        testingRaw = true
                        DispatchQueue.global(qos: .userInitiated).async {
                            let txt = String(cString: dp_test_raw_task_info())
                            DispatchQueue.main.async {
                                self.rawTaskInfo = txt
                                self.testingRaw = false
                            }
                        }
                    } label: {
                        HStack {
                            if testingRaw { ProgressView().tint(.white) }
                            Text(testingRaw ? "验证中…" : "方案A：验证纯syscall task_info")
                                .fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .background(Color.purple).foregroundColor(.white).cornerRadius(10)
                    }
                    .disabled(testingRaw)

                    if !rawTaskInfo.isEmpty {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("原始 task_info 验证").font(.headline)
                            Text(rawTaskInfo)
                                .font(.system(size: 11, design: .monospaced))
                                .textSelection(.enabled)
                                .padding(10)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(Color(.secondarySystemBackground))
                                .cornerRadius(8)
                        }
                    }

                    if !gotScan.isEmpty {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("GOT 扫描结果").font(.headline)
                            Text(gotScan)
                                .font(.system(size: 11, design: .monospaced))
                                .textSelection(.enabled)
                                .padding(10)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(Color(.secondarySystemBackground))
                                .cornerRadius(8)
                        }
                    }

                    if let r = result {
                        VStack(alignment: .leading, spacing: 6) {
                            statusBadge(r)
                            Text(report)
                                .font(.system(size: 12, design: .monospaced))
                                .textSelection(.enabled)
                                .padding(12)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(Color(.secondarySystemBackground))
                                .cornerRadius(10)

                            Button {
                                UIPasteboard.general.string = report
                                copied = true
                                DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copied = false }
                            } label: {
                                HStack {
                                    Image(systemName: copied ? "checkmark.circle.fill" : "doc.on.doc")
                                    Text(copied ? "已复制" : "复制全部结果")
                                }
                                .frame(maxWidth: .infinity, minHeight: 40)
                                .background(Color(.tertiarySystemFill)).cornerRadius(8)
                            }
                        }
                    }
                }
                .padding(16)
            }
            .navigationTitle("dlopen 自检")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("关闭") { presentationMode.wrappedValue.dismiss() }
                }
            }
        }
    }

    @ViewBuilder
    private func statusBadge(_ r: DyldProbeResult) -> some View {
        let addrOK = r.dlopenAddr != 0 && r.dlopenAddr == r.selfDlopenAddr
        let addrFound = r.dlopenAddr != 0
        HStack {
            Image(systemName: addrOK ? "checkmark.circle.fill" : "xmark.circle.fill")
            Text(addrOK ? "定位成功(地址匹配)" : (addrFound ? "找到地址但不匹配" : "第 \(r.step) 步失败"))
                .fontWeight(.semibold)
        }
        .foregroundColor(addrOK ? .green : .orange)
        .padding(.vertical, 4)
    }
}

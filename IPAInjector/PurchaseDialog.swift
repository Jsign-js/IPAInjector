//
//  PurchaseDialog.swift
//  IPAInjector
//
//  v2.3 在线购买：选套餐 -> 选支付通道 -> 下单 -> 二维码/收银台 -> 轮询支付 -> 到账 + 卡密凭证
//

import SwiftUI
import UIKit
import CoreImage

struct PurchaseDialog: View {
    let packages: [ApiService.PurchasePackage]
    let channels: ApiService.PurchaseChannels?
    let buyURL: String
    let onDone: (APIUser) -> Void
    let onDismiss: () -> Void

    @State private var selected: ApiService.PurchasePackage?
    @State private var channel = "alipay"
    @State private var phase: Phase = .select
    @State private var order: ApiService.PurchaseOrder?
    @State private var statusText = ""
    @State private var showCard = false
    @State private var paidCoins = 0
    @State private var paidCode = ""
    @Environment(\.openURL) private var openURL

    private enum Phase { case select, paying, success }

    private var availableChannels: [String] {
        guard let c = channels else { return ["alipay", "epay"] }
        var r: [String] = []
        if c.alipay { r.append("alipay") }
        if c.epay { r.append("epay") }
        if r.isEmpty { r = ["alipay", "epay"] }
        return r
    }

    /// 在线支付通道是否全部关闭（用于降级为卡密购买）
    private var noOnlinePay: Bool {
        guard let c = channels else { return false }
        return !c.alipay && !c.epay
    }
    /// 购卡地址是否可用
    private var canBuyByCard: Bool {
        !buyURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && URL(string: buyURL) != nil
    }

    var body: some View {
        ZStack {
            Color.black.opacity(0.45).ignoresSafeArea()
                .onTapGesture { if phase == .select { onDismiss() } }
            VStack(spacing: 16) {
                switch phase {
                case .select: selectView
                case .paying: payingView
                case .success: successView
                }
            }
            .padding(20)
            .background(Color(.systemBackground))
            .cornerRadius(18)
            .padding(.horizontal, 24)
        }
    }

    // MARK: 选套餐
    private var selectView: some View {
        VStack(spacing: 14) {
            HStack {
                Image(systemName: "cart.fill").foregroundColor(.orange)
                Text("在线购买金币").font(.headline)
                Spacer()
                Button { onDismiss() } label: {
                    Image(systemName: "xmark.circle.fill").foregroundColor(.secondary)
                }
            }
            if noOnlinePay {
                HStack(spacing: 6) {
                    Image(systemName: "info.circle.fill").foregroundColor(.orange)
                    Text("在线支付未开启，请通过卡密购买").font(.caption).foregroundColor(.orange)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(10)
                .background(Color.orange.opacity(0.1)).cornerRadius(10)
            }
            if packages.isEmpty {
                Text("暂无可用套餐，请联系管理员").font(.subheadline).foregroundColor(.secondary)
                    .padding(.vertical, 20)
            } else {
                ForEach(packages) { pkg in
                    Button {
                        selected = pkg
                        if availableChannels.first == "alipay" { channel = "alipay" }
                        else { channel = availableChannels.first ?? "alipay" }
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(pkg.name).font(.subheadline.weight(.semibold))
                                Text("+\(pkg.coins) 金币（可注入 \(pkg.coins) 次）")
                                    .font(.caption).foregroundColor(.secondary)
                            }
                            Spacer()
                            Text("¥\(String(format: "%.2f", pkg.price))")
                                .font(.headline).foregroundColor(.orange)
                        }
                        .padding(12)
                        .background(selected?.id == pkg.id ? Color.orange.opacity(0.12) : Color(.secondarySystemBackground))
                        .cornerRadius(12)
                        .overlay(
                            RoundedRectangle(cornerRadius: 12)
                                .stroke(selected?.id == pkg.id ? Color.orange : Color.clear, lineWidth: 1.5)
                        )
                    }
                    .buttonStyle(.plain)
                }
                // 支付通道（通道全关时不显示选择器）
                if !noOnlinePay && availableChannels.count > 1 {
                    Picker("支付方式", selection: $channel) {
                        Text("支付宝").tag("alipay")
                        Text("易支付").tag("epay")
                    }
                    .pickerStyle(.segmented)
                }
                if noOnlinePay {
                    // 在线支付未开启：按钮改为跳转卡密购买链接
                    Button {
                        if let url = URL(string: buyURL) { openURL(url) }
                    } label: {
                        HStack {
                            Image(systemName: "safari")
                            Text(canBuyByCard ? "卡密购买" : "未配置购卡地址")
                                .fontWeight(.semibold).frame(maxWidth: .infinity)
                        }
                        .padding(.vertical, 12)
                        .background(canBuyByCard ? Color.orange : Color.gray)
                        .foregroundColor(.white).cornerRadius(12)
                    }
                    .disabled(!canBuyByCard)
                } else {
                    Button {
                        startOrder()
                    } label: {
                        HStack {
                            if selected == nil {
                                Text("请选择套餐").frame(maxWidth: .infinity)
                            } else {
                                Text("立即支付 ¥\(String(format: "%.2f", selected!.price))")
                                    .fontWeight(.semibold).frame(maxWidth: .infinity)
                            }
                        }
                        .padding(.vertical, 12)
                        .background(selected == nil ? Color.gray : Color.orange)
                        .foregroundColor(.white).cornerRadius(12)
                    }
                    .disabled(selected == nil)
                }
            }
        }
    }

    // MARK: 支付中
    private var payingView: some View {
        VStack(spacing: 14) {
            HStack {
                Image(systemName: "qrcode").foregroundColor(.blue)
                Text("扫码支付").font(.headline)
                Spacer()
                Button { onDismiss() } label: {
                    Image(systemName: "xmark.circle.fill").foregroundColor(.secondary)
                }
            }
            if let o = order, !o.qrcode.isEmpty, let img = qrImage(from: o.qrcode) {
                Image(uiImage: img)
                    .interpolation(.none).resizable().scaledToFit()
                    .frame(width: 200, height: 200)
                    .padding(8).background(Color.white).cornerRadius(12)
                Text("请用支付宝 App「扫一扫」扫描上方二维码付款")
                    .font(.caption).foregroundColor(.secondary)
                    .multilineTextAlignment(.center)
                Button {
                    openAlipayScan(o.qrcode)
                } label: {
                    HStack {
                        Image(systemName: "qrcode.viewfinder")
                        Text("打开支付宝扫码")
                    }
                    .frame(maxWidth: .infinity).padding(.vertical, 10)
                    .background(Color.blue).foregroundColor(.white).cornerRadius(10)
                }
            } else if let o = order, !o.pay_url.isEmpty, let url = URL(string: o.pay_url) {
                Button {
                    openURL(url)
                } label: {
                    HStack {
                        Image(systemName: "safari")
                        Text("打开支付页面")
                    }
                    .frame(maxWidth: .infinity).padding(.vertical, 12)
                    .background(Color.blue).foregroundColor(.white).cornerRadius(12)
                }
                Text("请在支付页面用支付宝「扫一扫」扫描二维码付款；")
                    .font(.caption).foregroundColor(.secondary)
                Text("不要点击页面内的「打开支付宝APP付款」，可能跳转失败。")
                    .font(.caption).foregroundColor(.orange)
                Text("支付完成后返回本页等待到账")
                    .font(.caption).foregroundColor(.secondary)
            } else {
                ProgressView().padding()
            }
            Text("订单号：\(order?.order_no ?? "")")
                .font(.caption2).foregroundColor(.secondary)
            HStack(spacing: 8) {
                ProgressView().scaleEffect(0.8)
                Text(statusText.isEmpty ? "等待支付，到账后自动解锁…" : statusText)
                    .font(.caption).foregroundColor(.secondary)
            }
            Button("我已支付，立即查询") { checkOrder() }
                .font(.subheadline)
        }
        .onAppear { startPolling() }
    }

    // MARK: 成功
    private var successView: some View {
        VStack(spacing: 14) {
            Image(systemName: "checkmark.circle.fill")
                .font(.system(size: 48)).foregroundColor(.green)
            Text("支付成功").font(.headline)
            Text("+\(paidCoins) 金币已到账").font(.subheadline).foregroundColor(.secondary)
            if !paidCode.isEmpty {
                VStack(spacing: 4) {
                    Text("卡密凭证（请保存，可复制用于找回）").font(.caption).foregroundColor(.secondary)
                    HStack {
                        Text(paidCode).font(.system(size: 15, weight: .bold, design: .monospaced))
                        Spacer()
                        Button {
                            UIPasteboard.general.string = paidCode
                        } label: {
                            Image(systemName: "doc.on.doc").foregroundColor(.blue)
                        }
                    }
                    .padding(10).background(Color(.secondarySystemBackground)).cornerRadius(10)
                }
            }
            Button("完成") {
                onDismiss()
            }
            .frame(maxWidth: .infinity).padding(.vertical, 12)
            .background(Color.green).foregroundColor(.white).cornerRadius(12)
        }
    }

    // MARK: 逻辑

    private func startOrder() {
        guard let pkg = selected else { return }
        phase = .paying
        statusText = "正在创建订单…"
        Task {
            do {
                let o = try await ApiService.shared.createPurchaseOrder(packageID: pkg.id, channel: channel)
                await MainActor.run { self.order = o; self.statusText = "" }
            } catch {
                await MainActor.run {
                    self.statusText = "下单失败：\(error.localizedDescription)"
                }
            }
        }
    }

    private func startPolling() {
        Task {
            for _ in 0..<40 {
                try? await Task.sleep(nanoseconds: 3_000_000_000)
                let paid = await checkOrderOnce()
                if paid { return }
            }
        }
    }

    private func checkOrder() {
        Task { _ = await checkOrderOnce() }
    }

    @discardableResult
    private func checkOrderOnce() async -> Bool {
        guard let o = order else { return false }
        do {
            let s = try await ApiService.shared.queryPurchaseOrder(orderNo: o.order_no)
            if s.paid {
                await MainActor.run {
                    self.paidCoins = s.coins ?? o.coins ?? 0
                    self.paidCode = s.code ?? ""
                    self.phase = .success
                }
                // 刷新用户信息
                if let u = try? await ApiService.shared.me() {
                    await MainActor.run { self.onDone(u) }
                }
                return true
            }
        } catch { /* 轮询中忽略瞬时错误 */ }
        return false
    }

    // 唤起支付宝扫码：用官方 alipayqr scheme 直接打开二维码，避免走 H5 页面跳转导致
    // E004: AUTH_REDIRECT_URL_NOT_IN_WHITE（授权回调域名白名单校验失败）
    private func openAlipayScan(_ code: String) {
        let encoded = code.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? code
        let candidates = [
            "alipayqr://platformapi/startapp?saId=10000007&qrcode=\(encoded)",
            "alipay://platformapi/startapp?saId=10000007&qrcode=\(encoded)"
        ]
        for s in candidates {
            if let u = URL(string: s), UIApplication.shared.canOpenURL(u) {
                UIApplication.shared.open(u, options: [:], completionHandler: nil)
                return
            }
        }
        // 未安装支付宝：提示手动保存二维码
        UIPasteboard.general.string = code
    }

    // 用 Core Image 生成二维码
    private func qrImage(from text: String) -> UIImage? {
        guard let data = text.data(using: .utf8),
              let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(data, forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let ci = filter.outputImage else { return nil }
        let scale = 8
        let transformed = ci.transformed(by: CGAffineTransform(scaleX: CGFloat(scale), y: CGFloat(scale)))
        return UIImage(ciImage: transformed)
    }
}

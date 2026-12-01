//
//  LoginView.swift
//  IPAInjector
//
//  登录/注册界面 v2.1：
//  - 注册强制 QQ 邮箱 + 验证码
//  - 优化视觉布局
//  - 忘记密码（邮箱验证码重置）
//

import SwiftUI

struct LoginView: View {
    @State private var mode: Mode = .login
    @State private var username = ""
    @State private var password = ""
    @State private var email = ""
    @State private var code = ""
    @State private var isLoading = false
    @State private var isSendingCode = false
    @State private var countdown = 0
    @State private var errorText = ""
    @State private var infoText = ""
    @State private var showForgot = false

    enum Mode { case login, register }

    var onLogin: (APIUser) -> Void

    private var canSubmit: Bool {
        if username.isEmpty || password.isEmpty { return false }
        if mode == .register && (email.isEmpty || code.isEmpty) { return false }
        return true
    }

    var body: some View {
        ZStack {
            Color(uiColor: .systemGroupedBackground).ignoresSafeArea()
            ScrollView {
                VStack(spacing: 22) {
                    // 品牌头部
                    VStack(spacing: 8) {
                        Image(systemName: "shield.lefthalf.filled")
                            .font(.system(size: 52, weight: .semibold))
                            .foregroundStyle(LinearGradient(colors: [.blue, .purple], startPoint: .topLeading, endPoint: .bottomTrailing))
                        Text("极速云 · Dylib注入器")
                            .font(.title2).fontWeight(.bold)
                        Text("本地 IPA 授权加固 · 安全高效")
                            .font(.caption).foregroundColor(.secondary)
                    }
                    .padding(.top, 26)

                    // 登录/注册卡片
                    VStack(spacing: 16) {
                        Picker("", selection: $mode.animation()) {
                            Text("登录").tag(Mode.login)
                            Text("注册").tag(Mode.register)
                        }
                        .pickerStyle(.segmented)
                        .onChange(of: mode) { _ in clearMessages() }

                        labeledField("用户名", icon: "person") {
                            TextField("请输入用户名", text: $username)
                                .textFieldStyle(.roundedBorder)
                                .autocapitalization(.none)
                                .disableAutocorrection(true)
                        }

                        labeledField("密码", icon: "lock") {
                            SecureField(mode == .login ? "请输入密码" : "至少 6 位", text: $password)
                                .textFieldStyle(.roundedBorder)
                        }

                        if mode == .login {
                            HStack {
                                Spacer()
                                Button("忘记密码？") { showForgot = true }
                                    .font(.footnote)
                            }
                        }

                        if mode == .register {
                            labeledField("QQ 邮箱", icon: "envelope") {
                                TextField("123456@qq.com", text: $email)
                                    .textFieldStyle(.roundedBorder)
                                    .keyboardType(.emailAddress)
                                    .autocapitalization(.none)
                                    .disableAutocorrection(true)
                            }

                            labeledField("邮箱验证码", icon: "number") {
                                HStack(spacing: 10) {
                                    TextField("6 位验证码", text: $code)
                                        .textFieldStyle(.roundedBorder)
                                        .keyboardType(.numberPad)
                                    Button {
                                        sendCode()
                                    } label: {
                                        if isSendingCode {
                                            ProgressView().frame(width: 88, height: 18)
                                        } else if countdown > 0 {
                                            Text("\(countdown)s").frame(minWidth: 88)
                                        } else {
                                            Text("获取验证码").frame(minWidth: 88)
                                        }
                                    }
                                    .font(.footnote)
                                    .buttonStyle(.bordered)
                                    .disabled(isSendingCode || countdown > 0 || email.isEmpty)
                                }
                            }
                            Text("仅支持 QQ 邮箱（@qq.com），验证码 5 分钟内有效")
                                .font(.caption2).foregroundColor(.secondary)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }

                        if !infoText.isEmpty {
                            Text(infoText).font(.footnote).foregroundColor(.green)
                                .multilineTextAlignment(.center)
                        }
                        if !errorText.isEmpty {
                            Text(errorText).font(.footnote).foregroundColor(.red)
                                .multilineTextAlignment(.center)
                        }

                        Button { submit() } label: {
                            HStack {
                                if isLoading { ProgressView().tint(.white) }
                                Text(mode == .login ? "登录" : "注册并领取免费次数")
                                    .fontWeight(.semibold)
                            }
                            .frame(maxWidth: .infinity).padding(.vertical, 6)
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(isLoading || !canSubmit)
                    }
                    .padding(18)
                    .background(Color(uiColor: .secondarySystemGroupedBackground))
                    .cornerRadius(18)

                    Text("官网 iossk.cn · 微信公众号 极速云IOS\n作者QQ 35671081 · 交流群 692397089")
                        .font(.caption2).foregroundColor(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.bottom, 20)
                }
                .padding(.horizontal)
            }
        }
        .sheet(isPresented: $showForgot) {
            ForgotPasswordView()
        }
        .onDisappear { countdown = 0 }
    }

    @ViewBuilder
    private func labeledField<Content: View>(_ title: String, icon: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(title, systemImage: icon)
                .font(.caption).foregroundColor(.secondary)
            content()
        }
    }

    private func clearMessages() { errorText = ""; infoText = "" }

    private func sendCode() {
        let trimmed = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.contains("@qq.com") else {
            errorText = "仅支持 QQ 邮箱（@qq.com）"; infoText = ""; return
        }
        isSendingCode = true; errorText = ""; infoText = ""
        Task {
            do {
                try await ApiService.shared.sendCode(email: trimmed)
                await MainActor.run {
                    isSendingCode = false
                    infoText = "验证码已发送到 \(trimmed)，请查收邮件"
                    countdown = 60; startCountdown()
                }
            } catch {
                await MainActor.run { isSendingCode = false; errorText = error.localizedDescription }
            }
        }
    }

    private func startCountdown() {
        Task {
            while countdown > 0 {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                await MainActor.run { if countdown > 0 { countdown -= 1 } }
            }
        }
    }

    private func submit() {
        isLoading = true; errorText = ""; infoText = ""
        Task {
            do {
                let user: APIUser
                if mode == .login {
                    user = try await ApiService.shared.login(username: username, password: password)
                } else {
                    user = try await ApiService.shared.register(
                        username: username.trimmingCharacters(in: .whitespacesAndNewlines),
                        password: password,
                        email: email.trimmingCharacters(in: .whitespacesAndNewlines),
                        code: code.trimmingCharacters(in: .whitespacesAndNewlines)
                    )
                }
                await MainActor.run { isLoading = false; onLogin(user) }
            } catch {
                await MainActor.run { isLoading = false; errorText = error.localizedDescription }
            }
        }
    }
}

// MARK: - 找回密码

struct ForgotPasswordView: View {
    @State private var email = ""
    @State private var code = ""
    @State private var newPassword = ""
    @State private var isSending = false
    @State private var isLoading = false
    @State private var countdown = 0
    @State private var message = ""
    @State private var success = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(spacing: 18) {
                    Image(systemName: "key.horizontal")
                        .font(.system(size: 40)).foregroundColor(.blue)
                        .padding(.top, 12)
                    Text("找回密码")
                        .font(.title3).fontWeight(.bold)
                    Text("通过注册时绑定的 QQ 邮箱验证码重置密码")
                        .font(.caption).foregroundColor(.secondary)
                        .multilineTextAlignment(.center)

                    VStack(alignment: .leading, spacing: 6) {
                        Label("注册的 QQ 邮箱", systemImage: "envelope").font(.caption).foregroundColor(.secondary)
                        TextField("123456@qq.com", text: $email)
                            .textFieldStyle(.roundedBorder)
                            .keyboardType(.emailAddress)
                            .autocapitalization(.none)
                            .disableAutocorrection(true)
                    }
                    VStack(alignment: .leading, spacing: 6) {
                        Label("邮箱验证码", systemImage: "number").font(.caption).foregroundColor(.secondary)
                        HStack(spacing: 10) {
                            TextField("6 位验证码", text: $code)
                                .textFieldStyle(.roundedBorder).keyboardType(.numberPad)
                            Button {
                                sendCode()
                            } label: {
                                if isSending { ProgressView().frame(width: 88, height: 18) }
                                else if countdown > 0 { Text("\(countdown)s").frame(minWidth: 88) }
                                else { Text("获取验证码").frame(minWidth: 88) }
                            }
                            .font(.footnote).buttonStyle(.bordered)
                            .disabled(isSending || countdown > 0 || email.isEmpty)
                        }
                    }
                    VStack(alignment: .leading, spacing: 6) {
                        Label("新密码", systemImage: "lock").font(.caption).foregroundColor(.secondary)
                        SecureField("至少 6 位", text: $newPassword).textFieldStyle(.roundedBorder)
                    }

                    if !message.isEmpty {
                        Text(message).font(.footnote)
                            .foregroundColor(success ? .green : .red)
                            .multilineTextAlignment(.center)
                    }

                    Button { reset() } label: {
                        HStack {
                            if isLoading { ProgressView().tint(.white) }
                            Text("确认重置").fontWeight(.semibold)
                        }.frame(maxWidth: .infinity).padding(.vertical, 6)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(isLoading || email.isEmpty || code.isEmpty || newPassword.isEmpty)
                }
                .padding()
            }
            .navigationTitle("找回密码")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("关闭") { dismiss() }
                }
            }
        }
        .navigationViewStyle(.stack)
    }

    private func sendCode() {
        let trimmed = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.contains("@qq.com") else {
            message = "仅支持 QQ 邮箱（@qq.com）"; success = false; return
        }
        isSending = true; message = ""
        Task {
            do {
                try await ApiService.shared.forgotSendCode(email: trimmed)
                await MainActor.run {
                    isSending = false; success = true
                    message = "验证码已发送到 \(trimmed)，5 分钟内有效"
                    countdown = 60
                    Task {
                        while countdown > 0 {
                            try? await Task.sleep(nanoseconds: 1_000_000_000)
                            await MainActor.run { if countdown > 0 { countdown -= 1 } }
                        }
                    }
                }
            } catch {
                await MainActor.run { isSending = false; success = false; message = error.localizedDescription }
            }
        }
    }

    private func reset() {
        isLoading = true; message = ""
        Task {
            do {
                try await ApiService.shared.forgotReset(
                    email: email.trimmingCharacters(in: .whitespacesAndNewlines),
                    code: code.trimmingCharacters(in: .whitespacesAndNewlines),
                    newPassword: newPassword
                )
                await MainActor.run {
                    isLoading = false; success = true
                    message = "密码重置成功，请用新密码登录"
                }
                try? await Task.sleep(nanoseconds: 1_500_000_000)
                await MainActor.run { dismiss() }
            } catch {
                await MainActor.run { isLoading = false; success = false; message = error.localizedDescription }
            }
        }
    }
}

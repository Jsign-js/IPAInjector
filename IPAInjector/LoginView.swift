//
//  LoginView.swift
//  IPAInjector
//
//  登录/注册界面：账号体系由计费服务端管理。
//  v2.0 注册强制 QQ 邮箱验证：先获取验证码，再带邮箱+验证码注册。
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

    enum Mode { case login, register }

    var onLogin: (APIUser) -> Void

    private var canSubmit: Bool {
        if username.isEmpty || password.isEmpty { return false }
        if mode == .register && (email.isEmpty || code.isEmpty) { return false }
        return true
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(spacing: 18) {
                    VStack(spacing: 6) {
                        Image(systemName: "shield.lefthalf.filled")
                            .font(.system(size: 46))
                            .foregroundColor(.blue)
                        Text("极速云 · Dylib注入器")
                            .font(.title3).fontWeight(.bold)
                        Text(mode == .login ? "登录后开始注入" : "QQ邮箱验证注册，注册即送免费次数")
                            .font(.caption).foregroundColor(.secondary)
                    }
                    .padding(.top, 30)

                    VStack(spacing: 14) {
                        Picker("", selection: $mode.animation()) {
                            Text("登录").tag(Mode.login)
                            Text("注册").tag(Mode.register)
                        }
                        .pickerStyle(.segmented)
                        .onChange(of: mode) { _ in
                            errorText = ""
                            infoText = ""
                        }

                        TextField("用户名", text: $username)
                            .textFieldStyle(.roundedBorder)
                            .autocapitalization(.none)
                            .disableAutocorrection(true)

                        SecureField(mode == .login ? "密码" : "密码（至少 6 位）", text: $password)
                            .textFieldStyle(.roundedBorder)

                        if mode == .register {
                            TextField("QQ 邮箱（123456@qq.com）", text: $email)
                                .textFieldStyle(.roundedBorder)
                                .keyboardType(.emailAddress)
                                .autocapitalization(.none)
                                .disableAutocorrection(true)

                            HStack(spacing: 10) {
                                TextField("6 位邮箱验证码", text: $code)
                                    .textFieldStyle(.roundedBorder)
                                    .keyboardType(.numberPad)
                                    .autocapitalization(.none)

                                Button {
                                    sendCode()
                                } label: {
                                    if isSendingCode {
                                        ProgressView().frame(width: 90, height: 20)
                                    } else if countdown > 0 {
                                        Text("\(countdown)s")
                                            .font(.system(size: 14))
                                            .frame(minWidth: 90)
                                    } else {
                                        Text("获取验证码")
                                            .font(.system(size: 14))
                                            .frame(minWidth: 90)
                                    }
                                }
                                .buttonStyle(.bordered)
                                .disabled(isSendingCode || countdown > 0 || email.isEmpty)
                            }

                            Text("仅支持 QQ 邮箱（@qq.com），验证码 5 分钟内有效")
                                .font(.caption2)
                                .foregroundColor(.secondary)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }

                        if !infoText.isEmpty {
                            Text(infoText)
                                .font(.footnote)
                                .foregroundColor(.green)
                                .multilineTextAlignment(.center)
                        }
                        if !errorText.isEmpty {
                            Text(errorText)
                                .font(.footnote)
                                .foregroundColor(.red)
                                .multilineTextAlignment(.center)
                        }

                        Button {
                            submit()
                        } label: {
                            if isLoading {
                                ProgressView().tint(.white)
                                    .frame(maxWidth: .infinity).padding(.vertical, 4)
                            } else {
                                Text(mode == .login ? "登录" : "注册并领取免费次数")
                                    .frame(maxWidth: .infinity).padding(.vertical, 4)
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(isLoading || !canSubmit)
                    }
                    .padding()

                    Text("官网 iossk.cn · 微信公众号 极速云IOS\n作者QQ 35671081 · 交流群 692397089")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                        .multilineTextAlignment(.center)
                }
                .padding()
            }
        }
        .onDisappear { countdown = 0 }
    }

    private func sendCode() {
        let trimmed = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.contains("@qq.com") else {
            errorText = "仅支持 QQ 邮箱（@qq.com）"
            infoText = ""
            return
        }
        isSendingCode = true
        errorText = ""
        infoText = ""
        Task {
            do {
                try await ApiService.shared.sendCode(email: trimmed)
                await MainActor.run {
                    isSendingCode = false
                    infoText = "验证码已发送到 \(trimmed)，请查收邮件"
                    countdown = 60
                    startCountdown()
                }
            } catch {
                await MainActor.run {
                    isSendingCode = false
                    errorText = error.localizedDescription
                }
            }
        }
    }

    private func startCountdown() {
        Task {
            while countdown > 0 {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                await MainActor.run {
                    if countdown > 0 { countdown -= 1 }
                }
            }
        }
    }

    private func submit() {
        isLoading = true
        errorText = ""
        infoText = ""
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
                await MainActor.run {
                    isLoading = false
                    onLogin(user)
                }
            } catch {
                await MainActor.run {
                    isLoading = false
                    errorText = error.localizedDescription
                }
            }
        }
    }
}

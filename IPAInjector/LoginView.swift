//
//  LoginView.swift
//  IPAInjector
//
//  登录/注册界面：账号体系由计费服务端管理，注册即送免费次数。
//

import SwiftUI

struct LoginView: View {
    @State private var mode: Mode = .login
    @State private var username = ""
    @State private var password = ""
    @State private var isLoading = false
    @State private var errorText = ""

    enum Mode { case login, register }

    var onLogin: (APIUser) -> Void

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
                        Text("登录后开始注入，注册即送免费次数")
                            .font(.caption).foregroundColor(.secondary)
                    }
                    .padding(.top, 30)

                    VStack(spacing: 14) {
                        Picker("", selection: $mode.animation()) {
                            Text("登录").tag(Mode.login)
                            Text("注册").tag(Mode.register)
                        }
                        .pickerStyle(.segmented)

                        TextField("用户名", text: $username)
                            .textFieldStyle(.roundedBorder)
                            .autocapitalization(.none)
                            .disableAutocorrection(true)

                        SecureField(mode == .login ? "密码" : "密码（至少 6 位）", text: $password)
                            .textFieldStyle(.roundedBorder)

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
                        .disabled(isLoading || username.isEmpty || password.isEmpty)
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
    }

    private func submit() {
        isLoading = true
        errorText = ""
        Task {
            do {
                let user: APIUser
                if mode == .login {
                    user = try await ApiService.shared.login(username: username, password: password)
                } else {
                    user = try await ApiService.shared.register(username: username, password: password)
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

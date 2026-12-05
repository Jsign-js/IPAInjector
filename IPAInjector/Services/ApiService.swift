//
//  ApiService.swift
//  IPAInjector
//
//  计费服务端对接：注册/登录/余额/注入预检扣费/失败回滚/卡密兑换。
//  服务端为 Go（DylibPayServer），接口返回 {"ok":true,"data":{...}} 或 {"ok":false,"error":"..."}
//

import Foundation

// MARK: - 数据模型

struct APIUser: Codable {
    let id: Int
    let username: String
    let free_left: Int
    let coins: Int
    let total_injects: Int
    let email: String?
    let email_verified: Int?
}

struct InjectCheckResult: Codable {
    let ticket: String
    let free_left: Int
    let coins: Int
}

struct RedeemResult: Codable {
    let coins_added: Int
    let user: APIUser
}

struct ServerConfig: Codable {
    let cost_per_inject: Int?
    let free_quota: Int?
    let email_required: Bool?
    let allowed_domains: String?
    let buy_url: String?
}

struct SendCodeResult: Codable {
    let sent: Bool
    let ttl: Int?
    let interval: Int?
}

struct APIEnvelope<T: Codable>: Codable {
    let ok: Bool
    let data: T?
    let error: String?
}

enum APIError: Error, LocalizedError {
    case server(String)
    case badResponse

    var errorDescription: String? {
        switch self {
        case .server(let msg): return msg
        case .badResponse: return "服务器响应异常，请稍后重试"
        }
    }
}

// MARK: - 服务

final class ApiService {

    static let shared = ApiService()

    /// ⚠️ 部署服务端后改成你的服务器地址（含端口）。正式上线务必用 https。
    static let baseURL = "https://jisu.iossk.cn"

    private let session: URLSession

    private init() {
        let cfg = URLSessionConfiguration.default
        cfg.timeoutIntervalForRequest = 15
        cfg.timeoutIntervalForResource = 30
        session = URLSession(configuration: cfg)
    }

    // MARK: token 存储（UserDefaults 足够；如需更高安全可迁 Keychain）

    var token: String? {
        get { UserDefaults.standard.string(forKey: "dylibpay_token") }
        set {
            if let v = newValue { UserDefaults.standard.set(v, forKey: "dylibpay_token") }
            else { UserDefaults.standard.removeObject(forKey: "dylibpay_token") }
        }
    }
    var isLoggedIn: Bool { token != nil }

    // MARK: 请求核心

    private func request<T: Codable>(_ path: String,
                                     method: String = "GET",
                                     body: [String: Any]? = nil,
                                     auth: Bool = true) async throws -> T {
        guard let url = URL(string: Self.baseURL + path) else { throw APIError.badResponse }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if auth, let t = token { req.setValue("Bearer \(t)", forHTTPHeaderField: "Authorization") }
        if let body = body {
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        let (data, resp): (Data, URLResponse)
        do {
            (data, resp) = try await session.data(for: req)
        } catch {
            throw APIError.server("无法连接服务器，请检查网络\n(\(error.localizedDescription))")
        }
        guard let http = resp as? HTTPURLResponse else { throw APIError.badResponse }
        if http.statusCode == 401 { throw APIError.server("登录已过期，请重新登录") }
        if http.statusCode >= 500 { throw APIError.server("服务器异常(\(http.statusCode))，请稍后重试") }
        let env = try? JSONDecoder().decode(APIEnvelope<T>.self, from: data)
        guard let env = env else { throw APIError.badResponse }
        guard env.ok, let payload = env.data else {
            throw APIError.server(env.error ?? "操作失败")
        }
        return payload
    }

    // MARK: 业务接口

    /// 读取服务端公开配置（含购卡地址 buy_url）
    @discardableResult
    func serverConfig() async throws -> ServerConfig {
        try await request("/api/config", auth: false)
    }

    /// 发送注册验证码（仅 QQ 邮箱）
    func sendCode(email: String) async throws {
        let _: SendCodeResult = try await request("/api/send-code", method: "POST",
                                     body: ["email": email], auth: false)
    }

    /// 发送找回密码验证码（邮箱必须已注册）
    func forgotSendCode(email: String) async throws {
        let _: SendCodeResult = try await request("/api/forgot/send-code", method: "POST",
                                     body: ["email": email], auth: false)
    }

    /// 通过邮箱验证码重置密码
    func forgotReset(email: String, code: String, newPassword: String) async throws {
        struct R: Codable { let reset: Bool? }
        let _: R = try await request("/api/forgot/reset", method: "POST",
                                     body: ["email": email, "code": code, "new_password": newPassword], auth: false)
    }

    /// 注册并自动登录（强制 QQ 邮箱 + 验证码），返回用户信息
    @discardableResult
    func register(username: String, password: String, email: String, code: String) async throws -> APIUser {
        struct D: Codable { let token: String; let user: APIUser }
        let d: D = try await request("/api/register", method: "POST",
                                     body: ["username": username, "password": password,
                                            "email": email, "code": code], auth: false)
        token = d.token
        return d.user
    }

    /// 登录
    @discardableResult
    func login(username: String, password: String) async throws -> APIUser {
        struct D: Codable { let token: String; let user: APIUser }
        let d: D = try await request("/api/login", method: "POST",
                                     body: ["username": username, "password": password], auth: false)
        token = d.token
        return d.user
    }

    /// 查询余额
    @discardableResult
    func me() async throws -> APIUser {
        try await request("/api/me")
    }

    /// 注入预检：服务端判定免费/扣金币，返回一次性票据
    @discardableResult
    func injectCheck() async throws -> InjectCheckResult {
        try await request("/api/inject/check", method: "POST", body: [:])
    }

    /// 注入失败回滚（凭票据返还本次扣费）
    func injectRollback(ticket: String, reason: String) async {
        struct Empty: Codable {}
        let _: Empty? = try? await request("/api/inject/rollback", method: "POST",
                                           body: ["ticket": ticket, "reason": reason])
    }

    /// 卡密兑换金币
    @discardableResult
    func redeem(code: String) async throws -> RedeemResult {
        try await request("/api/redeem", method: "POST", body: ["code": code])
    }

    // MARK: - 在线购买（v2.3）

    struct InjectorNotice: Codable {
        let enabled: Bool
        let title: String
        let content: String
    }
    struct PurchasePackage: Codable, Identifiable {
        let id: String
        let name: String
        let price: Double
        let coins: Int
        let enabled: Bool
    }
    struct PurchaseChannels: Codable {
        let alipay: Bool
        let epay: Bool
    }
    struct InjectorConfig: Codable {
        let notice: InjectorNotice
        let packages: [PurchasePackage]
        let channels: PurchaseChannels
    }
    struct PurchaseOrder: Codable {
        let order_no: String
        let channel: String
        let amount: Double
        let coins: Int?
        let qrcode: String
        let pay_url: String
    }
    struct PurchaseOrderStatus: Codable {
        let paid: Bool
        let status: String
        let coins: Int?
        let code: String?
    }

    /// App 启动拉取：公告 + 套餐 + 支付通道（公开接口）
    func injectorConfig() async throws -> InjectorConfig {
        try await request("/api/injector/config", auth: false)
    }

    /// 创建在线购买订单
    func createPurchaseOrder(packageID: String, channel: String) async throws -> PurchaseOrder {
        try await request("/api/injector/order/create", method: "POST",
                          body: ["package_id": packageID, "channel": channel])
    }

    /// 轮询订单状态
    func queryPurchaseOrder(orderNo: String) async throws -> PurchaseOrderStatus {
        try await request("/api/injector/order/query", method: "POST", body: ["order_no": orderNo])
    }

    func logout() { token = nil }
}

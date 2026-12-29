import SwiftUI
import UIKit
import Accessibility
import ImageIO
import Security
import AuthenticationServices
import CoreNFC
import UserNotifications
import NFCPassportReader

@Observable
final class Session {
    var account: Account? {
        didSet {
            Keychain.account = account
            let switchedUser = (account == nil) != (oldValue == nil)
                || (account?.id != nil && oldValue?.id != nil && account?.id != oldValue?.id)
            if switchedUser {
                posts = [:]
                lists = [:]
                notifications = []
                unreadNotifications = 0
                if account == nil && tab == "notifications" {
                    tab = "hot"
                }
            } else if account?.handle != oldValue?.handle {
                posts = [:]
                lists = [:]
            }
        }
    }
    var recovery: String? {
        didSet {
            Keychain.recovery = recovery
            if recovery == nil {
                signingUp = false
                passkeyAdded = false
                if let uid = account?.id, let saved = savedDraft, saved.userId == uid {
                    restoredDraft = saved.draft
                    savedDraft = nil
                    lastExpiredUserId = nil
                }
            }
        }
    }
    var signingUp: Bool = UserDefaults.standard.bool(forKey: "signingUp") {
        didSet { UserDefaults.standard.set(signingUp, forKey: "signingUp") }
    }
    var passkeyAdded: Bool = UserDefaults.standard.bool(forKey: "passkeyAdded") {
        didSet { UserDefaults.standard.set(passkeyAdded, forKey: "passkeyAdded") }
    }
    var passkeySetupError: String?
    struct ComposeRequest: Identifiable {
        let id = UUID()
        let board: Int?
    }

    struct DraftSnapshot: Identifiable {
        let id = UUID()
        enum Kind {
            case post(board: Int?, title: String, text: String, photos: [Photo])
            case reply(target: Post, text: String, photos: [Photo])
            case edit(post: Post, title: String, text: String, photos: [Photo])
            case proposal(name: String, reasons: Set<String>, why: String, scope: String)
        }
        let kind: Kind
    }

    var suspended: SuspendedInfo?
    var jumpTab: String?
    var jumpPost: Int?
    var jumpPostLatest = false
    var jumpKind: String?
    var composeRequest: ComposeRequest?
    var dismissSheetSignal = 0
    var expiredSignal = 0
    var lastExpiredUserId: Int?
    var savedDraft: (userId: Int, draft: DraftSnapshot)?
    var restoredDraft: DraftSnapshot?
    var activeDrafts: Set<UUID> = []
    var hasUnsavedDraft: Bool { !activeDrafts.isEmpty }
    var pendingInterrupt: (() -> Void)?
    var toast: String?
    @ObservationIgnored private var toastTask: Task<Void, Never>?
    private var token: String? { didSet { Keychain.token = token } }
    var error: String?
    var sheets = 0
    var tab = "hot"
    var retapTab = ""
    var retapCount = 0
    var paths: [String: [Route]] = [:]
    var path: [Route] {
        get { paths[tab] ?? [] }
        set { paths[tab] = newValue }
    }
    var posts: [Int: Post] = [:]
    var boards: [Board] = []
    var boardsLoaded = false
    var lists: [String: LoadedList] = [:]
    var deletedReplyIds: Set<Int> = []
    var notifications: [NotificationItem] = []
    var notificationsLoaded = false
    var notificationsFailed = false
    var inFlightOps: Set<String> = []
    var unreadNotifications = 0 {
        didSet {
            let count = unreadNotifications
            Task { try? await UNUserNotificationCenter.current().setBadgeCount(count) }
        }
    }
    @ObservationIgnored private let images: NSCache<NSString, UIImage> = {
        let cache = NSCache<NSString, UIImage>()
        cache.countLimit = 120
        cache.totalCostLimit = 64 * 1024 * 1024
        return cache
    }()
    @ObservationIgnored private var loadingImages: [String: Task<UIImage?, Never>] = [:]
    @ObservationIgnored private var lastForegroundRefresh = Date.distantPast

    init() {
        // 刪除重裝後 UserDefaults 會清空但鑰匙圈可能殘留，首次啟動順手清掉舊憑證。
        if !UserDefaults.standard.bool(forKey: "hasLaunched") {
            Keychain.token = nil
            Keychain.account = nil
            Keychain.recovery = nil
            Keychain.pendingRecovery = nil
            Keychain.deletePushKey()
            UserDefaults.standard.set(true, forKey: "hasLaunched")
        }
        token = Keychain.token
        account = token == nil ? nil : Keychain.account
        recovery = token == nil ? nil : Keychain.recovery
    }

    #if !DEBUG
    let base = URL(string: "https://taishe.tw")!
    let site = URL(string: "https://xn--kpr018f.tw")!
    #elseif targetEnvironment(simulator)
    let base = URL(string: ProcessInfo.processInfo.environment["TAISHE_API"] ?? "http://127.0.0.1:8091")!
    let site = URL(string: ProcessInfo.processInfo.environment["TAISHE_SITE"] ?? "http://127.0.0.1:8090")!
    #else
    private static let devHost = (Bundle.main.object(forInfoDictionaryKey: "TAISHE_DEV_HOST") as? String)
        .flatMap { $0.isEmpty ? nil : $0 }
    let base = URL(string: ProcessInfo.processInfo.environment["TAISHE_API"] ?? devHost.map { "http://\($0):8091" } ?? "http://127.0.0.1:8091")!
    let site = URL(string: ProcessInfo.processInfo.environment["TAISHE_SITE"] ?? devHost.map { "http://\($0):8090" } ?? "http://127.0.0.1:8090")!
    #endif

    func refreshForeground(force: Bool = false) async {
        let now = Date.now
        if !force && now.timeIntervalSince(lastForegroundRefresh) < 2 {
            return
        }
        lastForegroundRefresh = now
        await reloadBoards()
        await refresh()
        await reloadNotifications()
        await registerForPush()
    }

    func setDraft(_ id: UUID, active: Bool) {
        if active {
            activeDrafts.insert(id)
        } else {
            activeDrafts.remove(id)
        }
    }

    static func generateRecoveryCode() -> String {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var bytes = [UInt8](repeating: 0, count: 15)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        var raw = ""
        raw.reserveCapacity(24)
        var buffer = 0
        var bits = 0
        for b in bytes {
            buffer = (buffer << 8) | Int(b)
            bits += 8
            while bits >= 5 {
                bits -= 5
                raw.append(alphabet[(buffer >> bits) & 31])
            }
        }
        return stride(from: 0, to: raw.count, by: 4).map { i in
            let start = raw.index(raw.startIndex, offsetBy: i)
            let end = raw.index(start, offsetBy: min(4, raw.count - i))
            return String(raw[start..<end])
        }.joined(separator: "-")
    }

    private func pendingRecoveryCode(for ticket: String) -> String {
        if let existing = Keychain.pendingRecovery, existing.ticket == ticket, !existing.code.isEmpty {
            return existing.code
        }
        let code = Self.generateRecoveryCode()
        Keychain.pendingRecovery = PendingRecovery(ticket: ticket, code: code)
        return code
    }

    func createAccount(ticket: String, handle: String, displayName: String, _ controller: AuthorizationController) async throws {
        let code = pendingRecoveryCode(for: ticket)
        do {
            let auth: Auth = try await fetch("POST", "/api/accounts", [
                "ticket": ticket,
                "handle": handle,
                "display_name": displayName,
                "recovery": code,
                "accepted_terms": true,
            ])
            signingUp = true
            await enter(auth, addingPasskeyWith: controller)
        } catch let err as APIError {
            if err.status == 403 || err.code == "ticket_exhausted" {
                if Keychain.pendingRecovery?.ticket == ticket {
                    Keychain.pendingRecovery = nil
                }
            }
            throw err
        }
    }

    func reclaimAccount(ticket: String, _ controller: AuthorizationController) async throws {
        let code = pendingRecoveryCode(for: ticket)
        do {
            let auth: Auth = try await fetch("POST", "/api/accounts/reclaim", [
                "ticket": ticket,
                "recovery": code,
                "accepted_terms": true,
            ])
            signingUp = false
            await enter(auth, addingPasskeyWith: controller)
        } catch let err as APIError {
            if err.status == 403 || err.code == "ticket_exhausted" {
                if Keychain.pendingRecovery?.ticket == ticket {
                    Keychain.pendingRecovery = nil
                }
            }
            throw err
        }
    }

    func updateProfile(displayName: String, bio: String) async -> Bool {
        guard let fresh: Account = try? await fetch("PATCH", "/api/me", ["display_name": displayName, "bio": bio]) else {
            return false
        }
        account = fresh
        for (id, post) in posts where post.author == fresh.handle {
            posts[id]?.authorName = fresh.displayName
        }
        return true
    }

    func resetHandle(_ handle: String) async -> Bool {
        guard let fresh: Account = try? await fetch("PUT", "/api/me/handle", ["handle": handle]) else {
            return false
        }
        account = fresh
        showToast("帳號已更新為 @\(fresh.handle)")
        return true
    }

    func updatePreferences(allowMentions: Bool? = nil, notifyReply: Bool? = nil, notifyMention: Bool? = nil, notifyLike: Bool? = nil, notifyReport: Bool? = nil) async -> Bool {
        var body: [String: Any] = [:]
        if let allowMentions { body["allow_mentions"] = allowMentions }
        if let notifyReply { body["notify_reply"] = notifyReply }
        if let notifyMention { body["notify_mention"] = notifyMention }
        if let notifyLike { body["notify_like"] = notifyLike }
        if let notifyReport { body["notify_report"] = notifyReport }
        guard !body.isEmpty else { return false }
        let previous = account
        if let allowMentions { account?.allowMentions = allowMentions }
        if let notifyReply { account?.notifyReply = notifyReply }
        if let notifyMention { account?.notifyMention = notifyMention }
        if let notifyLike { account?.notifyLike = notifyLike }
        if let notifyReport { account?.notifyReport = notifyReport }
        guard let fresh: Account = try? await fetch("PATCH", "/api/me", body) else {
            account = previous
            return false
        }
        account = fresh
        return true
    }

    func login(_ handle: String, _ recovery: String, _ controller: AuthorizationController) async throws {
        let auth = try await authFetch("POST", "/api/login", ["handle": stripLeadingAt(handle), "recovery": recovery])
        await enter(auth, addingPasskeyWith: controller)
    }

    private func authFetch(_ method: String, _ path: String, _ json: [String: Any]) async throws -> Auth {
        var request = URLRequest(url: URL(string: path, relativeTo: base)!)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: json)
        do {
            let (data, response) = try await URLSession.shared.data(for: request)
            let status = (response as! HTTPURLResponse).statusCode
            if status == 403, let fail = try? Session.decoder.decode(Failure.self, from: data), fail.code == "suspended", let info = fail.suspended {
                suspended = info
                throw APIError(fail.error, status: status, code: fail.code)
            }
            guard (200..<300).contains(status) else {
                let fail = try? Session.decoder.decode(Failure.self, from: data)
                let msg = fail?.error ?? "無法連線伺服器（\(status)），請稍後再試。"
                self.error = msg
                throw APIError(msg, status: status, code: fail?.code)
            }
            return try Session.decoder.decode(Auth.self, from: data)
        } catch let api as APIError {
            throw api
        } catch {
            if (error as? URLError)?.code != .cancelled {
                self.error = friendlyError(error)
            }
            throw error
        }
    }

    private func enter(_ auth: Auth, addingPasskeyWith controller: AuthorizationController) async {
        token = auth.token
        Keychain.account = auth.account
        Keychain.recovery = auth.recovery
        Keychain.pendingRecovery = nil
        passkeySetupError = nil
        do {
            try await addPasskey(controller, proof: ["recovery": auth.recovery ?? ""])
            passkeyAdded = true
        } catch {
            passkeyAdded = false
            if (error as? ASAuthorizationError)?.code != .canceled {
                passkeySetupError = friendlyError(error)
            }
            self.error = nil
        }
        enter(auth)
    }

    func loginWithPasskey(_ controller: AuthorizationController) async throws {
        let options: PasskeyChallenge = try await fetch("POST", "/api/login/passkey/options")
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: Session.relyingParty)
        let request = provider.createCredentialAssertionRequest(challenge: options.challenge)
        request.userVerificationPreference = .required
        let result: ASAuthorizationResult
        do {
            result = try await controller.performRequests([request], options: .preferImmediatelyAvailableCredentials)
        } catch let failure as ASAuthorizationError {
            // 無可用憑證與手動取消都回 .canceled，僅無憑證時系統會附帶 NSLocalizedFailureReason。
            if failure.code != .canceled {
                self.error = friendlyError(failure)
            } else if failure.userInfo[NSLocalizedFailureReasonErrorKey] != nil {
                self.error = "這支手機上沒有台社的通行密鑰。請使用備用碼登入，或建立新帳號。"
            }
            throw failure
        }
        if case .passkeyAssertion(let passkey) = result {
            let auth = try await authFetch("POST", "/api/login/passkey", [
                "id": passkey.credentialID.base64EncodedString(),
                "user_id": passkey.userID.base64EncodedString(),
                "client_data": passkey.rawClientDataJSON.base64EncodedString(),
                "authenticator_data": passkey.rawAuthenticatorData.base64EncodedString(),
                "signature": passkey.signature.base64EncodedString(),
            ])
            enter(auth)
        }
    }

    func addPasskey(_ controller: AuthorizationController, proof: [String: Any]) async throws {
        let options: PasskeyRegistration = try await fetch("POST", "/api/me/passkeys/options", proof)
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: Session.relyingParty)
        let request = provider.createCredentialRegistrationRequest(challenge: options.challenge, name: options.name, userID: options.userId)
        request.userVerificationPreference = .required
        guard case .passkeyRegistration(let passkey) = try await authorize(controller, request),
              let attestation = passkey.rawAttestationObject else {
            let msg = "無法建立通行密鑰，請稍後再試。"
            self.error = msg
            throw APIError(msg)
        }
        try await send("POST", "/api/me/passkeys", [
            "id": passkey.credentialID.base64EncodedString(),
            "client_data": passkey.rawClientDataJSON.base64EncodedString(),
            "attestation": attestation.base64EncodedString(),
            "label": UIDevice.current.model,
        ])
    }

    func proof(_ controller: AuthorizationController) async -> ProofResult {
        guard let options: ConfirmOptions = try? await fetch("POST", "/api/me/confirm") else {
            return .cancelled
        }
        if options.credentials.isEmpty {
            return .fallbackToRecovery(nil)
        }
        let request = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: Session.relyingParty).createCredentialAssertionRequest(challenge: options.challenge)
        request.allowedCredentials = options.credentials.map { ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0) }
        request.userVerificationPreference = .required
        do {
            let result = try await controller.performRequests([request], options: .preferImmediatelyAvailableCredentials)
            if case .passkeyAssertion(let passkey) = result {
                return .proof([
                    "id": passkey.credentialID.base64EncodedString(),
                    "user_id": passkey.userID.base64EncodedString(),
                    "client_data": passkey.rawClientDataJSON.base64EncodedString(),
                    "authenticator_data": passkey.rawAuthenticatorData.base64EncodedString(),
                    "signature": passkey.signature.base64EncodedString(),
                ])
            }
            return .cancelled
        } catch let failure as ASAuthorizationError {
            if failure.code == .canceled {
                if failure.userInfo[NSLocalizedFailureReasonErrorKey] != nil {
                    return .fallbackToRecovery(nil)
                }
                return .cancelled
            }
            return .fallbackToRecovery("這支手機暫時無法使用通行密鑰驗證，請改用現在的備用碼確認。")
        } catch {
            return .fallbackToRecovery("這支手機暫時無法使用通行密鑰驗證，請改用現在的備用碼確認。")
        }
    }

    func passkeys() async -> [PasskeyItem]? {
        try? await fetch("GET", "/api/me/passkeys")
    }

    func deletePasskey(_ id: String, proof: [String: Any]) async -> Bool {
        (try? await send("DELETE", "/api/me/passkeys/\(id)", proof)) != nil
    }

    func rotateRecovery(proof: [String: Any]) async -> Bool {
        guard let fresh: RecoveryCode = try? await fetch("POST", "/api/me/recovery", proof) else {
            return false
        }
        signingUp = false
        passkeyAdded = true
        recovery = fresh.recovery
        return true
    }

    func logoutOthers() async -> Bool {
        let device = UserDefaults.standard.string(forKey: "pushToken") ?? ""
        return (try? await send("POST", "/api/me/logout-others", ["device": device])) != nil
    }

    func deleteAccount(proof: [String: Any]) async -> Bool {
        guard (try? await send("DELETE", "/api/me", proof)) != nil else {
            return false
        }
        savedDraft = nil
        restoredDraft = nil
        lastExpiredUserId = nil
        forget()
        return true
    }

    func exportData(appealToken: String? = nil) async -> Data? {
        if let appealToken {
            var req = URLRequest(url: URL(string: "/api/me/export", relativeTo: base)!)
            req.setValue("Bearer \(appealToken)", forHTTPHeaderField: "Authorization")
            do {
                let (body, res) = try await URLSession.shared.data(for: req)
                let status = (res as! HTTPURLResponse).statusCode
                guard (200..<300).contains(status) else {
                    let msg = (try? Session.decoder.decode(Failure.self, from: body))?.error ?? "無法匯出資料，請稍後再試。"
                    self.error = msg
                    return nil
                }
                return body
            } catch {
                if (error as? URLError)?.code != .cancelled {
                    self.error = friendlyError(error)
                }
                return nil
            }
        }
        return try? await data("GET", "/api/me/export", nil)
    }

    func refreshSuspendedStatus() async {
        guard let current = suspended, let tok = current.token else { return }
        var req = URLRequest(url: URL(string: "/api/appeals/status", relativeTo: base)!)
        req.setValue("Bearer \(tok)", forHTTPHeaderField: "Authorization")
        do {
            let (body, res) = try await URLSession.shared.data(for: req)
            let status = (res as! HTTPURLResponse).statusCode
            if status == 401 {
                self.error = "查詢憑證已逾時，請關閉後重新登入查看最新狀態。"
                return
            }
            guard status == 200 else {
                let msg = (try? Session.decoder.decode(Failure.self, from: body))?.error ?? "無法更新審核狀態（\(status)），請稍後再試。"
                self.error = msg
                return
            }
            if var fresh = try? Session.decoder.decode(SuspendedInfo.self, from: body) {
                fresh.token = tok
                suspended = fresh
            } else {
                self.error = "無法讀取審核狀態，請稍後再試。"
            }
        } catch {
            if (error as? URLError)?.code != .cancelled {
                self.error = friendlyError(error)
            }
        }
    }

    func submitAppeal(logId: Int, reason: String, appealToken: String? = nil) async -> AppealInfo? {
        var req = URLRequest(url: URL(string: "/api/appeals", relativeTo: base)!)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let usedToken = appealToken == nil ? token : nil
        if let tok = appealToken ?? usedToken {
            req.setValue("Bearer \(tok)", forHTTPHeaderField: "Authorization")
        }
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["log_id": logId, "reason": reason])
        do {
            let (body, res) = try await URLSession.shared.data(for: req)
            let status = (res as! HTTPURLResponse).statusCode
            if status == 401, let usedToken, self.token == usedToken {
                forget()
            }
            guard (200..<300).contains(status) else {
                let msg = (try? Session.decoder.decode(Failure.self, from: body))?.error ?? "無法送出申訴，請稍後再試。"
                self.error = msg
                return nil
            }
            let info = try? Session.decoder.decode(AppealInfo.self, from: body)
            if appealToken != nil, let info {
                suspended?.appeal = info
            }
            return info
        } catch {
            if (error as? URLError)?.code != .cancelled {
                self.error = friendlyError(error)
            }
            return nil
        }
    }

    func myAppeals() async -> [ModerationRecord]? {
        try? await fetch("GET", "/api/me/appeals")
    }

    private func readPassportChip(number: String, birth: Date, expiry: Date) async -> Result<(dg1: [UInt8], sod: [UInt8]), Verdict> {
        guard NFCTagReaderSession.readingAvailable else {
            return .failure(.unsupported)
        }
        let day = DateFormatter()
        day.calendar = Calendar(identifier: .gregorian)
        day.locale = Locale(identifier: "en_US_POSIX")
        // 與護照表單 DatePickerSheet 統一採台北時區解讀日期，避免海外時區算錯 MRZ 日期。
        day.timeZone = TimeZone(identifier: "Asia/Taipei")
        day.dateFormat = "yyyyMMdd"
        let last = day.string(from: expiry)
        if day.string(from: .now) > last {
            return .failure(.expired)
        }
        func checked(_ field: String) -> String {
            var sum = 0
            for (i, ch) in field.enumerated() {
                let value = ch.wholeNumberValue ?? (ch == "<" ? 0 : max(0, Int(ch.asciiValue ?? 55) - 55))
                sum += value * [7, 3, 1][i % 3]
            }
            return field + String(sum % 10)
        }
        day.dateFormat = "yyMMdd"
        let cleaned = number.uppercased().filter { $0.isASCII && ($0.isLetter || $0.isNumber) }
        let padded = String(cleaned.prefix(9)).padding(toLength: 9, withPad: "<", startingAt: 0)
        let key = checked(padded) + checked(day.string(from: birth)) + checked(day.string(from: expiry))
        let passport: NFCPassportModel
        do {
            passport = try await PassportReader().readPassport(mrzKey: key, tags: [.DG1, .SOD], skipSecureElements: true, skipCA: true) { message in
                switch message {
                case .requestPresentPassport: "請把護照封底貼在手機背面上方，並保持不動。"
                case .authenticatingWithPassport(let percent): "正在連接晶片…\(percent)%"
                case .readingDataGroupProgress(_, let percent): "正在讀取資料…\(percent)%"
                case .activeAuthentication: "正在連接晶片…"
                case .successfulRead: "讀取完成，正在驗證…"
                case .error: "無法讀取晶片。"
                }
            }
        } catch NFCPassportReaderError.UserCanceled {
            return .failure(.cancelled)
        } catch {
            return .failure(.unreadable)
        }
        guard let dg1 = passport.getDataGroup(.DG1)?.data, let sod = passport.getDataGroup(.SOD)?.data else {
            return .failure(.unreadable)
        }
        return .success((dg1, sod))
    }

    func verifyPassport(number: String, birth: Date, expiry: Date, guardianConsent: Bool = false) async -> Verdict {
        let chip: (dg1: [UInt8], sod: [UInt8])
        switch await readPassportChip(number: number, birth: birth, expiry: expiry) {
        case .success(let pair): chip = pair
        case .failure(let verdict): return verdict
        }
        var request = URLRequest(url: URL(string: "/api/passport/verify", relativeTo: base)!)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try? JSONSerialization.data(withJSONObject: [
            "dg1": Data(chip.dg1).base64EncodedString(),
            "sod": Data(chip.sod).base64EncodedString(),
            "accepted_terms": true,
            "guardian_consent": guardianConsent,
        ])
        let data: Data
        let status: Int
        do {
            let (body, response) = try await URLSession.shared.data(for: request)
            data = body
            status = (response as! HTTPURLResponse).statusCode
        } catch {
            return (error as? URLError)?.code == .cancelled ? .cancelled : .failed(friendlyError(error))
        }
        let failure = try? Session.decoder.decode(Failure.self, from: data)
        let said = failure?.error ?? "無法連線伺服器（\(status)），請稍後再試。"
        switch status {
        case 200:
            if let out = try? Session.decoder.decode(PassportTicket.self, from: data), !out.ticket.isEmpty {
                return .verified(out.ticket, replaces: out.replaces ?? false, muted: out.muted ?? false)
            } else {
                return .failed(said)
            }
        case 409:
            return failure?.code == "taken" ? .taken : .failed(said)
        case 422:
            if failure?.code == "revoked" {
                return .revoked
            } else if failure?.code == "expired" {
                return .expired
            } else {
                return .failed(said)
            }
        case 429:
            return .limited
        default:
            return .failed(said)
        }
    }

    private static let relyingParty = "taishe.tw"

    private func authorize(_ controller: AuthorizationController, _ request: ASAuthorizationRequest) async throws -> ASAuthorizationResult {
        do {
            return try await controller.performRequest(request)
        } catch {
            if (error as? ASAuthorizationError)?.code != .canceled {
                self.error = friendlyError(error)
            }
            throw error
        }
    }

    private func enter(_ auth: Auth) {
        token = auth.token
        account = auth.account
        recovery = auth.recovery
        lastExpiredUserId = nil
        if let saved = savedDraft {
            if saved.userId == auth.account.id {
                if recovery == nil {
                    restoredDraft = saved.draft
                    savedDraft = nil
                }
            } else {
                savedDraft = nil
            }
        }
    }

    func logout() async {
        let device = UserDefaults.standard.string(forKey: "pushToken") ?? ""
        try? await sendQuiet("POST", "/api/logout", device.isEmpty ? nil : ["device": device])
        savedDraft = nil
        restoredDraft = nil
        lastExpiredUserId = nil
        forget()
    }

    private func forget() {
        token = nil
        account = nil
        recovery = nil
        Keychain.pendingRecovery = nil
        Keychain.deletePushKey()
        UIApplication.shared.unregisterForRemoteNotifications()
        signingUp = false
        passkeyAdded = false
        passkeySetupError = nil
        unreadNotifications = 0
        notificationsLoaded = false
        notificationsFailed = false
        deletedReplyIds = []
        for i in boards.indices {
            boards[i].subscribed = false
            boards[i].hidden = false
            boards[i].hasNew = false
        }
        UserDefaults.standard.removeObject(forKey: "pushToken")
        UserDefaults.standard.removeObject(forKey: "mediaScanConsent")
        URLCache.shared.removeAllCachedResponses()
        images.removeAllObjects()
        UNUserNotificationCenter.current().removeAllDeliveredNotifications()
        clearExportFiles()
    }

    func clearExportFiles() {
        let tmp = FileManager.default.temporaryDirectory
        if let files = try? FileManager.default.contentsOfDirectory(at: tmp, includingPropertiesForKeys: nil) {
            for url in files where url.lastPathComponent.hasPrefix("台社-") && url.pathExtension == "json" {
                try? FileManager.default.removeItem(at: url)
            }
        }
    }

    func registerForPush() async {
        guard account != nil else { return }
        let status = await UNUserNotificationCenter.current().notificationSettings().authorizationStatus
        if status == .authorized || status == .provisional || status == .ephemeral {
            UIApplication.shared.registerForRemoteNotifications()
        } else if status == .denied {
            await unregisterDevice()
        }
    }

    func unregisterDevice() async {
        guard account != nil, let token = UserDefaults.standard.string(forKey: "pushToken"), !token.isEmpty else { return }
        if (try? await sendQuiet("DELETE", "/api/me/devices/\(token)", nil)) != nil {
            UserDefaults.standard.removeObject(forKey: "pushToken")
        }
    }

    func requestPushPermission() async -> Bool {
        let granted = (try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .badge, .sound])) ?? false
        if granted {
            UIApplication.shared.registerForRemoteNotifications()
        }
        return granted
    }

    // 首次發文或留言後才詢問推播權限，剛打開 App 不跳窗
    func promptPushAfterWriting() async {
        guard account != nil else { return }
        let status = await UNUserNotificationCenter.current().notificationSettings().authorizationStatus
        if status == .notDetermined {
            _ = await requestPushPermission()
        }
    }

    func register(device token: String) async {
        guard account != nil, let key = Keychain.pushKey else { return }
        #if DEBUG
        let sandbox = true
        #else
        let sandbox = false
        #endif
        var request = URLRequest(url: URL(string: "/api/me/devices/\(token)", relativeTo: base)!)
        request.httpMethod = "PUT"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let authToken = self.token {
            request.setValue("Bearer \(authToken)", forHTTPHeaderField: "Authorization")
        }
        request.httpBody = try? JSONSerialization.data(withJSONObject: ["sandbox": sandbox, "key": key.base64EncodedString()])
        if let (_, response) = try? await URLSession.shared.data(for: request),
           let status = (response as? HTTPURLResponse)?.statusCode, (200..<300).contains(status) {
            UserDefaults.standard.set(token, forKey: "pushToken")
        }
    }

    func refresh() async {
        let tokenBefore = token
        if account != nil, tokenBefore != nil, let fresh: Account = try? await fetchQuiet("GET", "/api/me"), token == tokenBefore {
            account = fresh
            unreadNotifications = fresh.unreadNotifications ?? unreadNotifications
        }
    }

    func reloadBoards() async {
        if let list: [String: [Board]] = try? await fetchQuiet("GET", "/api/forum/boards") {
            boards = list["boards"] ?? []
            boardsLoaded = true
        }
    }

    func reloadNotifications() async {
        guard account != nil else { return }
        do {
            let out: NotificationPage = try await fetchQuiet("GET", "/api/notifications")
            notifications = out.notifications
            unreadNotifications = out.unreadCount
            notificationsLoaded = true
            notificationsFailed = false
        } catch {
            if !(error is CancellationError) && !notificationsLoaded {
                notificationsFailed = true
            }
        }
    }

    func markNotificationsRead(forPost postId: Int) async {
        let targets = notifications.filter { !$0.read && $0.postId == postId }
        for item in targets {
            await markNotificationsRead(id: item.id)
        }
    }

    func markNotificationsRead(id: Int = 0) async {
        guard account != nil else { return }
        let body: [String: Any]? = id > 0 ? ["id": id] : nil
        if (try? await send("POST", "/api/notifications/read", body)) != nil {
            if id > 0 {
                if let i = notifications.firstIndex(where: { $0.id == id }) {
                    notifications[i].read = true
                }
            } else {
                for i in notifications.indices {
                    notifications[i].read = true
                }
            }
            unreadNotifications = notifications.filter { !$0.read && $0.counted }.count
        }
    }

    // 以 ImageIO 直接降採樣並重繪成靜態 JPEG（於背景執行緒處理，避免多圖上傳卡住主執行緒，同時剝除所有 EXIF 與 GPS）
    func uploadImageData(_ rawData: Data, maxSide: CGFloat = 1600, square: Bool = false) async -> Photo? {
        guard let prepared = await Task.detached(priority: .userInitiated, operation: {
            prepareUploadJPEG(from: rawData, maxSide: maxSide, square: square)
        }).value else {
            self.error = "無法讀取這張圖片。"
            return nil
        }
        let boundary = UUID().uuidString
        var body = Data("--\(boundary)\r\nContent-Disposition: form-data; name=\"file\"; filename=\"photo.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n".utf8)
        body.append(prepared.jpeg)
        body.append(Data("\r\n--\(boundary)--\r\n".utf8))
        var request = URLRequest(url: URL(string: "/api/media", relativeTo: base)!)
        request.httpMethod = "POST"
        request.setValue("multipart/form-data; boundary=\(boundary)", forHTTPHeaderField: "Content-Type")
        request.httpBody = body
        guard let data = try? await perform(request), let media = try? Session.decoder.decode(Photo.self, from: data) else {
            return nil
        }
        let cost = Int(prepared.image.size.width * prepared.image.size.height * 4)
        images.setObject(prepared.image, forKey: media.name as NSString, cost: cost)
        return media
    }

    func setAvatar(data rawData: Data) async {
        guard let media = await uploadImageData(rawData, maxSide: 512, square: true),
              let fresh: Account = try? await fetch("POST", "/api/me/avatar", ["name": media.name]) else {
            return
        }
        account = fresh
        for (id, post) in posts where post.author == fresh.handle {
            posts[id]?.avatar = media.name
        }
    }

    func removeAvatar() async -> Bool {
        guard let fresh: Account = try? await fetch("POST", "/api/me/avatar", ["name": ""]) else {
            return false
        }
        account = fresh
        for (id, post) in posts where post.author == fresh.handle {
            posts[id]?.avatar = ""
        }
        return true
    }

    func cached(_ name: String) -> UIImage? {
        images.object(forKey: name as NSString)
    }

    func image(_ name: String) async -> UIImage? {
        if let cached = cached(name) {
            return cached
        }
        if let existing = loadingImages[name] {
            return await existing.value
        }
        let baseURL = base
        let authToken = token
        let task = Task<UIImage?, Never> {
            var request = URLRequest(url: URL(string: "/api/media/\(name)", relativeTo: baseURL)!)
            if let authToken {
                request.setValue("Bearer \(authToken)", forHTTPHeaderField: "Authorization")
            }
            guard let (data, response) = try? await URLSession.shared.data(for: request, delegate: WithoutToken()),
                  (response as? HTTPURLResponse)?.statusCode == 200,
                  let image = UIImage(data: data) else {
                return nil
            }
            return image
        }
        loadingImages[name] = task
        let result = await task.value
        loadingImages.removeValue(forKey: name)
        if let result {
            let cost = Int(result.size.width * result.size.height * result.scale * result.scale * 4)
            images.setObject(result, forKey: name as NSString, cost: cost)
        }
        return result
    }

    func fetch<T: Decodable>(_ method: String, _ path: String, _ json: [String: Any]? = nil) async throws -> T {
        try Session.decoder.decode(T.self, from: try await data(method, path, json))
    }

    func fetchQuiet<T: Decodable>(_ method: String, _ path: String, _ json: [String: Any]? = nil) async throws -> T {
        try Session.decoder.decode(T.self, from: try await performQuiet(makeRequest(method, path, json)))
    }

    func send(_ method: String, _ path: String, _ json: [String: Any]? = nil) async throws {
        _ = try await data(method, path, json)
    }

    func sendQuiet(_ method: String, _ path: String, _ json: [String: Any]? = nil) async throws {
        _ = try await performQuiet(makeRequest(method, path, json))
    }

    private func makeRequest(_ method: String, _ path: String, _ json: [String: Any]?) throws -> URLRequest {
        var request = URLRequest(url: URL(string: path, relativeTo: base)!)
        request.httpMethod = method
        if let json {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONSerialization.data(withJSONObject: json)
        }
        return request
    }

    private func data(_ method: String, _ path: String, _ json: [String: Any]?) async throws -> Data {
        try await perform(try makeRequest(method, path, json))
    }

    private func performQuiet(_ request: URLRequest) async throws -> Data {
        var request = request
        let usedToken = self.token
        if let usedToken {
            request.setValue("Bearer \(usedToken)", forHTTPHeaderField: "Authorization")
        }
        let (data, response) = try await URLSession.shared.data(for: request)
        let status = (response as! HTTPURLResponse).statusCode
        if status == 401, let usedToken, self.token == usedToken {
            if hasUnsavedDraft, let uid = account?.id {
                lastExpiredUserId = uid
                expiredSignal += 1
                error = "登入已失效，請重新登入。"
            } else {
                savedDraft = nil
                restoredDraft = nil
                lastExpiredUserId = nil
            }
            forget()
        }
        if usedToken != nil, self.token != usedToken {
            throw CancellationError()
        }
        guard (200..<300).contains(status) else {
            let fail = try? Session.decoder.decode(Failure.self, from: data)
            throw APIError(fail?.error ?? "無法連線伺服器（\(status)），請稍後再試。", status: status, code: fail?.code)
        }
        return data
    }

    func showToast(_ message: String) {
        toastTask?.cancel()
        UINotificationFeedbackGenerator().notificationOccurred(.success)
        AccessibilityNotification.Announcement(message).post()
        withAnimation(.easeOut(duration: 0.2)) {
            toast = message
        }
        toastTask = Task {
            try? await Task.sleep(for: .seconds(1.8))
            guard !Task.isCancelled else { return }
            withAnimation(.easeIn(duration: 0.2)) {
                toast = nil
            }
        }
    }

    private func perform(_ request: URLRequest) async throws -> Data {
        do {
            return try await performQuiet(request)
        } catch {
            if !(error is CancellationError) && (error as? URLError)?.code != .cancelled {
                self.error = friendlyError(error)
            }
            throw error
        }
    }

    private static let decoder: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }()
}

func friendlyError(_ error: Error) -> String {
    if let api = error as? APIError {
        return api.message
    }
    if let url = error as? URLError {
        switch url.code {
        case .notConnectedToInternet, .networkConnectionLost, .dataNotAllowed:
            return "目前沒有網路連線，請確認網路後再試。"
        case .timedOut:
            return "連線逾時，請稍後再試。"
        case .cannotFindHost, .cannotConnectToHost, .dnsLookupFailed:
            return "無法連線伺服器，請稍後再試。"
        default:
            return "無法連線網路，請稍後再試。"
        }
    }
    if error is ASAuthorizationError {
        return "無法完成通行密鑰驗證，請確認裝置已啟用通行密鑰後再試。"
    }
    return "無法完成操作，請稍後再試。"
}

nonisolated func downsampledImage(from data: Data, maxSide: CGFloat) -> UIImage? {
    let sourceOpts: [CFString: Any] = [kCGImageSourceShouldCache: false]
    guard let source = CGImageSourceCreateWithData(data as CFData, sourceOpts as CFDictionary) else {
        return UIImage(data: data)
    }
    let thumbOpts: [CFString: Any] = [
        kCGImageSourceCreateThumbnailFromImageAlways: true,
        kCGImageSourceCreateThumbnailWithTransform: true,
        kCGImageSourceShouldCacheImmediately: true,
        kCGImageSourceThumbnailMaxPixelSize: Int(maxSide.rounded(.up)),
    ]
    guard let cg = CGImageSourceCreateThumbnailAtIndex(source, 0, thumbOpts as CFDictionary) else {
        return UIImage(data: data)
    }
    return UIImage(cgImage: cg)
}

nonisolated func prepareUploadJPEG(from rawData: Data, maxSide: CGFloat, square: Bool) -> (jpeg: Data, image: UIImage)? {
    guard let photo = downsampledImage(from: rawData, maxSide: square ? maxSide * 2 : maxSide) else {
        return nil
    }
    let format = UIGraphicsImageRendererFormat()
    format.scale = 1
    let rendered: UIImage
    if square {
        let scale = maxSide / max(min(photo.size.width, photo.size.height), 1)
        let size = CGSize(width: photo.size.width * scale, height: photo.size.height * scale)
        rendered = UIGraphicsImageRenderer(size: CGSize(width: maxSide, height: maxSide), format: format).image { _ in
            photo.draw(in: CGRect(origin: CGPoint(x: (maxSide - size.width) / 2, y: (maxSide - size.height) / 2), size: size))
        }
    } else {
        let longest = max(photo.size.width, photo.size.height, 1)
        let scale = min(1, maxSide / longest)
        let size = CGSize(width: max(1, (photo.size.width * scale).rounded()), height: max(1, (photo.size.height * scale).rounded()))
        rendered = UIGraphicsImageRenderer(size: size, format: format).image { _ in
            photo.draw(in: CGRect(origin: .zero, size: size))
        }
    }
    guard let jpeg = rendered.jpegData(compressionQuality: 0.82) else { return nil }
    return (jpeg, rendered)
}

func stripLeadingAt(_ raw: String) -> String {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    return trimmed.hasPrefix("@") ? String(trimmed.dropFirst()) : trimmed
}

private let urlDetector = try? NSDataDetector(types: NSTextCheckingResult.CheckingType.link.rawValue)
// 用 ASCII 邊界而非 \b：iOS 的 ICU \b 把中文字當成字元，會導致「@alice說得對」配對失敗。
let mentionRegex = try! NSRegularExpression(pattern: "(^|[^a-zA-Z0-9_])@([a-zA-Z0-9_]{3,20})(?![a-zA-Z0-9_])")

func containsURL(_ text: String) -> Bool {
    guard let detector = urlDetector, !text.isEmpty else { return false }
    let range = NSRange(location: 0, length: (text as NSString).length)
    return detector.matches(in: text, range: range).contains {
        let scheme = $0.url?.scheme?.lowercased()
        return scheme == "http" || scheme == "https"
    }
}

func uniqueMentionCount(in text: String) -> Int {
    var cleaned = text
    if let detector = urlDetector {
        let ns = text as NSString
        let matches = detector.matches(in: text, range: NSRange(location: 0, length: ns.length))
            .filter {
                let scheme = $0.url?.scheme?.lowercased()
                return scheme == "http" || scheme == "https"
            }
        for m in matches.reversed() {
            if let r = Range(m.range, in: cleaned) {
                cleaned.replaceSubrange(r, with: " ")
            }
        }
    }
    let ns = cleaned as NSString
    var found: Set<String> = []
    for match in mentionRegex.matches(in: cleaned, range: NSRange(location: 0, length: ns.length)) {
        found.insert(ns.substring(with: match.range(at: 2)).lowercased())
    }
    return found.count
}

nonisolated final class WithoutToken: NSObject, URLSessionTaskDelegate {
    // 必須用 completionHandler 版，async 版在 Swift 編譯器會觸發 SILGen 崩潰。
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        var request = request
        request.setValue(nil, forHTTPHeaderField: "Authorization")
        completionHandler(request)
    }
}

struct PendingRecovery: Codable {
    let ticket: String
    let code: String
}

enum Keychain {
    static var token: String? {
        get { read("tw.taishe.session") }
        set { write("tw.taishe.session", newValue) }
    }

    static var account: Account? {
        get { read("tw.taishe.account").flatMap { try? JSONDecoder().decode(Account.self, from: Data($0.utf8)) } }
        set { write("tw.taishe.account", newValue.flatMap { try? JSONEncoder().encode($0) }.map { String(decoding: $0, as: UTF8.self) }) }
    }

    static var recovery: String? {
        get { read("tw.taishe.recovery") }
        set { write("tw.taishe.recovery", newValue) }
    }

    static var pendingRecovery: PendingRecovery? {
        get { read("tw.taishe.pendingRecovery").flatMap { try? JSONDecoder().decode(PendingRecovery.self, from: Data($0.utf8)) } }
        set { write("tw.taishe.pendingRecovery", newValue.flatMap { try? JSONEncoder().encode($0) }.map { String(decoding: $0, as: UTF8.self) }) }
    }

    private static func pushKeyQuery() -> [String: Any] {
        let prefix = (Bundle.main.object(forInfoDictionaryKey: "AppIdentifierPrefix") as? String) ?? ""
        #if DEBUG
        let sharedGroup = "tw.taishe.beta.shared"
        #else
        let sharedGroup = "tw.taishe.shared"
        #endif
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "tw.taishe.pushkey",
        ]
        if !prefix.isEmpty {
            query[kSecAttrAccessGroup as String] = "\(prefix)\(sharedGroup)"
        }
        return query
    }

    static var pushKey: Data? {
        var query = pushKeyQuery()
        var item: AnyObject?
        var lookup = query
        lookup[kSecReturnData as String] = true
        if SecItemCopyMatching(lookup as CFDictionary, &item) == errSecSuccess, let data = item as? Data {
            return data
        }
        var key = Data(count: 32)
        guard key.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }) == errSecSuccess else {
            return nil
        }
        query[kSecValueData as String] = key
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(query as CFDictionary, nil) == errSecSuccess ? key : nil
    }

    static func deletePushKey() {
        SecItemDelete(pushKeyQuery() as CFDictionary)
    }

    private static func query(_ service: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service]
    }

    private static func read(_ service: String) -> String? {
        var query = query(service)
        query[kSecReturnData as String] = true
        var item: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let data = item as? Data else {
            return nil
        }
        return String(decoding: data, as: UTF8.self)
    }

    private static func write(_ service: String, _ value: String?) {
        SecItemDelete(query(service) as CFDictionary)
        if let value {
            var query = query(service)
            query[kSecValueData as String] = Data(value.utf8)
            query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            SecItemAdd(query as CFDictionary, nil)
        }
    }
}

struct APIError: LocalizedError {
    let message: String
    let status: Int
    let code: String?
    init(_ message: String, status: Int = 0, code: String? = nil) {
        self.message = message
        self.status = status
        self.code = code
    }
    var errorDescription: String? { message }
}

struct Failure: Decodable {
    let error: String
    let code: String?
    let suspended: SuspendedInfo?
}

enum Verdict: Hashable, Error {
    case verified(String, replaces: Bool = false, muted: Bool = false)
    case taken
    case expired
    case revoked
    case unsupported
    case unreadable
    case cancelled
    case limited
    case failed(String)
}

enum ProofResult {
    case proof([String: Any])
    case fallbackToRecovery(String?)
    case cancelled
}

struct PassportTicket: Decodable {
    let ticket: String
    let replaces: Bool?
    let muted: Bool?
}
struct RecoveryCode: Decodable { let recovery: String }

struct ConfirmOptions: Decodable {
    let challenge: Data
    let credentials: [Data]
}

struct PasskeyItem: Decodable, Identifiable {
    let id: String
    let label: String
    let createdAt: Date
    let lastUsedAt: Date?
}

struct AppealInfo: Decodable, Identifiable, Equatable {
    let id: Int
    let logId: Int
    let reason: String
    let status: String
    let decision: String
    let createdAt: Date
}

struct SuspendedInfo: Decodable, Equatable {
    var token: String?
    let handle: String
    let suspendedAt: Date?
    let rule: String
    let reason: String
    let logId: Int?
    let caseCode: String?
    let appealDeadline: Date?
    let canAppeal: Bool
    var appeal: AppealInfo?

    enum CodingKeys: String, CodingKey {
        case token, handle, suspendedAt, rule, reason, logId, caseCode, appealDeadline, canAppeal, appeal
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        token = try c.decodeIfPresent(String.self, forKey: .token)
        handle = try c.decode(String.self, forKey: .handle)
        if let raw = try c.decodeIfPresent(String.self, forKey: .suspendedAt), !raw.isEmpty {
            suspendedAt = ISO8601DateFormatter().date(from: raw)
        } else {
            suspendedAt = nil
        }
        rule = try c.decodeIfPresent(String.self, forKey: .rule) ?? ""
        reason = try c.decodeIfPresent(String.self, forKey: .reason) ?? ""
        logId = try c.decodeIfPresent(Int.self, forKey: .logId)
        caseCode = try c.decodeIfPresent(String.self, forKey: .caseCode)
        if let raw = try c.decodeIfPresent(String.self, forKey: .appealDeadline), !raw.isEmpty {
            appealDeadline = ISO8601DateFormatter().date(from: raw)
        } else {
            appealDeadline = nil
        }
        canAppeal = try c.decodeIfPresent(Bool.self, forKey: .canAppeal) ?? false
        appeal = try c.decodeIfPresent(AppealInfo.self, forKey: .appeal)
    }
}

struct ModerationRecord: Decodable, Identifiable {
    var id: Int { logId }
    let logId: Int
    let caseCode: String
    let targetKind: String
    let rule: String
    let action: String
    let basis: String
    let summary: String
    let appealStatus: String
    let resolution: String
    let createdAt: Date
    let appealDeadline: Date
    let canAppeal: Bool
    let appeal: AppealInfo?

    enum CodingKeys: String, CodingKey {
        case logId, caseCode, targetKind, rule, action, basis, summary, appealStatus, resolution, createdAt, appealDeadline, canAppeal, appeal
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        logId = try c.decode(Int.self, forKey: .logId)
        caseCode = try c.decodeIfPresent(String.self, forKey: .caseCode) ?? ""
        targetKind = try c.decodeIfPresent(String.self, forKey: .targetKind) ?? ""
        rule = try c.decodeIfPresent(String.self, forKey: .rule) ?? ""
        action = try c.decodeIfPresent(String.self, forKey: .action) ?? ""
        basis = try c.decodeIfPresent(String.self, forKey: .basis) ?? ""
        summary = try c.decodeIfPresent(String.self, forKey: .summary) ?? ""
        appealStatus = try c.decodeIfPresent(String.self, forKey: .appealStatus) ?? ""
        resolution = try c.decodeIfPresent(String.self, forKey: .resolution) ?? ""
        createdAt = try c.decode(Date.self, forKey: .createdAt)
        appealDeadline = try c.decode(Date.self, forKey: .appealDeadline)
        canAppeal = try c.decodeIfPresent(Bool.self, forKey: .canAppeal) ?? false
        appeal = try c.decodeIfPresent(AppealInfo.self, forKey: .appeal)
    }
}

struct NotificationItem: Decodable, Identifiable {
    let id: Int
    let kind: String
    let postId: Int?
    let title: String
    let body: String
    let caseCode: String?
    let pinned: Bool
    let counted: Bool
    var read: Bool
    let createdAt: Date
}

struct NotificationPage: Decodable {
    let notifications: [NotificationItem]
    let unreadCount: Int
}

struct MentionCandidate: Decodable, Identifiable {
    let id: Int
    let handle: String
    let displayName: String
    let avatar: String
}

struct PublicProfile: Decodable {
    let id: Int
    let handle: String
    let displayName: String
    let bio: String?
    let avatar: String?
    let createdAt: Date?
    let verified: Bool?
    let blocked: Bool
}

struct EditRecord: Decodable, Identifiable {
    let id: Int
    let title: String
    let text: String
    let mediaChanged: Bool
    let editedAt: Date
}

struct Photo: Decodable, Hashable, Identifiable {
    var id: String { name }
    let name: String
    let width: Int
    let height: Int
}

struct LoadedList {
    var ids: [Int]
    var next: String
}

struct Account: Codable {
    let id: Int?
    let handle: String
    var displayName: String
    var bio: String
    var verified: Bool?
    var avatar: String?
    var createdAt: Date?
    var mutedUntil: Date?
    var handleResetRequired: Bool
    var allowMentions: Bool
    var notifyReply: Bool
    var notifyMention: Bool
    var notifyLike: Bool
    var notifyReport: Bool
    var unreadNotifications: Int?
    var passkeys: Int?
    var others: Int?

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(Int.self, forKey: .id)
        handle = try c.decode(String.self, forKey: .handle)
        displayName = try c.decodeIfPresent(String.self, forKey: .displayName) ?? ""
        bio = try c.decodeIfPresent(String.self, forKey: .bio) ?? ""
        verified = try c.decodeIfPresent(Bool.self, forKey: .verified)
        avatar = try c.decodeIfPresent(String.self, forKey: .avatar)
        createdAt = try c.decodeIfPresent(Date.self, forKey: .createdAt)
        mutedUntil = try c.decodeIfPresent(Date.self, forKey: .mutedUntil)
        handleResetRequired = try c.decodeIfPresent(Bool.self, forKey: .handleResetRequired) ?? false
        allowMentions = try c.decodeIfPresent(Bool.self, forKey: .allowMentions) ?? true
        notifyReply = try c.decodeIfPresent(Bool.self, forKey: .notifyReply) ?? true
        notifyMention = try c.decodeIfPresent(Bool.self, forKey: .notifyMention) ?? true
        notifyLike = try c.decodeIfPresent(Bool.self, forKey: .notifyLike) ?? true
        notifyReport = try c.decodeIfPresent(Bool.self, forKey: .notifyReport) ?? false
        unreadNotifications = try c.decodeIfPresent(Int.self, forKey: .unreadNotifications)
        passkeys = try c.decodeIfPresent(Int.self, forKey: .passkeys)
        others = try c.decodeIfPresent(Int.self, forKey: .others)
    }
}

struct Auth: Decodable {
    let token: String
    let recovery: String?
    let account: Account
}

struct PasskeyChallenge: Decodable { let challenge: Data }

struct PasskeyRegistration: Decodable {
    let challenge: Data
    let userId: Data
    let name: String
}

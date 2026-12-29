import SwiftUI
import UIKit
import PhotosUI

enum Route: Hashable {
    case login, signup, verifyPassport, recoveryLogin
    case scanPassport(Passport)
    case settings, about, account, deleteAccount, exportData, blocked
    case resetHandle, notificationSettings, hiddenBoards, appeals
    case replaceAccount(String, muted: Bool)
    case createAccount(String, replaces: Bool = false)
    case post(Int)
    case postLatest(Int)
    case community(Int)
    case user(String)

    var hidesTabBar: Bool {
        switch self {
        case .login, .community, .user: false
        default: true
        }
    }
}

struct Board: Decodable, Identifiable {
    let id: Int
    let slug: String
    let name: String
    var subscribed: Bool
    var hidden: Bool
    var hasNew: Bool

    var publicSlug: String { slug.isEmpty ? String(id) : slug }

    enum CodingKeys: String, CodingKey {
        case id, slug, name, subscribed, hidden, hasNew
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(Int.self, forKey: .id)
        slug = try c.decodeIfPresent(String.self, forKey: .slug) ?? ""
        name = try c.decode(String.self, forKey: .name)
        subscribed = try c.decodeIfPresent(Bool.self, forKey: .subscribed) ?? false
        hidden = try c.decodeIfPresent(Bool.self, forKey: .hidden) ?? false
        hasNew = try c.decodeIfPresent(Bool.self, forKey: .hasNew) ?? false
    }
}

struct Logo: View {
    let board: Int
    var size = Avatar.small

    var body: some View {
        Group {
            if UIImage(named: "board-\(board)") != nil {
                Image("board-\(board)")
                    .resizable()
            } else {
                Image(.compassFill)
                    .resizable()
                    .scaledToFit()
                    .padding(size * 0.18)
                    .foregroundStyle(Color.skyBlue)
            }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
        .accessibilityIgnoresInvertColors()
    }
}

final class Box<T: Decodable>: Decodable {
    let value: T
    init(_ value: T) { self.value = value }
    required init(from decoder: Decoder) throws {
        value = try T(from: decoder)
    }
}

struct Post: Decodable, Identifiable {
    let id: Int
    let code: String
    let parentId: Int
    let rootId: Int
    let boardId: Int
    var author: String?
    var authorName: String
    var authorId: Int
    var avatar: String
    var title: String
    var text: String
    var rootTitle: String
    var photos: [Photo]
    var mentions: [String]
    let createdAt: Date
    var editedAt: Date?
    var state: String
    var removedRule: String
    var removedCode: String
    var rootRemovedRule: String
    var disputeNote: String
    var threadLocked: Bool
    var likes: Int
    var replies: Int
    var liked: Bool
    var saved: Bool
    var muted: Bool?
    var isAuthor: Bool
    var authorReply: Box<Post>?
    var ancestors: [Post]

    var publicCode: String { code.isEmpty ? String(id) : code }

    enum CodingKeys: String, CodingKey {
        case id, code, parentId, rootId, boardId, author, authorName, authorId, avatar
        case title, text, rootTitle, photos, mentions, createdAt, editedAt, state
        case removedRule, removedCode, rootRemovedRule, disputeNote, threadLocked, likes, replies
        case liked, saved, muted, isAuthor, authorReply, ancestors
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(Int.self, forKey: .id)
        code = try c.decodeIfPresent(String.self, forKey: .code) ?? ""
        parentId = try c.decodeIfPresent(Int.self, forKey: .parentId) ?? 0
        rootId = try c.decodeIfPresent(Int.self, forKey: .rootId) ?? 0
        boardId = try c.decode(Int.self, forKey: .boardId)
        author = try c.decodeIfPresent(String.self, forKey: .author)
        authorName = try c.decodeIfPresent(String.self, forKey: .authorName) ?? ""
        authorId = try c.decodeIfPresent(Int.self, forKey: .authorId) ?? 0
        avatar = try c.decodeIfPresent(String.self, forKey: .avatar) ?? ""
        title = try c.decodeIfPresent(String.self, forKey: .title) ?? ""
        text = try c.decodeIfPresent(String.self, forKey: .text) ?? ""
        rootTitle = try c.decodeIfPresent(String.self, forKey: .rootTitle) ?? ""
        photos = try c.decodeIfPresent([Photo].self, forKey: .photos) ?? []
        mentions = try c.decodeIfPresent([String].self, forKey: .mentions) ?? []
        createdAt = try c.decode(Date.self, forKey: .createdAt)
        editedAt = try c.decodeIfPresent(Date.self, forKey: .editedAt)
        state = try c.decodeIfPresent(String.self, forKey: .state) ?? "active"
        removedRule = try c.decodeIfPresent(String.self, forKey: .removedRule) ?? ""
        removedCode = try c.decodeIfPresent(String.self, forKey: .removedCode) ?? ""
        rootRemovedRule = try c.decodeIfPresent(String.self, forKey: .rootRemovedRule) ?? ""
        disputeNote = try c.decodeIfPresent(String.self, forKey: .disputeNote) ?? ""
        threadLocked = try c.decodeIfPresent(Bool.self, forKey: .threadLocked) ?? false
        likes = try c.decodeIfPresent(Int.self, forKey: .likes) ?? 0
        replies = try c.decodeIfPresent(Int.self, forKey: .replies) ?? 0
        liked = try c.decodeIfPresent(Bool.self, forKey: .liked) ?? false
        saved = try c.decodeIfPresent(Bool.self, forKey: .saved) ?? false
        muted = try c.decodeIfPresent(Bool.self, forKey: .muted)
        isAuthor = try c.decodeIfPresent(Bool.self, forKey: .isAuthor) ?? false
        authorReply = try c.decodeIfPresent(Box<Post>.self, forKey: .authorReply)
        ancestors = try c.decodeIfPresent([Post].self, forKey: .ancestors) ?? []
    }
}

struct Page: Decodable {
    let posts: [Post]
    let next: String
}

struct Liked: Decodable {
    let likes: Int
    let liked: Bool
}

enum HotSort: String, CaseIterable {
    case likes = "最多愛心"
    case discussed = "最多人討論"

    var api: String {
        switch self {
        case .likes: "likes"
        case .discussed: "discussed"
        }
    }

    var icon: ImageResource {
        switch self {
        case .likes: .heart
        case .discussed: .comment
        }
    }
}

enum HotWindow: String, CaseIterable {
    case day = "近 24 小時"
    case week = "近 7 天"
    case month = "近 30 天"

    var api: String {
        switch self {
        case .day: "24h"
        case .week: "7d"
        case .month: "30d"
        }
    }

    var icon: ImageResource {
        switch self {
        case .day: .clock
        case .week: .calendar
        case .month: .calendarMonth
        }
    }
}

enum BoardSort: String, CaseIterable {
    case latest = "最新"
    case likes = "最多愛心"
    case discussed = "最多人討論"

    var api: String {
        switch self {
        case .latest: "latest"
        case .likes: "likes"
        case .discussed: "discussed"
        }
    }

    var icon: ImageResource {
        switch self {
        case .latest: .clock
        case .likes: .heart
        case .discussed: .comment
        }
    }
}

enum TimeWindow: String, CaseIterable {
    case day = "近 24 小時"
    case week = "近 7 天"
    case month = "近 30 天"
    case all = "全部"

    var api: String {
        switch self {
        case .day: "24h"
        case .week: "7d"
        case .month: "30d"
        case .all: "all"
        }
    }

    var icon: ImageResource {
        switch self {
        case .day: .clock
        case .week: .calendar
        case .month: .calendarMonth
        case .all: .compass
        }
    }
}

enum ReplyOrder: String, CaseIterable {
    case likes = "最多愛心"
    case oldest = "最早"
    case newest = "最新"

    var api: String {
        switch self {
        case .likes: "likes"
        case .oldest: "oldest"
        case .newest: "newest"
        }
    }
}

extension Session {
    func canWrite() -> Bool {
        if account == nil {
            path.append(.login)
            return false
        }
        if account?.handleResetRequired == true {
            if path.last != .resetHandle {
                path.append(.resetHandle)
            }
            return false
        }
        if let until = account?.mutedUntil, until > .now {
            error = "你的帳號目前禁言至 \(until.formatted(date: .long, time: .shortened))，期間無法發文、留言、編輯或按愛心。"
            return false
        }
        return true
    }

    func open(_ id: Int, latestFirst: Bool = false) {
        let target: Route = latestFirst ? .postLatest(id) : .post(id)
        if path.last == .post(id) || path.last == .postLatest(id) {
            return
        }
        if let idx = path.lastIndex(where: { $0 == .post(id) || $0 == .postLatest(id) }) {
            path.removeSubrange((idx + 1)...)
        } else {
            path.append(target)
        }
    }

    func openBoard(_ id: Int) {
        if path.last == .community(id) {
            return
        }
        if path.dropLast().last == .community(id) {
            path.removeLast()
        } else {
            path.append(.community(id))
        }
    }

    func openUser(_ handle: String) {
        let lower = handle.lowercased()
        if tab == "profile", path.isEmpty, account?.handle.lowercased() == lower { return }
        if case .user(let current) = path.last, current.lowercased() == lower { return }
        if case .user(let prev) = path.dropLast().last, prev.lowercased() == lower {
            path.removeLast()
        } else {
            path.append(.user(handle))
        }
    }

    func returnToLogin() {
        path.removeAll {
            switch $0 {
            case .signup, .verifyPassport, .scanPassport, .replaceAccount, .createAccount: true
            default: false
            }
        }
        // 未登入時「個人頁」分頁的第一層就是登入頁，不再疊一張。
        if path.last != .login && !(tab == "profile" && path.isEmpty) {
            path.append(.login)
        }
    }

    func casesURL(caseCode: String = "") -> URL {
        var comps = URLComponents(url: site.appending(path: "cases"), resolvingAgainstBaseURL: true)!
        if !caseCode.isEmpty {
            comps.queryItems = [URLQueryItem(name: "case", value: caseCode)]
            comps.fragment = caseCode
        }
        return comps.url ?? site.appending(path: "log")
    }

    func page(_ source: String, after: String?) async throws -> (ids: [Int], next: String) {
        var path = source
        if let after, !after.isEmpty {
            let sep = path.contains("?") ? "&" : "?"
            let encoded = after.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? after
            path += "\(sep)after=\(encoded)"
        }
        let page: Page = try await fetchQuiet("GET", path)
        for post in page.posts {
            posts[post.id] = post
            if let ans = post.authorReply?.value {
                posts[ans.id] = ans
            }
        }
        return (page.posts.map(\.id), page.next)
    }

    @discardableResult
    func reload(_ source: String) async -> Bool {
        if let page = try? await page(source, after: nil) {
            lists[source] = LoadedList(ids: page.ids, next: page.next)
            return true
        }
        return false
    }

    func like(_ id: Int) async {
        let opKey = "like-\(id)"
        guard !inFlightOps.contains(opKey), canWrite(), let before = posts[id], before.state == "active", !before.threadLocked else { return }
        inFlightOps.insert(opKey)
        defer { inFlightOps.remove(opKey) }
        posts[id]?.liked.toggle()
        posts[id]?.likes += before.liked ? -1 : 1
        do {
            let now: Liked = try await fetch(before.liked ? "DELETE" : "PUT", "/api/forum/posts/\(id)/like")
            posts[id]?.likes = now.likes
            posts[id]?.liked = now.liked
            withAnimation {
                lists[Feed.liked]?.ids.removeAll { $0 == id }
                if now.liked {
                    lists[Feed.liked]?.ids.insert(id, at: 0)
                }
            }
        } catch {
            posts[id]?.likes = before.likes
            posts[id]?.liked = before.liked
        }
    }

    func save(_ id: Int) async {
        let opKey = "save-\(id)"
        guard !inFlightOps.contains(opKey), let before = posts[id], before.state == "active" || before.saved else { return }
        if account == nil {
            path.append(.login)
        } else {
            inFlightOps.insert(opKey)
            defer { inFlightOps.remove(opKey) }
            posts[id]?.saved.toggle()
            do {
                try await send(before.saved ? "DELETE" : "PUT", "/api/forum/posts/\(id)/save")
                withAnimation {
                    lists[Feed.saved]?.ids.removeAll { $0 == id }
                    if !before.saved {
                        lists[Feed.saved]?.ids.insert(id, at: 0)
                    }
                }
            } catch {
                posts[id]?.saved = before.saved
            }
        }
    }

    func subscribe(_ id: Int) async {
        let opKey = "sub-\(id)"
        guard !inFlightOps.contains(opKey) else { return }
        guard account != nil else {
            path.append(.login)
            return
        }
        guard let i = boards.firstIndex(where: { $0.id == id }) else { return }
        inFlightOps.insert(opKey)
        defer { inFlightOps.remove(opKey) }
        let before = boards[i].subscribed
        withAnimation { boards[i].subscribed = !before }
        do {
            try await send(before ? "DELETE" : "PUT", "/api/forum/boards/\(id)/subscription")
            if !before, let idx = boards.firstIndex(where: { $0.id == id }) {
                boards[idx].hasNew = false
            }
        } catch {
            if let i = boards.firstIndex(where: { $0.id == id }) {
                withAnimation { boards[i].subscribed = before }
            }
        }
    }

    func hideBoard(_ id: Int, hidden: Bool) async {
        let opKey = "hide-\(id)"
        guard !inFlightOps.contains(opKey) else { return }
        guard account != nil else {
            path.append(.login)
            return
        }
        guard let i = boards.firstIndex(where: { $0.id == id }) else { return }
        inFlightOps.insert(opKey)
        defer { inFlightOps.remove(opKey) }
        let before = boards[i].hidden
        boards[i].hidden = hidden
        do {
            try await send(hidden ? "PUT" : "DELETE", "/api/forum/boards/\(id)/hidden")
            // 熱門頁清單須重讀以反映隱藏設定
            for key in lists.keys where key.hasPrefix("/api/forum/hot") {
                lists.removeValue(forKey: key)
            }
        } catch {
            if let i = boards.firstIndex(where: { $0.id == id }) {
                boards[i].hidden = before
            }
        }
    }

    func visitBoard(_ id: Int) async {
        if let i = boards.firstIndex(where: { $0.id == id }), boards[i].hasNew {
            boards[i].hasNew = false
        }
        guard account != nil else { return }
        try? await sendQuiet("POST", "/api/forum/boards/\(id)/visit")
    }

    func edits(of id: Int) async -> [EditRecord]? {
        try? await fetch("GET", "/api/forum/posts/\(id)/edits")
    }

    func fetchUser(_ handle: String) async -> (profile: PublicProfile?, notFound: Bool) {
        do {
            let loaded: PublicProfile = try await fetchQuiet("GET", "/api/users/\(handle)")
            return (loaded, false)
        } catch let err as APIError {
            return (nil, err.status == 404)
        } catch {
            return (nil, false)
        }
    }

    func startCompose(board: Int?) {
        if canWrite() {
            composeRequest = ComposeRequest(board: board)
        }
    }

    func openPostLink(_ codeOrId: String, resetStack: Bool = false) async {
        let lower = codeOrId.lowercased()
        let openId: (Int) -> Void = { id in
            if resetStack {
                self.tab = "hot"
                self.paths["hot"] = [.post(id)]
            } else {
                self.open(id)
            }
        }
        if let cached = posts.values.first(where: { $0.code.lowercased() == lower }) {
            openId(cached.id)
            return
        }
        if let num = Int(lower), posts[num] != nil {
            openId(num)
            return
        }
        if let loaded: Post = try? await fetch("GET", "/api/forum/posts/\(lower)") {
            posts[loaded.id] = loaded
            openId(loaded.id)
        }
    }

    func openBoardLink(_ slugOrId: String, resetStack: Bool = false) async {
        if boards.isEmpty {
            await reloadBoards()
        }
        let lower = slugOrId.lowercased()
        let found = boards.first { $0.slug.lowercased() == lower } ?? Int(lower).flatMap { id in boards.first { $0.id == id } }
        guard let board = found else {
            error = "找不到這個社群。"
            return
        }
        if resetStack {
            tab = "boards"
            paths["boards"] = [.community(board.id)]
        } else {
            openBoard(board.id)
        }
    }

    func openUserLink(_ handle: String) {
        let lower = handle.lowercased()
        if let me = account?.handle.lowercased(), me == lower {
            tab = "profile"
            paths["profile"] = []
        } else {
            tab = "hot"
            paths["hot"] = [.user(lower)]
        }
    }

    func unblock(_ userId: Int) async -> Bool {
        guard (try? await send("DELETE", "/api/blocks/\(userId)")) != nil else { return false }
        lists = [:]
        deletedReplyIds = []
        // 清掉原本被標記成 blocked 的快取，讓退回貼文頁時重新讀取最新內容。
        for id in posts.keys where posts[id]?.state == "blocked" {
            posts.removeValue(forKey: id)
        }
        return true
    }

    func isTaisheHost(_ host: String) -> Bool {
        host == "taishe.tw" || host == "www.taishe.tw" ||
        host == "xn--kpr018f.tw" || host == "台社.tw" ||
        host == "xn--fizv2p.tw" || host == "臺社.tw" ||
        host == base.host?.lowercased() || host == site.host?.lowercased()
    }

    func isLegacyHotRootHost(_ host: String) -> Bool {
        host == "taishe.tw" || host == "www.taishe.tw" || host == base.host?.lowercased()
    }

    func handleLink(_ url: URL) -> OpenURLAction.Result {
        if url.scheme == "taishe", url.host == "user" {
            let handle = url.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            if !handle.isEmpty {
                openUser(handle)
                return .handled
            }
        }
        if let scheme = url.scheme?.lowercased(), scheme == "http" || scheme == "https" {
            if let host = url.host?.lowercased(), isTaisheHost(host) {
                let parts = url.pathComponents.filter { $0 != "/" }
                if (parts.isEmpty && isLegacyHotRootHost(host)) || (parts.count == 1 && parts[0] == "hot") {
                    tab = "hot"
                    paths["hot"] = []
                    return .handled
                }
                if parts.count >= 2, parts[0] == "p" {
                    let target = parts[1]
                    Task { await openPostLink(target) }
                    return .handled
                }
                if parts.count >= 2, parts[0] == "b" {
                    let target = parts[1]
                    Task { await openBoardLink(target) }
                    return .handled
                }
                if parts.count == 1, parts[0].hasPrefix("@") {
                    let handle = String(parts[0].dropFirst())
                    if !handle.isEmpty {
                        openUser(handle)
                        return .handled
                    }
                }
            }
            return .systemAction(url, prefersInApp: true)
        }
        return .systemAction
    }
}

private let linkDetector = try? NSDataDetector(types: NSTextCheckingResult.CheckingType.link.rawValue)

// 把網址與伺服器確認允許被 @ 的帳號轉成可點連結；關閉允許被 @ 的人留成純文字。
func linkedText(_ raw: String, mentions: [String]) -> AttributedString {
    var result = AttributedString(raw)
    let ns = raw as NSString
    let full = NSRange(location: 0, length: ns.length)
    if let detector = linkDetector {
        for m in detector.matches(in: raw, range: full) {
            guard let url = m.url, let scheme = url.scheme?.lowercased(),
                  scheme == "http" || scheme == "https",
                  let swiftRange = Range(m.range, in: raw),
                  let lower = AttributedString.Index(swiftRange.lowerBound, within: result),
                  let upper = AttributedString.Index(swiftRange.upperBound, within: result) else { continue }
            result[lower..<upper].link = url
            result[lower..<upper].foregroundColor = Color.skyInk
        }
    }
    guard !mentions.isEmpty else { return result }
    let allowed = Set(mentions.map { $0.lowercased() })
    for m in mentionRegex.matches(in: raw, range: full) {
        let handleRange = m.range(at: 2)
        let handle = ns.substring(with: handleRange).lowercased()
        guard allowed.contains(handle) else { continue }
        let atRange = NSRange(location: handleRange.location - 1, length: handleRange.length + 1)
        if let swiftRange = Range(atRange, in: raw),
           let lower = AttributedString.Index(swiftRange.lowerBound, within: result),
           let upper = AttributedString.Index(swiftRange.upperBound, within: result),
           result[lower..<upper].link == nil,
           let url = URL(string: "taishe://user/\(handle)") {
            result[lower..<upper].link = url
            result[lower..<upper].foregroundColor = Color.skyInk
        }
    }
    return result
}

enum Feed {
    static let saved = "/api/forum/saved"
    static let liked = "/api/forum/liked"
    static func hot(sort: HotSort, window: HotWindow) -> String {
        "/api/forum/hot?sort=\(sort.api)&window=\(window.api)"
    }
    static func board(_ id: Int, sort: BoardSort, window: TimeWindow) -> String {
        if sort == .latest {
            return "/api/forum/boards/\(id)/posts?sort=latest"
        }
        return "/api/forum/boards/\(id)/posts?sort=\(sort.api)&window=\(window.api)"
    }
    static func userPosts(_ handle: String) -> String { "/api/users/\(handle)/posts" }
    static func userReplies(_ handle: String) -> String { "/api/users/\(handle)/replies" }
}

struct PostList: View {
    let source: String
    let empty: String
    var retapTab: String?
    var boardHidden = false
    var showRootContext = false
    var fallbackTitle: String?
    var fallbackAction: (() -> Void)?
    @Environment(Session.self) private var session
    @Environment(\.scenePhase) private var phase
    @State private var loading = false
    @State private var loadFailed = false
    @State private var moreFailed = false

    private var shown: [Int] {
        session.lists[source]?.ids ?? []
    }

    var body: some View {
        let list = session.lists[source]
        let ids = shown
        ScrollViewReader { proxy in
            List {
                Group {
                    if boardHidden {
                        HStack {
                            Text("已從熱門頁隱藏")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Spacer()
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 8)
                    }

                    ForEach(ids, id: \.self) { id in
                        if let post = session.posts[id] {
                            VStack(spacing: 0) {
                                PostRow(post: post, showRootContext: showRootContext)
                                Divider()
                            }
                            .onAppear {
                                if ids.suffix(10).contains(id) {
                                    Task { await more() }
                                }
                            }
                        }
                    }
                    if list == nil {
                        if loadFailed {
                            VStack(spacing: 12) {
                                Text("無法載入貼文列表。")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                Button("重試") {
                                    Task { await initialLoad() }
                                }
                                .buttonStyle(.bordered)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 48)
                        } else {
                            Bones(rows: 6)
                        }
                    } else if list?.next != "" {
                        if moreFailed {
                            Button("載入失敗，點此重試") {
                                Task { await more() }
                            }
                            .font(.footnote)
                            .buttonStyle(.bordered)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 16)
                        } else {
                            ProgressView()
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 16)
                                .onAppear { Task { await more() } }
                        }
                    } else if !ids.isEmpty {
                        if let fallbackTitle, let fallbackAction, ids.count < 10 {
                            VStack(spacing: 10) {
                                Text("這個區間貼文較少")
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                                Button(fallbackTitle, action: fallbackAction)
                                    .buttonStyle(.bordered)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 18)
                        } else {
                            End()
                        }
                    }
                }
                .listRowBackground(Color.page)
                .listRowInsets(EdgeInsets(top: 0, leading: 0, bottom: 0, trailing: 0))
                .listRowSeparator(.hidden)
            }
            .listStyle(.plain)
            .scrollContentBackground(.hidden)
            .background(Color.page)
            .foregroundStyle(Color.ink)
            .onChange(of: session.retapCount) {
                guard let retapTab, session.retapTab == retapTab else { return }
                withAnimation(.easeOut(duration: 0.22)) {
                    if let first = ids.first {
                        proxy.scrollTo(first, anchor: .top)
                    }
                }
            }
            .overlay {
                if let list, ids.isEmpty, list.next == "" {
                    if let fallbackTitle, let fallbackAction {
                        ContentUnavailableView {
                            Label(empty, image: .comment)
                        } actions: {
                            Button(fallbackTitle, action: fallbackAction)
                                .buttonStyle(.borderedProminent)
                                .foregroundStyle(Color.onBrand)
                                .padding(.top, 12)
                        }
                    } else {
                        ContentUnavailableView {
                            Label(empty, image: .comment)
                        }
                    }
                }
            }
            .task(id: "\(source) \(session.account?.handle ?? "") \(list == nil)") {
                if list == nil {
                    await initialLoad()
                }
            }
            .onChange(of: phase) {
                if phase == .active, loadFailed {
                    Task { await initialLoad() }
                }
            }
        }
    }

    private func initialLoad() async {
        loadFailed = false
        let ok = await session.reload(source)
        if !ok && session.lists[source] == nil {
            loadFailed = true
        }
    }

    private func more() async {
        guard !loading, let next = session.lists[source]?.next, next != "" else { return }
        loading = true
        moreFailed = false
        do {
            let page = try await session.page(source, after: next)
            let have = Set(session.lists[source]?.ids ?? [])
            session.lists[source]?.ids += page.ids.filter { !have.contains($0) }
            session.lists[source]?.next = page.next
        } catch {
            if (error as? URLError)?.code != .cancelled {
                moreFailed = true
            }
        }
        loading = false
    }
}

struct HotView: View {
    @Environment(Session.self) private var session
    @AppStorage("hot.sort") private var sort = HotSort.likes
    @AppStorage("hot.window") private var window = HotWindow.day
    @AppStorage("feed.titleOnly") private var titleOnly = false

    private var source: String { Feed.hot(sort: sort, window: window) }
    private var hiddenCount: Int { session.boards.filter(\.hidden).count }
    private var allHidden: Bool { !session.boards.isEmpty && hiddenCount == session.boards.count }

    // Picker 會攤平 Section，改用 Section 配 Toggle 維持分組且不關閉選單；顏色設在 label 的 Image 上免染到選單圖示。
    @ViewBuilder
    private var filterMenu: some View {
        Section("排序方式") {
            ForEach(HotSort.allCases, id: \.self) { item in
                Toggle(isOn: Binding(get: { sort == item }, set: { if $0 { sort = item } })) {
                    Label(item.rawValue, image: item.icon)
                }
                .menuActionDismissBehavior(.disabled)
            }
        }
        Section("時間範圍") {
            ForEach(HotWindow.allCases, id: \.self) { item in
                Toggle(isOn: Binding(get: { window == item }, set: { if $0 { window = item } })) {
                    Label(item.rawValue, image: item.icon)
                }
                .menuActionDismissBehavior(.disabled)
            }
        }
        Section("列表顯示") {
            Toggle(isOn: Binding(get: { !titleOnly }, set: { if $0 { titleOnly = false } })) {
                Label("顯示內文與圖片", image: .feedFull)
            }
            .menuActionDismissBehavior(.disabled)
            Toggle(isOn: Binding(get: { titleOnly }, set: { if $0 { titleOnly = true } })) {
                Label("只顯示標題", image: .feedTitles)
            }
            .menuActionDismissBehavior(.disabled)
        }
        if session.account != nil {
            Section {
                Button(
                    hiddenCount > 0 ? "熱門頁顯示的社群（已隱藏 \(hiddenCount)）" : "熱門頁顯示的社群",
                    image: .eye
                ) {
                    session.path.append(.hiddenBoards)
                }
            }
        }
    }

    private var filterSummary: String {
        var parts = [sort.rawValue, window.rawValue]
        if titleOnly {
            parts.append("只顯示標題")
        }
        return parts.joined(separator: "・")
    }

    var body: some View {
        PostList(
            source: source,
            empty: allHidden ? "已隱藏所有社群" : (window == .day ? "近 24 小時還沒有貼文" : "這個區間還沒有貼文"),
            retapTab: "hot",
            fallbackTitle: allHidden ? "管理熱門頁顯示的社群" : (window == .day ? "查看近 7 天" : nil),
            fallbackAction: allHidden ? { session.path.append(.hiddenBoards) } : (window == .day ? { window = .week } : nil)
        )
        .refreshable {
            await session.reload(source)
        }
        .navigationTitle("熱門")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Menu {
                    filterMenu
                } label: {
                    Image(.sliders)
                        .foregroundStyle(Color.ink)
                }
                .accessibilityLabel("排序與顯示")
                .accessibilityValue(filterSummary)
            }

            ToolbarItem(placement: .principal) {
                Wordmark()
            }

            ToolbarItem(placement: .topBarTrailing) {
                Button {
                    session.startCompose(board: nil)
                } label: {
                    Image(.plus)
                        .foregroundStyle(Color.ink)
                }
                .accessibilityLabel("發文")
            }
        }
    }
}

struct CommunityView: View {
    let id: Int
    @Environment(Session.self) private var session
    @State private var sort = BoardSort.latest
    @State private var window = TimeWindow.week
    @State private var showTaisheIntro = false
    @AppStorage("feed.titleOnly") private var titleOnly = false
    @AppStorage("taishe.intro.seen") private var seenTaisheIntro = false

    private var board: Board? { session.boards.first { $0.id == id } }
    private var source: String { Feed.board(id, sort: sort, window: window) }
    private var boardURL: URL { URL(string: "https://taishe.tw/b/\(board?.publicSlug ?? String(id))")! }

    private var filterSummary: String {
        var parts = [sort.rawValue]
        if sort != .latest {
            parts.append(window.rawValue)
        }
        if titleOnly {
            parts.append("只顯示標題")
        }
        return parts.joined(separator: "・")
    }

    @ViewBuilder
    private func boardMenu(name: String) -> some View {
        Section("排序方式") {
            ForEach(BoardSort.allCases, id: \.self) { item in
                Toggle(isOn: Binding(get: { sort == item }, set: { if $0 { sort = item } })) {
                    Label(item.rawValue, image: item.icon)
                }
                .menuActionDismissBehavior(.disabled)
            }
        }
        if sort != .latest {
            Section("時間範圍") {
                ForEach(TimeWindow.allCases, id: \.self) { item in
                    Toggle(isOn: Binding(get: { window == item }, set: { if $0 { window = item } })) {
                        Label(item.rawValue, image: item.icon)
                    }
                    .menuActionDismissBehavior(.disabled)
                }
            }
        }
        Section("列表顯示") {
            Toggle(isOn: Binding(get: { !titleOnly }, set: { if $0 { titleOnly = false } })) {
                Label("顯示內文與圖片", image: .feedFull)
            }
            .menuActionDismissBehavior(.disabled)
            Toggle(isOn: Binding(get: { titleOnly }, set: { if $0 { titleOnly = true } })) {
                Label("只顯示標題", image: .feedTitles)
            }
            .menuActionDismissBehavior(.disabled)
        }
        Section {
            if let board {
                Button(board.subscribed ? "取消訂閱" : "訂閱社群", image: board.subscribed ? .starFill : .star) {
                    Task { await session.subscribe(id) }
                }
            }
            ShareLink(item: boardURL, subject: Text("\(name)｜台社")) {
                Label("分享這個社群", image: .share)
            }
            Button("拷貝社群連結", image: .copy) {
                UIPasteboard.general.string = boardURL.absoluteString
                session.showToast("已拷貝連結")
            }
            if session.account != nil, let board {
                Button(
                    board.hidden ? "恢復在熱門頁顯示" : "從熱門頁隱藏這個社群",
                    image: board.hidden ? .eye : .eyeSlash
                ) {
                    Task { await session.hideBoard(id, hidden: !board.hidden) }
                }
            }
        }
    }

    var body: some View {
        let name = board?.name ?? ""
        let isFiltered = sort != .latest && window != .all
        PostList(
            source: source,
            empty: isFiltered ? "這個區間還沒有貼文" : "這個社群還沒有貼文",
            boardHidden: board?.hidden == true,
            fallbackTitle: isFiltered ? "查看全部時間" : nil,
            fallbackAction: isFiltered ? { window = .all } : nil
        )
        .environment(\.board, id)
        .refreshable { await session.reload(source) }
        .sensoryFeedback(.selection, trigger: board?.subscribed)
        .navigationTitle(name)
        .navigationBarTitleDisplayMode(.inline)
        .task(id: id) {
            await session.visitBoard(id)
        }
        .onAppear {
            if id == 1 && !seenTaisheIntro {
                seenTaisheIntro = true
                showTaisheIntro = true
            }
        }
        .sheet(isPresented: $showTaisheIntro) {
            TaisheIntroSheet()
                .onAppear { session.sheets += 1 }
                .onDisappear { session.sheets -= 1 }
        }
        .onChange(of: session.dismissSheetSignal) { showTaisheIntro = false }
        .toolbar {
            ToolbarItem(placement: .principal) {
                if id == 1 {
                    Button {
                        showTaisheIntro = true
                    } label: {
                        HStack(spacing: 6) {
                            Logo(board: id, size: 24)
                            Text(name)
                                .font(.headline)
                                .foregroundStyle(Color.ink)
                            Image(.chevronDown)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .accessibilityHidden(true)
                        }
                        .frame(minHeight: 44)
                        .contentShape(.rect)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("\(name)，點一下查看社群說明")
                } else {
                    HStack(spacing: 8) {
                        Logo(board: id, size: 24)
                        Text(name)
                            .font(.headline)
                    }
                }
            }
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button {
                    session.startCompose(board: id)
                } label: {
                    Image(.plus)
                        .foregroundStyle(Color.ink)
                }
                .accessibilityLabel("在\(name)發文")
                Menu {
                    boardMenu(name: name)
                } label: {
                    Image(.sliders)
                        .foregroundStyle(Color.ink)
                }
                .accessibilityLabel("排序與顯示")
                .accessibilityValue(filterSummary)
            }
        }
    }
}

private struct TaisheIntroSheet: View {
    @Environment(\.dismiss) private var dismiss

    private static let items: [(icon: ImageResource, title: String, detail: String)] = [
        (.bell, "平台公告", "版本更新、系統維護與重要消息都會發布在這裡。"),
        (.plusBubble, "提議開新社群", "想新增獨立主題版，可以在這裡提案讓大家討論。"),
        (.comment, "問題回報與建議", "遇到錯誤、操作不順或有功能想法，歡迎直接發文回饋。"),
        (.shield, "規範修訂與站務討論", "社群規範修訂會先在這裡公開提案，一起討論調整。"),
    ]

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(spacing: 22) {
                    VStack(spacing: 8) {
                        Logo(board: 1, size: 46)
                        Text("關於「台社」")
                            .font(.title2.bold())
                            .foregroundStyle(Color.ink)
                        Text("這裡是台社的站務與公開討論空間，所有已驗證帳號都可以發文回饋或參與討論。")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .lineHeight(.multiple(factor: 1.4))
                    }
                    .padding(.top, 24)

                    VStack(alignment: .leading, spacing: 18) {
                        ForEach(Self.items, id: \.title) { item in
                            HStack(alignment: .top, spacing: 14) {
                                Image(item.icon)
                                    .font(.body)
                                    .foregroundStyle(Color.ink)
                                    .frame(width: 38, height: 38)
                                    .background(Color(UIColor.secondarySystemBackground), in: .circle)
                                    .accessibilityHidden(true)
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(item.title)
                                        .font(.subheadline.weight(.semibold))
                                        .foregroundStyle(Color.ink)
                                    Text(item.detail)
                                        .font(.footnote)
                                        .foregroundStyle(.secondary)
                                        .lineHeight(.multiple(factor: 1.4))
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                            }
                        }
                    }
                }
                .padding(.horizontal, 24)
                .padding(.bottom, 16)
            }
            .scrollBounceBehavior(.basedOnSize)

            Button {
                dismiss()
            } label: {
                Text("知道了")
                    .fontWeight(.semibold)
                    .foregroundStyle(Color.onBrand)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .buttonSizing(.flexible)
            .padding(.horizontal, 24)
            .padding(.top, 8)
            .padding(.bottom, 16)
        }
        .background(Color.page)
        .presentationDetents([.height(540), .large])
        .presentationDragIndicator(.visible)
    }
}

struct Bones: View {
    let rows: Int
    @State private var swept = false
    @Environment(\.accessibilityReduceMotion) private var still

    var body: some View {
        let bones = VStack(spacing: 20) {
            ForEach(0..<rows, id: \.self) { _ in
                HStack(alignment: .top, spacing: 10) {
                    Circle()
                        .frame(width: Avatar.small, height: Avatar.small)
                    VStack(alignment: .leading, spacing: 8) {
                        Capsule()
                            .frame(width: 96, height: 11)
                        Capsule()
                            .frame(height: 13)
                        Capsule()
                            .frame(width: 180, height: 11)
                    }
                }
            }
        }
        .padding(.vertical, 14)
        .padding(.horizontal, 16)
        bones
            .foregroundStyle(.quaternary)
            .overlay {
                GeometryReader { box in
                    LinearGradient(colors: [.clear, Color.primary.opacity(0.08), .clear], startPoint: .leading, endPoint: .trailing)
                        .frame(width: box.size.width * 0.6)
                        .offset(x: swept ? box.size.width : -box.size.width * 0.6)
                }
                .mask(bones)
            }
            .accessibilityElement()
            .accessibilityLabel("正在載入")
            .onAppear {
                if !still {
                    withAnimation(.linear(duration: 1.5).repeatForever(autoreverses: false)) { swept = true }
                }
            }
    }
}

struct End: View {
    var body: some View {
        VStack(spacing: 6) {
            Image(.check)
                .imageScale(.medium)
                .accessibilityHidden(true)
            Text("沒有更多內容")
                .font(.footnote)
        }
        .foregroundStyle(.secondary)
        .frame(maxWidth: .infinity)
        .padding(.vertical, 20)
        .accessibilityElement(children: .combine)
    }
}

struct RemotePhoto: View {
    let name: String
    var width: CGFloat?
    var height: CGFloat?
    @Environment(Session.self) private var session
    @State private var loaded: UIImage?
    @State private var failed = false

    var body: some View {
        Group {
            if let img = session.cached(name) ?? loaded {
                Image(uiImage: img)
                    .resizable()
                    .scaledToFill()
                    .accessibilityIgnoresInvertColors()
            } else if failed {
                ZStack {
                    Rectangle().fill(.quaternary)
                    Image(.photo)
                        .foregroundStyle(.secondary)
                        .accessibilityHidden(true)
                }
                .onTapGesture {
                    Task { await fetchPhoto() }
                }
            } else {
                Rectangle()
                    .fill(.quaternary)
            }
        }
        .animation(.easeOut(duration: 0.2), value: loaded)
        .frame(width: width, height: height)
        .clipped()
        .task(id: name) {
            loaded = nil
            failed = false
            if !name.isEmpty, session.cached(name) == nil {
                await fetchPhoto()
            }
        }
    }

    private func fetchPhoto() async {
        failed = false
        if let img = await session.image(name) {
            loaded = img
        } else {
            failed = true
        }
    }
}

struct PhotoStrip: View {
    let photos: [Photo]
    var compact = false
    @Namespace private var zoom
    @State private var viewing = false
    @State private var current = ""

    var body: some View {
        Group {
            if photos.count == 1, let first = photos.first {
                let ratio = first.height > 0 ? min(max(CGFloat(first.width) / CGFloat(first.height), 0.75), 1.8) : 1.33
                Button {
                    current = first.id
                    viewing = true
                } label: {
                    Color.clear
                        .aspectRatio(ratio, contentMode: .fit)
                        .frame(maxHeight: compact ? 260 : .infinity)
                        .overlay {
                            RemotePhoto(name: first.name)
                        }
                        .clipShape(.rect(cornerRadius: 10))
                        .overlay {
                            RoundedRectangle(cornerRadius: 10)
                                .strokeBorder(Color.photoBorder, lineWidth: 0.5)
                        }
                        .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .matchedTransitionSource(id: first.id, in: zoom)
                .accessibilityAddTraits(.isImage)
                .accessibilityLabel("附加圖片，點一下放大檢視")
            } else {
                // 橫滑列左右伸到螢幕邊，第一張對齊文字、下一張露出一截。
                let leading: CGFloat = compact ? 16 + Avatar.small + 10 : 16
                ScrollViewReader { proxy in
                    ScrollView(.horizontal) {
                        HStack(spacing: 8) {
                            ForEach(Array(photos.enumerated()), id: \.element.id) { idx, ph in
                                let height: CGFloat = compact ? 180 : 240
                                let ratio = ph.height > 0 ? min(max(CGFloat(ph.width) / CGFloat(ph.height), 0.75), 1.25) : 1
                                Button {
                                    current = ph.id
                                    viewing = true
                                } label: {
                                    RemotePhoto(name: ph.name, width: height * ratio, height: height)
                                        .clipShape(.rect(cornerRadius: 10))
                                        .overlay {
                                            RoundedRectangle(cornerRadius: 10)
                                                .strokeBorder(Color.photoBorder, lineWidth: 0.5)
                                        }
                                        .contentShape(.rect)
                                }
                                .buttonStyle(.plain)
                                .matchedTransitionSource(id: ph.id, in: zoom)
                                .accessibilityAddTraits(.isImage)
                                .accessibilityLabel("第 \(idx + 1) 張圖片，點一下放大檢視")
                            }
                        }
                        .scrollTargetLayout()
                    }
                    .scrollTargetBehavior(.viewAligned)
                    .scrollIndicators(.hidden)
                    .contentMargins(.leading, leading, for: .scrollContent)
                    .contentMargins(.trailing, 16, for: .scrollContent)
                    .padding(.leading, -leading)
                    .padding(.trailing, -16)
                    .onChange(of: current) { proxy.scrollTo(current) }
                }
            }
        }
        .fullScreenCover(isPresented: $viewing) {
            PhotoLightbox(photos: photos, current: $current)
                .navigationTransition(.zoom(sourceID: current, in: zoom))
        }
    }
}

struct PhotoLightbox: View {
    let photos: [Photo]
    @Binding var current: String
    @Environment(Session.self) private var session
    @Environment(\.dismiss) private var dismiss
    @State private var loadedImages: [String: UIImage] = [:]

    var body: some View {
        NavigationStack {
            TabView(selection: $current) {
                ForEach(Array(photos.enumerated()), id: \.element.id) { index, photo in
                    LightboxImage(
                        name: photo.name,
                        label: photos.count > 1 ? "第 \(index + 1) 張圖片，共 \(photos.count) 張" : "附加圖片",
                        current: photo.id == current
                    ) { img in
                        loadedImages[photo.name] = img
                    }
                    .ignoresSafeArea()
                }
            }
            .tabViewStyle(.page(indexDisplayMode: .never))
            .ignoresSafeArea()
            .background(.black)
            .navigationBarTitleDisplayMode(.inline)
            .toolbarBackgroundVisibility(.hidden, for: .navigationBar)
            .toolbarColorScheme(.dark, for: .navigationBar)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .close) { dismiss() }
                }
                if photos.count > 1, let index = photos.firstIndex(where: { $0.id == current }) {
                    ToolbarItem(placement: .principal) {
                        Text("\(index + 1) / \(photos.count)")
                            .font(.subheadline.weight(.medium))
                            .monospacedDigit()
                            .foregroundStyle(.white)
                    }
                }
                if let uiImage = session.cached(current) ?? loadedImages[current] {
                    ToolbarItem(placement: .topBarTrailing) {
                        ShareLink(item: Image(uiImage: uiImage), preview: SharePreview("台社圖片", image: Image(uiImage: uiImage))) {
                            Label("儲存或分享圖片", image: .share)
                        }
                    }
                }
            }
        }
        .environment(\.colorScheme, .dark)
        .onAppear { session.sheets += 1 }
        .onDisappear { session.sheets -= 1 }
        .onChange(of: session.dismissSheetSignal) { dismiss() }
        .accessibilityAction(.escape) { dismiss() }
    }
}

private struct LightboxImage: View {
    let name: String
    let label: String
    let current: Bool
    let onLoaded: (UIImage) -> Void
    @Environment(Session.self) private var session
    @State private var image: UIImage?
    @State private var failed = false

    var body: some View {
        Group {
            if let img = session.cached(name) ?? image {
                ZoomableImage(image: img, current: current)
                    .accessibilityElement()
                    .accessibilityLabel(label)
                    .accessibilityAddTraits(.isImage)
            } else if failed {
                VStack(spacing: 12) {
                    Text("無法載入圖片。")
                        .font(.subheadline)
                        .foregroundStyle(.white.opacity(0.85))
                    Button("重試") {
                        Task { await load() }
                    }
                    .buttonStyle(.bordered)
                    .tint(.white)
                }
            } else {
                ProgressView().tint(.white)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .task(id: name) {
            image = nil
            failed = false
            if session.cached(name) == nil {
                await load()
            }
        }
    }

    private func load() async {
        failed = false
        if let loaded = await session.image(name) {
            image = loaded
            onLoaded(loaded)
        } else {
            failed = true
        }
    }
}

// 縮放、慣性、回彈與邊界都交給 UIScrollView，SwiftUI 沒有對應的元件。
private struct ZoomableImage: UIViewRepresentable {
    let image: UIImage
    let current: Bool

    func makeUIView(context: Context) -> Scroller { Scroller(image) }

    func updateUIView(_ view: Scroller, context: Context) {
        if !current { view.zoomScale = 1 }
    }

    final class Scroller: UIScrollView, UIScrollViewDelegate {
        private let picture: UIImageView
        private var fitted = CGSize.zero

        init(_ image: UIImage) {
            picture = UIImageView(image: image)
            super.init(frame: .zero)
            picture.accessibilityIgnoresInvertColors = true
            addSubview(picture)
            delegate = self
            maximumZoomScale = 4
            showsVerticalScrollIndicator = false
            showsHorizontalScrollIndicator = false
            contentInsetAdjustmentBehavior = .never
            let tap = UITapGestureRecognizer(target: self, action: #selector(toggle))
            tap.numberOfTapsRequired = 2
            addGestureRecognizer(tap)
        }

        required init?(coder: NSCoder) { fatalError() }

        override func layoutSubviews() {
            super.layoutSubviews()
            if fitted != bounds.size, let size = picture.image?.size {
                fitted = bounds.size
                zoomScale = 1
                let scale = min(bounds.width / size.width, bounds.height / size.height)
                picture.frame.size = CGSize(width: size.width * scale, height: size.height * scale)
                contentSize = picture.frame.size
            }
            picture.center = CGPoint(x: max(contentSize.width, bounds.width) / 2, y: max(contentSize.height, bounds.height) / 2)
        }

        func viewForZooming(in scrollView: UIScrollView) -> UIView? { picture }

        @objc private func toggle(_ tap: UITapGestureRecognizer) {
            if zoomScale > 1 {
                setZoomScale(1, animated: true)
            } else {
                let point = tap.location(in: picture)
                let size = CGSize(width: bounds.width / 2.5, height: bounds.height / 2.5)
                zoom(to: CGRect(x: point.x - size.width / 2, y: point.y - size.height / 2, width: size.width, height: size.height), animated: true)
            }
        }
    }
}

enum ThreadLine {
    case none, down, up, through
}

struct PostRow: View {
    let post: Post
    var origin: String?
    var threadLine: ThreadLine = .none
    var showRootContext = false
    @Environment(Session.self) private var session
    @Environment(\.openURL) private var openURL
    @AppStorage("feed.titleOnly") private var titleOnly = false
    @State private var menuAction: PostMenuAction?

    private var compact: Bool {
        titleOnly && post.parentId == 0 && !post.title.isEmpty
    }

    var body: some View {
        let topPad: CGFloat = compact ? 10 : 12
        let connectsDown = threadLine == .down || threadLine == .through
        let connectsUp = threadLine == .up || threadLine == .through
        HStack(alignment: .top, spacing: 10) {
            if post.state == "active", let handle = post.author {
                Button {
                    session.openUser(handle)
                } label: {
                    Avatar(name: post.avatar)
                }
                .buttonStyle(.plain)
                .accessibilityHidden(true)
            } else {
                Avatar(name: "")
            }
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 6) {
                    Byline(post: post, origin: origin)
                    if compact, post.state == "active", !post.photos.isEmpty {
                        HStack(spacing: 3) {
                            Image(.photo)
                                .font(.caption2)
                            Text("\(post.photos.count)")
                                .font(.caption2)
                                .monospacedDigit()
                        }
                        .foregroundStyle(Color.secondary)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1.5)
                        .background(.quaternary, in: .capsule)
                        .layoutPriority(1)
                        .accessibilityLabel("附有 \(post.photos.count) 張圖片")
                    }
                    Spacer(minLength: 0)
                }

                if showRootContext, post.parentId != 0, !post.rootTitle.isEmpty {
                    Text("回覆《\(post.rootTitle)》")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .padding(.top, 3)
                }

                if post.state == "active" {
                    VStack(alignment: .leading, spacing: 4) {
                        if post.parentId == 0, !post.title.isEmpty {
                            Text(linkedText(post.title, mentions: post.mentions))
                                .font(.headline.weight(.bold))
                                .foregroundStyle(Color.ink)
                                .lineHeight(.multiple(factor: 1.28))
                                .multilineTextAlignment(.leading)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        if !compact, !post.text.isEmpty {
                            Text(linkedText(post.text, mentions: post.mentions))
                                .font(post.parentId == 0 ? .subheadline : .callout)
                                .foregroundStyle(post.parentId == 0 ? Color.secondary : Color.ink)
                                .lineHeight(.multiple(factor: post.parentId == 0 ? 1.40 : 1.44))
                                .lineLimit(post.parentId == 0 ? 3 : 8)
                                .multilineTextAlignment(.leading)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                    .padding(.top, compact ? 3 : 4)
                    .environment(\.openURL, OpenURLAction { url in
                        session.handleLink(url)
                    })
                    // 整列的點按手勢 VoiceOver 看不到，由標題和內文這一塊代表整則貼文。
                    .accessibilityElement(children: .combine)
                    .accessibilityAddTraits(.isButton)
                    .accessibilityHint("開啟\(post.what)")
                    .accessibilityAction { session.open(post.id) }
                    .accessibilityHidden(post.title.isEmpty && post.text.isEmpty)

                    if !compact, !post.photos.isEmpty {
                        PhotoStrip(photos: post.photos, compact: true)
                            .padding(.top, 8)
                    }

                    if !compact, !post.disputeNote.isEmpty {
                        Text(post.disputeNote)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color(UIColor.secondarySystemBackground), in: .rect(cornerRadius: 10))
                            .padding(.top, 8)
                    }

                    if !compact, post.editedAt != nil {
                        Text("已編輯")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .padding(.top, 4)
                    }

                    HStack(spacing: 12) {
                        LikeButton(post: post)
                        Button {
                            session.open(post.id)
                        } label: {
                            Count(symbol: .comment, count: post.replies)
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel("留言")
                        .accessibilityValue("\(post.replies)")
                        SaveButton(post: post)
                        Spacer(minLength: 0)
                        PostMoreButton(post: post, action: $menuAction)
                    }
                    .padding(.top, compact ? 0 : 2)
                } else {
                    shellBody
                        .padding(.top, 4)
                }
            }
        }
        .padding(.top, topPad)
        .padding(.bottom, connectsDown ? 2 : (compact ? 2 : 4))
        .padding(.horizontal, 16)
        .contentShape(.rect)
        .onTapGesture {
            if post.state == "active" || post.replies > 0 {
                session.open(post.id)
            }
        }
        .background(alignment: .topLeading) {
            if connectsUp || connectsDown {
                ZStack(alignment: .topLeading) {
                    if connectsUp {
                        Rectangle()
                            .fill(Color(UIColor.separator))
                            .frame(width: 1.5, height: max(0, topPad - 4))
                    }
                    if connectsDown {
                        Rectangle()
                            .fill(Color(UIColor.separator))
                            .frame(width: 1.5)
                            .padding(.top, topPad + Avatar.small + 4)
                    }
                }
                .offset(x: 16 + Avatar.small / 2 - 0.75)
            }
        }
        .modifier(PostMenuModifier(post: post, action: $menuAction))
        .onChange(of: session.dismissSheetSignal) {
            menuAction = nil
        }
    }

    @ViewBuilder
    private var shellBody: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(shellText(for: post.state, rule: post.removedRule))
                .font(.subheadline)
                .foregroundStyle(.secondary)
            if post.state == "removed", !post.removedCode.isEmpty {
                Button {
                    openURL(session.casesURL(caseCode: post.removedCode), prefersInApp: true)
                } label: {
                    Label("違規處置紀錄（\(post.removedCode)）", image: .post)
                        .font(.caption)
                }
                .buttonStyle(.borderless)
                .tint(Color.skyInk)
            }
            HStack(spacing: 12) {
                if post.replies > 0 {
                    Button {
                        session.open(post.id)
                    } label: {
                        Count(symbol: .comment, count: post.replies)
                            .foregroundStyle(Color.secondary)
                    }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("查看底下留言")
                    .accessibilityValue("\(post.replies)")
                }
                if post.saved {
                    Button("取消儲存") {
                        Task { await session.save(post.id) }
                    }
                    .font(.caption)
                    .buttonStyle(.borderless)
                    .tint(Color.skyInk)
                }
            }
        }
    }
}

func shellText(for state: String, rule: String = "") -> String {
    switch state {
    case "removed":
        if rule == "發錯主題版" {
            return "此貼文因發錯主題版已移除"
        }
        return rule.isEmpty ? "此內容因違反社群規範已移除" : "此內容因違反\(rule)已移除"
    case "hidden": return "此內容目前暫時隱藏審核中"
    case "suspended": return "此帳號已停權，內容已隱藏"
    case "blocked": return "已封鎖帳號的內容"
    default: return "已刪除"
    }
}

// 頂替作者名字的短標籤。
func shortShellLabel(_ state: String) -> String {
    switch state {
    case "removed": "已移除"
    case "hidden": "審核中"
    case "suspended": "已停權"
    case "blocked": "已封鎖"
    default: "已刪除"
    }
}

struct Avatar: View {
    static let small: CGFloat = 34

    let name: String
    var size = Avatar.small
    @Environment(Session.self) private var session
    @State private var loaded: UIImage?

    var body: some View {
        Group {
            if let image = session.cached(name) ?? loaded {
                Image(uiImage: image)
                    .resizable()
                    .scaledToFill()
                    .accessibilityIgnoresInvertColors()
            } else {
                Image(.personFill)
                    .resizable()
                    .scaledToFit()
                    .padding(size * 0.24)
                    .foregroundStyle(.secondary)
                    .background(.quaternary)
            }
        }
        .frame(width: size, height: size)
        .clipShape(.circle)
        .overlay {
            Circle()
                .strokeBorder(Color.photoBorder, lineWidth: 0.5)
        }
        .accessibilityHidden(true)
        .task(id: name) {
            loaded = name.isEmpty ? nil : await session.image(name)
        }
    }
}

extension EnvironmentValues {
    @Entry var board: Int?
}

struct Byline: View {
    let post: Post
    var origin: String?
    @Environment(Session.self) private var session
    @Environment(\.board) private var here

    var body: some View {
        HStack(spacing: 5) {
            if post.state == "active", let author = post.author {
                Button {
                    session.openUser(author)
                } label: {
                    HStack(spacing: 4) {
                        if !post.authorName.isEmpty {
                            Text(post.authorName)
                                .font(.footnote.weight(.medium))
                                .foregroundStyle(Color.ink)
                                .lineLimit(1)
                                .layoutPriority(0.8)
                            Text("@\(author)")
                                .font(.caption)
                                .foregroundStyle(Color.secondary)
                                .lineLimit(1)
                        } else {
                            Text("@\(author)")
                                .font(.footnote.weight(.medium))
                                .foregroundStyle(Color.ink)
                                .lineLimit(1)
                                .layoutPriority(0.8)
                        }
                    }
                }
                .buttonStyle(.plain)

                if post.isAuthor || (post.parentId != 0 && author == origin) {
                    Text("作者")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(Color.secondary)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1.5)
                        .background(.quaternary, in: .capsule)
                        .layoutPriority(1)
                }
            } else {
                Text(shortShellLabel(post.state))
                    .font(.footnote)
            }

            if post.parentId == 0, post.boardId != here, let board = session.boards.first(where: { $0.id == post.boardId }) {
                Image(.chevronRight)
                    .font(.caption2)
                    .foregroundStyle(Color.secondary.opacity(0.65))
                    .accessibilityHidden(true)
                Button {
                    session.openBoard(board.id)
                } label: {
                    HStack(spacing: 3) {
                        Logo(board: board.id, size: 15)
                        Text(board.name)
                    }
                }
                .buttonStyle(.plain)
                .font(.footnote.weight(.medium))
                .foregroundStyle(Color.secondary)
                .layoutPriority(1)
            }

            Text(post.createdAt, format: .relative(presentation: .numeric))
                .font(.caption)
                .foregroundStyle(Color.secondary)
                .layoutPriority(1)
        }
        .foregroundStyle(post.state == "active" ? AnyShapeStyle(Color.ink) : AnyShapeStyle(Color.secondary))
    }
}

extension Color {
    static let coral = Color(red: 0xE8 / 255, green: 0x6A / 255, blue: 0x64 / 255)
    static let skyBlue = Color(red: 0x51 / 255, green: 0x9A / 255, blue: 0xCA / 255)
    static let dawnGold = Color(red: 0xF1 / 255, green: 0xBE / 255, blue: 0x70 / 255)
    static let page = Color(UIColor { $0.userInterfaceStyle == .dark ? UIColor(red: 0x12 / 255, green: 0x12 / 255, blue: 0x14 / 255, alpha: 1) : .systemBackground })
    // 深色模式與 page 同底色，卡片底改用 Color(UIColor.secondarySystemBackground)
    static let groupedPage = Color(UIColor { $0.userInterfaceStyle == .dark ? UIColor(red: 0x12 / 255, green: 0x12 / 255, blue: 0x14 / 255, alpha: 1) : .systemGroupedBackground })
    // 淺色下用淡黑內框、深色下用淡白內框，只在圖片邊緣貼近背景色時顯出界線，不干擾高對比照片。
    static let photoBorder = Color(UIColor { trait in
        if trait.userInterfaceStyle == .dark {
            return UIColor(white: 1, alpha: trait.accessibilityContrast == .high ? 0.30 : 0.16)
        }
        return UIColor(white: 0, alpha: trait.accessibilityContrast == .high ? 0.25 : 0.12)
    })
    static let ink = Color(UIColor { trait in
        if trait.userInterfaceStyle == .dark {
            return trait.accessibilityContrast == .high ? .white : UIColor(red: 0xEA / 255, green: 0xEA / 255, blue: 0xEE / 255, alpha: 1)
        }
        return trait.accessibilityContrast == .high ? .black : .label
    })
    static let brand = Color(.accent)
    static let onBrand = Color(UIColor { $0.userInterfaceStyle == .dark ? UIColor(red: 0x12 / 255, green: 0x12 / 255, blue: 0x14 / 255, alpha: 1) : .white })
    static let coralText = Color(UIColor { trait in
        if trait.userInterfaceStyle == .dark {
            return trait.accessibilityContrast == .high ? UIColor(red: 0xFF / 255, green: 0xA8 / 255, blue: 0xA3 / 255, alpha: 1) : UIColor(red: 0xF2 / 255, green: 0x84 / 255, blue: 0x7E / 255, alpha: 1)
        }
        return trait.accessibilityContrast == .high ? UIColor(red: 0x99 / 255, green: 0x25 / 255, blue: 0x20 / 255, alpha: 1) : UIColor(red: 0xC4 / 255, green: 0x42 / 255, blue: 0x3C / 255, alpha: 1)
    })
    static let amberInk = Color(UIColor { trait in
        if trait.userInterfaceStyle == .dark {
            return trait.accessibilityContrast == .high ? UIColor(red: 0xFF / 255, green: 0xD0 / 255, blue: 0x80 / 255, alpha: 1) : UIColor(red: 0xFF / 255, green: 0xB3 / 255, blue: 0x40 / 255, alpha: 1)
        }
        return trait.accessibilityContrast == .high ? UIColor(red: 0x70 / 255, green: 0x36 / 255, blue: 0x00 / 255, alpha: 1) : UIColor(red: 0x9A / 255, green: 0x4D / 255, blue: 0x00 / 255, alpha: 1)
    })
    // 驗證標示用灰綠避開政黨鮮綠，且只出現於個人頁，不在貼文與留言旁重複掛章
    static let verifiedInk = Color(UIColor { trait in
        if trait.userInterfaceStyle == .dark {
            return trait.accessibilityContrast == .high ? UIColor(red: 0xE1 / 255, green: 0xF5 / 255, blue: 0xE0 / 255, alpha: 1) : UIColor(red: 0xC8 / 255, green: 0xDF / 255, blue: 0xC7 / 255, alpha: 1)
        }
        return trait.accessibilityContrast == .high ? UIColor(red: 0x1B / 255, green: 0x38 / 255, blue: 0x1A / 255, alpha: 1) : UIColor(red: 0x2B / 255, green: 0x4A / 255, blue: 0x2A / 255, alpha: 1)
    })
    static let skyInk = Color(UIColor { trait in
        if trait.userInterfaceStyle == .dark {
            return trait.accessibilityContrast == .high ? UIColor(red: 0xC2 / 255, green: 0xE4 / 255, blue: 0xFF / 255, alpha: 1) : UIColor(red: 0x9F / 255, green: 0xD0 / 255, blue: 0xF2 / 255, alpha: 1)
        }
        return trait.accessibilityContrast == .high ? UIColor(red: 0x0E / 255, green: 0x3A / 255, blue: 0x5B / 255, alpha: 1) : UIColor(red: 0x1A / 255, green: 0x4E / 255, blue: 0x73 / 255, alpha: 1)
    })
}

struct Count: View {
    let symbol: ImageResource
    let count: Int
    var symbolColor: Color?
    var textColor: Color?

    var body: some View {
        HStack(spacing: 6) {
            Image(symbol)
                .font(.title3)
                .foregroundStyle(symbolColor ?? Color.secondary)
            if count > 0 {
                Text("\(count)")
                    .font(.subheadline)
                    .monospacedDigit()
                    .foregroundStyle(textColor ?? symbolColor ?? Color.secondary)
                    .contentTransition(.numericText(value: Double(count)))
            }
        }
        .frame(minWidth: 44, minHeight: 44, alignment: .leading)
        .contentShape(.rect)
    }
}

struct LikeButton: View {
    let post: Post
    @Environment(Session.self) private var session

    var body: some View {
        Button {
            Task { await session.like(post.id) }
        } label: {
            Count(
                symbol: post.liked ? .heartFill : .heart,
                count: post.likes,
                symbolColor: post.liked ? Color.coral : Color.secondary,
                textColor: post.liked ? Color.coralText : Color.secondary
            )
            .symbolEffect(.bounce, value: post.liked)
        }
        .buttonStyle(.borderless)
        .disabled(post.state != "active" || post.threadLocked)
        .animation(.default, value: post.likes)
        .sensoryFeedback(.selection, trigger: post.liked)
        .accessibilityLabel(post.liked ? "收回愛心" : "愛心")
        .accessibilityValue("\(post.likes)")
    }
}

struct SaveButton: View {
    let post: Post
    @Environment(Session.self) private var session

    var body: some View {
        Button {
            Task { await session.save(post.id) }
        } label: {
            Image(post.saved ? .bookmarkFill : .bookmark)
                .font(.title3)
                .frame(minWidth: 44, minHeight: 44, alignment: .leading)
                .contentShape(.rect)
                .foregroundStyle(post.saved ? Color.brand : Color.secondary)
        }
        .buttonStyle(.borderless)
        .disabled(post.state != "active" && !post.saved)
        .sensoryFeedback(.selection, trigger: post.saved)
        .accessibilityLabel(post.saved ? "取消儲存" : "儲存")
    }
}

struct EditHistoryView: View {
    let postId: Int
    @Environment(Session.self) private var session
    @Environment(\.dismiss) private var dismiss
    @State private var records: [EditRecord]?
    @State private var failed = false

    var body: some View {
        NavigationStack {
            List {
                if let records, !records.isEmpty {
                    ForEach(records) { rec in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text("編輯於 \(rec.editedAt.formatted(date: .long, time: .shortened))・以下為修改前內容")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                if rec.mediaChanged {
                                    Text("已更換或移除圖片")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(.quaternary, in: .capsule)
                                }
                            }
                            if !rec.title.isEmpty {
                                Text(rec.title)
                                    .font(.subheadline.weight(.semibold))
                                    .textSelection(.enabled)
                            }
                            if !rec.text.isEmpty {
                                Text(rec.text)
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                                    .textSelection(.enabled)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                } else if failed {
                    VStack(spacing: 12) {
                        Text("無法載入編輯紀錄。")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        Button("重試") {
                            Task { await load() }
                        }
                        .buttonStyle(.bordered)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 32)
                    .listRowBackground(Color.clear)
                } else if records == nil {
                    HStack(spacing: 8) {
                        ProgressView()
                        Text("讀取中…").foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 24)
                    .listRowBackground(Color.clear)
                }
            }
            .scrollContentBackground(.hidden)
            .background(Color.groupedPage)
            .overlay {
                if records?.isEmpty == true {
                    ContentUnavailableView {
                        Label("沒有公開的編輯紀錄", image: .edit)
                    }
                }
            }
            .navigationTitle("編輯紀錄")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    GlassConfirmButton(title: "完成", ready: true, sending: false) {
                        dismiss()
                    }
                }
            }
            .task { await load() }
        }
        .errorAlert(sheet: true)
    }

    private func load() async {
        failed = false
        if let fresh = await session.edits(of: postId) {
            records = fresh
        } else {
            failed = true
        }
    }
}

struct PostView: View {
    let id: Int
    var initialOrder: ReplyOrder? = nil
    @Environment(Session.self) private var session
    @Environment(\.openURL) private var openURL
    @State private var replies: [Int] = []
    @State private var next: String?
    @State private var loading = false
    @State private var postFailed = false
    @State private var moreFailed = false
    @State private var replying: Post?
    @State private var order: ReplyOrder?
    @State private var showEdits = false
    @State private var menuAction: PostMenuAction?
    @State private var loadedKey = ""
    @State private var ancestorIds: [Int] = []
    @State private var ancestorsExpanded = false
    @State private var scrolledToFocus = false

    init(id: Int, initialOrder: ReplyOrder? = nil) {
        self.id = id
        self.initialOrder = initialOrder
        _order = State(initialValue: initialOrder)
    }

    private var defaultOrder: ReplyOrder {
        (session.posts[id]?.parentId ?? 0) == 0 ? .likes : .oldest
    }
    private var activeOrder: ReplyOrder { order ?? defaultOrder }

    private var displayedAncestors: [Int] {
        if !ancestorIds.isEmpty { return ancestorIds }
        var chain: [Int] = []
        var cur = session.posts[id]?.parentId ?? 0
        var seen: Set<Int> = [id]
        while cur != 0, !seen.contains(cur), let up = session.posts[cur] {
            seen.insert(cur)
            chain.append(cur)
            cur = up.parentId
        }
        return chain.reversed()
    }

    private var ancestorsReady: Bool {
        guard let post = session.posts[id], post.parentId != 0 else { return false }
        if !ancestorIds.isEmpty { return true }
        if let first = displayedAncestors.first, session.posts[first]?.parentId == 0 {
            return true
        }
        return false
    }

    private var origin: String? {
        if let first = displayedAncestors.first, let root = session.posts[first], root.parentId == 0 {
            return root.author
        }
        if let post = session.posts[id], post.parentId == 0 {
            return post.author
        }
        return nil
    }

    private func repliesEndpoint(for replyOrder: ReplyOrder) -> String {
        "/api/forum/posts/\(id)/replies?sort=\(replyOrder.api)"
    }

    private func lockedBannerText(for post: Post) -> String {
        if post.state == "hidden" {
            return "此內容目前暫時隱藏審核中，暫時無法按愛心或留言。"
        }
        if post.state == "removed" && post.removedRule == "發錯主題版" {
            return "此貼文因發錯主題版已移除，這串討論已鎖定，無法再按愛心或留言。"
        }
        if post.parentId != 0 && post.state == "removed" {
            return "這則留言已因違反社群規範移除，無法再按愛心或回覆。"
        }
        if post.rootRemovedRule == "發錯主題版" {
            return "這串討論因主貼文發錯主題版已鎖定，無法再按愛心或留言。"
        }
        if !post.rootRemovedRule.isEmpty || post.state == "removed" {
            return "這串討論已因違反社群規範鎖定，無法再按愛心或留言。"
        }
        return "這串討論目前暫時隱藏審核中，暫時無法按愛心或留言。"
    }

    var body: some View {
        let visibleReplies = replies.filter { !session.deletedReplyIds.contains($0) }
        let ancestors = displayedAncestors.compactMap { session.posts[$0] }
        let collapseAncestors = ancestors.count > 3 && !ancestorsExpanded
        ScrollViewReader { proxy in
            List {
                Group {
                    if let post = session.posts[id] {
                        if collapseAncestors, let root = ancestors.first, let parent = ancestors.last {
                            PostRow(post: root, origin: origin, threadLine: .down)
                                .id("anc-\(root.id)")
                            Button {
                                withAnimation(.easeInOut(duration: 0.2)) {
                                    ancestorsExpanded = true
                                }
                            } label: {
                                Text("展開中間 \(ancestors.count - 2) 則回覆")
                                    .font(.footnote.weight(.medium))
                                    .foregroundStyle(Color.skyInk)
                                    .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                                    .padding(.leading, 16 + Avatar.small + 10)
                                    .padding(.trailing, 16)
                                    .contentShape(.rect)
                            }
                            .buttonStyle(.plain)
                            .background {
                                Canvas { ctx, size in
                                    let x = 16 + Avatar.small / 2
                                    var p = Path()
                                    p.move(to: CGPoint(x: x, y: 2))
                                    p.addLine(to: CGPoint(x: x, y: size.height - 2))
                                    ctx.stroke(p, with: .color(Color(UIColor.separator)), style: StrokeStyle(lineWidth: 1.5, lineCap: .round, dash: [3, 4]))
                                }
                                .allowsHitTesting(false)
                            }
                            .id("anc-collapsed")
                            PostRow(post: parent, origin: origin, threadLine: .through)
                                .id("anc-\(parent.id)")
                        } else {
                            ForEach(Array(ancestors.enumerated()), id: \.element.id) { idx, anc in
                                PostRow(post: anc, origin: origin, threadLine: idx == 0 ? .down : .through)
                                    .id("anc-\(anc.id)")
                            }
                        }

                        VStack(spacing: 0) {
                            VStack(alignment: .leading, spacing: 0) {
                            HStack(spacing: 10) {
                                if post.state == "active", let handle = post.author {
                                    Button {
                                        session.openUser(handle)
                                    } label: {
                                        Avatar(name: post.avatar, size: 36)
                                    }
                                    .buttonStyle(.plain)
                                    .accessibilityHidden(true)
                                } else {
                                    Avatar(name: "", size: 36)
                                }

                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 5) {
                                        if post.state == "active", let author = post.author {
                                            Button {
                                                session.openUser(author)
                                            } label: {
                                                HStack(spacing: 4) {
                                                    if !post.authorName.isEmpty {
                                                        Text(post.authorName)
                                                            .font(.subheadline.weight(.semibold))
                                                            .foregroundStyle(Color.ink)
                                                            .lineLimit(1)
                                                        Text("@\(author)")
                                                            .font(.caption)
                                                            .foregroundStyle(Color.secondary)
                                                            .lineLimit(1)
                                                    } else {
                                                        Text("@\(author)")
                                                            .font(.subheadline.weight(.semibold))
                                                            .foregroundStyle(Color.ink)
                                                            .lineLimit(1)
                                                    }
                                                }
                                            }
                                            .buttonStyle(.plain)

                                            if post.isAuthor || (post.parentId != 0 && author == origin) {
                                                Text("作者")
                                                    .font(.caption2.weight(.semibold))
                                                    .foregroundStyle(Color.secondary)
                                                    .padding(.horizontal, 5)
                                                    .padding(.vertical, 1.5)
                                                    .background(.quaternary, in: .capsule)
                                            }
                                        } else {
                                            Text(shortShellLabel(post.state))
                                                .font(.subheadline)
                                                .foregroundStyle(Color.secondary)
                                        }
                                    }

                                    HStack(spacing: 5) {
                                        if post.parentId == 0, let board = session.boards.first(where: { $0.id == post.boardId }) {
                                            Button {
                                                session.openBoard(board.id)
                                            } label: {
                                                HStack(spacing: 4) {
                                                    Logo(board: board.id, size: 14)
                                                    Text(board.name)
                                                }
                                            }
                                            .buttonStyle(.plain)
                                            .font(.caption.weight(.medium))
                                            .foregroundStyle(Color.secondary)
                                            Text("・")
                                                .font(.caption)
                                                .foregroundStyle(Color.secondary)
                                                .accessibilityHidden(true)
                                        }
                                        Text(post.createdAt.formatted(date: .abbreviated, time: .shortened))
                                            .font(.caption)
                                            .foregroundStyle(Color.secondary)
                                    }
                                }
                                Spacer(minLength: 0)
                            }

                            if post.state == "active" {
                                if post.parentId == 0, !post.title.isEmpty {
                                    Text(linkedText(post.title, mentions: post.mentions))
                                        .font(.title3.bold())
                                        .foregroundStyle(Color.ink)
                                        .lineHeight(.multiple(factor: 1.28))
                                        .textSelection(.enabled)
                                        .padding(.top, 12)
                                        .environment(\.openURL, OpenURLAction { url in
                                            session.handleLink(url)
                                        })
                                }
                                if !post.text.isEmpty {
                                    Text(linkedText(post.text, mentions: post.mentions))
                                        .font(.body)
                                        .foregroundStyle(Color.ink.opacity(0.92))
                                        .lineHeight(.multiple(factor: 1.5))
                                        .textSelection(.enabled)
                                        .padding(.top, 10)
                                        .environment(\.openURL, OpenURLAction { url in
                                            session.handleLink(url)
                                        })
                                }
                                if !post.photos.isEmpty {
                                    PhotoStrip(photos: post.photos, compact: false)
                                        .padding(.top, 12)
                                }
                                if !post.disputeNote.isEmpty {
                                    Text(post.disputeNote)
                                        .font(.footnote)
                                        .foregroundStyle(.secondary)
                                        .padding(10)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .background(Color(UIColor.secondarySystemBackground), in: .rect(cornerRadius: 10))
                                        .padding(.top, 10)
                                }
                                if post.editedAt != nil {
                                    Button {
                                        showEdits = true
                                    } label: {
                                        Text("已編輯・查看紀錄")
                                            .font(.caption)
                                            .foregroundStyle(Color.secondary)
                                            .frame(minHeight: 32, alignment: .leading)
                                            .contentShape(.rect)
                                    }
                                    .buttonStyle(.borderless)
                                    .padding(.top, 4)
                                }
                                HStack(spacing: 12) {
                                    LikeButton(post: post)
                                    Button {
                                        if !post.threadLocked { reply(to: post) }
                                    } label: {
                                        Count(symbol: .comment, count: post.replies)
                                    }
                                    .buttonStyle(.borderless)
                                    .disabled(post.threadLocked)
                                    .accessibilityLabel("留言")
                                    .accessibilityValue("\(post.replies)")
                                    SaveButton(post: post)
                                    Spacer(minLength: 0)
                                    PostMoreButton(post: post, action: $menuAction)
                                }
                                .padding(.top, 6)
                            } else {
                                VStack(alignment: .leading, spacing: 8) {
                                    Text(shellText(for: post.state, rule: post.removedRule))
                                        .font(.body)
                                        .foregroundStyle(.secondary)
                                    if post.state == "removed", !post.removedCode.isEmpty {
                                        Button {
                                            openURL(session.casesURL(caseCode: post.removedCode), prefersInApp: true)
                                        } label: {
                                            Label("查看違規處置紀錄（\(post.removedCode)）", image: .post)
                                                .font(.footnote)
                                        }
                                        .buttonStyle(.bordered)
                                        .tint(Color.skyInk)
                                    }
                                    if post.saved {
                                        Button("取消儲存") {
                                            Task { await session.save(post.id) }
                                        }
                                        .font(.footnote)
                                        .buttonStyle(.bordered)
                                        .tint(Color.skyInk)
                                    }
                                }
                                .padding(.top, 10)
                            }
                            if post.threadLocked {
                                Label(lockedBannerText(for: post), image: .lock)
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                                    .padding(10)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(Color(UIColor.secondarySystemBackground), in: .rect(cornerRadius: 10))
                                    .padding(.top, 10)
                            }
                        }
                        .padding(.top, 12)
                        .padding(.bottom, 10)
                        .padding(.horizontal, 16)
                        .background(alignment: .topLeading) {
                            if !ancestors.isEmpty {
                                Rectangle()
                                    .fill(Color(UIColor.separator))
                                    .frame(width: 1.5, height: 8)
                                    .offset(x: 16 + Avatar.small / 2 - 0.75)
                            }
                        }
                        .modifier(PostMenuModifier(post: post, action: $menuAction, allowContextMenu: false))
                        Divider()
                    }
                    .id("focus")

                    VStack(spacing: 0) {
                        HStack {
                            Text(post.replies > 0 ? "留言（\(post.replies)）" : "留言")
                                .font(.footnote.weight(.semibold))
                                .foregroundStyle(.secondary)
                            Spacer(minLength: 0)
                            Menu {
                                Picker("排序", selection: Binding(get: { activeOrder }, set: { order = $0 })) {
                                    ForEach(ReplyOrder.allCases, id: \.self) { Text($0.rawValue) }
                                }
                            } label: {
                                HStack(spacing: 4) {
                                    Text(activeOrder.rawValue)
                                        .font(.footnote.weight(.medium))
                                    Image(.chevronDown)
                                        .font(.caption2)
                                        .accessibilityHidden(true)
                                }
                                .foregroundStyle(.secondary)
                                .frame(minHeight: 32)
                                .contentShape(.rect)
                            }
                            .accessibilityLabel("留言排序")
                            .accessibilityValue(activeOrder.rawValue)
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 6)
                        Divider()
                    }

                    ForEach(visibleReplies, id: \.self) { replyId in
                        if let reply = session.posts[replyId] {
                            let rawAnswer = reply.authorReply.map { session.posts[$0.value.id] ?? $0.value }
                            let answer = rawAnswer.flatMap { session.deletedReplyIds.contains($0.id) ? nil : $0 }
                            VStack(spacing: 0) {
                                PostRow(post: reply, origin: origin, threadLine: answer != nil ? .down : .none)
                                if let answer {
                                    PostRow(post: answer, origin: origin, threadLine: .up)
                                    if reply.replies > 1 {
                                        Button {
                                            session.open(reply.id)
                                        } label: {
                                            Text("查看其他 \(reply.replies - 1) 則回覆")
                                                .font(.caption.weight(.medium))
                                                .foregroundStyle(Color.skyInk)
                                                .frame(maxWidth: .infinity, minHeight: 34, alignment: .leading)
                                                .padding(.leading, 16 + Avatar.small + 10)
                                                .padding(.trailing, 16)
                                                .contentShape(.rect)
                                        }
                                        .buttonStyle(.plain)
                                    }
                                }
                                Divider()
                            }
                            .onAppear {
                                if visibleReplies.suffix(10).contains(replyId) {
                                    Task { await more() }
                                }
                            }
                        }
                    }

                    if next == nil {
                        Bones(rows: 4)
                    } else if next != "" {
                        if moreFailed {
                            Button("留言載入失敗，點此重試") {
                                Task { await more() }
                            }
                            .font(.footnote)
                            .buttonStyle(.bordered)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 16)
                        } else {
                            ProgressView()
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 16)
                                .onAppear { Task { await more() } }
                        }
                    } else if visibleReplies.isEmpty {
                        Text(post.threadLocked ? "沒有留言" : "目前還沒有留言")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 28)
                    } else {
                        End()
                    }
                } else if postFailed {
                    VStack(spacing: 12) {
                        Text("無法載入這篇內容。")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        Button("重試") {
                            Task { await reload() }
                        }
                        .buttonStyle(.bordered)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 64)
                } else {
                    Bones(rows: 4)
                }
            }
            .listRowBackground(Color.page)
            .listRowInsets(EdgeInsets(top: 0, leading: 0, bottom: 0, trailing: 0))
            .listRowSeparator(.hidden)
        }
        .listStyle(.plain)
        .scrollContentBackground(.hidden)
        .background(Color.page)
        .foregroundStyle(Color.ink)
        .navigationTitle(session.posts[id].map { $0.parentId == 0 ? "貼文" : "回覆" } ?? "")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if let post = session.posts[id], post.state == "active" {
                let shareURL = URL(string: "https://taishe.tw/p/\(post.publicCode)")!
                let shareTitle = post.parentId == 0 && !post.title.isEmpty ? post.title : "台社討論"
                ToolbarItem(placement: .topBarTrailing) {
                    ShareLink(item: shareURL, subject: Text(shareTitle)) {
                        Image(.share)
                            .foregroundStyle(Color.ink)
                    }
                    .accessibilityLabel("分享連結")
                }
            }
        }
        // 排在回覆列之前，提示才會落在回覆列上方。
        .overlay(alignment: .bottom) { Toast() }
        .safeAreaBar(edge: .bottom, spacing: 0) {
            if let post = session.posts[id], post.state == "active", !post.threadLocked {
                let prompt: String = if post.author == session.account?.handle {
                    "補充留言…"
                } else if let author = post.author {
                    "回覆 @\(author)"
                } else {
                    "回覆"
                }
                Button {
                    reply(to: post)
                } label: {
                    Text(prompt)
                        .font(.subheadline)
                        .frame(maxWidth: .infinity, minHeight: 48, alignment: .leading)
                        .padding(.horizontal, 18)
                        .glassEffect(.regular.interactive(), in: .capsule)
                }
                .foregroundStyle(Color.secondary)
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
            }
        }
        .refreshable { await reload() }
        .task(id: "\(session.account?.handle ?? "") \(order?.api ?? "default")") {
            let key = "\(session.account?.handle ?? "") \(order?.api ?? "default")"
            let missingCache = session.posts[id] == nil
                || ancestorIds.contains { session.posts[$0] == nil }
                || replies.contains { session.posts[$0] == nil && !session.deletedReplyIds.contains($0) }
            if loadedKey != key || missingCache {
                await reload()
            }
        }
        .task(id: ancestorsReady) {
            guard ancestorsReady, !scrolledToFocus else { return }
            try? await Task.sleep(for: .milliseconds(30))
            guard !Task.isCancelled else { return }
            proxy.scrollTo("focus", anchor: UnitPoint(x: 0.5, y: 0.14))
            scrolledToFocus = true
        }
        .sheet(item: $replying) { target in
            ComposeView(replyingTo: target) { new in
                session.posts[id]?.replies += 1
                withAnimation {
                    if activeOrder == .oldest && next == "" {
                        replies.append(new.id)
                    } else {
                        replies.insert(new.id, at: 0)
                    }
                }
            }
        }
        .sheet(isPresented: $showEdits) {
            EditHistoryView(postId: id)
        }
        .onChange(of: session.dismissSheetSignal) {
            replying = nil
            showEdits = false
            menuAction = nil
        }
        }
    }

    private func reply(to post: Post) {
        if session.canWrite() {
            replying = post
        }
    }

    private func reload() async {
        let key = "\(session.account?.handle ?? "") \(order?.api ?? "default")"
        postFailed = false
        moreFailed = false
        if let post: Post = try? await session.fetchQuiet("GET", "/api/forum/posts/\(id)") {
            for anc in post.ancestors {
                var updated = anc
                if updated.authorReply == nil {
                    updated.authorReply = session.posts[anc.id]?.authorReply
                }
                session.posts[anc.id] = updated
            }
            var updatedPost = post
            if updatedPost.authorReply == nil {
                updatedPost.authorReply = session.posts[id]?.authorReply
            }
            session.posts[id] = updatedPost
            ancestorIds = post.ancestors.map(\.id)
        } else if session.posts[id] == nil {
            postFailed = true
            return
        }
        let resolvedOrder = order ?? ((session.posts[id]?.parentId ?? 0) == 0 ? .likes : .oldest)
        if let page = try? await session.page(repliesEndpoint(for: resolvedOrder), after: nil) {
            replies = page.ids
            next = page.next
            loadedKey = key
        } else if next == nil {
            moreFailed = true
            next = "retry"
        }
    }

    private func more() async {
        guard !loading, let after = next, after != "" else { return }
        if after == "retry" {
            await reload()
            return
        }
        loading = true
        moreFailed = false
        do {
            let page = try await session.page(repliesEndpoint(for: activeOrder), after: after)
            let have = Set(replies)
            replies += page.ids.filter { !have.contains($0) }
            next = page.next
        } catch {
            if (error as? URLError)?.code != .cancelled {
                moreFailed = true
            }
        }
        loading = false
    }
}

struct ComposeView: View {
    let replyingTo: Post
    let done: (Post) -> Void
    @Environment(Session.self) private var session
    @Environment(\.dismiss) private var dismiss
    @State private var text: String
    @State private var photos: [Photo]
    @State private var sending = false
    @State private var uploading = false
    @State private var discarding = false
    @FocusState private var focused: Bool
    @State private var selection: TextSelection?
    @State private var pastedBatch: ComposePasteBatch?

    init(replyingTo: Post, initialText: String = "", initialPhotos: [Photo] = [], done: @escaping (Post) -> Void) {
        self.replyingTo = replyingTo
        self.done = done
        _text = State(initialValue: initialText)
        _photos = State(initialValue: initialPhotos)
    }

    private var trimmedText: String { text.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var textCount: Int { text.unicodeScalars.count }
    private var mentionCount: Int { uniqueMentionCount(in: text) }
    private var hasDraft: Bool { !trimmedText.isEmpty || !photos.isEmpty }

    private var problem: String? {
        if textCount > 2000 {
            return "留言最多 2,000 字，超出 \(textCount - 2000) 字。"
        }
        if mentionCount > 5 {
            return "單則留言最多 @ 提到 5 個帳號（目前 \(mentionCount) 個）。"
        }
        return nil
    }

    private var canSend: Bool {
        (!trimmedText.isEmpty || !photos.isEmpty) && problem == nil && !sending && !uploading
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    VStack(alignment: .leading, spacing: 4) {
                        Byline(post: replyingTo)
                            .allowsHitTesting(false)
                        if replyingTo.parentId == 0 && !replyingTo.title.isEmpty {
                            Text(replyingTo.title)
                                .font(.subheadline.weight(.semibold))
                                .lineLimit(2)
                            if !replyingTo.text.isEmpty {
                                Text(replyingTo.text)
                                    .font(.footnote)
                                    .lineHeight(.multiple(factor: 1.4))
                                    .lineLimit(3)
                            }
                        } else {
                            Text(replyingTo.text)
                                .lineHeight(.multiple(factor: 1.45))
                                .lineLimit(3)
                        }
                    }
                    .foregroundStyle(.secondary)
                    Divider().opacity(0.6)
                    TextField("寫下你的回覆（可用 @ 提到他人）", text: $text, selection: $selection, axis: .vertical)
                        .font(.body)
                        .focused($focused)
                        .accessibilityLabel("回覆內容")
                    if let problem {
                        Text(problem).font(.caption).foregroundStyle(.red)
                    } else if textCount >= 1600 {
                        Text("\(textCount) / 2,000 字")
                            .font(.caption)
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                    }
                    ComposePhotoStrip(photos: $photos, uploading: uploading)
                    Color.clear
                        .frame(minHeight: 160)
                        .contentShape(.rect)
                        .onTapGesture {
                            if !focused { focused = true }
                        }
                }
                .padding()
            }
            .scrollDismissesKeyboard(.interactively)
            .dismissKeyboardOnTap()
            .onImagePaste { pastedBatch = ComposePasteBatch(providers: $0) }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                VStack(spacing: 0) {
                    MentionBar(text: $text, selection: $selection, postId: replyingTo.id, active: focused)
                    ComposeBar(
                        limit: 1,
                        photos: $photos,
                        uploading: $uploading,
                        pastedBatch: $pastedBatch,
                        keyboardVisible: focused,
                        dismissKeyboard: { focused = false },
                        onMention: {
                            focused = true
                            insertMentionTrigger(text: &text, selection: &selection)
                        }
                    )
                }
            }
            .navigationTitle("回覆")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") {
                        if hasDraft || uploading {
                            discarding = true
                        } else {
                            dismiss()
                        }
                    }
                    .disabled(sending)
                    .confirmationDialog(uploading ? "圖片仍在上傳中，確定要取消？" : "放棄這則回覆草稿？", isPresented: $discarding, titleVisibility: .visible) {
                        Button(uploading ? "停止上傳並放棄" : "放棄草稿", role: .destructive) { dismiss() }
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    GlassConfirmButton(title: "發布", ready: canSend, sending: sending) {
                        Task {
                            sending = true
                            let body: [String: Any] = ["text": text, "photos": photos.map(\.name)]
                            if let post: Post = try? await session.fetch("POST", "/api/forum/posts/\(replyingTo.id)/replies", body) {
                                session.posts[post.id] = post
                                if replyingTo.parentId != 0, replyingTo.parentId == replyingTo.rootId, post.isAuthor,
                                   session.posts[replyingTo.id]?.authorReply == nil {
                                    session.posts[replyingTo.id]?.authorReply = Box(post)
                                }
                                if let me = session.account?.handle {
                                    session.lists[Feed.userReplies(me)]?.ids.insert(post.id, at: 0)
                                }
                                Task { await session.promptPushAfterWriting() }
                                done(post)
                                dismiss()
                            }
                            sending = false
                        }
                    }
                }
            }
        }
        .interactiveDismissDisabled(hasDraft || uploading)
        .trackDraft(hasDraft)
        .errorAlert(sheet: true)
        .onChange(of: session.expiredSignal) {
            if hasDraft, let uid = session.lastExpiredUserId {
                session.savedDraft = (uid, Session.DraftSnapshot(kind: .reply(target: replyingTo, text: text, photos: photos)))
                session.error = "登入已失效，草稿已暫存，重新登入後會自動還原。"
            }
            dismiss()
        }
        .onAppear { focused = true }
    }
}

private struct ProfileSummary {
    let handle: String
    let displayName: String
    let bio: String
    let avatar: String
    let createdAt: Date?
    let verified: Bool
}

private enum ProfileTab: String, Identifiable {
    case posts = "貼文"
    case replies = "留言"
    case likes = "愛心"
    case saved = "已儲存"

    var id: String { rawValue }
}

struct ProfileView: View {
    var handle: String?
    @Environment(Session.self) private var session
    @AppStorage("mediaScanConsent") private var mediaScanConsent = false
    @State private var loadedProfile: PublicProfile?
    @State private var failed = false
    @State private var notFound = false
    @State private var tabFailed = false
    @State private var moreFailed = false
    @State private var tab = ProfileTab.posts
    @State private var loadingMore = false
    @State private var showNavTitle = false
    @State private var editing = false
    @State private var pickedPhoto: PhotosPickerItem?
    @State private var pickingPhoto = false
    @State private var askingScanConsent = false
    @State private var uploadingAvatar = false
    @State private var reporting = false
    @State private var blocking = false

    private static let joinFormatter: DateFormatter = {
        let f = DateFormatter()
        f.calendar = Calendar(identifier: .gregorian)
        f.locale = Locale(identifier: "zh_Hant_TW")
        f.dateFormat = "yyyy 年 M 月加入"
        return f
    }()

    private var isMe: Bool {
        guard let me = session.account?.handle else { return false }
        guard let handle else { return true }
        return handle.lowercased() == me.lowercased()
    }

    private var isWriteBlocked: Bool {
        guard isMe else { return false }
        if session.account?.handleResetRequired == true { return true }
        if let until = session.account?.mutedUntil, until > .now { return true }
        return false
    }

    private var summary: ProfileSummary? {
        if isMe, let account = session.account {
            return ProfileSummary(
                handle: account.handle,
                displayName: account.displayName,
                bio: account.bio,
                avatar: account.avatar ?? "",
                createdAt: account.createdAt,
                verified: account.verified ?? true
            )
        }
        if let profile = loadedProfile {
            return ProfileSummary(
                handle: profile.handle,
                displayName: profile.displayName,
                bio: profile.bio ?? "",
                avatar: profile.avatar ?? "",
                createdAt: profile.createdAt,
                verified: profile.verified == true
            )
        }
        return nil
    }

    private var tabs: [ProfileTab] {
        isMe ? [.posts, .replies, .likes, .saved] : [.posts, .replies]
    }

    private var activeTab: ProfileTab {
        tabs.contains(tab) ? tab : .posts
    }

    private func listSource(for summary: ProfileSummary) -> String {
        switch activeTab {
        case .posts: Feed.userPosts(summary.handle)
        case .replies: Feed.userReplies(summary.handle)
        case .likes: Feed.liked
        case .saved: Feed.saved
        }
    }

    private var navTitle: String {
        if let summary {
            return summary.displayName.isEmpty ? "@\(summary.handle)" : summary.displayName
        }
        if let handle {
            return "@\(handle)"
        }
        return ""
    }

    var body: some View {
        Group {
            if !isMe, let profile = loadedProfile, profile.blocked {
                ContentUnavailableView {
                    Label("已封鎖 @\(profile.handle)", image: .block)
                } actions: {
                    Button {
                        Task {
                            if await session.unblock(profile.id) {
                                await loadProfile()
                            }
                        }
                    } label: {
                        Text("解除封鎖")
                            .fontWeight(.semibold)
                            .foregroundStyle(Color.onBrand)
                    }
                    .buttonStyle(.borderedProminent)
                    .padding(.top, 12)
                }
                .background(Color.page)
            } else if let summary {
                let source = listSource(for: summary)
                let list = session.lists[source]
                let ids = list?.ids ?? []
                ScrollViewReader { proxy in
                    List {
                        Section {
                            profileHeader(summary: summary)
                                .id("profile-header")
                                .listRowInsets(EdgeInsets())
                                .listRowBackground(Color.page)
                        }
                        .listRowSeparator(.hidden)

                        Section {
                            if list == nil {
                                if tabFailed {
                                    VStack(spacing: 12) {
                                        Text("無法載入內容。")
                                            .font(.subheadline)
                                            .foregroundStyle(.secondary)
                                        Button("重試") {
                                            Task { await reloadTab(source: source) }
                                        }
                                        .buttonStyle(.bordered)
                                    }
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 48)
                                } else {
                                    Bones(rows: 5)
                                }
                            } else if ids.isEmpty, list?.next == "" {
                                emptyTabState
                            } else {
                                ForEach(ids, id: \.self) { id in
                                    if let post = session.posts[id] {
                                        VStack(spacing: 0) {
                                            PostRow(post: post, showRootContext: activeTab != .posts)
                                            Divider()
                                        }
                                        .onAppear {
                                            if ids.suffix(10).contains(id) {
                                                Task { await loadMore(source: source) }
                                            }
                                        }
                                    }
                                }
                                if list?.next != "" {
                                    if moreFailed {
                                        Button("載入失敗，點此重試") {
                                            Task { await loadMore(source: source) }
                                        }
                                        .font(.footnote)
                                        .buttonStyle(.bordered)
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 16)
                                    } else {
                                        ProgressView()
                                            .frame(maxWidth: .infinity)
                                            .padding(.vertical, 16)
                                            .onAppear { Task { await loadMore(source: source) } }
                                    }
                                } else {
                                    End()
                                }
                            }
                        } header: {
                            Picker("個人頁分頁", selection: Binding(get: { activeTab }, set: { tab = $0 })) {
                                ForEach(tabs) { Text($0.rawValue).tag($0) }
                            }
                            .pickerStyle(.segmented)
                            .padding(.horizontal, 16)
                            .padding(.vertical, 8)
                            .background(Color.page)
                            .textCase(nil)
                            .listRowInsets(EdgeInsets())
                        }
                        .listRowBackground(Color.page)
                        .listRowInsets(EdgeInsets())
                        .listRowSeparator(.hidden)
                    }
                    .listStyle(.plain)
                    .listSectionSpacing(0)
                    .scrollContentBackground(.hidden)
                    .background(Color.page)
                    .foregroundStyle(Color.ink)
                    .onChange(of: session.retapCount) {
                        guard isMe, handle == nil, session.retapTab == "profile" else { return }
                        withAnimation(.easeOut(duration: 0.22)) {
                            proxy.scrollTo("profile-header", anchor: .top)
                        }
                    }
                    .refreshable {
                        if isMe {
                            await session.refresh()
                        } else {
                            await loadProfile()
                        }
                        await reloadTab(source: source)
                    }
                    .task(id: "\(source) \(session.account?.handle ?? "") \(list == nil)") {
                        if list == nil {
                            await reloadTab(source: source)
                        }
                    }
                }
            } else if failed {
                ContentUnavailableView {
                    Label(notFound ? "找不到這個帳號" : "無法載入個人檔案", image: .person)
                } actions: {
                    if !notFound {
                        Button("重試") {
                            Task { await loadProfile() }
                        }
                        .buttonStyle(.bordered)
                        .padding(.top, 12)
                    }
                }
                .background(Color.page)
            } else {
                ProgressView()
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(Color.page)
            }
        }
        .navigationTitle(navTitle)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .principal) {
                Text(navTitle)
                    .font(.headline)
                    .lineLimit(1)
                    .opacity(showNavTitle ? 1 : 0)
            }
            if isMe, let me = session.account {
                let profileURL = URL(string: "https://taishe.tw/@\(me.handle)")!
                ToolbarItemGroup(placement: .topBarTrailing) {
                    ShareLink(item: profileURL, subject: Text("\(navTitle)｜台社")) {
                        Image(.share)
                            .foregroundStyle(Color.ink)
                    }
                    .accessibilityLabel("分享個人檔案")
                    Button {
                        session.path.append(.settings)
                    } label: {
                        Image(.gear)
                            .foregroundStyle(Color.ink)
                    }
                    .accessibilityLabel("設定")
                }
            } else if let profile = loadedProfile, !profile.blocked {
                let profileURL = URL(string: "https://taishe.tw/@\(profile.handle)")!
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        ShareLink(item: profileURL, subject: Text("\(navTitle)｜台社")) {
                            Label("分享個人檔案", image: .share)
                        }
                        Button("拷貝個人檔案連結", image: .copy) {
                            UIPasteboard.general.string = profileURL.absoluteString
                            session.showToast("已拷貝連結")
                        }
                        Button("拷貝帳號", image: .copy) {
                            UIPasteboard.general.string = "@\(profile.handle)"
                            session.showToast("已拷貝帳號")
                        }
                        Divider()
                        if session.account == nil {
                            Button("檢舉個人檔案", image: .flag) { session.path.append(.login) }
                            Button("封鎖 @\(profile.handle)", image: .block) { session.path.append(.login) }
                        } else {
                            Button("檢舉個人檔案", image: .flag) { reporting = true }
                            Button("封鎖 @\(profile.handle)", image: .block, role: .destructive) { blocking = true }
                        }
                    } label: {
                        Image(.more)
                            .foregroundStyle(Color.ink)
                    }
                    .accessibilityLabel("更多")
                }
            }
        }
        .task(id: "\(handle ?? "") \(session.account?.handle ?? "")") {
            if isMe {
                await session.refresh()
            } else {
                await loadProfile()
            }
        }
        .onChange(of: pickedPhoto) {
            guard let picked = pickedPhoto else { return }
            pickedPhoto = nil
            Task {
                uploadingAvatar = true
                if let data = try? await picked.loadTransferable(type: Data.self) {
                    await session.setAvatar(data: data)
                } else {
                    session.error = "無法讀取這張圖片。"
                }
                uploadingAvatar = false
            }
        }
        .sheet(isPresented: $reporting) {
            if let profile = loadedProfile {
                ReportSheet(kind: "user", targetId: profile.id, authorId: profile.id, authorHandle: profile.handle) {
                    Task { await loadProfile() }
                }
            }
        }
        .sheet(isPresented: $editing) {
            if let account = session.account {
                EditProfileView(account: account)
            }
        }
        .onChange(of: session.dismissSheetSignal) {
            reporting = false
            blocking = false
            editing = false
        }
        .onChange(of: session.expiredSignal) { editing = false }
        .confirmationDialog("封鎖 @\(loadedProfile?.handle ?? handle ?? "")？", isPresented: $blocking, titleVisibility: .visible) {
            if let profile = loadedProfile {
                Button("封鎖", role: .destructive) {
                    Task {
                        if await session.block(profile.id) {
                            await loadProfile()
                        }
                    }
                }
            }
        } message: {
            Text(Session.blockNote)
        }
    }

    @ViewBuilder
    private func profileHeader(summary: ProfileSummary) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            if isMe, let account = session.account {
                securityBanners(account: account)
            }

            HStack(alignment: .center, spacing: 14) {
                avatarView(name: summary.avatar)

                VStack(alignment: .leading, spacing: 3) {
                    if !summary.displayName.isEmpty {
                        Text(summary.displayName)
                            .font(.title3.bold())
                            .foregroundStyle(Color.ink)
                            .lineLimit(2)
                            .accessibilityAddTraits(.isHeader)
                        handleLine(
                            Button {
                                UIPasteboard.general.string = "@\(summary.handle)"
                                session.showToast("已拷貝帳號")
                            } label: {
                                Text("@\(summary.handle)")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                            .buttonStyle(.plain)
                            .accessibilityHint("點一下拷貝帳號"),
                            verified: summary.verified
                        )
                    } else {
                        handleLine(
                            Button {
                                UIPasteboard.general.string = "@\(summary.handle)"
                                session.showToast("已拷貝帳號")
                            } label: {
                                Text("@\(summary.handle)")
                                    .font(.title3.bold())
                                    .foregroundStyle(Color.ink)
                                    .lineLimit(1)
                                    .accessibilityAddTraits(.isHeader)
                            }
                            .buttonStyle(.plain)
                            .accessibilityHint("點一下拷貝帳號"),
                            verified: summary.verified
                        )
                    }

                    if let joined = summary.createdAt {
                        Text(Self.joinFormatter.string(from: joined))
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 0)
            }
            // 名字捲出畫面後，導覽列才接手顯示名字。
            .onScrollVisibilityChange { visible in
                withAnimation(.easeOut(duration: 0.18)) { showNavTitle = !visible }
            }

            if !summary.bio.isEmpty {
                Text(summary.bio)
                    .font(.subheadline)
                    .foregroundStyle(Color.ink.opacity(0.92))
                    .lineHeight(.multiple(factor: 1.45))
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 14)
            }

            if isMe {
                Button {
                    editing = true
                } label: {
                    Text("編輯個人檔案")
                        .font(.subheadline.weight(.semibold))
                }
                .buttonStyle(.bordered)
                .buttonSizing(.flexible)
                .disabled(isWriteBlocked)
                .padding(.top, 14)
            }
        }
        .padding(.horizontal, 16)
        .padding(.top, 6)
        .padding(.bottom, isMe ? 12 : 14)
    }

    @ViewBuilder
    private func avatarView(name: String) -> some View {
        if isMe && !isWriteBlocked {
            Button {
                if mediaScanConsent {
                    pickingPhoto = true
                } else {
                    askingScanConsent = true
                }
            } label: {
                Avatar(name: name, size: 64)
                    .overlay {
                        if uploadingAvatar {
                            Circle()
                                .fill(Color.black.opacity(0.45))
                            ProgressView()
                                .tint(.white)
                        }
                    }
                    .overlay(alignment: .bottomTrailing) {
                        Image(.camera)
                            .font(.caption2)
                            .foregroundStyle(Color.ink)
                            .frame(width: 24, height: 24)
                            .background(Color.page, in: .circle)
                            .overlay(Circle().strokeBorder(Color(UIColor.separator), lineWidth: 0.75))
                            .offset(x: 2, y: 2)
                            .accessibilityHidden(true)
                    }
            }
            .buttonStyle(.plain)
            .disabled(uploadingAvatar)
            .photosPicker(isPresented: $pickingPhoto, selection: $pickedPhoto, matching: .images)
            .mediaScanConsent(isPresented: $askingScanConsent) {
                pickingPhoto = true
            }
            .accessibilityLabel("更換大頭貼")
        } else {
            Avatar(name: name, size: 64)
        }
    }

    @ViewBuilder
    private func handleLine<H: View>(_ handleView: H, verified: Bool) -> some View {
        if verified {
            let badge = HStack(spacing: 4) {
                Image(.verified)
                    .resizable()
                    .scaledToFit()
                    .frame(width: 14, height: 14)
                    .accessibilityHidden(true)
                    .accessibilityIgnoresInvertColors()
                Text("已驗證台灣人身分")
                    .font(.footnote.weight(.medium))
                    .foregroundStyle(Color.verifiedInk)
            }
            .fixedSize(horizontal: true, vertical: false)

            ViewThatFits(in: .horizontal) {
                HStack(alignment: .center, spacing: 8) {
                    handleView
                        .fixedSize(horizontal: true, vertical: false)
                    badge
                }
                VStack(alignment: .leading, spacing: 2) {
                    handleView
                    badge
                }
            }
        } else {
            handleView
        }
    }

    @ViewBuilder
    private func securityBanners(account: Account) -> some View {
        let muted = account.mutedUntil.flatMap { $0 > .now ? $0 : nil }
        let hasAny = account.handleResetRequired || muted != nil
        if hasAny {
            VStack(spacing: 10) {
                if account.handleResetRequired {
                    VStack(alignment: .leading, spacing: 10) {
                        Label("請重新設定你的帳號", image: .alert)
                            .font(.subheadline.weight(.bold))
                            .foregroundStyle(Color.coralText)
                        Text("台社已收回原本的帳號名稱，請先重新設定新帳號才能繼續發文與互動。原本的通行密鑰與備用碼皆不受影響。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .lineHeight(.multiple(factor: 1.4))
                        HStack(spacing: 12) {
                            Button {
                                session.path.append(.resetHandle)
                            } label: {
                                Text("重新設定帳號")
                                    .fontWeight(.semibold)
                                    .foregroundStyle(Color.onBrand)
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            Button {
                                session.path.append(.appeals)
                            } label: {
                                Text("查看處置紀錄")
                                    .font(.footnote.weight(.semibold))
                                    .foregroundStyle(Color.ink)
                                    .frame(minHeight: 44)
                                    .contentShape(.rect)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(14)
                    .background(Color.coral.opacity(0.09), in: .rect(cornerRadius: 14))
                    .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(Color.coral.opacity(0.28), lineWidth: 1))
                }

                if let until = muted {
                    VStack(alignment: .leading, spacing: 8) {
                        Label("帳號目前處於禁言期間", image: .mute)
                            .font(.subheadline.weight(.bold))
                            .foregroundStyle(Color.amberInk)
                        Text("禁言至 \(until.formatted(date: .long, time: .shortened)) 止，期間仍可閱讀，無法發文、留言、編輯內容、按愛心或修改個人檔案。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .lineHeight(.multiple(factor: 1.4))
                        Button {
                            session.path.append(.appeals)
                        } label: {
                            HStack(spacing: 4) {
                                Text("查看處置紀錄或提出申訴")
                                Image(.chevronRight)
                                    .font(.caption2)
                            }
                            .font(.footnote.weight(.semibold))
                            .foregroundStyle(Color.ink)
                            .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                            .contentShape(.rect)
                        }
                        .buttonStyle(.plain)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(14)
                    .background(.orange.opacity(0.09), in: .rect(cornerRadius: 14))
                    .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(.orange.opacity(0.24), lineWidth: 1))
                }
            }
            .padding(.bottom, 16)
        }
    }

    @ViewBuilder
    private var emptyTabState: some View {
        let (title, icon): (String, ImageResource) = switch activeTab {
        case .posts: ("還沒有發表過貼文", .post)
        case .replies: ("還沒有留言紀錄", .comment)
        case .likes: ("還沒有按過愛心的內容", .heart)
        case .saved: ("還沒有儲存的內容", .bookmark)
        }
        VStack(spacing: 10) {
            Image(icon)
                .font(.title2)
                .foregroundStyle(.tertiary)
                .accessibilityHidden(true)
            Text(title)
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 64)
    }

    private func loadProfile() async {
        guard let handle else { return }
        failed = false
        notFound = false
        let result = await session.fetchUser(handle)
        if let loaded = result.profile {
            loadedProfile = loaded
        } else {
            failed = true
            notFound = result.notFound
        }
    }

    private func reloadTab(source: String) async {
        tabFailed = false
        moreFailed = false
        let ok = await session.reload(source)
        if !ok && session.lists[source] == nil {
            tabFailed = true
        }
    }

    private func loadMore(source: String) async {
        guard !loadingMore, let next = session.lists[source]?.next, next != "" else { return }
        loadingMore = true
        moreFailed = false
        do {
            let page = try await session.page(source, after: next)
            let have = Set(session.lists[source]?.ids ?? [])
            session.lists[source]?.ids += page.ids.filter { !have.contains($0) }
            session.lists[source]?.next = page.next
        } catch {
            if (error as? URLError)?.code != .cancelled {
                moreFailed = true
            }
        }
        loadingMore = false
    }
}

struct NotificationsView: View {
    @Environment(Session.self) private var session
    @Environment(\.openURL) private var openURL

    private var pinned: [NotificationItem] { session.notifications.filter(\.pinned) }
    private var regular: [NotificationItem] { session.notifications.filter { !$0.pinned } }

    var body: some View {
        ScrollViewReader { proxy in
            List {
                if !pinned.isEmpty {
                    Section("安全與處置通知") {
                        ForEach(pinned) { item in
                            row(item).id(item.id)
                        }
                    }
                }
                if !regular.isEmpty {
                    Section {
                        ForEach(regular) { item in
                            row(item).id(item.id)
                        }
                    } header: {
                        if !pinned.isEmpty {
                            Text("互動與檢舉結果")
                        }
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(Color.groupedPage)
            .onChange(of: session.retapCount) {
                guard session.retapTab == "notifications", let first = pinned.first?.id ?? regular.first?.id else { return }
                withAnimation(.easeOut(duration: 0.22)) {
                    proxy.scrollTo(first, anchor: .top)
                }
            }
            .overlay {
                if !session.notificationsLoaded && !session.notificationsFailed {
                    ProgressView()
                } else if session.notificationsFailed && session.notifications.isEmpty {
                    VStack(spacing: 12) {
                        Text("無法載入通知。")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        Button("重試") {
                            Task { await session.reloadNotifications() }
                        }
                        .buttonStyle(.bordered)
                    }
                } else if session.notifications.isEmpty {
                    ContentUnavailableView {
                        Label("目前沒有通知", image: .bell)
                    }
                }
            }
            .navigationTitle("通知")
            .toolbar {
                if session.notifications.contains(where: { !$0.read }) {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("全部已讀") {
                            Task { await session.markNotificationsRead() }
                        }
                        .font(.subheadline)
                        .foregroundStyle(Color.ink)
                    }
                }
            }
            .refreshable {
                await session.reloadNotifications()
            }
            .task {
                await session.reloadNotifications()
            }
        }
    }

    private func row(_ item: NotificationItem) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Button {
                Task { await session.markNotificationsRead(id: item.id) }
                if item.kind == "moderation" {
                    session.path.append(.appeals)
                } else if item.kind == "security" {
                    session.paths["profile"] = [.account]
                    session.tab = "profile"
                } else if let pid = item.postId, pid > 0 {
                    session.open(pid, latestFirst: item.kind == "reply")
                }
            } label: {
                HStack(alignment: .top, spacing: 12) {
                    icon(for: item)
                        .frame(width: 24)
                        .padding(.top, 2)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 6) {
                            Text(item.title)
                                .font(.subheadline.weight(item.read ? .medium : .semibold))
                                .foregroundStyle(item.read ? Color.secondary : Color.ink)
                            if !item.read {
                                Circle()
                                    .fill(item.counted ? Color.coral : Color.secondary.opacity(0.45))
                                    .frame(width: 7, height: 7)
                                    .accessibilityLabel("未讀")
                            }
                            Spacer()
                            Text(item.createdAt, format: .relative(presentation: .numeric))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        if !item.body.isEmpty {
                            Text(item.body)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                                .lineHeight(.multiple(factor: 1.4))
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .contentShape(.rect)
            }
            .buttonStyle(.plain)

            if let code = item.caseCode, !code.isEmpty {
                Button("查看違規處置紀錄（\(code)）") {
                    Task { await session.markNotificationsRead(id: item.id) }
                    openURL(session.casesURL(caseCode: code), prefersInApp: true)
                }
                .font(.caption)
                .buttonStyle(.borderless)
                .tint(Color.skyInk)
                .padding(.leading, 36)
            }
        }
    }

    @ViewBuilder
    private func icon(for item: NotificationItem) -> some View {
        switch item.kind {
        case "security":
            Image(.alert).foregroundStyle(.red)
        case "moderation":
            Image(.shield).foregroundStyle(.orange)
        case "mention":
            Image(.at).foregroundStyle(Color.skyInk)
        case "like":
            Image(.heartFill).foregroundStyle(Color.coral)
        case "report":
            Image(.flag).foregroundStyle(Color.secondary)
        case "system":
            Image(.bell).foregroundStyle(Color.brand)
        default:
            Image(.comment).foregroundStyle(Color.brand)
        }
    }
}

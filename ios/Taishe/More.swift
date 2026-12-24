import SwiftUI
import UIKit

extension Session {
    static let reportNote = "台社會在 24 小時內人工檢視，對方不會知道是誰檢舉的。"
    static let blockNote = "封鎖後你不會再看到對方的內容與通知，但他仍看得到公開貼文。隨時可在設定解除。"

    func delete(_ id: Int) async {
        let before = posts[id]
        if (try? await send("DELETE", "/api/forum/posts/\(id)")) != nil {
            if let me = account?.handle {
                lists[Feed.userPosts(me)]?.ids.removeAll { $0 == id }
                lists[Feed.userReplies(me)]?.ids.removeAll { $0 == id }
            }
            lists[Feed.liked]?.ids.removeAll { $0 == id }
            if before?.parentId == 0 {
                // 主貼文刪除後立刻從熱門頁與單版清單消失，僅書籤與原連結保留空殼。
                for key in lists.keys where key.hasPrefix("/api/forum/hot") || key.hasPrefix("/api/forum/boards/") {
                    lists[key]?.ids.removeAll { $0 == id }
                }
            } else if let parentId = before?.parentId, parentId > 0 {
                if (before?.replies ?? 0) == 0 {
                    if let current = posts[parentId]?.replies, current > 0 {
                        posts[parentId]?.replies = current - 1
                    }
                    deletedReplyIds.insert(id)
                }
            }
            posts[id]?.author = nil
            posts[id]?.authorName = ""
            posts[id]?.authorId = 0
            posts[id]?.avatar = ""
            posts[id]?.title = ""
            posts[id]?.text = ""
            posts[id]?.photos = []
            posts[id]?.editedAt = nil
            posts[id]?.state = "deleted"
        }
    }

    func report(kind: String, id: Int, reason: String, note: String) async -> Bool {
        (try? await send("POST", "/api/reports", ["kind": kind, "id": id, "reason": reason, "note": note])) != nil
    }

    func mutePost(_ id: Int) async {
        let opKey = "mute-\(id)"
        guard !inFlightOps.contains(opKey), let before = posts[id] else { return }
        inFlightOps.insert(opKey)
        defer { inFlightOps.remove(opKey) }
        let root = before.rootId == 0 ? before.id : before.rootId
        let next = !(before.muted ?? false)
        let affected = posts.values.filter { $0.id == root || $0.rootId == root }.map(\.id)
        let prev = Dictionary(uniqueKeysWithValues: affected.map { ($0, posts[$0]?.muted) })
        for pid in affected {
            posts[pid]?.muted = next
        }
        if (try? await send(next ? "PUT" : "DELETE", "/api/forum/posts/\(id)/mute")) == nil {
            for (pid, old) in prev {
                posts[pid]?.muted = old
            }
        }
    }

    func block(_ author: Int) async -> Bool {
        guard (try? await send("PUT", "/api/blocks/\(author)")) != nil else { return false }
        let gone = Set(posts.values.filter { $0.authorId == author }.map(\.id))
        for key in lists.keys {
            lists[key]?.ids.removeAll { gone.contains($0) }
        }
        for id in gone {
            if posts[id]?.parentId != 0 && (posts[id]?.replies ?? 0) == 0 {
                deletedReplyIds.insert(id)
            }
            posts[id]?.author = nil
            posts[id]?.authorName = ""
            posts[id]?.avatar = ""
            posts[id]?.title = ""
            posts[id]?.text = ""
            posts[id]?.photos = []
            posts[id]?.state = "blocked"
        }
        return true
    }
}

extension Post {
    var what: String { parentId == 0 ? "這篇貼文" : "這則留言" }

    var deleteNote: String {
        if parentId != 0 && replies == 0 {
            return "刪除後，這則留言與公開編輯紀錄會馬上消失，無法復原。"
        }
        return "刪除後，內容與公開編輯紀錄會馬上消失，無法復原。這個位置會顯示「已刪除」，底下的留言會保留。"
    }

    var copyableText: String {
        if parentId == 0 {
            return [title, text].filter { !$0.isEmpty }.joined(separator: "\n\n")
        }
        return text
    }
}

// 對齊社群規範（site/templates/rules.html）三層十五條，另加「發錯主題版」（僅主貼文顯示）
struct ReportGroup: Identifiable {
    let id: String
    let title: String
    let items: [(id: String, title: String, postOnly: Bool)]
}

let reportGroups: [ReportGroup] = [
    ReportGroup(id: "tier-warn", title: "干擾討論秩序", items: [
        ("spam", "洗版、惡意離題與濫用檢舉", false),
        ("copyright", "侵害著作權與散布盜版", false),
        ("attack", "人身攻擊", false),
    ]),
    ReportGroup(id: "tier-mute", title: "實質傷害與違法", items: [
        ("harassment", "騷擾與號召圍攻", false),
        ("privacy", "肉搜個資與揭露被害人身分", false),
        ("impersonation", "假冒他人", false),
        ("manipulation", "隱匿業配與操弄互動", false),
        ("unlawful-trade", "黃牛票、博弈導流與違法募款", false),
        ("explicit", "色情、裸露與真實血腥", false),
    ]),
    ReportGroup(id: "tier-ban", title: "重大危害與破壞根基", items: [
        ("intimate-media", "未經同意的私密影像", false),
        ("csae", "兒少性剝削與不當接觸", false),
        ("violence", "暴力威脅與煽動犯罪", false),
        ("self-harm", "鼓勵或描述自殺自殘", false),
        ("illegal", "詐騙、惡意程式與違法管制商品", false),
        ("account-abuse", "帳號交易、多開分身與規避停權", false),
    ]),
    ReportGroup(id: "other", title: "僅移除不記違規", items: [
        ("wrong_board", "發錯主題版（只移除不記違規）", true),
    ]),
]

enum PostMenuAction {
    case edit, delete, report, block
}

struct PostMenuItems: View {
    let post: Post
    let handle: String
    @Binding var action: PostMenuAction?
    @Environment(Session.self) private var session

    private var shareURL: URL {
        URL(string: "https://taishe.tw/p/\(post.publicCode)")!
    }

    private var shareTitle: String {
        post.parentId == 0 && !post.title.isEmpty ? post.title : "台社討論"
    }

    var body: some View {
        ShareLink(item: shareURL, subject: Text(shareTitle)) {
            Label("分享連結", image: .share)
        }
        Button("拷貝連結", image: .copy) {
            UIPasteboard.general.string = shareURL.absoluteString
            session.showToast("已拷貝連結")
        }
        if !post.copyableText.isEmpty {
            Button("拷貝文字", image: .copy) {
                UIPasteboard.general.string = post.copyableText
                session.showToast("已拷貝文字")
            }
        }
        if session.account == nil {
            Button("檢舉", image: .flag) { session.path.append(.login) }
            Button("封鎖 @\(handle)", image: .block) { session.path.append(.login) }
        } else if handle == session.account?.handle {
            if !post.threadLocked {
                Button("編輯", image: .edit) {
                    if session.canWrite() {
                        action = .edit
                    }
                }
            }
            Button(post.muted == true ? "取消靜音通知" : "靜音這篇通知", image: post.muted == true ? .bell : .bellSlash) {
                Task { await session.mutePost(post.id) }
            }
            Button("刪除", image: .trash, role: .destructive) { action = .delete }
        } else {
            Button(post.muted == true ? "取消靜音通知" : "靜音這篇通知", image: post.muted == true ? .bell : .bellSlash) {
                Task { await session.mutePost(post.id) }
            }
            Button("檢舉", image: .flag) { action = .report }
            Button("封鎖 @\(handle)", image: .block, role: .destructive) { action = .block }
        }
    }
}

struct PostMoreButton: View {
    let post: Post
    @Binding var action: PostMenuAction?

    var body: some View {
        if post.state == "active", let handle = post.author {
            Menu {
                PostMenuItems(post: post, handle: handle, action: $action)
            } label: {
                Image(.more)
                    .font(.title3)
                    .foregroundStyle(Color.secondary)
                    .frame(minWidth: 44, minHeight: 44, alignment: .trailing)
                    .contentShape(.rect)
            }
            .buttonStyle(.borderless)
            .accessibilityLabel("更多")
        }
    }
}

struct PostMenuModifier: ViewModifier {
    let post: Post
    @Binding var action: PostMenuAction?
    var allowContextMenu = true
    @Environment(Session.self) private var session

    func body(content: Content) -> some View {
        if post.state == "active", let handle = post.author {
            Group {
                if allowContextMenu {
                    content.contextMenu {
                        PostMenuItems(post: post, handle: handle, action: $action)
                    }
                } else {
                    content
                }
            }
            .sheet(isPresented: Binding(get: { action == .edit }, set: { if !$0 { action = nil } })) {
                EditPostView(post: post)
            }
            .sheet(isPresented: Binding(get: { action == .report }, set: { if !$0 { action = nil } })) {
                ReportSheet(kind: post.parentId == 0 ? "post" : "reply", targetId: post.id, authorId: post.authorId, authorHandle: handle)
            }
            .confirmationDialog("刪除\(post.what)？", isPresented: Binding(get: { action == .delete }, set: { if !$0 { action = nil } }), titleVisibility: .visible) {
                Button("刪除", role: .destructive) { Task { await session.delete(post.id) } }
            } message: {
                Text(post.deleteNote)
            }
            .confirmationDialog("封鎖 @\(handle)？", isPresented: Binding(get: { action == .block }, set: { if !$0 { action = nil } }), titleVisibility: .visible) {
                Button("封鎖", role: .destructive) { Task { _ = await session.block(post.authorId) } }
            } message: {
                Text(Session.blockNote)
            }
        } else {
            content
        }
    }
}

struct ReportSheet: View {
    let kind: String // "post", "reply", "user"
    let targetId: Int
    let authorId: Int
    let authorHandle: String
    var onBlocked: (() -> Void)? = nil
    @Environment(Session.self) private var session
    @Environment(\.dismiss) private var dismiss
    @State private var reason: String?
    @State private var note = ""
    @State private var sending = false
    @State private var sent = false
    @State private var discarding = false

    private var visibleGroups: [(id: String, title: String, items: [(id: String, title: String)])] {
        reportGroups.compactMap { group in
            let filtered = group.items.filter { !$0.postOnly || kind == "post" }.map { ($0.id, $0.title) }
            return filtered.isEmpty ? nil : (group.id, group.title, filtered)
        }
    }

    private var noteCount: Int { note.unicodeScalars.count }
    private var hasDraft: Bool { !sent && !note.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    private var titleText: String {
        switch kind {
        case "post": "檢舉這篇貼文"
        case "reply": "檢舉這則留言"
        default: "檢舉個人檔案"
        }
    }

    var body: some View {
        NavigationStack {
            Group {
                if sent {
                    ContentUnavailableView {
                        Label("已送出檢舉", image: .check)
                    } description: {
                        if reason == "wrong_board" {
                            Text("台社會在 24 小時內人工檢視，確認發錯主題版後僅移除貼文，不會記違規。")
                        } else {
                            Text("台社會在 24 小時內人工檢視。要不要同時封鎖 @\(authorHandle)？\n\n" + Session.blockNote)
                        }
                    } actions: {
                        VStack {
                            if reason != "wrong_board" {
                                Button("封鎖 @\(authorHandle)", role: .destructive) {
                                    dismiss()
                                    Task {
                                        if await session.block(authorId) {
                                            onBlocked?()
                                        }
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(.red)
                                Button("不用") { dismiss() }
                                    .buttonStyle(.bordered)
                            } else {
                                Button {
                                    dismiss()
                                } label: {
                                    Text("完成")
                                        .fontWeight(.semibold)
                                        .foregroundStyle(Color.onBrand)
                                }
                                .buttonStyle(.borderedProminent)
                            }
                        }
                        .controlSize(.large)
                        .buttonSizing(.flexible)
                    }
                } else {
                    Form {
                        ForEach(visibleGroups, id: \.id) { group in
                            Section(group.title) {
                                ForEach(group.items, id: \.id) { item in
                                    let selected = reason == item.id
                                    Button {
                                        reason = item.id
                                    } label: {
                                        HStack(spacing: 10) {
                                            Text(item.title)
                                                .foregroundStyle(Color.primary)
                                                .frame(maxWidth: .infinity, alignment: .leading)
                                            if selected {
                                                Image(.tick)
                                                    .foregroundStyle(Color.coral)
                                                    .accessibilityHidden(true)
                                            }
                                        }
                                        .contentShape(.rect)
                                    }
                                    .buttonStyle(.plain)
                                    .accessibilityAddTraits(selected ? [.isSelected] : [])
                                }
                            }
                        }
                        Section {
                            TextField("補充說明（選填，最多 200 字）", text: $note, axis: .vertical)
                                .lineLimit(3...6)
                                .accessibilityLabel("補充說明")
                        } footer: {
                            if noteCount > 200 {
                                Text("補充說明最多 200 個字，目前已超出 \(noteCount - 200) 個字。").foregroundStyle(.red)
                            } else {
                                Text(Session.reportNote + (noteCount >= 150 ? "（\(noteCount) / 200 字）" : ""))
                            }
                        }
                    }
                    .scrollDismissesKeyboard(.interactively)
                    .dismissKeyboardOnTap()
                    .scrollContentBackground(.hidden)
                    .background(Color.groupedPage)
                }
            }
            .navigationTitle(sent ? "" : titleText)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if !sent {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("取消") {
                            if hasDraft {
                                discarding = true
                            } else {
                                dismiss()
                            }
                        }
                        .disabled(sending)
                        .confirmationDialog("放棄這份檢舉說明？", isPresented: $discarding, titleVisibility: .visible) {
                            Button("放棄", role: .destructive) { dismiss() }
                        }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        GlassConfirmButton(title: "送出", ready: reason != nil && noteCount <= 200 && !sending, sending: sending) {
                            Task {
                                sending = true
                                if let reason, await session.report(kind: kind, id: targetId, reason: reason, note: note) {
                                    withAnimation { sent = true }
                                }
                                sending = false
                            }
                        }
                    }
                }
            }
        }
        .interactiveDismissDisabled(hasDraft)
        .trackDraft(hasDraft)
        .errorAlert(sheet: true)
        .onChange(of: session.expiredSignal) { dismiss() }
    }
}

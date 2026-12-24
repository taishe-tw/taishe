import SwiftUI
import UIKit
import RealityKit
import Combine

// 註冊每一步的立體示意動畫：同一本護照、同一支手機，一步演一段；感應那段官網首頁也播，改了要重跑 ios/guide/render.sh。
struct GuideView: View {
    let act: Act
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    enum Act: Equatable {
        case ready
        case read(looking: Passport.Field?, filled: Set<Passport.Field>)
        case sense
        case key
        case keep
    }

    var body: some View {
        StageView(act: act, still: reduceMotion)
            .modifier(Backdrop())
            .allowsHitTesting(false)
            .accessibilityHidden(true)
            .accessibilityIgnoresInvertColors()
    }
}

struct Backdrop: ViewModifier {
    func body(content: Content) -> some View {
        content
            .shadow(color: .black.opacity(0.16), radius: 9, y: 7)
            .mask {
                // 上緣：資料頁拉近後會伸出畫面，淡掉才不會切出一條直邊。下緣：最後一列像素會留上一格的殘影。
                LinearGradient(stops: [
                    .init(color: .clear, location: 0),
                    .init(color: .black, location: 0.14),
                    .init(color: .black, location: 0.94),
                    .init(color: .clear, location: 0.985),
                ], startPoint: .top, endPoint: .bottom)
            }
    }
}

private struct StageView: UIViewRepresentable {
    let act: GuideView.Act
    let still: Bool

    func makeUIView(context: Context) -> Seat { Seat(act) }

    func updateUIView(_ seat: Seat, context: Context) {
        seat.stage.act = act
        seat.stage.still = still
    }
}

// 每一頁一個座位，全 App 只有一個 ARView，坐在最後進到畫面的那一頁。
// RealityKit 的視圖一離開視窗，整個 App 的繪圖就停；各頁自己放一個，推到下一頁時新的會凍住。
private final class Seat: UIView {
    let stage = Stage()
    private let anchor = AnchorEntity(world: .zero)
    private static var taken: [Seat] = []
    private static var beat: (any Cancellable)?
    private static let screen: ARView = {
        let view = ARView(frame: .zero, cameraMode: .nonAR, automaticallyConfigureSession: false)
        view.environment.background = .color(.clear)
        view.isOpaque = false
        view.backgroundColor = .clear
        view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        beat = view.scene.subscribe(to: SceneEvents.Update.self) { event in
            // 場景建好才有根節點可動。
            if let stage = taken.last?.stage, stage.root.scene != nil { stage.step(Float(event.deltaTime)) }
        }
        return view
    }()

    init(_ act: GuideView.Act) {
        super.init(frame: .zero)
        stage.act = act
        Task {
            guard (try? await stage.build()) != nil else { return }
            anchor.addChild(stage.root)
        }
    }

    required init?(coder: NSCoder) { fatalError() }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        Seat.taken.removeAll { $0 === self }
        if window != nil { Seat.taken.append(self) }
        guard let front = Seat.taken.last else {
            Seat.screen.removeFromSuperview()
            return Seat.screen.scene.anchors.removeAll()
        }
        guard Seat.screen.superview !== front else { return }
        // 讓出畫面的那一頁還在滑走，留一張定格。
        if let old = Seat.screen.superview as? Seat, let frozen = Seat.screen.snapshotView(afterScreenUpdates: false) {
            old.subviews.forEach { if $0 !== Seat.screen { $0.removeFromSuperview() } }
            old.addSubview(frozen)
        }
        front.subviews.forEach { $0.removeFromSuperview() }
        Seat.screen.frame = front.bounds
        front.addSubview(Seat.screen)
        Seat.screen.scene.anchors.removeAll()
        Seat.screen.scene.addAnchor(front.anchor)
    }
}

// 長度單位是 10 公分，護照（8.8 × 12.5）和手機（7.15 × 14.7）照實物比例。
final class Stage {
    let root = Entity()
    var act = GuideView.Act.ready
    var still = false
    var time: Float = 0
    private var glow = SIMD3<Float>.zero
    private var done = SIMD3<Float>.zero

    let camera = PerspectiveCamera()
    // 感應時護照固定擺在這裡，手機照著它的正中央靠過去。
    private static let spot: SIMD3<Float> = [-0.14, 0.36, 0]
    private static let cover = turn(x: -0.2) * turn(y: 0.2) * turn(z: 0.06)
    private let pair = Entity()
    private let phone = Entity()
    private let book = Entity()
    private let hinge = Entity()
    private let key = Entity()
    private let slip = Entity()
    private var result = Entity()
    private var waves: [Entity] = []
    private var boxes: [(rest: Entity, lit: Entity, done: Entity)] = []

    func step(_ delta: Float) {
        time += min(delta, 1 / 20)
        // 減少動態時停在最能說明這一步的那一格。
        let t: Float = switch act {
        case .ready: still ? 1.2 : time
        case .read: still ? 3 : time
        case .sense: still ? 4.8 : time
        case .key: still ? 1.4 : time
        case .keep: still ? 1.9 : time
        }
        phone.isEnabled = true
        book.isEnabled = true
        let height: Float

        switch act {
        case .ready:
            height = 1.72
            phone.isEnabled = false
            let enter = ramp(t, 0, 1)
            book.position = [0, 0.02 * sin(t * 1.3), 0]
            book.orientation = turn(x: 0.14) * turn(y: -0.12 + 0.5 * sin(t * 0.9) - 2.6 * (1 - enter)) * turn(z: -0.05)
            book.scale = .one * (0.86 + 0.14 * enter)

        case .read(let looking, let filled):
            phone.isEnabled = false
            let open = ramp(t, 0.25, 1.35)
            height = 1.72 - 0.48 * open
            hinge.orientation = turn(y: -2.88 * open)
            // 資料頁印成橫的：翻開後整本順時針轉，書背在上、資料頁在下，跟拿在手上看的方向一樣。
            book.orientation = turn(x: 0.12 - 0.68 * open) * turn(y: 0.06 * sin(t * 0.8)) * turn(z: -.pi / 2 * open)
            book.position = [0, -0.13 * open, 0]
            let idle = open < 1 ? nil : [Passport.Field.number, .birth, .expiry].filter { !filled.contains($0) }
            let turnOf = idle.flatMap { $0.isEmpty ? nil : $0[Int(t / 1.5) % $0.count] }
            for (i, field) in [Passport.Field.number, .birth, .expiry].enumerated() {
                let speed = still ? 1 : min(delta * 9, 1)
                glow[i] += ((field == (looking ?? turnOf) ? 1 : 0) - glow[i]) * speed
                done[i] += ((filled.contains(field) ? 1 : 0) - done[i]) * speed
                let box = boxes[i]
                box.lit.components.set(OpacityComponent(opacity: glow[i] * (1 - done[i])))
                box.done.components.set(OpacityComponent(opacity: done[i]))
                box.rest.position.z = 0.004 + 0.05 * glow[i]
                box.rest.scale = .one * (1 + 0.1 * glow[i])
            }

        case .sense:
            height = 2.6
            let s = t.truncatingRemainder(dividingBy: 10)
            // 護照不動。手機先直直地移到護照前面，再把上緣往前傾，碰到封面正中央停住；螢幕變成已驗證之後才立回來。
            let here = ramp(s, 0, 1.5) - ramp(s, 9.2, 10)
            let lean = ramp(s, 1.6, 2.5) - ramp(s, 6.9, 7.8)
            let done = ramp(s, 5.6, 6)
            let tap = Stage.cover.act([0, 0, 0.05])
            let top = Stage.spot + tap + mix([0.7, -2.2, 0.6], [0.06, 0.05, 0.42] * (1 - lean), t: here)
            phone.orientation = turn(y: -0.12 * (1 - lean)) * turn(x: -0.12 - 0.86 * lean) * turn(z: 0.2 + 0.03 * sin(t * 1.1) * (1 - lean))
            phone.position = top - phone.orientation.act([0, 0.72, -0.045])
            for (i, wave) in waves.enumerated() {
                let x = max((s - 2.5) / 1.5 - Float(i) / 3, 0).truncatingRemainder(dividingBy: 1)
                wave.scale = .one * (0.2 + 1.3 * x)
                wave.components.set(OpacityComponent(opacity: 3.6 * x * (1 - x) * (1 - done)))
            }
            result.components.set(OpacityComponent(opacity: done - ramp(s, 9.8, 10)))

        case .key:
            height = 1.72
            book.isEnabled = false
            let p = (t / 5.4).truncatingRemainder(dividingBy: 1)
            let into = ramp(p, 0.34, 0.5)
            let bump = ramp(p, 0.45, 0.5) - ramp(p, 0.5, 0.6)
            phone.position = [-0.34 * (1 - ramp(p, 0.42, 0.6) + ramp(p, 0.9, 1)), 0, -0.08 * bump]
            phone.orientation = turn(x: 0.1) * turn(y: 0.36 + 0.06 * sin(t * 1.1))
            key.position = mix([0.46, 0.03 * sin(t * 2), 0.3], [phone.position.x + 0.04, 0.02, 0.12], t: into)
            key.scale = .one * max(ramp(p, 0, 0.09) - ramp(p, 0.36, 0.5), 0.001)
            key.orientation = turn(x: 0.1) * turn(y: 0.7 * sin(t * 1.4) * (1 - into)) * turn(z: -0.5 + 0.5 * into)
            result.components.set(OpacityComponent(opacity: ramp(p, 0.47, 0.54) - ramp(p, 0.94, 1)))

        case .keep:
            height = 1.72
            book.isEnabled = false
            let p = (t / 7).truncatingRemainder(dividingBy: 1)
            // 手機掉了，備用碼還在：紙條上的鑰匙飛進新手機，帳號就回來了。
            let aside = ramp(p, 0.03, 0.14) - ramp(p, 0.93, 1)
            let ahead = ramp(p, 0.12, 0.2) - ramp(p, 0.88, 0.95)
            let lost = ramp(p, 0.3, 0.44)
            let found = ramp(p, 0.6, 0.74)
            phone.position = lost < 1 ? [-0.42 * aside - 0.2 * lost, -2 * lost * lost, 0] : [-0.42 * aside - 2.6 * (1 - found), 0, 0]
            phone.orientation = turn(x: 0.1) * turn(y: 0.3) * turn(z: lost < 1 ? 0.7 * lost : 0)
            slip.position = [0.42 * aside - 0.42 * (lost - found), 0.02 * sin(t * 1.4), -0.14 + 0.44 * ahead]
            slip.orientation = turn(x: 0.1) * turn(y: -0.22 + 0.1 * sin(t * 1.1)) * turn(z: -0.05)
            slip.scale = .one * (0.6 + 0.4 * ahead + 0.12 * (lost - found))
            let fly = ramp(p, 0.76, 0.87)
            key.position = mix([0.38 + 0.42 * found, -0.3, 0.6], [-0.36, 0.02, 0.14], t: fly)
            key.orientation = turn(y: 0.5 * sin(t * 1.6) * (1 - fly)) * turn(z: -0.6 * (1 - fly))
            key.scale = .one * max(0.66 * (ramp(p, 0.46, 0.56) - ramp(p, 0.8, 0.87)), 0.001)
        }

        let distance: Float = 6.2
        camera.position = [0, 0, distance]
        camera.camera.fieldOfViewInDegrees = 2 * atan(height / 2 / distance) * 180 / .pi
    }

    func build() async throws {
        let light = DirectionalLight()
        light.light.intensity = 2100
        light.shadow = .init(maximumDistance: 12, depthBias: 2)
        light.look(at: .zero, from: [-1.6, 3, 4], relativeTo: nil)
        root.addChild(light)
        root.addChild(camera)
        root.addChild(pair)

        // 攝影棚的光：上亮下暗，幾道直的柔光燈讓燙金、金屬邊和玻璃轉動時有光滑過去。
        let studio = CGContext(data: nil, width: 1024, height: 512, bitsPerComponent: 8, bytesPerRow: 0, space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)!
        for y in 0..<512 {
            let k = CGFloat(y) / 511
            studio.setFillColor(CGColor(srgbRed: 0.34 + 0.5 * k, green: 0.36 + 0.5 * k, blue: 0.4 + 0.48 * k, alpha: 1))
            studio.fill(CGRect(x: 0, y: y, width: 1024, height: 1))
        }
        studio.setShadow(offset: .zero, blur: 26, color: CGColor(gray: 1, alpha: 1))
        studio.setFillColor(CGColor(gray: 1, alpha: 1))
        for (x, width) in [(90.0, 60.0), (330, 34), (470, 90), (690, 34), (860, 60)] {
            studio.fill(CGRect(x: x, y: 190, width: width, height: 250))
        }
        let sky = try await EnvironmentResource(equirectangular: studio.makeImage()!)
        root.components.set(ImageBasedLightComponent(source: .single(sky), intensityExponent: 0.85))
        for prop in [pair, key, slip] {
            prop.components.set(ImageBasedLightReceiverComponent(imageBasedLight: root))
        }

        let titanium = solid(0xC9C4BA, metallic: 1, roughness: 0.3)
        let gold = solid(0xFFD37A, metallic: 1, roughness: 0.22)
        let green = solid(0x1E4637, roughness: 0.6)
        let paper = solid(0xF5EFE1, roughness: 0.95)

        switch act {
        case .sense, .key, .keep:
            let outline = Path(roundedRect: CGRect(x: -0.3575, y: -0.735, width: 0.715, height: 1.47), cornerRadius: 0.118, style: .continuous)
            phone.addChild(try await slab(outline, depth: 0.08, chamfer: 0.014, face: solid(0x0B0D10, roughness: 0.1), back: solid(0x3A4048, metallic: 0.5, roughness: 0.34), edge: titanium))
            let island = try await slab(Path(roundedRect: CGRect(x: -0.17, y: -0.17, width: 0.34, height: 0.34), cornerRadius: 0.1, style: .continuous), depth: 0.024, chamfer: 0.008, face: solid(0x565B63, metallic: 0.5, roughness: 0.3), edge: solid(0x717780, metallic: 0.8, roughness: 0.3))
            island.position = [0.155, 0.533, -0.05]
            phone.addChild(island)
            for spot in [SIMD2<Float>(-0.075, 0.075), [-0.075, -0.075], [0.075, 0]] {
                let lens = try await slab(Path(ellipseIn: CGRect(x: -0.062, y: -0.062, width: 0.124, height: 0.124)), depth: 0.024, chamfer: 0.006, face: solid(0x0A0D16, roughness: 0.06), back: solid(0x0A0D16, roughness: 0.06), edge: titanium)
                lens.position = [spot.x, spot.y, -0.02]
                island.addChild(lens)
            }
            let screen = MeshResource.generatePlane(width: 0.668, height: 1.423, cornerRadius: 0.096)
            let faces = act == .sense ? [PhoneFace.touch, .verified] : act == .key ? [.unlock, .stored] : [.app]
            for (i, face) in faces.enumerated() {
                let plane = ModelEntity(mesh: screen, materials: [glass(try await paint(ScreenFace(face: face)))])
                plane.position.z = 0.0412 + 0.0008 * Float(i)
                phone.addChild(plane)
                if i == 1 {
                    plane.components.set(OpacityComponent(opacity: 0))
                    result = plane
                }
            }
            pair.addChild(phone)
        default: break
        }

        switch act {
        case .ready, .read, .sense:
            let cover = Path(roundedRect: CGRect(x: -0.44, y: -0.625, width: 0.88, height: 1.25), cornerRadii: RectangleCornerRadii(topLeading: 0.012, bottomLeading: 0.012, bottomTrailing: 0.055, topTrailing: 0.055))
            let back = try await slab(cover, depth: 0.013, chamfer: 0.004, face: green, back: green, edge: green)
            back.position.z = -0.0215
            book.addChild(back)
            let pages = try await slab(Path(roundedRect: CGRect(x: -0.43, y: -0.61, width: 0.855, height: 1.22), cornerRadius: 0.045), depth: 0.03, chamfer: 0.002, face: paper, back: paper, edge: paper)
            book.addChild(pages)
            hinge.position = [-0.44, 0, 0.0215]
            let front = try await slab(cover, depth: 0.013, chamfer: 0.004, face: green, back: green, edge: green)
            front.position.x = 0.44
            hinge.addChild(front)
            book.addChild(hinge)
            var leather = PhysicallyBasedMaterial()
            let art = MaterialParameters.Texture(try await texture(UIImage(resource: .passportCover).cgImage!), sampler: Stage.crisp)
            leather.baseColor = .init(texture: art)
            // 燙金的紅色通道高、皮面的低，同一張圖直接當金屬圖：轉動時只有金字會亮。
            leather.metallic = .init(texture: art)
            leather.roughness = 0.36
            let face = ModelEntity(mesh: .generatePlane(width: 0.876, height: 1.246, cornerRadius: 0.054), materials: [leather])
            face.position = [0.44, 0, 0.0072]
            hinge.addChild(face)
            if case .read = act {
                let sheet = MeshResource.generatePlane(width: 1.21, height: 0.85, cornerRadius: 0.04)
                let inside = ModelEntity(mesh: sheet, materials: [matte(try await paint(InsideCover()))])
                inside.position = [0.44, 0, -0.0072]
                inside.orientation = turn(y: .pi) * turn(z: .pi / 2)
                hinge.addChild(inside)
                let data = ModelEntity(mesh: sheet, materials: [matte(try await paint(DataPage()))])
                data.position.z = 0.0156
                data.orientation = turn(z: .pi / 2)
                book.addChild(data)
                for field in [Passport.Field.number, .birth, .expiry] {
                    let frame = DataPage.frame(of: field)
                    let mesh = MeshResource.generatePlane(width: Float(frame.width) * 1.21, height: Float(frame.height) * 0.85, cornerRadius: 0.022)
                    let rest = ModelEntity(mesh: mesh, materials: [matte(try await paint(FieldBox(field: field, look: .rest)))])
                    let lit = ModelEntity(mesh: mesh, materials: [matte(try await paint(FieldBox(field: field, look: .lit)))])
                    let done = ModelEntity(mesh: mesh, materials: [matte(try await paint(FieldBox(field: field, look: .done)))])
                    lit.position.z = 0.001
                    done.position.z = 0.002
                    rest.addChild(lit)
                    rest.addChild(done)
                    rest.position = [(Float(frame.midX) - 0.5) * 1.21, (0.5 - Float(frame.midY)) * 0.85, 0.004]
                    data.addChild(rest)
                    boxes.append((rest, lit, done))
                }
            }
            pair.addChild(book)
        default: break
        }

        switch act {
        case .sense:
            book.position = Stage.spot
            book.orientation = Stage.cover
            var glowing = UnlitMaterial(applyPostProcessToneMap: false)
            let ring = MaterialParameters.Texture(try await paint(Circle().stroke(Color.coral, lineWidth: 8).padding(6).frame(width: 220, height: 220), opaque: false))
            glowing.color = .init(tint: .white, texture: ring)
            glowing.blending = .transparent(opacity: .init(scale: 1, texture: ring))
            glowing.faceCulling = .none
            for i in 0..<3 {
                let wave = ModelEntity(mesh: .generatePlane(width: 1, height: 1), materials: [glowing])
                wave.position.z = 0.032 + 0.002 * Float(i)
                book.addChild(wave)
                waves.append(wave)
            }
        case .key, .keep:
            let shaft = Path { p in
                p.addLines([CGPoint(x: 0.05, y: 0.038), CGPoint(x: -0.38, y: 0.038), CGPoint(x: -0.38, y: -0.15), CGPoint(x: -0.31, y: -0.15), CGPoint(x: -0.31, y: -0.038), CGPoint(x: -0.25, y: -0.038), CGPoint(x: -0.25, y: -0.12), CGPoint(x: -0.18, y: -0.12), CGPoint(x: -0.18, y: -0.038), CGPoint(x: 0.05, y: -0.038)])
                p.closeSubpath()
            }
            let outline = Path(ellipseIn: CGRect(x: 0.02, y: -0.18, width: 0.36, height: 0.36))
                .union(shaft)
                .subtracting(Path(ellipseIn: CGRect(x: 0.11, y: -0.09, width: 0.18, height: 0.18)))
            key.addChild(try await slab(outline, depth: 0.07, chamfer: 0.012, face: gold, back: gold, edge: gold))
            root.addChild(key)
            if act == .keep {
                slip.addChild(try await slab(Path(roundedRect: CGRect(x: -0.5, y: -0.32, width: 1, height: 0.64), cornerRadius: 0.045), depth: 0.014, chamfer: 0.003, face: paper, back: paper, edge: paper))
                let print = ModelEntity(mesh: .generatePlane(width: 0.99, height: 0.63, cornerRadius: 0.042), materials: [matte(try await paint(CodeSlip()))])
                print.position.z = 0.008
                slip.addChild(print)
                root.addChild(slip)
            }
        default: break
        }
        step(0)
    }

    private func slab(_ outline: Path, depth: Float, chamfer: Float, face: PhysicallyBasedMaterial, back: PhysicallyBasedMaterial? = nil, edge: PhysicallyBasedMaterial) async throws -> ModelEntity {
        var options = MeshResource.ShapeExtrusionOptions()
        options.extrusionMethod = .linear(depth: depth - 2 * chamfer) // 倒角會再往兩面各加一層
        options.chamferRadius = chamfer
        options.boundaryResolution = .uniformSegmentsPerSpan(segmentCount: 14)
        options.materialAssignment = .init(front: 0, back: 1, extrusion: 2, frontChamfer: 2, backChamfer: 2)
        let mesh = try await MeshResource(extruding: outline, extrusionOptions: options)
        return ModelEntity(mesh: mesh, materials: [face, back ?? face, edge])
    }

    private func solid(_ hex: Int, metallic: Float = 0, roughness: Float) -> PhysicallyBasedMaterial {
        var material = PhysicallyBasedMaterial()
        material.baseColor = .init(tint: UIColor(red: CGFloat(hex >> 16 & 0xFF) / 255, green: CGFloat(hex >> 8 & 0xFF) / 255, blue: CGFloat(hex & 0xFF) / 255, alpha: 1))
        material.metallic = .init(floatLiteral: metallic)
        material.roughness = .init(floatLiteral: roughness)
        return material
    }

    private func matte(_ texture: TextureResource) -> PhysicallyBasedMaterial {
        var material = PhysicallyBasedMaterial()
        material.baseColor = .init(texture: .init(texture, sampler: Stage.crisp))
        material.roughness = 0.9
        return material
    }

    // 螢幕自己發光，外面一層玻璃反射棚燈。
    private func glass(_ texture: TextureResource) -> PhysicallyBasedMaterial {
        var material = PhysicallyBasedMaterial()
        material.baseColor = .init(tint: .black)
        material.emissiveColor = .init(texture: .init(texture, sampler: Stage.crisp))
        material.emissiveIntensity = 1.2
        material.roughness = 0.08
        return material
    }

    private func paint(_ picture: some View, opaque: Bool = true) async throws -> TextureResource {
        let renderer = ImageRenderer(content: picture.environment(\.colorScheme, .light).environment(\.dynamicTypeSize, .large))
        renderer.scale = 3
        renderer.isOpaque = opaque
        return try await texture(renderer.cgImage!)
    }

    private func texture(_ image: CGImage) async throws -> TextureResource {
        try await TextureResource(image: image, options: .init(semantic: .color, mipmapsMode: .allocateAndGenerateAll))
    }

    // 斜看的字也要清楚。
    private static let crisp: MaterialParameters.Texture.Sampler = {
        let descriptor = MTLSamplerDescriptor()
        descriptor.minFilter = .linear
        descriptor.magFilter = .linear
        descriptor.mipFilter = .linear
        descriptor.maxAnisotropy = 8
        return .init(descriptor)
    }()
}

private func ramp(_ t: Float, _ from: Float, _ to: Float) -> Float {
    let x = min(max((t - from) / (to - from), 0), 1)
    return x * x * (3 - 2 * x)
}

private func turn(x: Float) -> simd_quatf { simd_quatf(angle: x, axis: [1, 0, 0]) }
private func turn(y: Float) -> simd_quatf { simd_quatf(angle: y, axis: [0, 1, 0]) }
private func turn(z: Float) -> simd_quatf { simd_quatf(angle: z, axis: [0, 0, 1]) }

private enum PhoneFace {
    case touch, verified, unlock, stored, app
}

private struct ScreenFace: View {
    let face: PhoneFace

    var body: some View {
        ZStack {
            LinearGradient(stops: [
                .init(color: Color(red: 0xC3 / 255, green: 0xD9 / 255, blue: 0xE8 / 255), location: 0),
                .init(color: Color(red: 0xF4 / 255, green: 0xED / 255, blue: 0xE0 / 255), location: 0.45),
                .init(color: Color(red: 0xFF / 255, green: 0xEF / 255, blue: 0xD6 / 255), location: 0.78),
                .init(color: Color(red: 0xFF / 255, green: 0xD3 / 255, blue: 0xC9 / 255), location: 1),
            ], startPoint: .top, endPoint: .bottom)
            VStack(spacing: 14) {
                switch face {
                case .touch:
                    // 自己畫：這一面會算進官網的 sense.webp，SF Symbols 不授權用在網站上。
                    ZStack {
                        ForEach([14.0, 32.0, 50.0], id: \.self) { radius in
                            Path { p in
                                p.addArc(center: CGPoint(x: 40, y: 54), radius: radius, startAngle: .degrees(225), endAngle: .degrees(315), clockwise: false)
                            }
                            .stroke(Color.coral, style: StrokeStyle(lineWidth: 7.5, lineCap: .round))
                        }
                    }
                    .frame(width: 80, height: 48)
                    Text("感應中")
                case .verified:
                    Image(.verified)
                        .resizable()
                        .scaledToFit()
                        .frame(height: 118)
                    Text("已驗證")
                        .foregroundStyle(Color.verifiedInk)
                case .unlock:
                    Image(systemName: "faceid")
                        .font(.system(size: 78, weight: .regular))
                        .foregroundStyle(Color.coral)
                    Text("通行密鑰")
                case .stored:
                    Image(.checkboxFill)
                        .font(.system(size: 84))
                        .foregroundStyle(Color(red: 0x79 / 255, green: 0x9C / 255, blue: 0x78 / 255))
                    Text("通行密鑰")
                        .foregroundStyle(Color.verifiedInk)
                case .app:
                    Image(uiImage: UIImage(named: "wordmark") ?? UIImage())
                        .renderingMode(.template)
                        .resizable()
                        .scaledToFit()
                        .foregroundStyle(Color.coral)
                        .frame(width: 124)
                }
            }
            .font(.system(size: 25, weight: .bold))
            .foregroundStyle(Color(red: 0x17 / 255, green: 0x17 / 255, blue: 0x17 / 255))
            VStack {
                Capsule().fill(.black).frame(width: 56, height: 17).padding(.top, 10)
                Spacer()
                Capsule().fill(.black.opacity(0.7)).frame(width: 64, height: 4).padding(.bottom, 8)
            }
        }
        .frame(width: 200, height: 426)
    }
}

private struct InsideCover: View {
    var body: some View {
        Canvas { context, size in
            for row in 0..<7 {
                var line = Path()
                for x in stride(from: 0, through: size.width, by: 4) {
                    let point = CGPoint(x: x, y: size.height * (0.16 + 0.11 * Double(row)) + 7 * sin(x / 34 + Double(row) * 0.5))
                    if x == 0 { line.move(to: point) } else { line.addLine(to: point) }
                }
                context.stroke(line, with: .color(Color(red: 0.86, green: 0.8, blue: 0.68)), lineWidth: 2)
            }
        }
        .frame(width: 427, height: 300)
        .background(Color(red: 0xF7 / 255, green: 0xF1 / 255, blue: 0xE3 / 255))
    }
}

// 資料頁只畫位置：三格是要抄的欄位，其他都用灰條帶過。
private struct DataPage: View {
    static func frame(of field: Passport.Field) -> CGRect {
        switch field {
        case .number: CGRect(x: 0.66, y: 0.055, width: 0.29, height: 0.15)
        case .birth: CGRect(x: 0.66, y: 0.31, width: 0.29, height: 0.15)
        case .expiry: CGRect(x: 0.4, y: 0.56, width: 0.4, height: 0.15)
        }
    }

    private static let bars: [CGRect] = [
        CGRect(x: 0.4, y: 0.1, width: 0.2, height: 0.04), CGRect(x: 0.4, y: 0.21, width: 0.22, height: 0.04),
        CGRect(x: 0.4, y: 0.32, width: 0.14, height: 0.04), CGRect(x: 0.4, y: 0.43, width: 0.2, height: 0.04),
        CGRect(x: 0.84, y: 0.61, width: 0.11, height: 0.04),
    ]

    var body: some View {
        Canvas { context, size in
            func scaled(_ r: CGRect) -> CGRect {
                CGRect(x: r.minX * size.width, y: r.minY * size.height, width: r.width * size.width, height: r.height * size.height)
            }
            let photo = scaled(CGRect(x: 0.05, y: 0.07, width: 0.29, height: 0.65))
            context.fill(Path(roundedRect: photo, cornerRadius: 8), with: .color(Color(red: 0.82, green: 0.84, blue: 0.86)))
            var person = Path(ellipseIn: CGRect(x: photo.midX - 25, y: photo.minY + 42, width: 50, height: 60))
            person.addEllipse(in: CGRect(x: photo.midX - 52, y: photo.maxY - 78, width: 104, height: 130))
            var clipped = context
            clipped.clip(to: Path(roundedRect: photo, cornerRadius: 8))
            clipped.fill(person, with: .color(Color(red: 0.55, green: 0.59, blue: 0.64)))
            for bar in Self.bars {
                context.fill(Path(roundedRect: scaled(bar), cornerRadius: 6), with: .color(Color(red: 0.74, green: 0.73, blue: 0.7)))
            }
            for y in [0.82, 0.91] {
                var line = Path()
                line.move(to: CGPoint(x: size.width * 0.05, y: size.height * y))
                line.addLine(to: CGPoint(x: size.width * 0.95, y: size.height * y))
                context.stroke(line, with: .color(Color(red: 0.45, green: 0.46, blue: 0.48)), style: StrokeStyle(lineWidth: 9, dash: [8, 4]))
            }
        }
        .frame(width: 427, height: 300)
        .background(Color(red: 0xFB / 255, green: 0xF7 / 255, blue: 0xEC / 255))
    }
}

private struct FieldBox: View {
    let field: Passport.Field
    let look: Look

    enum Look { case rest, lit, done }

    var body: some View {
        let frame = DataPage.frame(of: field)
        let moss = Color(red: 0x79 / 255, green: 0x9C / 255, blue: 0x78 / 255)
        HStack(spacing: 5) {
            if look == .done {
                Image(.tick).font(.system(size: 19, weight: .bold))
            }
            Text(field.label)
        }
        .font(.system(size: 22, weight: .bold))
        .foregroundStyle(look == .lit ? .white : look == .done ? .white : Color(red: 0xB8 / 255, green: 0x3B / 255, blue: 0x35 / 255))
        .frame(width: 427 * frame.width, height: 300 * frame.height)
        .background(look == .lit ? Color.coral : look == .done ? moss : Color(red: 0xFD / 255, green: 0xE6 / 255, blue: 0xE2 / 255))
        .overlay {
            RoundedRectangle(cornerRadius: 7).strokeBorder(look == .done ? moss : Color.coral, lineWidth: 3)
        }
    }
}

private struct CodeSlip: View {
    var body: some View {
        VStack(spacing: 20) {
            Text("備用碼")
                .font(.system(size: 26, weight: .bold))
                .foregroundStyle(Color(red: 0x17 / 255, green: 0x17 / 255, blue: 0x17 / 255))
            ForEach(0..<2, id: \.self) { _ in
                HStack(spacing: 14) {
                    ForEach(0..<3, id: \.self) { _ in
                        HStack(spacing: 5) {
                            ForEach(0..<4, id: \.self) { _ in
                                RoundedRectangle(cornerRadius: 4)
                                    .fill(Color(red: 0x53 / 255, green: 0x71 / 255, blue: 0x92 / 255))
                                    .frame(width: 15, height: 24)
                            }
                        }
                    }
                }
            }
        }
        .frame(width: 346, height: 220)
        .background(Color(red: 0xFF / 255, green: 0xFD / 255, blue: 0xF7 / 255))
        .overlay(alignment: .topLeading) {
            Rectangle().fill(Color.coral).frame(width: 346, height: 10)
        }
    }
}

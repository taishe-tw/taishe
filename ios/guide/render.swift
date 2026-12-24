import Metal
import RealityKit
import SwiftUI
import UIKit

// 由 render.sh 跟 Guide.swift 編在一起跑：每格 667×667，8 欄 6 列拼成一張圖，site/assets/site.css 的 .sense-stage 照這個格數播。
@main struct Render {
    static func main() async throws {
        let columns = 8, rows = 6, side = 667, sharp = 2
        // 每段動作的起訖秒數和格數。感應那段格數最多，捲動時停得最久。
        let beats: [(from: Float, to: Float, count: Int)] = [(0.55, 1.45, 10), (1.8, 2.42, 8), (2.7, 5.5, 17), (5.7, 6.3, 5), (7.05, 7.75, 8)]
        let times = beats.flatMap { beat in
            (0..<beat.count).map { beat.from + (beat.to - beat.from) * Float($0) / Float(beat.count - 1) }
        }

        let describe = MTLTextureDescriptor.texture2DDescriptor(pixelFormat: .bgra8Unorm_srgb, width: side * sharp, height: side * sharp, mipmapped: false)
        describe.usage = [.renderTarget, .shaderRead]
        describe.storageMode = .shared
        let target = MTLCreateSystemDefaultDevice()!.makeTexture(descriptor: describe)!
        let renderer = try RealityRenderer()
        renderer.cameraSettings.colorBackground = .color(CGColor(gray: 0, alpha: 0))
        renderer.cameraSettings.antialiasing = .multisample4X
        let stage = Stage()
        stage.act = .sense
        try await stage.build()
        renderer.entities.append(stage.root)
        renderer.activeCamera = stage.camera

        let sheet = CGContext(data: nil, width: side * columns, height: side * rows, bitsPerComponent: 8, bytesPerRow: 0, space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
        sheet.interpolationQuality = .high
        for (i, time) in times.enumerated() {
            stage.time = time
            stage.step(0)
            // 陰影和環境光頭幾格還沒就緒，多畫幾次才收。
            for _ in 0..<(i == 0 ? 12 : 3) {
                await withCheckedContinuation { done in
                    try! renderer.updateAndRender(deltaTime: 1 / 60, cameraOutput: .init(.singleProjection(colorTexture: target)), onComplete: { _ in done.resume() })
                }
            }
            var bytes = [UInt8](repeating: 0, count: side * sharp * side * sharp * 4)
            target.getBytes(&bytes, bytesPerRow: side * sharp * 4, from: MTLRegionMake2D(0, 0, side * sharp, side * sharp), mipmapLevel: 0)
            // RealityKit 輸出的是 Display P3，當成 sRGB 會比 App 裡灰。
            let raw = CGContext(data: &bytes, width: side * sharp, height: side * sharp, bitsPerComponent: 8, bytesPerRow: side * sharp * 4, space: CGColorSpace(name: CGColorSpace.displayP3)!, bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue)!
            let framed = ImageRenderer(content: Image(decorative: raw.makeImage()!, scale: 1).resizable().frame(width: 330, height: 330).modifier(Backdrop()))
            framed.scale = CGFloat(side * sharp) / 330
            sheet.draw(framed.cgImage!, in: CGRect(x: i % columns * side, y: (rows - 1 - i / columns) * side, width: side, height: side))
        }
        try UIImage(cgImage: sheet.makeImage()!).pngData()!.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
        exit(0)
    }
}

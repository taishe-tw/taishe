// 產生全 App 統一幾何向量符號到 ios/Taishe/Assets.xcassets/Icons：
//   swift ios/icons/build.swift ios/Taishe/Assets.xcassets/Icons
// 全部圖示共用同一 24×24 格線、1.75 統一線寬與圓頭圓角，由 CoreGraphics 直接輸出原生 .symbolset。
import CoreGraphics
import Foundation

let out = URL(fileURLWithPath: CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "ios/Taishe/Assets.xcassets/Icons")

let strokeWidth: CGFloat = 1.75
let unit: CGFloat = 124.0 / 24
let capHeight: CGFloat = 70.46
let margin: CGFloat = 10
let originX: CGFloat = 1400
let scales: [(row: String, baseline: CGFloat, size: CGFloat, line: CGFloat)] = [
    ("S", 696, 0.784, 0.933),
    ("M", 1126, 1.0, 1.0),
    ("L", 1556, 1.287, 1.133),
]

enum Op {
    case stroke(CGPath, width: CGFloat? = nil)
    case fill(CGPath, pad: CGFloat = strokeWidth)
    case cutFill(CGPath)
    case cutStroke(CGPath, width: CGFloat)
}

struct SymbolSpec {
    let name: String
    let scale: CGFloat
    let ops: [Op]

    init(_ name: String, scale: CGFloat = 1.0, _ ops: [Op]) {
        self.name = name
        self.scale = scale
        self.ops = ops
    }
}

func path(_ build: (CGMutablePath) -> Void) -> CGPath {
    let p = CGMutablePath()
    build(p)
    return p
}

func circle(_ cx: CGFloat, _ cy: CGFloat, _ r: CGFloat) -> CGPath {
    CGPath(ellipseIn: CGRect(x: cx - r, y: cy - r, width: r * 2, height: r * 2), transform: nil)
}

func roundedRect(_ x: CGFloat, _ y: CGFloat, _ w: CGFloat, _ h: CGFloat, _ r: CGFloat) -> CGPath {
    CGPath(roundedRect: CGRect(x: x, y: y, width: w, height: h), cornerWidth: r, cornerHeight: r, transform: nil)
}

func line(_ x1: CGFloat, _ y1: CGFloat, _ x2: CGFloat, _ y2: CGFloat) -> CGPath {
    path {
        $0.move(to: CGPoint(x: x1, y: y1))
        $0.addLine(to: CGPoint(x: x2, y: y2))
    }
}

func polyline(_ pts: [(CGFloat, CGFloat)], closed: Bool = false) -> CGPath {
    path { p in
        guard let first = pts.first else { return }
        p.move(to: CGPoint(x: first.0, y: first.1))
        for pt in pts.dropFirst() {
            p.addLine(to: CGPoint(x: pt.0, y: pt.1))
        }
        if closed { p.closeSubpath() }
    }
}

let flameShape = path { p in
    p.move(to: CGPoint(x: 12.2, y: 3.2))
    p.addCurve(to: CGPoint(x: 18.4, y: 14.1), control1: CGPoint(x: 14.7, y: 6.3), control2: CGPoint(x: 18.4, y: 9.7))
    p.addCurve(to: CGPoint(x: 12.0, y: 20.6), control1: CGPoint(x: 18.4, y: 17.8), control2: CGPoint(x: 15.6, y: 20.6))
    p.addCurve(to: CGPoint(x: 5.6, y: 14.1), control1: CGPoint(x: 8.4, y: 20.6), control2: CGPoint(x: 5.6, y: 17.8))
    p.addCurve(to: CGPoint(x: 8.5, y: 7.5), control1: CGPoint(x: 5.6, y: 11.4), control2: CGPoint(x: 7.0, y: 9.1))
    p.addCurve(to: CGPoint(x: 10.6, y: 10.2), control1: CGPoint(x: 8.5, y: 9.3), control2: CGPoint(x: 9.5, y: 10.4))
    p.addCurve(to: CGPoint(x: 12.2, y: 3.2), control1: CGPoint(x: 11.2, y: 8.0), control2: CGPoint(x: 11.6, y: 5.5))
    p.closeSubpath()
}

let compassRing = circle(12, 12, 8.6)
let compassNeedle = polyline([(15.5, 8.5), (13.6, 13.6), (8.5, 15.5), (10.4, 10.4)], closed: true)
let compassCutout = polyline([(16.2, 7.8), (13.9, 13.9), (7.8, 16.2), (10.1, 10.1)], closed: true)

let bellDome = path { p in
    p.move(to: CGPoint(x: 6.2, y: 10.2))
    p.addCurve(to: CGPoint(x: 12.0, y: 4.3), control1: CGPoint(x: 6.2, y: 6.9), control2: CGPoint(x: 8.8, y: 4.3))
    p.addCurve(to: CGPoint(x: 17.8, y: 10.2), control1: CGPoint(x: 15.2, y: 4.3), control2: CGPoint(x: 17.8, y: 6.9))
    p.addCurve(to: CGPoint(x: 19.8, y: 16.4), control1: CGPoint(x: 17.8, y: 13.5), control2: CGPoint(x: 18.8, y: 15.2))
    p.addLine(to: CGPoint(x: 4.2, y: 16.4))
    p.addCurve(to: CGPoint(x: 6.2, y: 10.2), control1: CGPoint(x: 5.2, y: 15.2), control2: CGPoint(x: 6.2, y: 13.5))
    p.closeSubpath()
}
let bellClapper = path { p in
    p.move(to: CGPoint(x: 9.7, y: 19.3))
    p.addCurve(to: CGPoint(x: 12.0, y: 20.6), control1: CGPoint(x: 10.3, y: 20.1), control2: CGPoint(x: 11.1, y: 20.6))
    p.addCurve(to: CGPoint(x: 14.3, y: 19.3), control1: CGPoint(x: 12.9, y: 20.6), control2: CGPoint(x: 13.7, y: 20.1))
}

let personHead = circle(12, 7.5, 3.65)
let personShouldersOpen = path { p in
    p.move(to: CGPoint(x: 4.7, y: 20.0))
    p.addCurve(to: CGPoint(x: 12.0, y: 14.2), control1: CGPoint(x: 4.7, y: 16.4), control2: CGPoint(x: 7.8, y: 14.2))
    p.addCurve(to: CGPoint(x: 19.3, y: 20.0), control1: CGPoint(x: 16.2, y: 14.2), control2: CGPoint(x: 19.3, y: 16.4))
}
let personShouldersFill = path { p in
    p.move(to: CGPoint(x: 4.7, y: 19.5))
    p.addCurve(to: CGPoint(x: 12.0, y: 14.2), control1: CGPoint(x: 4.7, y: 16.1), control2: CGPoint(x: 7.8, y: 14.2))
    p.addCurve(to: CGPoint(x: 19.3, y: 19.5), control1: CGPoint(x: 16.2, y: 14.2), control2: CGPoint(x: 19.3, y: 16.1))
    p.addCurve(to: CGPoint(x: 18.4, y: 20.4), control1: CGPoint(x: 19.3, y: 20.0), control2: CGPoint(x: 18.9, y: 20.4))
    p.addLine(to: CGPoint(x: 5.6, y: 20.4))
    p.addCurve(to: CGPoint(x: 4.7, y: 19.5), control1: CGPoint(x: 5.1, y: 20.4), control2: CGPoint(x: 4.7, y: 20.0))
    p.closeSubpath()
}

let heartShape = path { p in
    p.move(to: CGPoint(x: 12.0, y: 19.5))
    p.addCurve(to: CGPoint(x: 4.2, y: 9.2), control1: CGPoint(x: 12.0, y: 19.5), control2: CGPoint(x: 4.2, y: 14.6))
    p.addCurve(to: CGPoint(x: 8.7, y: 4.6), control1: CGPoint(x: 4.2, y: 6.5), control2: CGPoint(x: 6.3, y: 4.6))
    p.addCurve(to: CGPoint(x: 12.0, y: 6.5), control1: CGPoint(x: 10.2, y: 4.6), control2: CGPoint(x: 11.4, y: 5.4))
    p.addCurve(to: CGPoint(x: 15.3, y: 4.6), control1: CGPoint(x: 12.6, y: 5.4), control2: CGPoint(x: 13.8, y: 4.6))
    p.addCurve(to: CGPoint(x: 19.8, y: 9.2), control1: CGPoint(x: 17.7, y: 4.6), control2: CGPoint(x: 19.8, y: 6.5))
    p.addCurve(to: CGPoint(x: 12.0, y: 19.5), control1: CGPoint(x: 19.8, y: 14.6), control2: CGPoint(x: 12.0, y: 19.5))
    p.closeSubpath()
}

let commentShape = path { p in
    p.move(to: CGPoint(x: 20.2, y: 11.5))
    p.addCurve(to: CGPoint(x: 12.0, y: 18.8), control1: CGPoint(x: 20.2, y: 15.6), control2: CGPoint(x: 16.5, y: 18.8))
    p.addCurve(to: CGPoint(x: 8.2, y: 18.0), control1: CGPoint(x: 10.6, y: 18.8), control2: CGPoint(x: 9.3, y: 18.5))
    p.addLine(to: CGPoint(x: 4.4, y: 19.3))
    p.addLine(to: CGPoint(x: 5.4, y: 16.0))
    p.addCurve(to: CGPoint(x: 3.8, y: 11.5), control1: CGPoint(x: 4.4, y: 14.8), control2: CGPoint(x: 3.8, y: 13.2))
    p.addCurve(to: CGPoint(x: 12.0, y: 4.2), control1: CGPoint(x: 3.8, y: 7.4), control2: CGPoint(x: 7.5, y: 4.2))
    p.addCurve(to: CGPoint(x: 20.2, y: 11.5), control1: CGPoint(x: 16.5, y: 4.2), control2: CGPoint(x: 20.2, y: 7.4))
    p.closeSubpath()
}

let bookmarkShape = path { p in
    p.move(to: CGPoint(x: 6.4, y: 5.4))
    p.addCurve(to: CGPoint(x: 8.0, y: 3.8), control1: CGPoint(x: 6.4, y: 4.5), control2: CGPoint(x: 7.1, y: 3.8))
    p.addLine(to: CGPoint(x: 16.0, y: 3.8))
    p.addCurve(to: CGPoint(x: 17.6, y: 5.4), control1: CGPoint(x: 16.9, y: 3.8), control2: CGPoint(x: 17.6, y: 4.5))
    p.addLine(to: CGPoint(x: 17.6, y: 19.8))
    p.addLine(to: CGPoint(x: 12.0, y: 16.1))
    p.addLine(to: CGPoint(x: 6.4, y: 19.8))
    p.closeSubpath()
}

let starShape = polyline([
    (12.0, 3.8), (14.4, 8.8), (19.9, 9.5), (15.9, 13.4), (16.9, 18.9),
    (12.0, 16.2), (7.1, 18.9), (8.1, 13.4), (4.1, 9.5), (9.6, 8.8),
], closed: true)

let gearOuter = path { p in
    let n: CGFloat = 6, rOut: CGFloat = 8.9, rIn: CGFloat = 6.7
    let steps = 120
    for i in 0..<steps {
        let a = CGFloat(i) / CGFloat(steps) * .pi * 2 - .pi / 2
        let t = max(-1, min(1, cos(n * a) * 2.1))
        let smooth = 0.5 + 0.5 * sin(t * .pi / 2)
        let r = rIn + (rOut - rIn) * smooth
        let pt = CGPoint(x: 12 + r * cos(a), y: 12 + r * sin(a))
        if i == 0 { p.move(to: pt) } else { p.addLine(to: pt) }
    }
    p.closeSubpath()
}

let eyeShape = path { p in
    p.move(to: CGPoint(x: 3.2, y: 12.0))
    p.addCurve(to: CGPoint(x: 12.0, y: 6.6), control1: CGPoint(x: 5.2, y: 8.4), control2: CGPoint(x: 8.3, y: 6.6))
    p.addCurve(to: CGPoint(x: 20.8, y: 12.0), control1: CGPoint(x: 15.7, y: 6.6), control2: CGPoint(x: 18.8, y: 8.4))
    p.addCurve(to: CGPoint(x: 12.0, y: 17.4), control1: CGPoint(x: 18.8, y: 15.6), control2: CGPoint(x: 15.7, y: 17.4))
    p.addCurve(to: CGPoint(x: 3.2, y: 12.0), control1: CGPoint(x: 8.3, y: 17.4), control2: CGPoint(x: 5.2, y: 15.6))
    p.closeSubpath()
}

let slashDiag = line(4.2, 4.2, 19.8, 19.8)

let shieldShape = path { p in
    p.move(to: CGPoint(x: 12.0, y: 3.8))
    p.addLine(to: CGPoint(x: 18.8, y: 6.4))
    p.addLine(to: CGPoint(x: 18.8, y: 11.8))
    p.addCurve(to: CGPoint(x: 12.0, y: 20.4), control1: CGPoint(x: 18.8, y: 16.0), control2: CGPoint(x: 15.9, y: 19.0))
    p.addCurve(to: CGPoint(x: 5.2, y: 11.8), control1: CGPoint(x: 8.1, y: 19.0), control2: CGPoint(x: 5.2, y: 16.0))
    p.addLine(to: CGPoint(x: 5.2, y: 6.4))
    p.closeSubpath()
}

let cameraBody = path { p in
    p.move(to: CGPoint(x: 4.0, y: 9.6))
    p.addCurve(to: CGPoint(x: 6.0, y: 7.6), control1: CGPoint(x: 4.0, y: 8.5), control2: CGPoint(x: 4.9, y: 7.6))
    p.addLine(to: CGPoint(x: 8.0, y: 7.6))
    p.addLine(to: CGPoint(x: 9.4, y: 5.4))
    p.addLine(to: CGPoint(x: 14.6, y: 5.4))
    p.addLine(to: CGPoint(x: 16.0, y: 7.6))
    p.addLine(to: CGPoint(x: 18.0, y: 7.6))
    p.addCurve(to: CGPoint(x: 20.0, y: 9.6), control1: CGPoint(x: 19.1, y: 7.6), control2: CGPoint(x: 20.0, y: 8.5))
    p.addLine(to: CGPoint(x: 20.0, y: 17.4))
    p.addCurve(to: CGPoint(x: 18.0, y: 19.4), control1: CGPoint(x: 20.0, y: 18.5), control2: CGPoint(x: 19.1, y: 19.4))
    p.addLine(to: CGPoint(x: 6.0, y: 19.4))
    p.addCurve(to: CGPoint(x: 4.0, y: 17.4), control1: CGPoint(x: 4.9, y: 19.4), control2: CGPoint(x: 4.0, y: 18.5))
    p.closeSubpath()
}

let shareTray = path { p in
    p.move(to: CGPoint(x: 5.4, y: 12.6))
    p.addLine(to: CGPoint(x: 5.4, y: 17.4))
    p.addCurve(to: CGPoint(x: 7.4, y: 19.4), control1: CGPoint(x: 5.4, y: 18.5), control2: CGPoint(x: 6.3, y: 19.4))
    p.addLine(to: CGPoint(x: 16.6, y: 19.4))
    p.addCurve(to: CGPoint(x: 18.6, y: 17.4), control1: CGPoint(x: 17.7, y: 19.4), control2: CGPoint(x: 18.6, y: 18.5))
    p.addLine(to: CGPoint(x: 18.6, y: 12.6))
}

let trashBin = path { p in
    p.move(to: CGPoint(x: 7.0, y: 7.0))
    p.addLine(to: CGPoint(x: 7.8, y: 18.4))
    p.addCurve(to: CGPoint(x: 9.5, y: 20.0), control1: CGPoint(x: 7.9, y: 19.3), control2: CGPoint(x: 8.6, y: 20.0))
    p.addLine(to: CGPoint(x: 14.5, y: 20.0))
    p.addCurve(to: CGPoint(x: 16.2, y: 18.4), control1: CGPoint(x: 15.4, y: 20.0), control2: CGPoint(x: 16.1, y: 19.3))
    p.addLine(to: CGPoint(x: 17.0, y: 7.0))
}

let lockShackle = path { p in
    p.move(to: CGPoint(x: 8.4, y: 10.8))
    p.addLine(to: CGPoint(x: 8.4, y: 7.8))
    p.addCurve(to: CGPoint(x: 12.0, y: 4.2), control1: CGPoint(x: 8.4, y: 5.8), control2: CGPoint(x: 10.0, y: 4.2))
    p.addCurve(to: CGPoint(x: 15.6, y: 7.8), control1: CGPoint(x: 14.0, y: 4.2), control2: CGPoint(x: 15.6, y: 5.8))
    p.addLine(to: CGPoint(x: 15.6, y: 10.8))
}

let atTail = path { p in
    p.move(to: CGPoint(x: 15.4, y: 8.6))
    p.addLine(to: CGPoint(x: 15.4, y: 13.0))
    p.addCurve(to: CGPoint(x: 17.7, y: 15.4), control1: CGPoint(x: 15.4, y: 14.4), control2: CGPoint(x: 16.4, y: 15.4))
    p.addCurve(to: CGPoint(x: 20.0, y: 12.0), control1: CGPoint(x: 19.1, y: 15.4), control2: CGPoint(x: 20.0, y: 14.1))
    p.addCurve(to: CGPoint(x: 12.0, y: 4.2), control1: CGPoint(x: 20.0, y: 7.6), control2: CGPoint(x: 16.4, y: 4.2))
    p.addCurve(to: CGPoint(x: 4.0, y: 12.2), control1: CGPoint(x: 7.6, y: 4.2), control2: CGPoint(x: 4.0, y: 7.8))
    p.addCurve(to: CGPoint(x: 12.2, y: 19.8), control1: CGPoint(x: 4.0, y: 16.6), control2: CGPoint(x: 7.6, y: 19.8))
    p.addCurve(to: CGPoint(x: 17.2, y: 18.2), control1: CGPoint(x: 14.1, y: 19.8), control2: CGPoint(x: 15.8, y: 19.2))
}

let alertTriangle = path { p in
    p.move(to: CGPoint(x: 10.7, y: 4.9))
    p.addLine(to: CGPoint(x: 4.0, y: 17.0))
    p.addCurve(to: CGPoint(x: 5.4, y: 19.4), control1: CGPoint(x: 3.4, y: 18.1), control2: CGPoint(x: 4.2, y: 19.4))
    p.addLine(to: CGPoint(x: 18.6, y: 19.4))
    p.addCurve(to: CGPoint(x: 20.0, y: 17.0), control1: CGPoint(x: 19.8, y: 19.4), control2: CGPoint(x: 20.6, y: 18.1))
    p.addLine(to: CGPoint(x: 13.3, y: 4.9))
    p.addCurve(to: CGPoint(x: 10.7, y: 4.9), control1: CGPoint(x: 12.7, y: 3.8), control2: CGPoint(x: 11.3, y: 3.8))
    p.closeSubpath()
}

let speakerShape = path { p in
    p.move(to: CGPoint(x: 5.0, y: 9.6))
    p.addLine(to: CGPoint(x: 8.6, y: 9.6))
    p.addLine(to: CGPoint(x: 14.2, y: 5.4))
    p.addLine(to: CGPoint(x: 14.2, y: 18.6))
    p.addLine(to: CGPoint(x: 8.6, y: 14.4))
    p.addLine(to: CGPoint(x: 5.0, y: 14.4))
    p.closeSubpath()
}

let symbols: [SymbolSpec] = [
    // 分頁列（4 組線條＋實心）
    SymbolSpec("flame", scale: 1.00, [.stroke(flameShape)]),
    SymbolSpec("flame.fill", scale: 1.00, [.fill(flameShape)]),

    SymbolSpec("compass", scale: 1.00, [.stroke(compassRing), .stroke(compassNeedle)]),
    SymbolSpec("compass.fill", scale: 1.00, [.fill(compassRing), .cutFill(compassCutout)]),

    SymbolSpec("bell", scale: 1.02, [.stroke(bellDome), .stroke(bellClapper)]),
    SymbolSpec("bell.fill", scale: 1.02, [.fill(bellDome), .stroke(bellClapper, width: 2.0)]),

    SymbolSpec("person", scale: 1.02, [.stroke(personHead), .stroke(personShouldersOpen)]),
    SymbolSpec("person.fill", scale: 1.02, [.fill(personHead), .fill(personShouldersFill)]),

    // 導覽列與常用操作
    SymbolSpec("plus", scale: 1.08, [.stroke(line(12, 4.8, 12, 19.2)), .stroke(line(4.8, 12, 19.2, 12))]),
    SymbolSpec("sliders", scale: 1.12, [
        .stroke(line(4.5, 8, 12.2, 8)), .stroke(line(17.2, 8, 19.5, 8)),
        .stroke(line(4.5, 16, 6.8, 16)), .stroke(line(11.8, 16, 19.5, 16)),
        .stroke(circle(14.7, 8, 2.4)), .stroke(circle(9.3, 16, 2.4)),
    ]),
    SymbolSpec("chevron.right", scale: 0.90, [.stroke(polyline([(9.2, 5.5), (15.8, 12.0), (9.2, 18.5)]))]),
    SymbolSpec("chevron.down", [.stroke(polyline([(6.5, 9.5), (12.0, 15.0), (17.5, 9.5)]))]),
    SymbolSpec("star", scale: 1.08, [.stroke(starShape)]),
    SymbolSpec("star.fill", scale: 1.08, [.fill(starShape)]),
    SymbolSpec("more", scale: 1.12, [
        .fill(circle(6, 12, 1.35), pad: 0),
        .fill(circle(12, 12, 1.35), pad: 0),
        .fill(circle(18, 12, 1.35), pad: 0),
    ]),

    // 貼文互動列
    SymbolSpec("heart", scale: 1.08, [.stroke(heartShape)]),
    SymbolSpec("heart.fill", scale: 1.08, [.fill(heartShape)]),
    SymbolSpec("comment", scale: 1.08, [.stroke(commentShape)]),
    SymbolSpec("bookmark", scale: 1.06, [.stroke(bookmarkShape)]),
    SymbolSpec("bookmark.fill", scale: 1.06, [.fill(bookmarkShape)]),

    // 個人頁、設定、通知、選單與空狀態
    SymbolSpec("post", [
        .stroke(roundedRect(5.4, 3.8, 13.2, 16.4, 2.4)),
        .stroke(line(8.8, 9.0, 15.2, 9.0)),
        .stroke(line(8.8, 12.6, 15.2, 12.6)),
        .stroke(line(8.8, 16.2, 12.6, 16.2)),
    ]),
    SymbolSpec("edit", [
        .stroke(polyline([(15.4, 4.6), (19.4, 8.6), (8.8, 19.2), (4.6, 19.6), (5.0, 15.4)], closed: true)),
        .stroke(line(13.2, 6.8, 17.2, 10.8)),
    ]),
    SymbolSpec("gear", scale: 1.04, [.stroke(gearOuter), .stroke(circle(12, 12, 2.9))]),
    SymbolSpec("camera", scale: 1.06, [.stroke(cameraBody), .stroke(circle(12, 13.2, 3.1))]),
    SymbolSpec("key", [
        .stroke(circle(8.6, 12, 4.0)),
        .stroke(line(12.6, 12, 20.0, 12)),
        .stroke(line(17.4, 12, 17.4, 15.0)),
        .stroke(line(20.0, 12, 20.0, 14.4)),
    ]),
    SymbolSpec("eye", [.stroke(eyeShape), .stroke(circle(12, 12, 2.7))]),
    SymbolSpec("eye.slash", [
        .stroke(eyeShape), .stroke(circle(12, 12, 2.7)),
        .cutStroke(slashDiag, width: strokeWidth * 2.8),
        .stroke(slashDiag),
    ]),
    SymbolSpec("block", [.stroke(circle(12, 12, 8.2)), .stroke(line(6.4, 6.4, 17.6, 17.6))]),
    SymbolSpec("shield", [
        .stroke(shieldShape),
        .stroke(polyline([(9.2, 12.1), (11.1, 14.0), (15.0, 10.0)])),
    ]),
    SymbolSpec("share", scale: 1.06, [
        .stroke(line(12, 14.4, 12, 4.4)),
        .stroke(polyline([(8.4, 7.8), (12.0, 4.2), (15.6, 7.8)])),
        .stroke(shareTray),
    ]),
    SymbolSpec("download", [
        .stroke(line(12, 4.4, 12, 14.2)),
        .stroke(polyline([(8.4, 10.8), (12.0, 14.4), (15.6, 10.8)])),
        .stroke(shareTray),
    ]),
    SymbolSpec("flag", [
        .stroke(line(6.2, 4.4, 6.2, 20.0)),
        .stroke(polyline([(6.2, 5.0), (17.8, 5.0), (15.4, 9.2), (17.8, 13.4), (6.2, 13.4)])),
    ]),
    SymbolSpec("trash", [
        .stroke(line(4.8, 7.0, 19.2, 7.0)),
        .stroke(line(9.4, 4.4, 14.6, 4.4)),
        .stroke(trashBin),
        .stroke(line(10.2, 11.0, 10.2, 16.0)),
        .stroke(line(13.8, 11.0, 13.8, 16.0)),
    ]),
    SymbolSpec("check", [
        .stroke(circle(12, 12, 8.2)),
        .stroke(polyline([(8.6, 12.2), (10.9, 14.5), (15.6, 9.6)])),
    ]),
    // 命名 tick 避開與系統 UIImage.checkmark 衝突
    SymbolSpec("tick", [.stroke(polyline([(5.4, 12.6), (9.8, 17.0), (18.6, 7.4)]))]),
    SymbolSpec("copy", [
        .stroke(roundedRect(8.4, 8.4, 11.2, 11.2, 2.2)),
        .stroke(path { p in
            p.move(to: CGPoint(x: 6.4, y: 15.6))
            p.addCurve(to: CGPoint(x: 4.4, y: 13.6), control1: CGPoint(x: 5.3, y: 15.6), control2: CGPoint(x: 4.4, y: 14.7))
            p.addLine(to: CGPoint(x: 4.4, y: 6.4))
            p.addCurve(to: CGPoint(x: 6.4, y: 4.4), control1: CGPoint(x: 4.4, y: 5.3), control2: CGPoint(x: 5.3, y: 4.4))
            p.addLine(to: CGPoint(x: 13.6, y: 4.4))
            p.addCurve(to: CGPoint(x: 15.6, y: 6.4), control1: CGPoint(x: 14.7, y: 4.4), control2: CGPoint(x: 15.6, y: 5.3))
        }),
    ]),
    SymbolSpec("lock", [
        .stroke(roundedRect(5.4, 10.8, 13.2, 9.0, 2.2)),
        .stroke(lockShackle),
    ]),
    SymbolSpec("photo", scale: 1.10, [
        .stroke(roundedRect(4.2, 5.0, 15.6, 14.0, 2.6)),
        .stroke(circle(9.0, 9.6, 1.4)),
        .stroke(polyline([(5.4, 17.4), (10.4, 12.6), (13.6, 15.6), (15.8, 13.4), (19.0, 16.8)])),
    ]),
    SymbolSpec("bell.slash", [
        .stroke(bellDome), .stroke(bellClapper),
        .cutStroke(slashDiag, width: strokeWidth * 2.8),
        .stroke(slashDiag),
    ]),
    SymbolSpec("at", [.stroke(circle(12, 12, 3.4)), .stroke(atTail)]),
    SymbolSpec("alert", [
        .stroke(alertTriangle),
        .stroke(line(12, 9.4, 12, 13.4)),
        .fill(circle(12, 16.2, 1.0), pad: 0),
    ]),
    SymbolSpec("clock", [
        .stroke(circle(12, 12, 8.2)),
        .stroke(polyline([(12, 7.6), (12, 12), (15.2, 14.2)])),
    ]),
    SymbolSpec("calendar", [
        .stroke(roundedRect(4.4, 5.8, 15.2, 13.8, 2.4)),
        .stroke(line(8.4, 3.8, 8.4, 7.2)),
        .stroke(line(15.6, 3.8, 15.6, 7.2)),
        .stroke(line(4.4, 10.2, 19.6, 10.2)),
        .stroke(line(8.0, 14.8, 16.0, 14.8)),
    ]),
    SymbolSpec("calendar.month", [
        .stroke(roundedRect(4.4, 5.8, 15.2, 13.8, 2.4)),
        .stroke(line(8.4, 3.8, 8.4, 7.2)),
        .stroke(line(15.6, 3.8, 15.6, 7.2)),
        .stroke(line(4.4, 10.2, 19.6, 10.2)),
        .stroke(line(8.0, 13.6, 16.0, 13.6)),
        .stroke(line(8.0, 16.6, 16.0, 16.6)),
    ]),
    SymbolSpec("feed.full", [
        .stroke(line(4.6, 5.6, 16.4, 5.6)),
        .stroke(roundedRect(4.6, 9.2, 14.8, 9.6, 2.2)),
    ]),
    SymbolSpec("feed.titles", [
        .stroke(line(4.6, 6.6, 19.4, 6.6)),
        .stroke(line(4.6, 12.0, 16.2, 12.0)),
        .stroke(line(4.6, 17.4, 18.2, 17.4)),
    ]),
    SymbolSpec("arrow.up.right", [
        .stroke(line(6.8, 17.2, 17.2, 6.8)),
        .stroke(polyline([(8.8, 6.8), (17.2, 6.8), (17.2, 15.2)])),
    ]),
    SymbolSpec("plus.bubble", [
        .stroke(commentShape),
        .stroke(line(12, 8.6, 12, 14.4)),
        .stroke(line(9.1, 11.5, 14.9, 11.5)),
    ]),
    SymbolSpec("mute", [
        .stroke(speakerShape),
        .cutStroke(slashDiag, width: strokeWidth * 2.8),
        .stroke(slashDiag),
    ]),
    SymbolSpec("close.circle", scale: 1.06, [
        .fill(circle(12, 12, 9.0), pad: 0),
        .cutStroke(line(8.8, 8.8, 15.2, 15.2), width: 1.9),
        .cutStroke(line(15.2, 8.8, 8.8, 15.2), width: 1.9),
    ]),
    SymbolSpec("checkbox.fill", [
        .fill(circle(12, 12, 8.2)),
        .cutStroke(polyline([(8.4, 12.2), (10.8, 14.6), (15.8, 9.4)]), width: 2.0),
    ]),
]

func render(_ spec: SymbolSpec, scale: CGFloat, lineScale: CGFloat) -> CGPath {
    let k = scale * spec.scale
    var t = CGAffineTransform(translationX: 12, y: 12).scaledBy(x: k, y: k).translatedBy(x: -12, y: -12)
    var ink: CGPath?
    for op in spec.ops {
        switch op {
        case .stroke(let raw, let w):
            let shape = raw.copy(using: &t)!
            let width = (w ?? strokeWidth) * lineScale
            let region = shape.copy(strokingWithWidth: width, lineCap: .round, lineJoin: .round, miterLimit: 4)
            ink = ink?.union(region) ?? region
        case .fill(let raw, let pad):
            let shape = raw.copy(using: &t)!
            var region = shape
            if pad > 0 {
                let border = shape.copy(strokingWithWidth: pad * lineScale, lineCap: .round, lineJoin: .round, miterLimit: 4)
                region = region.union(border)
            }
            ink = ink?.union(region) ?? region
        case .cutFill(let raw):
            let shape = raw.copy(using: &t)!
            ink = ink?.subtracting(shape)
        case .cutStroke(let raw, let w):
            let shape = raw.copy(using: &t)!
            let cut = shape.copy(strokingWithWidth: w * lineScale, lineCap: .round, lineJoin: .round, miterLimit: 4)
            ink = ink?.subtracting(cut)
        }
    }
    return ink!.normalized()
}

try? FileManager.default.removeItem(at: out)
try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
try Data(#"{"info":{"author":"xcode","version":1}}"#.utf8).write(to: out.appendingPathComponent("Contents.json"))

for spec in symbols {
    var guides = ""
    var groups = ""
    for sc in scales {
        let glyph = render(spec, scale: sc.size, lineScale: sc.line)
        let box = glyph.boundingBoxOfPath
        let half = max(12 - box.minX, box.maxX - 12)
        var d = ""
        func put(_ p: CGPoint) {
            d += String(format: "%.3f %.3f", (p.x - 12 + half) * unit + margin, (p.y - 12) * unit - capHeight / 2)
        }
        glyph.applyWithBlock { e in
            let p = e.pointee.points
            switch e.pointee.type {
            case .moveToPoint: d += "M"; put(p[0])
            case .addLineToPoint: d += "L"; put(p[0])
            case .addQuadCurveToPoint: d += "Q"; put(p[0]); d += " "; put(p[1])
            case .addCurveToPoint: d += "C"; put(p[0]); d += " "; put(p[1]); d += " "; put(p[2])
            case .closeSubpath: d += "Z"
            @unknown default: fatalError()
            }
        }
        let right = originX + 2 * half * unit + 2 * margin
        guides += """
              <line id="left-margin-Regular-\(sc.row)" x1="\(originX)" x2="\(originX)" y1="\(sc.baseline - 96)" y2="\(sc.baseline + 24)"/>
              <line id="right-margin-Regular-\(sc.row)" x1="\(right)" x2="\(right)" y1="\(sc.baseline - 96)" y2="\(sc.baseline + 24)"/>

            """
        groups += """
              <g id="Regular-\(sc.row)" transform="matrix(1 0 0 1 \(originX) \(sc.baseline))">
               <path d="\(d)"/>
              </g>

            """
    }
    let svg = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">
        <svg version="1.1" xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="3300" height="2200">
         <!-- 台社 icon "\(spec.name)", generated by ios/icons/build.swift; edit build.swift, not this file -->
         <g id="Notes"></g>
         <g id="Guides">
          <line id="Baseline-S" x1="263" x2="3036" y1="696" y2="696"/>
          <line id="Capline-S" x1="263" x2="3036" y1="625.541" y2="625.541"/>
          <line id="Baseline-M" x1="263" x2="3036" y1="1126" y2="1126"/>
          <line id="Capline-M" x1="263" x2="3036" y1="1055.54" y2="1055.54"/>
          <line id="Baseline-L" x1="263" x2="3036" y1="1556" y2="1556"/>
          <line id="Capline-L" x1="263" x2="3036" y1="1485.54" y2="1485.54"/>
        \(guides) </g>
         <g id="Symbols">
        \(groups) </g>
        </svg>

        """
    let set = out.appendingPathComponent(spec.name + ".symbolset")
    try FileManager.default.createDirectory(at: set, withIntermediateDirectories: true)
    try Data(svg.utf8).write(to: set.appendingPathComponent(spec.name + ".svg"))
    try Data(#"{"info":{"author":"xcode","version":1},"symbols":[{"filename":"\#(spec.name).svg","idiom":"universal"}]}"#.utf8).write(to: set.appendingPathComponent("Contents.json"))
}
print("Generated \(symbols.count) symbols in \(out.path)")

import Foundation
import CoreGraphics
import CoreText

let a = CommandLine.arguments
let side = a.count > 4 ? CGFloat(Double(a[4])!) : 1024
let fraction = CGFloat(Double(a[2])!)
// 字型檔的授權不准散布：從本機安裝的讀，不放進 repo。
let descs = CTFontManagerCreateFontDescriptorsFromURL(URL(fileURLWithPath: NSHomeDirectory() + "/Library/Fonts/jf-kamabit-1.0.otf") as CFURL) as! [CTFontDescriptor]

func glyph(_ s: String, _ size: CGFloat) -> (CGPath, CGRect) {
    let font = CTFontCreateWithFontDescriptor(descs[0], size, nil)
    var chars = Array(s.utf16), glyphs = [CGGlyph](repeating: 0, count: chars.count)
    CTFontGetGlyphsForCharacters(font, &chars, &glyphs, chars.count)
    let path = CTFontCreatePathForGlyph(font, glyphs[0], nil)!
    return (path, path.boundingBoxOfPath)
}

// 23/83：logo.png 上量的字距，以「台」的墨色高為單位。
let (_, t0) = glyph("台", 100), (_, s0) = glyph("社", 100)
let gap0 = t0.height * 23 / 83
let size = 100 * fraction * side / (t0.height + gap0 + s0.height)
let (top, tb) = glyph("台", size), (bottom, sb) = glyph("社", size)
let gap = gap0 * size / 100
let y0 = (side - (tb.height + gap + sb.height)) / 2

// CoreGraphics is y-up and SVG is y-down, hence the flip.
let out = CGMutablePath()
let flip = CGAffineTransform(a: 1, b: 0, c: 0, d: -1, tx: 0, ty: side)
out.addPath(bottom, transform: CGAffineTransform(translationX: (side - sb.width) / 2 - sb.minX, y: y0 - sb.minY).concatenating(flip))
out.addPath(top, transform: CGAffineTransform(translationX: (side - tb.width) / 2 - tb.minX, y: y0 + sb.height + gap - tb.minY).concatenating(flip))

var d = ""
func p(_ pt: CGPoint) -> String { String(format: "%.2f %.2f", pt.x, pt.y) }
out.applyWithBlock { element in
    let e = element.pointee
    switch e.type {
    case .moveToPoint: d += "M" + p(e.points[0])
    case .addLineToPoint: d += "L" + p(e.points[0])
    case .addQuadCurveToPoint: d += "Q" + p(e.points[0]) + " " + p(e.points[1])
    case .addCurveToPoint: d += "C" + p(e.points[0]) + " " + p(e.points[1]) + " " + p(e.points[2])
    case .closeSubpath: d += "Z"
    @unknown default: break
    }
}
let box = out.boundingBoxOfPath
// SVG 的 fill 只是預覽：實際的顏色在 icon.json。
let svg = """
<svg xmlns="http://www.w3.org/2000/svg" width="\(Int(side))" height="\(Int(side))" viewBox="0 0 \(Int(side)) \(Int(side))">
<path fill="#\(a[3])" d="\(d)"/>
</svg>

"""
try! svg.write(toFile: a[1], atomically: true, encoding: .utf8)
print(String(format: "ink box x %.1f–%.1f, y %.1f–%.1f (%.1f%% of the side tall)", box.minX, box.maxX, box.minY, box.maxY, box.height / side * 100))

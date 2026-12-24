// 用 Metal 算靜態天空圖（清晨與大白天），供官網背景、App 圖示與註冊頁使用：
//   swift ios/sky/render.swift --w 1206 --h 2622 --still 0 --out sky.png
//
// 現行官網與 App 圖示兩組基準參數（官網寬版 2400×1500、直版 1290×2796，壓圖用 cwebp -q 84 -m 6 -sharp_yuv）：
//   清晨：--zenith 0.22,0.38,0.75,1.0 --horizon 1.0,0.74,0.70,0 --tint 1.0,0.86,0.86,1.0 --grade 0.6,1,0,1 --exposure 1.15 --wisps 0.5 --orb 3.5 --bloom 0.6
//         （寬版太陽 --orbx 1.1 --orby 0.55，直版 --orbx 1.12 --orby 0.6）
//   大白天：預設白天參數並壓低太陽（寬版 --orbx 0.62 --orby 0.5，直版 --orbx 0.55 --orby 0.42）
import CoreGraphics
import Foundation
import ImageIO
import Metal
import UniformTypeIdentifiers

var opts: [String: String] = [:]
var argi = 1
let args = CommandLine.arguments
while argi < args.count {
    let key = String(args[argi].dropFirst(2))
    if argi + 1 < args.count, !args[argi + 1].hasPrefix("--") {
        opts[key] = args[argi + 1]
        argi += 2
    } else {
        opts[key] = "1"
        argi += 1
    }
}
func num(_ key: String, _ fallback: Float) -> Float { opts[key].flatMap(Float.init) ?? fallback }

let W = Int(num("w", 1206))
let H = Int(num("h", 2622))

struct Uniforms {
    var res: SIMD4<Float>
    var time: SIMD4<Float>
    var look: SIMD4<Float>
    var sky: SIMD4<Float>
    var cloud: SIMD4<Float>
    var light: SIMD4<Float>
    var zenith: SIMD4<Float>
    var horizon: SIMD4<Float>
    var shade: SIMD4<Float>
    var tint: SIMD4<Float>
    var fx: SIMD4<Float>
    var grade: SIMD4<Float>
}

let dayPreset: [String: [Float]] = [
    "zenith": [0.05, 0.22, 0.68, 0.9],
    "horizon": [0.40, 0.62, 0.92, 0],
    "shade": [1, 1, 1, 1.05],
    "tint": [1.0, 0.98, 0.95, 1.0],
    "fx": [0.25, 0, 0, 0],
    "grade": [1, 1, 0, 1],
]
func vec(_ key: String) -> SIMD4<Float> {
    let v = opts[key].map { $0.split(separator: ",").map { Float($0)! } } ?? dayPreset[key]!
    return SIMD4(v[0], v[1], v[2], v[3])
}

var u = Uniforms(
    res: [Float(W), Float(H), num("wisps", 0.4), num("bloom", 0.25)],
    time: [num("still", 0), 0, 1, 0],
    look: [num("pitch", 90) * .pi / 180, num("fov", 75) * .pi / 180, num("orbx", 0.42), num("orby", 0.66)],
    sky: [0, num("exposure", 0.9), num("orb", 2.2), 0],
    cloud: [num("cover", 0.28), num("wind", 0.012), num("density", 1.4), num("scale", 1.6)],
    light: [num("sun", 12.0), num("ambient", 1.0), num("calm", 0.8), num("dir", 8)],
    zenith: vec("zenith"),
    horizon: vec("horizon"),
    shade: vec("shade"),
    tint: vec("tint"),
    fx: vec("fx"),
    grade: vec("grade")
)

let msl = """
#include <metal_stdlib>
using namespace metal;

struct Uniforms { float4 res; float4 time; float4 look; float4 sky; float4 cloud; float4 light; float4 zenith; float4 horizon; float4 shade; float4 tint; float4 fx; float4 grade; };

constant float H0 = 1.6;
constant float H1 = 2.6;

static float3 hash33(float3 p) {
    p = fract(p * float3(0.1031, 0.1030, 0.0973));
    p += dot(p, p.yxz + 33.33);
    return fract((p.xxy + p.yxx) * p.zyx);
}
static float hash13(float3 p) {
    p = fract(p * 0.1031);
    p += dot(p, p.zyx + 31.32);
    return fract((p.x + p.y) * p.z);
}
static float grad(float3 i, float3 f, float3 o) { return dot(hash33(i + o) * 2.0 - 1.0, f - o); }
static float gnoise(float3 p) {
    float3 i = floor(p);
    float3 f = fract(p);
    float3 w = f * f * f * (f * (f * 6.0 - 15.0) + 10.0);
    float x00 = mix(grad(i, f, float3(0, 0, 0)), grad(i, f, float3(1, 0, 0)), w.x);
    float x10 = mix(grad(i, f, float3(0, 1, 0)), grad(i, f, float3(1, 1, 0)), w.x);
    float x01 = mix(grad(i, f, float3(0, 0, 1)), grad(i, f, float3(1, 0, 1)), w.x);
    float x11 = mix(grad(i, f, float3(0, 1, 1)), grad(i, f, float3(1, 1, 1)), w.x);
    return mix(mix(x00, x10, w.y), mix(x01, x11, w.y), w.z);
}
static float fbm(float3 p, int octaves) {
    float v = 0.0;
    float a = 0.5;
    for (int i = 0; i < octaves; i++) {
        v += a * gnoise(p);
        p = p * 2.03 + float3(3.1, 1.7, 5.3);
        a *= 0.5;
    }
    return v;
}
static float worley(float3 p) {
    float3 i = floor(p);
    float3 f = fract(p);
    float d = 8.0;
    for (int z = -1; z <= 1; z++) {
        for (int y = -1; y <= 1; y++) {
            for (int x = -1; x <= 1; x++) {
                float3 g = float3(x, y, z);
                float3 r = g + hash33(i + g) - f;
                d = min(d, dot(r, r));
            }
        }
    }
    return sqrt(d);
}
static float remap(float v, float a, float b, float c, float d) { return c + (v - a) / (b - a) * (d - c); }

// 往上看時畫面上方是 +z、右方是 +x：0 度的風往畫面上方吹。
static float3 drift(float t, constant Uniforms& u) {
    float a = u.light.w * M_PI_F / 180.0;
    return float3(sin(a), 0.0, cos(a)) * t * u.cloud.y;
}

static float base(float3 p, float t, constant Uniforms& u) {
    float h = (p.y - H0) / (H1 - H0);
    if (h <= 0.0 || h >= 1.0) return 0.0;
    float3 q = (p - drift(t, u)) * u.cloud.w;
    float pn = saturate(fbm(q * 0.55, 4) * 1.4 + 0.5);
    float wn = 1.0 - worley(q * 0.8) * 0.9;
    float b = saturate(remap(pn, wn - 1.0, 1.0, 0.0, 1.0));
    float profile = smoothstep(0.0, 0.15, h) * smoothstep(1.0, 0.5, h);
    return remap(b * profile, 1.0 - u.cloud.x, 1.0, 0.0, 1.0);
}
static float density(float3 p, float t, float calm, constant Uniforms& u) {
    float d = base(p, t, u) - calm;
    if (d <= 0.0) return 0.0;
    float3 q = (p - drift(t, u)) * u.cloud.w;
    float detail = saturate(fbm(q * 3.1, 3) * 1.2 + 0.5);
    return saturate(remap(d, detail * 0.32, 1.0, 0.0, 1.0)) * u.cloud.z;
}

static float hg(float c, float g) {
    float g2 = g * g;
    return (1.0 - g2) / (4.0 * M_PI_F * pow(1.0 + g2 - 2.0 * g * c, 1.5));
}

static float3 camDir(float2 ndc, constant Uniforms& u) {
    float pitch = u.look.x;
    float th = tan(u.look.y * 0.5);
    float aspect = u.res.x / u.res.y;
    float3 f = float3(0.0, sin(pitch), -cos(pitch));
    float3 up = float3(0.0, cos(pitch), sin(pitch));
    return normalize(float3(1.0, 0.0, 0.0) * ndc.x * th * aspect + up * ndc.y * th + f);
}

static float3 sky(float2 px, constant Uniforms& u) {
    float2 uv = px / u.res.xy;
    float2 center = float2((u.look.z + 1.0) * 0.5 * u.res.x, (1.0 - u.look.w) * 0.5 * u.res.y);
    float r = u.sky.z * M_PI_F / 180.0 / (u.look.y / u.res.y);
    float rr = length((px - center) / r);
    float disc = smoothstep(r + 1.0, r - 1.0, length(px - center));
    float3 col = mix(u.zenith.rgb, u.horizon.rgb, pow(uv.y, u.zenith.w));
    float out = max(rr - 1.0, 0.0);
    col = mix(col, float3(1.0, 0.99, 0.96) * 1.3, saturate(0.9 * exp(-out * 0.55) + 0.12 * exp(-out * 0.2)));
    return mix(col, float3(40.0), disc);
}

static float3 scene(float3 rd, float t, float2 px, float calm, constant Uniforms& u) {
    float3 L = camDir(float2(u.look.z, u.look.w), u);
    float3 bg = sky(px, u);
    {
        float2 q = (rd.xz * (6.0 / rd.y) - drift(t, u).xz * 1.3) * 0.5;
        float wisp = smoothstep(0.08, 0.35, fbm(float3(q, 0.5), 5)) * u.res.z * (1.0 - calm);
        float3 lit = u.tint.rgb * u.light.x * (0.1 + 3.0 * pow(max(dot(rd, L), 0.0), 40.0)) + mix(u.horizon.rgb, u.zenith.rgb, 0.5) * 0.6;
        bg = mix(bg, lit, wisp * 0.5);
    }
    float t0 = H0 / rd.y;
    float t1 = H1 / rd.y;
    int steps = int(clamp((t1 - t0) / 0.012, 64.0, 240.0));
    float dt = (t1 - t0) / float(steps);
    float jitter = hash13(float3(px, 1.0));
    float cosT = dot(rd, L);
    float3 lightCol = u.tint.rgb * u.light.x;
    float3 skyAvg = mix(u.horizon.rgb, u.zenith.rgb, 0.5);
    float3 ambTop = skyAvg * 1.7 * u.shade.rgb * u.light.y;
    float3 ambBot = u.horizon.rgb * 0.5 * u.shade.rgb * u.light.y;
    const float SIGMA = 30.0;
    float T = 1.0;
    float3 S = float3(0.0);
    for (int i = 0; i < steps; i++) {
        float3 p = rd * (t0 + (float(i) + jitter) * dt);
        float d = density(p, t, calm, u);
        if (d > 0.002) {
            float od = 0.0;
            float ls = 0.05;
            float3 lp = p;
            for (int k = 0; k < 6; k++) {
                lp += L * ls;
                od += max(base(lp, t, u), 0.0) * u.cloud.z * ls;
                ls *= 1.5;
            }
            float3 direct = float3(0.0);
            float a = 1.0;
            float b = 1.0;
            float g = 1.0;
            for (int o = 0; o < 3; o++) {
                direct += a * exp(-od * SIGMA * b) * mix(hg(cosT, 0.8 * g), hg(cosT, -0.3 * g), 0.25);
                a *= 0.5;
                b *= 0.35;
                g *= 0.6;
            }
            float h = (p.y - H0) / (H1 - H0);
            float3 src = lightCol * direct * M_PI_F + mix(ambBot, ambTop, h);
            float tr = exp(-d * SIGMA * dt);
            S += T * src * (1.0 - tr);
            T *= tr;
            if (T < 0.01) break;
        }
    }
    float alpha = 1.0 - T;
    float3 rim = mix(float3(0.35, 0.45, 0.9) * 0.3, lightCol * 0.8, pow(max(cosT, 0.0), 8.0));
    return bg * T + S + rim * alpha * (1.0 - alpha) * 4.0 * u.fx.x * 0.25;
}

kernel void render(texture2d<float, access::write> out [[texture(0)]],
                   constant Uniforms& u [[buffer(0)]],
                   constant uint& y0 [[buffer(1)]],
                   uint2 gid [[thread_position_in_grid]]) {
    uint2 pix = uint2(gid.x, gid.y + y0);
    if (pix.x >= uint(u.res.x) || pix.y >= uint(u.res.y)) return;
    float2 px = float2(pix) + 0.5;
    float2 ndc = float2(px.x / u.res.x * 2.0 - 1.0, 1.0 - px.y / u.res.y * 2.0);
    float3 rd = camDir(ndc, u);
    // 字標在畫面 44% 的高度：那一片不長雲，留給天空。
    float2 k = (ndc - float2(0.0, 0.12)) / float2(0.95, 0.3);
    float calm = u.light.z * exp(-dot(k, k));
    float3 c = scene(rd, u.time.x, px, calm, u);
    out.write(float4(c * u.sky.y, 1.0), pix);
}

kernel void bright(texture2d<float, access::read> hdr [[texture(0)]],
                   texture2d<float, access::write> dst [[texture(1)]],
                   uint2 g [[thread_position_in_grid]]) {
    if (g.x >= dst.get_width() || g.y >= dst.get_height()) return;
    float3 s = float3(0.0);
    uint2 last = uint2(hdr.get_width() - 1, hdr.get_height() - 1);
    for (uint y = 0; y < 4; y++) {
        for (uint x = 0; x < 4; x++) {
            s += max(hdr.read(min(g * 4 + uint2(x, y), last)).rgb - 1.1, 0.0);
        }
    }
    dst.write(float4(s / 16.0, 1.0), g);
}
kernel void blur(texture2d<float, access::read> src [[texture(0)]],
                 texture2d<float, access::write> dst [[texture(1)]],
                 constant int2& dir [[buffer(0)]],
                 uint2 g [[thread_position_in_grid]]) {
    if (g.x >= dst.get_width() || g.y >= dst.get_height()) return;
    int2 last = int2(src.get_width() - 1, src.get_height() - 1);
    float3 s = float3(0.0);
    float total = 0.0;
    for (int i = -16; i <= 16; i++) {
        float w = exp(-float(i * i) / 72.0);
        s += src.read(uint2(clamp(int2(g) + dir * i, int2(0), last))).rgb * w;
        total += w;
    }
    dst.write(float4(s / total, 1.0), g);
}

static float3 aces(float3 x) { return saturate(x * (2.51 * x + 0.03) / (x * (2.43 * x + 0.59) + 0.14)); }
static float3 srgb(float3 c) { return select(1.055 * pow(c, 1.0 / 2.4) - 0.055, 12.92 * c, c <= 0.0031308); }

kernel void finish(texture2d<float, access::read> hdr [[texture(0)]],
                   texture2d<float, access::sample> glow [[texture(1)]],
                   texture2d<float, access::write> out [[texture(2)]],
                   constant Uniforms& u [[buffer(0)]],
                   uint2 g [[thread_position_in_grid]]) {
    if (g.x >= out.get_width() || g.y >= out.get_height()) return;
    constexpr sampler linear(filter::linear, address::clamp_to_edge);
    float2 uv = (float2(g) + 0.5) / float2(out.get_width(), out.get_height());
    float3 c = aces(hdr.read(g).rgb + glow.sample(linear, uv).rgb * u.res.w);
    c = mix(float3(dot(c, float3(0.2126, 0.7152, 0.0722))), c, u.shade.w);
    c = saturate((c - 0.5) * u.tint.w + 0.5);
    c *= u.grade.w;
    float3 lms = float3(dot(float3(0.4122214708, 0.5363325363, 0.0514459929), c), dot(float3(0.2119034982, 0.6806995451, 0.1073969566), c),
                        dot(float3(0.0883024619, 0.2817188376, 0.6299787005), c));
    lms = sign(lms) * pow(abs(lms), 1.0 / 3.0);
    float L = dot(float3(0.2104542553, 0.7936177850, -0.0040720468), lms);
    float2 ab = float2(dot(float3(1.9779984951, -2.4285922050, 0.4505937099), lms), dot(float3(0.0259040371, 0.7827717662, -0.8086757660), lms));
    float turn = u.grade.z * M_PI_F / 180.0;
    ab = float2(ab.x * cos(turn) - ab.y * sin(turn), ab.x * sin(turn) + ab.y * cos(turn)) * u.grade.y;
    lms = float3(L + 0.3963377774 * ab.x + 0.2158037573 * ab.y, L - 0.1055613458 * ab.x - 0.0638541728 * ab.y, L - 0.0894841775 * ab.x - 1.2914855480 * ab.y);
    lms = lms * lms * lms;
    c = saturate(float3(dot(float3(4.0767416621, -3.3077115913, 0.2309699292), lms), dot(float3(-1.2684380046, 2.6097574011, -0.3413193965), lms),
                        dot(float3(-0.0041960863, -0.7034186147, 1.7076147010), lms)));
    out.write(float4(srgb(c), 1.0), g);
}
"""

let device = MTLCreateSystemDefaultDevice()!
let library = try device.makeLibrary(source: msl, options: nil)
func pipeline(_ name: String) throws -> MTLComputePipelineState { try device.makeComputePipelineState(function: library.makeFunction(name: name)!) }
let renderPipe = try pipeline("render")
let brightPipe = try pipeline("bright")
let blurPipe = try pipeline("blur")
let finishPipe = try pipeline("finish")
let queue = device.makeCommandQueue()!

func texture(_ w: Int, _ h: Int) -> MTLTexture {
    let desc = MTLTextureDescriptor.texture2DDescriptor(pixelFormat: .rgba16Float, width: w, height: h, mipmapped: false)
    desc.usage = [.shaderRead, .shaderWrite]
    desc.storageMode = .shared
    return device.makeTexture(descriptor: desc)!
}
let hdrTex = texture(W, H)
let glowA = texture((W + 3) / 4, (H + 3) / 4)
let glowB = texture((W + 3) / 4, (H + 3) / 4)
let frameTex = texture(W, H)

func dispatch(_ cb: MTLCommandBuffer, _ pipe: MTLComputePipelineState, _ textures: [MTLTexture], _ size: (Int, Int), bytes: UnsafeRawPointer? = nil, length: Int = 0) {
    let enc = cb.makeComputeCommandEncoder()!
    enc.setComputePipelineState(pipe)
    for (i, t) in textures.enumerated() { enc.setTexture(t, index: i) }
    if let bytes { enc.setBytes(bytes, length: length, index: 0) }
    enc.dispatchThreads(MTLSize(width: size.0, height: size.1, depth: 1), threadsPerThreadgroup: MTLSize(width: 8, height: 8, depth: 1))
    enc.endEncoding()
}

// 分條畫：避免大圖一次送撞到 GPU 逾時。
let out = opts["out"] ?? "sky.png"
let clock = Date()
var y0: UInt32 = 0
while Int(y0) < H {
    let cb = queue.makeCommandBuffer()!
    let enc = cb.makeComputeCommandEncoder()!
    enc.setComputePipelineState(renderPipe)
    enc.setTexture(hdrTex, index: 0)
    enc.setBytes(&u, length: MemoryLayout<Uniforms>.stride, index: 0)
    enc.setBytes(&y0, length: 4, index: 1)
    enc.dispatchThreads(MTLSize(width: W, height: min(128, H - Int(y0)), depth: 1), threadsPerThreadgroup: MTLSize(width: 8, height: 8, depth: 1))
    enc.endEncoding()
    cb.commit()
    cb.waitUntilCompleted()
    if let e = cb.error { fatalError("GPU: \(e)") }
    y0 += 128
}
let cb = queue.makeCommandBuffer()!
let small = (glowA.width, glowA.height)
dispatch(cb, brightPipe, [hdrTex, glowA], small)
var across = SIMD2<Int32>(1, 0)
dispatch(cb, blurPipe, [glowA, glowB], small, bytes: &across, length: 8)
var down = SIMD2<Int32>(0, 1)
dispatch(cb, blurPipe, [glowB, glowA], small, bytes: &down, length: 8)
dispatch(cb, finishPipe, [hdrTex, glowA, frameTex], (W, H), bytes: &u, length: MemoryLayout<Uniforms>.stride)
cb.commit()
cb.waitUntilCompleted()

var half = [Float16](repeating: 0, count: W * H * 4)
frameTex.getBytes(&half, bytesPerRow: W * 8, from: MTLRegionMake2D(0, 0, W, H), mipmapLevel: 0)
var bytes = [UInt8](repeating: 255, count: W * H * 4)
for k in 0..<(W * H) {
    for ch in 0..<3 {
        bytes[k * 4 + ch] = UInt8(max(0, min(255, Float(half[k * 4 + ch]) * 255 + Float.random(in: 0..<1))))
    }
}
let ctx = CGContext(data: &bytes, width: W, height: H, bitsPerComponent: 8, bytesPerRow: W * 4, space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)!
let dest = CGImageDestinationCreateWithURL(URL(fileURLWithPath: out) as CFURL, UTType.png.identifier as CFString, 1, nil)!
CGImageDestinationAddImage(dest, ctx.makeImage()!, nil)
CGImageDestinationFinalize(dest)
print(String(format: "%@ %.1fs", out, Date().timeIntervalSince(clock)))

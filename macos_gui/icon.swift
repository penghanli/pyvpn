// Render the Android client's white key in a macOS app icon at native scales.
import AppKit

let directory = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
for size in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let pixels = size * scale
        let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels,
                                      bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true,
                                      isPlanar: false, colorSpaceName: .deviceRGB,
                                      bytesPerRow: 0, bitsPerPixel: 0)!
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: bitmap)
        let factor = CGFloat(pixels) / 108
        NSGraphicsContext.current!.cgContext.scaleBy(x: factor, y: factor)
        let teal = NSColor(srgbRed: 0, green: 107.0/255, blue: 102.0/255, alpha: 1)
        teal.setFill()
        NSBezierPath(roundedRect: NSRect(x: 5, y: 5, width: 98, height: 98),
                     xRadius: 22, yRadius: 22).fill()
        NSColor.white.setFill()
        NSBezierPath(ovalIn: NSRect(x: 21, y: 34, width: 40, height: 40)).fill()
        NSBezierPath(rect: NSRect(x: 52, y: 48, width: 35, height: 12)).fill()
        NSBezierPath(rect: NSRect(x: 70, y: 39, width: 10, height: 11)).fill()
        teal.setFill()
        NSBezierPath(ovalIn: NSRect(x: 33, y: 46, width: 16, height: 16)).fill()
        NSGraphicsContext.restoreGraphicsState()
        let suffix = scale == 1 ? "" : "@2x"
        let out = directory.appendingPathComponent("icon_\(size)x\(size)\(suffix).png")
        try bitmap.representation(using: .png, properties: [:])!.write(to: out)
    }
}

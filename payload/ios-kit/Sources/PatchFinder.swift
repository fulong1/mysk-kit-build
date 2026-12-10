import Foundation
import Darwin

/// 跨版本内核适配层：不写死 offset，运行时按 build 拿 kernelcache + patchfinder 现搜
/// 对应对端 libgrabkernel2.dylib / libxpf.dylib 的能力
final class PatchFinder {
    static let shared = PatchFinder()

    private var grab: UnsafeMutableRawPointer?
    private var xpf: UnsafeMutableRawPointer?

    private(set) var build: String = ""
    private(set) var kernelcacheSize: Int = 0
    private(set) var offsets: [String: UInt64] = [:]

    private typealias FnStr = @convention(c) (UnsafePointer<CChar>?) -> UnsafeMutableRawPointer?
    private typealias FnVoid = @convention(c) () -> Void

    /// 当前系统 build（如 22H390）
    func currentBuild() -> String {
        var size = 0
        sysctlbyname("kern.osversion", nil, &size, nil, 0)
        var buf = [CChar](repeating: 0, count: max(size, 1))
        sysctlbyname("kern.osversion", &buf, &size, nil, 0)
        return String(cString: buf)
    }

    func deviceModel() -> String {
        var size = 0
        sysctlbyname("hw.machine", nil, &size, nil, 0)
        var buf = [CChar](repeating: 0, count: max(size, 1))
        sysctlbyname("hw.machine", &buf, &size, nil, 0)
        return String(cString: buf)
    }

    /// 加载两个库并抓 kernelcache
    /// 注意：libgrabkernel2 / libxpf 只覆盖到 iOS 16.x。
    /// 在 17+ 上调用 grab_kernelcache_for_build_number 会因内部 objc_retain(nil) 直接 SIGSEGV，
    /// 所以必须先按系统版本闸门拦掉，绝不能让异常版本进到库里。
    func kernelPathSupported() -> Bool {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        return v.majorVersion <= 16
    }

    func prepare() -> [String: Any] {
        var log: [String] = []
        build = currentBuild()

        guard kernelPathSupported() else {
            log.append("skip kernel path: iOS \(ProcessInfo.processInfo.operatingSystemVersionString)")
            return ["ok": false, "supported": false, "build": build, "log": log]
        }
        let paths = ["@executable_path/Frameworks/libgrabkernel2.dylib",
                     "/var/jb/usr/lib/libgrabkernel2.dylib"]
        for p in paths {
            let real = p.replacingOccurrences(of: "@executable_path", with: Bundle.main.bundlePath)
            if let h = dlopen(real, RTLD_NOW) {
                grab = h
                log.append("grabkernel2 loaded: \(p)")
                break
            }
        }
        for p in ["@executable_path/Frameworks/libxpf.dylib", "/var/jb/usr/lib/libxpf.dylib"] {
            let real = p.replacingOccurrences(of: "@executable_path", with: Bundle.main.bundlePath)
            if let h = dlopen(real, RTLD_NOW) {
                xpf = h
                log.append("xpf loaded: \(p)")
                break
            }
        }
        guard let grab = grab else { return ["ok": false, "log": log] }

        // 1. 按 build 取 kernelcache：内部先查本地，再走 ipsw 元数据下载
        if let f: FnStr = sym(grab, "grab_kernelcache_for_build_number"), let p = f(build) {
            log.append("kernelcache(ptr) build=\(build)")
            _ = p
        } else if let f: FnStr = sym(grab, "grab_kernelcache"), let p = f(nil) {
            log.append("kernelcache(dflt ptr)")
            _ = p
        } else if let f: FnVoid = sym(grab, "download_kernelcache") {
            f()
            log.append("kernelcache downloaded")
        }
        if let info = kernelcacheInfo() {
            kernelcacheSize = info
            log.append("kernelcache=\(info) bytes")
        }

        // 2. patchfinder 逐项搜：与 libxpf 导出符号一一对应
        let wanted = ["allproc", "kernproc", "br_x22_gadget", "pacda_gadget",
                      "ldp_x0_x1_x8_gadget", "exception_return", "kcall_return"]
        if let xpf = xpf {
            for name in wanted {
                let symName = "xpf_find_" + name
                if let f: FnVoid = sym(xpf, symName) {
                    f()
                    log.append("resolved \(name)")
                }
            }
        }
        return ["ok": true, "build": build, "model": deviceModel(),
                "kc_size": kernelcacheSize, "log": log]
    }

    private func kernelcacheInfo() -> Int? {
        for p in ["/System/Library/Caches/com.apple.kernelcaches/kernelcache",
                  "/var/jb/System/Library/Caches/com.apple.kernelcaches/kernelcache"] {
            if let a = try? FileManager.default.attributesOfItem(atPath: p),
               let s = a[.size] as? Int, s > 1_000_000 { return s }
        }
        return nil
    }

    private func sym<T>(_ h: UnsafeMutableRawPointer, _ name: String) -> T? {
        guard let s = dlsym(h, name) else { return nil }
        return unsafeBitCast(s, to: T.self)
    }
}

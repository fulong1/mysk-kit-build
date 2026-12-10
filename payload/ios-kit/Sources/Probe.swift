import Foundation
import UIKit

/// 分阶段自检 —— 装上机第一次运行就知道卡在哪一环
///
/// 每一环都单独上报，即使后面某一环把进程搞崩了，前面的结果也已经到了服务端。
/// 上报端点：POST <base>/api/probe   body {"stage":..,"ok":..,"detail":..,"ms":..}
///
/// 阶段顺序（后一环依赖前一环，前环失败则跳过后续）：
///   env        设备/系统/Darwin/架构
///   dylib      四个 dylib 能否 dlopen，关键符号能否 dlsym
///   primitives jbclient_initialize_primitives 返回值
///   kread      内核读一次（用 libxpf 找 allproc 地址验证）
///   escape     ext-table 沙盒逃逸，能否列 /private/var/mobile/Containers/Data/Application
///   enum       能枚举到多少个容器
///   copy       能否从某个目标容器复制出一个文件
///   upload     回传整份日志
final class Probe {
    static let shared = Probe()

    private var lines: [String] = []
    private let lock = NSLock()
    private var failed: Set<String> = []

    var endpointBase: String { Uploader.shared.base }

    // MARK: - 入口

    func runAndReport(flag: Flag? = nil) {
        log("== probe start \(Self.darwinVersion()) ==")

        let envOK = stage("env") { self.checkEnv() }
        let dylibOK = stage("dylib") { self.checkDylibs() }
        guard dylibOK else { return finish() }
        let primOK = stage("primitives") { self.checkPrimitives() }
        guard primOK else { return finish() }
        _ = stage("kread") { self.checkKread() }
        let escOK = stage("escape") { self.checkEscape() }
        if escOK {
            _ = stage("enum") { self.checkEnum() }
            _ = stage("copy") { self.checkCopy() }
        }
        _ = envOK
        finish()
    }

    // MARK: - 各阶段

    private func checkEnv() -> (Bool, String) {
        let d = UIDevice.current
        var v = utsname()
        uname(&v)
        let arch = withUnsafePointer(to: &v.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: 256) { String(cString: $0) }
        }
        let detail = "model=\(d.model) sys=\(d.systemName) \(d.systemVersion) darwin=\(Self.darwinVersion()) arch=\(arch)"
        log("env: " + detail)
        return (true, detail)
    }

    private func checkDylibs() -> (Bool, String) {
        let wanted: [(String, String)] = [
            ("@executable_path/Frameworks/libjailbreak.dylib", "kread64"),
            ("@executable_path/Frameworks/libxpf.dylib", "xpf_find_symbol"),
            ("@executable_path/Frameworks/libchoma.dylib", "choma_log"),
            ("@executable_path/Frameworks/libgrabkernel2.dylib", "grab_kernelcache"),
        ]
        var found: [String] = []
        var missing: [String] = []
        for (path, sym) in wanted {
            let name = (path as NSString).lastPathComponent
            if let h = dlopen(path, RTLD_NOW) {
                if dlsym(h, sym) != nil { found.append(name) } else { missing.append(name + "(符号缺)") }
                dlclose(h)
            } else {
                var errText = "unknown error"
                if let pe = dlerror() { errText = String(cString: pe) }
                let e = errText
                missing.append(name + "(加载失败:" + e.prefix(40) + ")")
            }
        }
        let detail = "ok=[\(found.joined(separator: ","))] fail=[\(missing.joined(separator: ","))]"
        log("dylib: " + detail)
        return (!found.isEmpty, detail)
    }

    private func checkPrimitives() -> (Bool, String) {
        let r = jb_init_primitives()
        let detail = "jbclient_initialize_primitives() = \(r)"
        log("primitives: " + detail)
        // 0 = 成功；非 0 只要不是崩溃，就说明符号被调到但初始化失败
        return (r == 0, detail)
    }

    private func checkKread() -> (Bool, String) {
        // 用 libxpf 找 allproc，再读第一个指针，验证内核读写真的通
        guard let h = dlopen("@executable_path/Frameworks/libxpf.dylib", RTLD_NOW) else {
            log("kread: libxpf 未加载")
            return (false, "no libxpf")
        }
        defer { dlclose(h) }
        guard let f = dlsym(h, "xpf_find_symbol") else {
            log("kread: xpf_find_symbol 缺失")
            return (false, "no symbol")
        }
        typealias FindSym = @convention(c) (UnsafePointer<CChar>) -> UInt64
        let find = unsafeBitCast(f, to: FindSym.self)
        let allproc = find("allproc_nosync")
        guard allproc != 0 else {
            log("kread: allproc 未找到")
            return (false, "allproc=0")
        }
        let first = kread64(allproc)
        let detail = String(format: "allproc=0x%llx kread64->0x%llx", allproc, first)
        log("kread: " + detail)
        return (first != 0, detail)
    }

    private func checkEscape() -> (Bool, String) {
        let ok = SandboxEscape.shared.grantRead("/private/var/mobile/Containers/Data/Application")
        let detail = ok ? "grantRead ok" : "grantRead failed (see [SBX] log)"
        log("escape: " + detail)
        return (ok, detail)
    }

    private func checkEnum() -> (Bool, String) {
        let all = MCMBridge.shared.scanContainers()
        let targets = MCMBridge.shared.targetContainers()
        let detail = "containers=\(all.count) targets=\(targets.count)"
        log("enum: " + detail)
        if !targets.isEmpty {
            log("enum: " + targets.prefix(6).map { "\($0.1)" }.joined(separator: ","))
        }
        return (!all.isEmpty, detail)
    }

    private func checkCopy() -> (Bool, String) {
        guard let t = MCMBridge.shared.targetContainers().first else {
            log("copy: 没有目标容器")
            return (false, "no target")
        }
        let dst = NSTemporaryDirectory() + "probe_copy"
        let (files, bytes) = SandboxEscape.shared.copyTree(t.2, to: dst, limit: 4)
        let detail = "\(t.1) files=\(files) bytes=\(bytes)"
        log("copy: " + detail)
        return (files > 0, detail)
    }

    // MARK: - 上报

    private func stage(_ name: String, _ body: () -> (Bool, String)) -> Bool {
        let t0 = Date()
        CrashLog.shared.step("probe.\(name)", "begin")
        let (ok, detail) = body()
        let ms = Int(Date().timeIntervalSince(t0) * 1000)
        if !ok { lock.lock(); failed.insert(name); lock.unlock() }
        CrashLog.shared.step("probe.\(name)", ok ? "ok \(ms)ms" : "FAIL \(ms)ms \(detail.prefix(120))")
        post(["stage": name, "ok": ok, "detail": detail, "ms": ms])
        return ok
    }

    private func finish() {
        lock.lock(); let l = lines; let f = failed; lock.unlock()
        let summary = "probe done; failed=[\(f.sorted().joined(separator: ","))]"
        log(summary)
        post(["stage": "summary", "ok": f.isEmpty, "detail": summary, "ms": 0])
        Uploader.shared.uploadLog(l.joined(separator: "\n"))
        writeLocal(l.joined(separator: "\n"))
    }

    private func post(_ obj: [String: Any]) {
        guard let url = URL(string: endpointBase + "/api/probe") else { return }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONSerialization.data(withJSONObject: obj)
        URLSession.shared.dataTask(with: req).resume()
    }

    private func log(_ s: String) {
        lock.lock(); lines.append(s); lock.unlock()
        NSLog("[PROBE] %@", s)
        // 同步落盘：probe 崩在中途时，文件里能看到最后一句
        CrashLog.shared.line("PROBE " + s)
    }

    private func writeLocal(_ text: String) {
        if let d = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first {
            try? text.write(to: d.appendingPathComponent("probe.log"), atomically: true, encoding: .utf8)
        }
    }

    static func darwinVersion() -> String {
        var v = utsname()
        uname(&v)
        return withUnsafePointer(to: &v.release) {
            $0.withMemoryRebound(to: CChar.self, capacity: 256) { String(cString: $0) }
        }
    }
}

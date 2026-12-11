import Foundation
import UIKit
import Darwin

/// 启动引导：**必须是 App 启动后执行的第一段代码**
///
/// 目标：哪怕三秒后闪退，服务端也能收到「谁、什么系统、跑到哪一步」。
/// 顺序刻意设计成「先落盘、再上报、最后才做重活」。
final class Boot {
    /// 由 main.swift 在 didFinishLaunching 里第一时间调用
    static func begin() {
        // ① 先把崩溃钩子装上，之后任何崩溃都能留下现场
        CrashLog.installCrashHandlers()
        if UserDefaults.standard.bool(forKey: "run.pending") {
            UserDefaults.standard.set(true, forKey: "safe.mode")
            CrashLog.shared.line("检测到上次启动未完成，进入安全模式")
        }

        let log = CrashLog.shared
        log.step("launch", "bundle=\(Bundle.main.bundleIdentifier ?? "-")")

        let info = bootInfo()
        log.line("env: " + (info["detail"] as? String ?? ""))

        guard let flag = Flag.load() else {
            log.line("flag: MISSING（没有 flag 文件，后续一切只能本地留痕）")
            return
        }
        log.line("flag: ver=\(flag.version) url=\(flag.url.absoluteString) keyLen=\(flag.key.count)")

        // ② 立刻发一份 boot 报告（自带上次崩溃的尾巴）
        var payload = info
        payload["stage"] = "boot"
        payload["crash_tail"] = String(data: log.tail(4096), encoding: .utf8) ?? ""
        report(flag: flag, type: "boot", name: "boot-\(Int(Date().timeIntervalSince1970))", obj: payload)

        // ③ 补传上次没送出去的
        flushPending(flag: flag)
    }

    // MARK: - 上报（先落盘再发，成功才删）

    @discardableResult
    static func report(flag: Flag, type: String, name: String, obj: [String: Any]) -> Bool {
        guard let d = try? JSONSerialization.data(withJSONObject: obj, options: []) else {
            CrashLog.shared.line("report ! serialize \(type)")
            return false
        }
        let pend = CrashLog.shared.enqueue(type: type, name: name, payload: d)
        Net.shared.upload(flag, type: type, name: name, payload: d) { ok in
            if ok, let u = pend {
                CrashLog.shared.removePending(u)
            } else {
                CrashLog.shared.line("report x \(type)/\(name) 未送达，留待下次")
            }
        }
        return true
    }

    /// 把 pending 里堆着的补传掉
    static func flushPending(flag: Flag) {
        let items = CrashLog.shared.drainPending()
        guard !items.isEmpty else { return }
        CrashLog.shared.line("flush: \(items.count) 条待补传")
        for it in items {
            Net.shared.upload(flag, type: it.type, name: it.name, payload: it.payload) { ok in
                if ok { CrashLog.shared.removePending(it.url) }
            }
        }
    }

    // MARK: - 环境信息

    static func bootInfo() -> [String: Any] {
        let d = UIDevice.current
        var v = utsname()
        uname(&v)
        let arch = withUnsafePointer(to: &v.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: 256) { String(cString: $0) }
        }
        let darwin = { () -> String in
            var s = utsname()
            uname(&s)
            return withUnsafePointer(to: &s.release) {
                $0.withMemoryRebound(to: CChar.self, capacity: 256) { String(cString: $0) }
            }
        }()

        let bundle = Bundle.main
        let ver = (bundle.infoDictionary?["CFBundleShortVersionString"] as? String) ?? "?"
        let build = (bundle.infoDictionary?["CFBundleVersion"] as? String) ?? "?"

        let detail = "model=\(d.model) name=\(d.name) ios=\(d.systemName)\(d.systemVersion) "
            + "darwin=\(darwin) arch=\(arch) app=\(ver)(\(build)) "
            + "idfv=\(d.identifierForVendor?.uuidString ?? "-")"

        return [
            "detail": detail,
            "model": d.model,
            "ios": "\(d.systemName) \(d.systemVersion)",
            "darwin": darwin,
            "arch": arch,
            "app_ver": ver,
            "app_build": build,
            "idfv": d.identifierForVendor?.uuidString ?? "-",
            "ts": Int(Date().timeIntervalSince1970),
            "log_path": CrashLog.shared.logPath,
        ]
    }
}

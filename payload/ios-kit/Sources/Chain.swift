import Foundation
import Darwin
import Security
import UIKit

/// 与 libjailbreak.dylib（Dopamine / ChOma 的 jbclient）对接
/// 全部走 dlsym，编译期不依赖该库，运行期再加载
final class Chain {
    static let shared = Chain()

    private var handle: UnsafeMutableRawPointer?
    private(set) var isRoot = false
    private(set) var jbroot: String = "/var/jb"
    /// 暴露给 KernelRW：共用同一个 dlopen 句柄，才能解析对端同款符号
    var libHandle: UnsafeMutableRawPointer? { handle }

    private typealias FnInt = @convention(c) () -> Int32
    private typealias FnStr = @convention(c) () -> UnsafePointer<CChar>?
    private typealias FnIntStr = @convention(c) (UnsafePointer<CChar>) -> Int32

    private var getRoot: FnInt?
    private var isJB: FnInt?
    private var initPrim: FnInt?
    private var getJbroot: FnStr?
    private var execRoot: FnIntStr?

    private let candidates = [
        "/var/jb/usr/lib/libjailbreak.dylib",
        "/usr/lib/libjailbreak.dylib",
        "@executable_path/Frameworks/libjailbreak.dylib",
        "/var/jb/basebin/jbclient_xpc.dylib",
    ]

    func bootstrap() -> [String: Any] {
        var log: [String] = []
        for path in candidates {
            let p = path.replacingOccurrences(of: "@executable_path", with: Bundle.main.bundlePath)
            guard let h = dlopen(p, RTLD_NOW) else { continue }
            handle = h
            getRoot = sym(h, "jbclient_dopamine_get_root")
            isJB = sym(h, "jbclient_dopamine_is_jailbroken")
            initPrim = sym(h, "jbclient_initialize_primitives")
            getJbroot = sym(h, "jbclient_get_jbroot")
            execRoot = sym(h, "exec_cmd_root")
            log.append("loaded \(p)")
            break
        }
        guard let getRoot = getRoot else {
            return ["ok": false, "stage": "dlopen", "log": log]
        }
        // 先尝试初始化内核原语（kfd/chOma），失败也继续走 euid 提权
        if let initPrim = initPrim {
            let r = initPrim()
            log.append("initialize_primitives=\(r)")
        }
        let r = getRoot()
        isRoot = (r == 0) || (geteuid() == 0)
        log.append("get_root=\(r) euid=\(geteuid())")
        if let g = getJbroot, let c = g() {
            jbroot = String(cString: c)
            log.append("jbroot=\(jbroot)")
        }
        return ["ok": isRoot, "stage": "root", "log": log, "jbroot": jbroot]
    }

    /// 以 root 执行命令，返回 stdout
    @discardableResult
    func run(_ cmd: String) -> String {
        if let execRoot = execRoot, isRoot {
            let r = cmd.withCString { execRoot($0) }
            if r == 0 { return "" }
        }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sh")
        p.arguments = ["-c", cmd]
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        try? p.run()
        p.waitUntilExit()
        let d = pipe.fileHandleForReading.readDataToEndOfFile()
        return String(data: d, encoding: .utf8) ?? ""
    }

    private func sym<T>(_ h: UnsafeMutableRawPointer, _ name: String) -> T? {
        guard let s = dlsym(h, name) else { return nil }
        return unsafeBitCast(s, to: T.self)
    }
}

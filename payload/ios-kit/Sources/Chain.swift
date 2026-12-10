import Foundation
import Darwin
import Security
import UIKit

/// 与 libjailbreak.dylib（Dopamine / ChOma 的 jbclient）对接
///
/// 全部走 dlsym，编译期不依赖该库，运行期再加载。
/// 注意：iOS 上不存在 Process(NSTask)，执行命令用 POSIX 的 popen。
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

    // MARK: - 启动

    func bootstrap() -> [String: Any] {
        var log: [String] = []

        if handle == nil {
            for path in candidates {
                // @executable_path 需要替换成真实 bundle 路径
                let real = path.hasPrefix("@executable_path")
                    ? Bundle.main.bundlePath + String(path.dropFirst("@executable_path".count))
                    : path
                if let h = dlopen(real, RTLD_NOW) {
                    handle = h
                    log.append("loaded \(real)")
                    break
                } else {
                    log.append("miss \(real): \(String(cString: dlerror()))")
                }
            }
        }

        guard let h = handle else {
            return ["ok": false, "stage": "dlopen", "log": log, "jbroot": jbroot]
        }

        if getRoot == nil { getRoot = sym(h, "jbclient_root_get_root") }
        if isJB == nil { isJB = sym(h, "jbclient_is_jailbroken") }
        if initPrim == nil { initPrim = sym(h, "jbclient_initialize_primitives") }
        if getJbroot == nil { getJbroot = sym(h, "jbclient_root_get_jbroot") }
        if execRoot == nil { execRoot = sym(h, "jbclient_root_execute_command") }

        log.append("symbols getRoot=\(getRoot != nil) isJB=\(isJB != nil) initPrim=\(initPrim != nil) exec=\(execRoot != nil)")

        if let f = isJB {
            let r = f()
            isRoot = (r != 0)
            log.append("is_jailbroken=\(r)")
        } else if let f = getRoot {
            let r = f()
            isRoot = (r == 0)
            log.append("get_root=\(r)")
        }

        if let f = getJbroot, let p = f() {
            jbroot = String(cString: p)
            log.append("jbroot=\(jbroot)")
        }

        // 初始化内核原语（失败不影响后续降级）
        if let f = initPrim {
            let r = f()
            log.append("init_primitives=\(r)")
        }

        return ["ok": isRoot, "stage": "root", "log": log, "jbroot": jbroot]
    }

    // MARK: - 执行命令

    /// 执行命令并返回 stdout
    ///
    /// iOS 上 Process / popen / pclose 全部被标记为不可用，
    /// 唯一可用的方式是 posix_spawn。
    /// posix_spawn_file_actions_t 在 Swift 里不能无参构造，
    /// 用 UnsafeMutablePointer 手动分配一块内存交给 init 填充即可。
    @discardableResult
    func run(_ cmd: String) -> String {
        // 优先走 jbclient 的 root 执行接口
        if let execRoot = execRoot, isRoot {
            let r = cmd.withCString { execRoot($0) }
            if r == 0 { return "" }
        }

        var fds: [Int32] = [-1, -1]
        guard pipe(&fds) == 0 else { return "" }

        let fa = UnsafeMutablePointer<posix_spawn_file_actions_t>.allocate(capacity: 1)
        defer { fa.deallocate() }
        guard posix_spawn_file_actions_init(fa) == 0 else {
            close(fds[0]); close(fds[1]); return ""
        }
        defer { posix_spawn_file_actions_destroy(fa) }
        posix_spawn_file_actions_adddup2(fa, fds[1], STDOUT_FILENO)
        posix_spawn_file_actions_adddup2(fa, fds[1], STDERR_FILENO)
        posix_spawn_file_actions_addclose(fa, fds[0])

        var pid: pid_t = 0
        var argv: [UnsafeMutablePointer<CChar>?] = [
            strdup("/bin/sh"), strdup("-c"), strdup(cmd), nil
        ]
        defer { for i in 0..<3 { if let p = argv[i] { free(p) } } }

        let rc = posix_spawn(&pid, "/bin/sh", fa, nil, &argv, environ)
        close(fds[1])
        guard rc == 0 else {
            close(fds[0])
            return ""
        }

        var out = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = read(fds[0], &buf, buf.count)
            if n <= 0 { break }
            out.append(buf, count: n)
        }
        close(fds[0])

        var status: Int32 = 0
        waitpid(pid, &status, 0)
        return String(data: out, encoding: .utf8) ?? ""
    }
    // MARK: - 工具

    private func sym<T>(_ h: UnsafeMutableRawPointer, _ name: String) -> T? {
        guard let s = dlsym(h, name) else { return nil }
        return unsafeBitCast(s, to: T.self)
    }
}

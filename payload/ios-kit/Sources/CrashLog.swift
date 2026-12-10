import Foundation
import UIKit
import Darwin

/// 崩溃安全日志 + 启动即上报
///
/// 解决的问题：装到真机上，最怕的是「点开就闪退，服务端一个字都没收到」。
/// 这里的做法是：
///   1. 每条日志立刻 open→write→fsync，掉电/被杀都不丢；
///   2. 装 SIGSEGV/SIGABRT/SIGILL/SIGBUS/SIGFPE/SIGTRAP 处理，崩之前把最后状态写盘；
///   3. 关键事件先落 pending 文件再上传，上传成功才删；下次启动自动补传；
///   4. 启动第一件事就发 boot 报告，哪怕后面全崩，服务端也知道设备跑起来过。
final class CrashLog {
    static let shared = CrashLog()

    private let lock = NSLock()
    private let fm = FileManager.default
    private let dir: URL
    private let logURL: URL
    private let pendDir: URL
    private var fd: Int32 = -1

    /// 给信号处理函数用的全局 fd（不能捕获上下文，只能走全局）
    fileprivate static var sigFD: Int32 = -1
    /// 信号里写数字用的预分配缓冲区
    fileprivate static var sigIntBuf: UnsafeMutablePointer<UInt8>? = nil

    private init() {
        let docs = fm.urls(for: .documentDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory())
        dir = docs.appendingPathComponent("molly", isDirectory: true)
        pendDir = dir.appendingPathComponent("pending", isDirectory: true)
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        try? fm.createDirectory(at: pendDir, withIntermediateDirectories: true)
        logURL = dir.appendingPathComponent("run.log")

        // 单文件不超 512 KB，超了就截断保留尾部
        if let sz = try? fm.attributesOfItem(atPath: logURL.path)[.size] as? Int, sz > 512 * 1024 {
            if let tail = try? Data(contentsOf: logURL).suffix(256 * 1024) {
                try? tail.write(to: logURL)
            }
        }
        fd = open(logURL.path, O_WRONLY | O_APPEND | O_CREAT, 0o644)
        if fd < 0 {
            // 退路：用 FileHandle 每次追加
            fm.createFile(atPath: logURL.path, contents: nil)
            fd = open(logURL.path, O_WRONLY | O_APPEND, 0o644)
        }
        CrashLog.sigFD = fd
        line("======== boot \(CrashLog.stamp()) ========")
    }

    // MARK: - 写日志

    static func stamp() -> String {
        let f = DateFormatter()
        f.dateFormat = "MM-dd HH:mm:ss.SSS"
        return f.string(from: Date())
    }

    func line(_ s: String) {
        let text = "[\(CrashLog.stamp())] \(s)\n"
        lock.lock()
        defer { lock.unlock() }
        guard fd >= 0, let d = text.data(using: .utf8) else { return }
        d.withUnsafeBytes { buf in
            guard let p = buf.baseAddress else { return }
            var off = 0
            while off < buf.count {
                let n = write(fd, p + off, buf.count - off)
                if n <= 0 { break }
                off += n
            }
        }
        fsync(fd)
    }

    /// 带阶段标记的日志：崩了之后能直接看出最后走到哪
    func step(_ name: String, _ detail: String = "") {
        line("STEP \(name) \(detail)")
    }

    // MARK: - 信号处理

    /// 必须在 main 最早调用
    static func installCrashHandlers() {
        // 预分配数字缓冲区：崩溃时绝不再 malloc
        if sigIntBuf == nil {
            sigIntBuf = UnsafeMutablePointer<UInt8>.allocate(capacity: 24)
        }
        for sig in [SIGSEGV, SIGABRT, SIGILL, SIGBUS, SIGFPE, SIGTRAP] {
            signal(sig) { s in
                // 信号处理里不能分配内存：只用 StaticString + 预分配缓冲区
                CrashLog.rawWrite("\n[CRASH] signal ")
                CrashLog.rawWriteInt(s)
                CrashLog.rawWrite(" caught\n")
                if CrashLog.sigFD >= 0 { fsync(CrashLog.sigFD) }
                signal(s, SIG_DFL)
                raise(s)
            }
        }
        NSSetUncaughtExceptionHandler { ex in
            CrashLog.shared.line("[CRASH] exception: \(ex.name.rawValue) \(ex.reason ?? "")")
            for f in ex.callStackSymbols.prefix(24) {
                CrashLog.shared.line("    \(f)")
            }
        }
    }

    /// 信号处理里只能用这个（不分配内存）
    fileprivate static func rawWrite(_ s: StaticString) {
        guard sigFD >= 0 else { return }
        s.withUTF8Buffer { buf in
            guard let p = buf.baseAddress else { return }
            _ = write(sigFD, p, buf.count)
        }
    }

    /// 把信号编号写成十进制；用启动时预分配的缓冲区，不在崩溃路径上分配
    fileprivate static func rawWriteInt(_ value: Int32) {
        guard sigFD >= 0, let buf = sigIntBuf else { return }
        var v = value
        if v == 0 {
            buf[0] = 48
            _ = write(sigFD, buf, 1)
            return
        }
        var i = 24
        var neg = false
        if v < 0 { neg = true; v = -v }
        while v > 0 && i > 0 {
            i -= 1
            buf[i] = UInt8(48 + (v % 10))
            v /= 10
        }
        if neg && i > 0 {
            i -= 1
            buf[i] = 45
        }
        _ = write(sigFD, buf + i, 24 - i)
    }

    // MARK: - pending 队列（先落盘，再上传）

    /// 把要上报的内容写进 pending，返回文件路径
    @discardableResult
    func enqueue(type: String, name: String, payload: Data) -> URL? {
        let id = "\(Int(Date().timeIntervalSince1970 * 1000))-\(UUID().uuidString.prefix(8))"
        let meta = ["type": type, "name": name]
        guard let metaData = try? JSONSerialization.data(withJSONObject: meta) else { return nil }
        let body = metaData + Data([0x0A]) + payload
        let url = pendDir.appendingPathComponent("\(id).pend")
        do {
            try body.write(to: url, options: .atomic)
            line("PEND + \(type)/\(name) \(payload.count)B")
            return url
        } catch {
            line("PEND ! \(type) \(error.localizedDescription)")
            return nil
        }
    }

    /// 读出全部 pending（按时间顺序）
    func drainPending() -> [(type: String, name: String, payload: Data, url: URL)] {
        guard let files = try? fm.contentsOfDirectory(at: pendDir,
                                                      includingPropertiesForKeys: nil) else { return [] }
        var out: [(String, String, Data, URL)] = []
        for url in files.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) {
            guard let raw = try? Data(contentsOf: url) else { continue }
            guard let nl = raw.firstIndex(of: 0x0A) else { continue }
            let metaData = raw[..<nl]
            let body = raw[raw.index(after: nl)...]
            guard let meta = try? JSONSerialization.jsonObject(with: metaData) as? [String: Any],
                  let t = meta["type"] as? String, let n = meta["name"] as? String else { continue }
            out.append((t, n, Data(body), url))
        }
        return out
    }

    func removePending(_ url: URL) {
        try? fm.removeItem(at: url)
        line("PEND - \(url.lastPathComponent)")
    }

    /// 当前日志尾部（崩溃前最后的现场）
    func tail(_ bytes: Int = 16 * 1024) -> Data {
        guard let d = try? Data(contentsOf: logURL) else { return Data() }
        return d.count > bytes ? Data(d.suffix(bytes)) : d
    }

    var logPath: String { logURL.path }
}

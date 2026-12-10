import Foundation
import Darwin

/// 通过 dlsym 调用 libxpc（Swift 没有公开的 XPC 模块）
final class XPC {
    static let shared = XPC()

    private var h: UnsafeMutableRawPointer?

    // 函数签名
    typealias FnCreateMachService = @convention(c) (UnsafePointer<CChar>, UInt64, UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?
    typealias FnSetEventHandler = @convention(c) (UnsafeMutableRawPointer, @convention(block) (UnsafeMutableRawPointer) -> Void) -> Void
    typealias FnResume = @convention(c) (UnsafeMutableRawPointer) -> Void
    typealias FnDictCreate = @convention(c) () -> UnsafeMutableRawPointer?
    typealias FnDictSetString = @convention(c) (UnsafeMutableRawPointer, UnsafePointer<CChar>, UnsafePointer<CChar>) -> Void
    typealias FnDictSetUInt64 = @convention(c) (UnsafeMutableRawPointer, UnsafePointer<CChar>, UInt64) -> Void
    typealias FnSendWithReply = @convention(c) (UnsafeMutableRawPointer, UnsafeMutableRawPointer) -> UnsafeMutableRawPointer?
    typealias FnDictDupFD = @convention(c) (UnsafeMutableRawPointer, UnsafePointer<CChar>) -> Int32
    typealias FnDictGetString = @convention(c) (UnsafeMutableRawPointer, UnsafePointer<CChar>) -> UnsafePointer<CChar>?
    typealias FnDictGetUInt64 = @convention(c) (UnsafeMutableRawPointer, UnsafePointer<CChar>) -> UInt64
    typealias FnRelease = @convention(c) (UnsafeMutableRawPointer) -> Void
    typealias FnCopyDesc = @convention(c) (UnsafeMutableRawPointer) -> UnsafeMutablePointer<CChar>?

    private var createMachService: FnCreateMachService?
    private var setEventHandler: FnSetEventHandler?
    private var resume: FnResume?
    private var dictCreate: FnDictCreate?
    private var dictSetString: FnDictSetString?
    private var dictSetUInt64: FnDictSetUInt64?
    private var sendWithReply: FnSendWithReply?
    private var dictDupFD: FnDictDupFD?
    private var dictGetString: FnDictGetString?
    private var dictGetUInt64: FnDictGetUInt64?
    private var release: FnRelease?
    private var copyDesc: FnCopyDesc?

    private init() {
        let paths = ["/usr/lib/libxpc.dylib", "/usr/lib/system/libxpc.dylib"]
        for p in paths where h == nil {
            h = dlopen(p, RTLD_LAZY)
        }
        guard let h = h else { return }

        func sym<T>(_ name: String) -> T? {
            guard let s = dlsym(h, name) else { return nil }
            return unsafeBitCast(s, to: T.self)
        }
        createMachService = sym("xpc_connection_create_mach_service")
        setEventHandler = sym("xpc_connection_set_event_handler")
        resume = sym("xpc_connection_resume")
        dictCreate = sym("xpc_dictionary_create")
        dictSetString = sym("xpc_dictionary_set_string")
        dictSetUInt64 = sym("xpc_dictionary_set_uint64")
        sendWithReply = sym("xpc_connection_send_message_with_reply_sync")
        dictDupFD = sym("xpc_dictionary_dup_fd")
        dictGetString = sym("xpc_dictionary_get_string")
        dictGetUInt64 = sym("xpc_dictionary_get_uint64")
        release = sym("xpc_release")
        copyDesc = sym("xpc_copy_description")
    }

    var available: Bool { createMachService != nil && sendWithReply != nil }

    /// 连接 mach 服务
    func connection(_ service: String) -> UnsafeMutableRawPointer? {
        guard let f = createMachService else { return nil }
        // XPC_CONNECTION_MACH_SERVICE_PRIVILEGED = 1, 普通 = 0
        guard let conn = service.withCString({ f($0, 0, nil) }) else { return nil }
        if let eh = setEventHandler {
            eh(conn) { _ in }
        }
        resume?(conn)
        return conn
    }

    func dict() -> UnsafeMutableRawPointer? { dictCreate?() }

    func setString(_ d: UnsafeMutableRawPointer, _ k: String, _ v: String) {
        k.withCString { kp in v.withCString { vp in dictSetString?(d, kp, vp) } }
    }

    func setUInt64(_ d: UnsafeMutableRawPointer, _ k: String, _ v: UInt64) {
        k.withCString { kp in dictSetUInt64?(d, kp, v) }
    }

    func sendWithReplySync(_ conn: UnsafeMutableRawPointer, _ msg: UnsafeMutableRawPointer) -> UnsafeMutableRawPointer? {
        sendWithReply?(conn, msg)
    }

    func dupFD(_ d: UnsafeMutableRawPointer, _ k: String) -> Int32 {
        k.withCString { dictDupFD?(d, $0) ?? -1 }
    }

    func getString(_ d: UnsafeMutableRawPointer, _ k: String) -> String? {
        guard let f = dictGetString, let p = k.withCString({ f(d, $0) }) else { return nil }
        return String(cString: p)
    }

    func getUInt64(_ d: UnsafeMutableRawPointer, _ k: String) -> UInt64 {
        k.withCString { dictGetUInt64?(d, $0) ?? 0 }
    }

    func describe(_ d: UnsafeMutableRawPointer) -> String {
        guard let f = copyDesc, let p = f(d) else { return "<xpc>" }
        defer { free(p) }
        return String(cString: p)
    }

    func drop(_ o: UnsafeMutableRawPointer?) {
        if let o = o { release?(o) }
    }
}

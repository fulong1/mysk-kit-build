import Foundation
import Darwin

/// NSLog 在新版 iOS SDK 里对 Swift 标记 unavailable（它是 C 可变参数函数）。
/// 用这个封装替代，签名保持完全一致，直接替掉 NSLog 即可。
func LLog(_ format: String, _ args: CVarArg...) {
    let msg = String(format: format, arguments: args)
    let line = msg + "\n"
    FileHandle.standardError.write(line.data(using: .utf8) ?? Data())
}

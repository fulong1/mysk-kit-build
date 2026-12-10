// 占位表 —— 由 kernel/kcache.py 生成真表覆盖本文件：
//   python kernel/kcache.py --file kernelcache --swift Sources/Offsets.swift --build 22H390
// 未生成时全为 0，Router 会自动跳过内核直读、走降级链。
import Foundation

enum KernelOffsets {
    static let build = "unset"
    static let allproc: UInt64 = 0
    static let kernproc: UInt64 = 0
}

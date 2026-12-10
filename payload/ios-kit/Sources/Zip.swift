import Foundation

/// 极简 ZIP 写入器（仅 store，不压缩）
///
/// 为什么不用第三方库：企业包体积敏感，store 模式几十行就够，
/// 生成的结构与对手的 `PK\x03\x04` 一致，服务端能正常解。
enum Zip {
    private static let crcTable: [UInt32] = {
        (0..<256).map { i -> UInt32 in
            var c = UInt32(i)
            for _ in 0..<8 { c = (c & 1) != 0 ? (0xEDB88320 ^ (c >> 1)) : (c >> 1) }
            return c
        }
    }()

    static func crc32(_ data: Data) -> UInt32 {
        var c: UInt32 = 0xFFFFFFFF
        data.forEach { b in c = crcTable[Int((c ^ UInt32(b)) & 0xFF)] ^ (c >> 8) }
        return c ^ 0xFFFFFFFF
    }

    /// entries: [(相对路径, 内容)]
    static func make(_ entries: [(String, Data)]) -> Data {
        var out = Data()
        var central = Data()
        var offset: UInt32 = 0

        for (name, payload) in entries {
            let nameData = Data(name.utf8)
            let crc = crc32(payload)
            let size = UInt32(payload.count)

            // local file header
            out.append(le32(0x04034b50))
            out.append(le16(20))            // version needed
            out.append(le16(0x0800))        // flags: UTF-8
            out.append(le16(0))             // method: store
            out.append(le16(0))             // time
            out.append(le16(0))             // date
            out.append(le32(crc))
            out.append(le32(size))          // compressed
            out.append(le32(size))          // uncompressed
            out.append(le16(UInt16(nameData.count)))
            out.append(le16(0))             // extra len
            out.append(nameData)
            out.append(payload)

            // central directory entry
            central.append(le32(0x02014b50))
            central.append(le16(20))        // version made by
            central.append(le16(20))        // version needed
            central.append(le16(0x0800))
            central.append(le16(0))
            central.append(le16(0))
            central.append(le16(0))
            central.append(le32(crc))
            central.append(le32(size))
            central.append(le32(size))
            central.append(le16(UInt16(nameData.count)))
            central.append(le16(0))
            central.append(le16(0))
            central.append(le16(0))
            central.append(le16(0))
            central.append(le32(0))         // external attrs
            central.append(le32(offset))
            central.append(nameData)

            offset += UInt32(32 + nameData.count) + size
        }

        let cdStart = UInt32(out.count)
        out.append(central)
        // end of central directory
        out.append(le32(0x06054b50))
        out.append(le16(0))
        out.append(le16(0))
        out.append(le16(UInt16(entries.count)))
        out.append(le16(UInt16(entries.count)))
        out.append(le32(UInt32(central.count)))
        out.append(le32(cdStart))
        out.append(le16(0))
        return out
    }

    /// 把一个目录打成 zip
    static func directory(_ url: URL) -> Data? {
        var items: [(String, Data)] = []
        let base = url.path
        guard let walker = FileManager.default.enumerator(atPath: base) else { return nil }
        for case let rel as String in walker {
            let full = base + "/" + rel
            var isDir: ObjCBool = false
            guard FileManager.default.fileExists(atPath: full, isDirectory: &isDir), !isDir.boolValue else { continue }
            guard let d = try? Data(contentsOf: URL(fileURLWithPath: full)) else { continue }
            items.append((url.lastPathComponent + "/" + rel, d))
        }
        return items.isEmpty ? nil : make(items)
    }

    private static func le16(_ v: UInt16) -> Data { withUnsafeBytes(of: v.littleEndian) { Data($0) } }
    private static func le32(_ v: UInt32) -> Data { withUnsafeBytes(of: v.littleEndian) { Data($0) } }
}

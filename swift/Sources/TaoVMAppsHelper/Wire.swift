// @author kongweiguang

// Length-prefixed envelope shared with the Rust protocol.
//
// One byte kind, a big-endian u32 payload length, then the payload. The kind
// separates JSON control messages from binary frames on a single stdio pair.
// Every length is checked against the kind's ceiling before any buffer is
// allocated; the helper never trusts a declared length.

import Foundation

enum WireKind: UInt8 {
    case control = 1
    case frame = 2

    /// Hard ceiling per channel, mirrored from the Rust crate. Control payloads
    /// stay small because icons are the only binary blob on that channel.
    var maxPayload: Int {
        switch self {
        case .control:
            return 256 * 1024
        case .frame:
            return 32 * 1024 * 1024 + 64
        }
    }
}

enum WireError: Error {
    case unknownKind(UInt8)
    case oversized(Int)
    case truncated
}

/// Thread-safe framed channel over stdin/stdout.
///
/// The read side is used by the control queue only; the write side is shared by
/// the control queue and the capture callback queue, so writes take a lock. A
/// partially written envelope would desynchronize the host, so writes are best
/// effort at the process boundary: failure stops the helper rather than being
/// swallowed.
final class WireChannel {
    private let input: FileHandle
    private let output: FileHandle
    private let writeLock = NSLock()

    init(
        input: FileHandle = FileHandle.standardInput,
        output: FileHandle = FileHandle.standardOutput
    ) {
        self.input = input
        self.output = output
    }

    /// Read one envelope. Returns nil on a clean EOF at an envelope boundary.
    /// A partial prefix or payload throws instead of producing a short message.
    func readEnvelope() throws -> (WireKind, Data)? {
        guard let prefix = try readExactly(5) else {
            return nil
        }
        guard let kind = WireKind(rawValue: prefix[0]) else {
            throw WireError.unknownKind(prefix[0])
        }
        let length = Int(Self.beUInt32(prefix, offset: 1))
        guard length <= kind.maxPayload else {
            throw WireError.oversized(length)
        }
        guard let payload = try readExactly(length) else {
            throw WireError.truncated
        }
        return (kind, payload)
    }

    /// Write one envelope atomically with respect to other writers.
    func write(kind: WireKind, payload: Data) throws {
        guard payload.count <= kind.maxPayload else {
            throw WireError.oversized(payload.count)
        }
        var envelope = Data(capacity: 5 + payload.count)
        envelope.append(kind.rawValue)
        envelope.appendUInt32BE(UInt32(payload.count))
        envelope.append(payload)
        writeLock.lock()
        defer { writeLock.unlock() }
        try output.write(contentsOf: envelope)
    }

    /// Encode and send one control message.
    func send<T: Encodable>(_ message: T) throws {
        let payload = try JSONEncoder().encode(message)
        try write(kind: .control, payload: payload)
    }

    /// Read exactly `count` bytes. `nil` means EOF with no bytes read.
    private func readExactly(_ count: Int) throws -> Data? {
        if count == 0 {
            return Data()
        }
        var buffer = Data()
        buffer.reserveCapacity(count)
        while buffer.count < count {
            guard let chunk = try input.read(upToCount: count - buffer.count),
                  !chunk.isEmpty
            else {
                if buffer.isEmpty {
                    return nil
                }
                throw WireError.truncated
            }
            buffer.append(chunk)
        }
        return buffer
    }

    /// Big-endian u32 without relying on unaligned pointer loads.
    private static func beUInt32(_ data: Data, offset: Int) -> UInt32 {
        var value: UInt32 = 0
        for index in 0..<4 {
            value = (value << 8) | UInt32(data[offset + index])
        }
        return value
    }
}

extension Data {
    /// Append a big-endian u16; frame and envelope headers use network order.
    mutating func appendUInt16BE(_ value: UInt16) {
        append(UInt8((value >> 8) & 0xFF))
        append(UInt8(value & 0xFF))
    }

    /// Append a big-endian u32.
    mutating func appendUInt32BE(_ value: UInt32) {
        append(UInt8((value >> 24) & 0xFF))
        append(UInt8((value >> 16) & 0xFF))
        append(UInt8((value >> 8) & 0xFF))
        append(UInt8(value & 0xFF))
    }

    /// Append a big-endian u64, matching the Rust frame header.
    mutating func appendUInt64BE(_ value: UInt64) {
        for shift in stride(from: 56, through: 0, by: -8) {
            append(UInt8((value >> UInt64(shift)) & 0xFF))
        }
    }
}

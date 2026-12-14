// @author kongweiguang

// Bundle identifier validation mirroring the Rust crate.
//
// The helper accepts only reverse-DNS identifiers and never a path. Rejecting
// separators, whitespace, control characters and empty labels here means every
// later API (`NSWorkspace.urlForApplication`, window lookup) receives a value
// that cannot escape the app registry into the filesystem.

import Foundation

enum BundleIdentifier {
    /// Validate the same rules as `BundleId::parse`: 3–255 ASCII bytes, at
    /// least two dot-separated labels, each 1–63 alphanumerics/hyphens without
    /// a leading or trailing hyphen.
    static func isValid(_ value: String) -> Bool {
        let bytes = value.utf8
        guard bytes.count >= 3, bytes.count <= 255 else {
            return false
        }
        guard value.unicodeScalars.allSatisfy({ $0.isASCII }) else {
            return false
        }
        let labels = value.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else {
            return false
        }
        for label in labels {
            guard !label.isEmpty, label.utf8.count <= 63 else {
                return false
            }
            guard label.unicodeScalars.allSatisfy({ scalar in
                scalar.isASCII
                    && (CharacterSet.alphanumerics.contains(scalar) || scalar.value == 0x2D)
            }) else {
                return false
            }
            guard label.first != "-", label.last != "-" else {
                return false
            }
        }
        return true
    }

    /// Trim a guest-provided display name and reject values the host cannot
    /// render: empty, over 96 characters, or containing control characters.
    static func sanitizedDisplayName(_ value: String) -> String? {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 96 else {
            return nil
        }
        guard !trimmed.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else {
            return nil
        }
        return trimmed
    }
}

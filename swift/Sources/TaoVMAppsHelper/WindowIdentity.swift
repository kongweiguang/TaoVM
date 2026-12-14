// @author kongweiguang

// Window identity lookup.
//
// A window is identified by window number + owning pid + bundle id. The window
// number alone is recycled by the window server, and a pid alone does not name
// a window. `find` verifies all three against the currently running app before
// any capture or focus request is accepted.
//
// Only window numbers, pids and geometry are read. Window titles are never
// requested, stored or sent, which keeps guest document names out of host logs.

import AppKit
import CoreGraphics

struct WindowInfo {
    let ref: WindowRefWire
    let width: CGFloat
    let height: CGFloat
}

enum WindowLookup {
    /// Snapshot of normal-layer windows that are currently on screen.
    static func onScreenWindows() -> [[String: Any]] {
        guard let list = CGWindowListCopyWindowInfo(
            [.optionOnScreenOnly, .excludeDesktopElements],
            kCGNullWindowID
        ) as? [[String: Any]] else {
            return []
        }
        return list
    }

    /// Count normal windows per process, used to annotate the catalog.
    static func windowCounts() -> [pid_t: Int] {
        var counts: [pid_t: Int] = [:]
        for info in onScreenWindows() {
            guard let pid = number(info, key: kCGWindowOwnerPID as String)?.int32Value, pid > 0 else {
                continue
            }
            guard number(info, key: kCGWindowLayer as String)?.intValue == 0 else {
                continue
            }
            counts[pid, default: 0] += 1
        }
        return counts
    }

    /// All normal-layer windows owned by a running app with this bundle id.
    static func windows(forBundleID bundleID: String) -> [WindowInfo] {
        let pids = Set(
            NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
                .map { $0.processIdentifier }
        )
        guard !pids.isEmpty else {
            return []
        }
        return onScreenWindows().compactMap { info in
            guard let pid = number(info, key: kCGWindowOwnerPID as String)?.int32Value,
                  pids.contains(pid)
            else {
                return nil
            }
            guard number(info, key: kCGWindowLayer as String)?.intValue == 0 else {
                return nil
            }
            guard let windowID = number(info, key: kCGWindowNumber as String)?.uint64Value,
                  windowID > 0,
                  let pidValue = UInt32(exactly: pid)
            else {
                return nil
            }
            let bounds = (info[kCGWindowBounds as String] as? NSDictionary)
                .flatMap { CGRect(dictionaryRepresentation: $0 as CFDictionary) }
            return WindowInfo(
                ref: WindowRefWire(
                    window_id: windowID,
                    owner_pid: pidValue,
                    bundle_id: bundleID
                ),
                width: bounds?.width ?? 0,
                height: bounds?.height ?? 0
            )
        }
    }

    /// Strict lookup: the window must exist, belong to the requested pid and
    /// that pid must currently run the requested bundle id.
    static func find(windowID: UInt64, bundleID: String, ownerPID: UInt32) -> WindowInfo? {
        guard ownerPID > 0, ownerPID <= UInt32(Int32.max) else {
            return nil
        }
        guard let app = NSRunningApplication(processIdentifier: pid_t(ownerPID)),
              app.bundleIdentifier?.caseInsensitiveCompare(bundleID) == .orderedSame
        else {
            return nil
        }
        return windows(forBundleID: bundleID).first { info in
            info.ref.window_id == windowID && info.ref.owner_pid == ownerPID
        }
    }

    /// Deterministic "main window" choice for an app: the smallest window
    /// number. The Rust launch plan uses the same rule so both sides agree.
    static func mainWindow(forBundleID bundleID: String) -> WindowRefWire? {
        windows(forBundleID: bundleID)
            .min(by: { $0.ref.window_id < $1.ref.window_id })?
            .ref
    }

    /// Numeric window-list value; the window server returns NSNumber values.
    private static func number(_ info: [String: Any], key: String) -> NSNumber? {
        info[key as String] as? NSNumber
    }
}

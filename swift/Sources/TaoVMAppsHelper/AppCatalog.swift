// @author kongweiguang

// Guest app catalog and icon rendering.
//
// Only fixed system roots are scanned. The helper never accepts a directory or
// file path from the host, so it cannot be turned into a generic file reader.
// The resulting rows contain a validated bundle id, a bounded display name and
// counts; the internal URL never crosses the protocol boundary.
//
// Icons are rendered to PNG here, bounded to 16–256 px, so the host does not
// decode an arbitrary image format chosen by the guest.

import AppKit
import Dispatch
import Foundation

struct CatalogApp {
    let bundleID: String
    let displayName: String
    let isRunning: Bool
    let windowCount: Int
}

enum AppCatalogService {
    /// Fixed roots: user applications and the system application folders. No
    /// caller-supplied path is ever appended.
    private static let roots = [
        "/Applications",
        "/System/Applications",
        "/System/Applications/Utilities",
    ]

    /// Maximum directory entries examined in one pass. A pathological tree must
    /// not turn a catalog refresh into an unbounded filesystem walk.
    private static let maxScannedApps = 4096

    /// List up to `limit` unique apps and report whether more were available.
    ///
    /// The snapshot combines fixed-root scans with running regular apps. The
    /// latter is what makes Finder visible: it lives under
    /// `/System/Library/CoreServices`, not in the scanned application folders.
    /// Background agents are excluded by activation policy so the catalog does
    /// not fill with helper processes that have no user-facing window.
    static func list(limit: Int) -> (apps: [CatalogApp], truncated: Bool) {
        let cap = min(max(limit, 1), 512)
        let counts = WindowLookup.windowCounts()
        var runningPids: [String: [pid_t]] = [:]
        for app in NSWorkspace.shared.runningApplications {
            guard let bundleID = app.bundleIdentifier else {
                continue
            }
            runningPids[bundleID.lowercased(), default: []].append(app.processIdentifier)
        }

        var apps: [CatalogApp] = []
        var seen = Set<String>()
        for url in appURLs() {
            if apps.count > cap {
                break
            }
            guard let bundle = Bundle(url: url),
                  let bundleID = bundle.bundleIdentifier,
                  BundleIdentifier.isValid(bundleID)
            else {
                continue
            }
            let key = bundleID.lowercased()
            guard !seen.contains(key) else {
                continue
            }
            seen.insert(key)
            guard let name = BundleIdentifier.sanitizedDisplayName(displayName(bundle: bundle, url: url)) else {
                continue
            }
            let pids = runningPids[key] ?? []
            let windows = min(
                64,
                pids.reduce(0) { total, pid in total + (counts[pid] ?? 0) }
            )
            apps.append(
                CatalogApp(
                    bundleID: bundleID,
                    displayName: name,
                    isRunning: !pids.isEmpty,
                    windowCount: windows
                )
            )
        }

        // Add running regular apps that the fixed roots did not cover (Finder,
        // apps installed outside the scanned folders). Identity is still only a
        // bundle id and a bounded display name.
        for app in NSWorkspace.shared.runningApplications
        where app.activationPolicy == .regular {
            if apps.count > cap {
                break
            }
            guard let bundleID = app.bundleIdentifier,
                  BundleIdentifier.isValid(bundleID)
            else {
                continue
            }
            let key = bundleID.lowercased()
            guard !seen.contains(key) else {
                continue
            }
            let rawName = app.localizedName ?? bundleID
            guard let name = BundleIdentifier.sanitizedDisplayName(rawName) else {
                continue
            }
            seen.insert(key)
            apps.append(
                CatalogApp(
                    bundleID: bundleID,
                    displayName: name,
                    isRunning: true,
                    windowCount: min(64, counts[app.processIdentifier] ?? 0)
                )
            )
        }

        let truncated = apps.count > cap
        if truncated {
            apps.removeLast(apps.count - cap)
        }
        return (apps, truncated)
    }

    /// Render an app icon to PNG. Returns nil when the app is not registered or
    /// the bitmap cannot be produced; the host then shows a placeholder.
    ///
    /// Drawing is hopped to the main queue because NSImage/NSGraphicsContext are
    /// AppKit UI objects; the control loop runs on a background queue. The main
    /// queue is serviced by `dispatchMain()` in the runner, so a synchronous hop
    /// cannot deadlock in the supported startup path.
    static func iconPNG(bundleID: String, size: Int) -> Data? {
        if Thread.isMainThread {
            return renderIconPNG(bundleID: bundleID, size: size)
        }
        return DispatchQueue.main.sync {
            renderIconPNG(bundleID: bundleID, size: size)
        }
    }

    /// Main-queue-only icon rendering; separated so the thread hop is explicit.
    private static func renderIconPNG(bundleID: String, size: Int) -> Data? {
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID) else {
            return nil
        }
        let edge = min(max(size, 16), 256)
        let icon = NSWorkspace.shared.icon(forFile: url.path)
        icon.size = NSSize(width: edge, height: edge)
        guard let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: edge,
            pixelsHigh: edge,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .calibratedRGB,
            bytesPerRow: edge * 4,
            bitsPerPixel: 32
        ), let context = NSGraphicsContext(bitmapImageRep: rep) else {
            return nil
        }
        NSGraphicsContext.saveGraphicsState()
        defer { NSGraphicsContext.restoreGraphicsState() }
        NSGraphicsContext.current = context
        icon.draw(in: NSRect(x: 0, y: 0, width: edge, height: edge))
        context.flushGraphics()
        return rep.representation(using: .png, properties: [:])
    }

    /// Deterministic main window for an app, used by the open result.
    static func mainWindow(bundleID: String) -> WindowRefWire? {
        WindowLookup.mainWindow(forBundleID: bundleID)
    }

    /// Scan fixed roots for `.app` packages. Package descendants are skipped so
    /// nested helper apps inside a bundle are not reported as top-level apps.
    private static func appURLs() -> [URL] {
        var urls: [URL] = []
        let manager = FileManager.default
        for root in roots {
            guard let enumerator = manager.enumerator(
                at: URL(fileURLWithPath: root),
                includingPropertiesForKeys: [.isDirectoryKey],
                options: [.skipsHiddenFiles, .skipsPackageDescendants],
                errorHandler: nil
            ) else {
                continue
            }
            for case let url as URL in enumerator {
                guard url.pathExtension == "app" else {
                    continue
                }
                urls.append(url)
                if urls.count >= maxScannedApps {
                    return urls
                }
            }
        }
        return urls
    }

    /// Prefer the localized display name, then the bundle name, then the file
    /// name. The result is still passed through the same display-name checks.
    private static func displayName(bundle: Bundle, url: URL) -> String {
        if let display = bundle.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String,
           !display.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return display
        }
        if let name = bundle.object(forInfoDictionaryKey: "CFBundleName") as? String,
           !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return name
        }
        return url.deletingPathExtension().lastPathComponent
    }
}

// Template: Runtime installation & secret storage guards for Xcode-less macOS Swift apps.
// Citations: F-04 (owner-only 0700/0600 file secrets without Team ID), F-07 (ppid == 1), F-10 (App Translocation).

import AppKit
import Darwin
import Foundation

public enum AppInstallGuard {
    public enum InstallIssue: Equatable {
        case readOnlyVolume
        case translocated
    }

    public static func detectInstallIssue(bundleURL: URL = Bundle.main.bundleURL) -> InstallIssue? {
        if bundleURL.pathComponents.contains("AppTranslocation") {
            return .translocated
        }
        let isReadOnly = (try? bundleURL.resourceValues(forKeys: [.volumeIsReadOnlyKey]).volumeIsReadOnly) == true
        return isReadOnly ? .readOnlyVolume : nil
    }

    /// Defer TCC permission prompts, login-item registration, and update checks when launched from a DMG or translocated path.
    public static var shouldDeferSystemIntegration: Bool {
        detectInstallIssue() != nil
    }

    /// Check whether this GUI process was launched cleanly via Launch Services rather than as a raw CLI child.
    public static func isIndependentBundleProcess(expectedBundleID: String, previewBundleID: String? = nil, allowPreview: Bool = false) -> Bool {
        guard getppid() == 1,
              let identifier = Bundle.main.bundleIdentifier,
              !identifier.isEmpty,
              Bundle.main.bundleURL.pathExtension == "app" else {
            return false
        }
        if allowPreview, let previewBundleID {
            return identifier == expectedBundleID || identifier == previewBundleID
        }
        return identifier == expectedBundleID
    }
}

/// First-principles preview boundary (F-20): keep the menu bar exclusive to the installed app and exit on window close.
public enum PreviewSessionGuard {
    public static func isPreviewProcess(
        previewBundleID: String,
        stubEnvKey: String? = nil,
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> Bool {
        if let stubEnvKey, environment[stubEnvKey] == "1" {
            return true
        }
        return Bundle.main.bundleIdentifier == previewBundleID
    }

    /// Menu-bar apps should never create a duplicate NSStatusItem when running as an ephemeral `.preview` canvas.
    public static func shouldShowMenuBarIcon(isPreview: Bool) -> Bool {
        !isPreview
    }

    /// Live interactive previews terminate once their last visible window/panel closes; snapshot renders control exit explicitly.
    public static func shouldTerminateAfterWindowDismiss(
        isLivePreview: Bool,
        isSnapshotRender: Bool,
        hasVisiblePreviewWindow: Bool,
        defaultResult: Bool
    ) -> Bool {
        if isSnapshotRender { return false }
        if isLivePreview { return !hasVisiblePreviewWindow }
        return defaultResult
    }

    /// Notify the watcher that the user closed the preview window (only while the lease is still active, not during a rebuild).
    public static func markClosedByUserIfLeased(
        leaseEnvKey: String,
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) {
        guard let lease = environment[leaseEnvKey], !lease.isEmpty,
              FileManager.default.fileExists(atPath: lease) else { return }
        try? "closed\n".write(toFile: lease + ".closed", atomically: true, encoding: .utf8)
    }
}

/// Production single-instance guard (F-21): prevent duplicate `open -n` or staged-bundle launches from creating a second menu-bar icon.
public enum SingleInstanceGuard {
    public static func hasConflictingProductionInstance(
        currentPID: Int32,
        otherPIDs: [Int32],
        isPreview: Bool,
        needsInstallation: Bool
    ) -> Bool {
        guard !isPreview, !needsInstallation else { return false }
        return otherPIDs.contains { $0 != currentPID }
    }

    /// Call before `NSApplication.shared.run()`. Waits briefly in case an updater (Sparkle/install-dev) is finishing shutdown of the prior instance.
    public static func ensureUniqueOrExit(isPreview: Bool, needsInstallation: Bool) {
        guard !isPreview, !needsInstallation, let bundleID = Bundle.main.bundleIdentifier else { return }
        let currentPID = getpid()
        let activeOthers = {
            NSRunningApplication.runningApplications(withBundleIdentifier: bundleID).filter { app in
                guard app.processIdentifier != currentPID, !app.isTerminated else { return false }
                if let url = app.bundleURL, AppInstallGuard.detectInstallIssue(bundleURL: url) != nil {
                    return false
                }
                return true
            }
        }
        var others = activeOthers()
        guard hasConflictingProductionInstance(
            currentPID: currentPID,
            otherPIDs: others.map(\.processIdentifier),
            isPreview: isPreview,
            needsInstallation: needsInstallation
        ) else { return }
        for _ in 0..<10 {
            if others.isEmpty { break }
            Thread.sleep(forTimeInterval: 0.05)
            others = activeOthers()
        }
        if let existing = others.first {
            existing.activate()
            exit(0)
        }
    }
}

/// Owner-only file secret store (`0700` dir, `0600` atomic write) to prevent Keychain prompts after self-signed updates (F-04).
public final class OwnerOnlySecretStore {
    private let fileURL: URL
    private let lock = NSLock()

    public init(appFolderName: String, fileName: String = "secrets.json") {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        self.fileURL = base
            .appendingPathComponent(appFolderName, isDirectory: true)
            .appendingPathComponent(fileName)
    }

    public func readAll() throws -> [String: String] {
        try lock.withLock {
            guard let data = try? Data(contentsOf: fileURL) else { return [:] }
            return try JSONDecoder().decode([String: String].self, from: data)
        }
    }

    public func set(_ value: String?, forKey key: String) throws {
        try lock.withLock {
            var values = (try? Data(contentsOf: fileURL)).flatMap { try? JSONDecoder().decode([String: String].self, from: $0) } ?? [:]
            values[key] = value
            let fm = FileManager.default
            let folder = fileURL.deletingLastPathComponent()
            try fm.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder.path)

            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            let data = try encoder.encode(values)
            let tmpURL = folder.appendingPathComponent(".\(fileURL.lastPathComponent).\(UUID().uuidString)")
            guard fm.createFile(atPath: tmpURL.path, contents: data, attributes: [.posixPermissions: 0o600]) else {
                throw CocoaError(.fileWriteUnknown)
            }
            if rename(tmpURL.path, fileURL.path) != 0 {
                try? fm.removeItem(at: tmpURL)
                throw CocoaError(.fileWriteUnknown)
            }
        }
    }
}

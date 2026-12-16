// Independent EdDSA (Curve25519) archive & signed-feed appcast consistency check (F-14).
// Usage: swift verify-update.swift <AppName> <Info.plist> <appcast.xml> <Archive.zip> <owner/repo> [expectedFeedURL [previousBuild | --archive-only]]
import CryptoKit
import Foundation

func stop(_ message: String) -> Never {
    FileHandle.standardError.write(Data("error: \(message)\n".utf8))
    exit(1)
}

func verifySignedFeed(_ rawFeed: Data, publicKey: Curve25519.Signing.PublicKey) {
    let marker = Data("<!-- sparkle-signatures:".utf8)
    guard let markerRange = rawFeed.range(of: marker, options: .backwards) else {
        stop("Appcast XML is missing an embedded Sparkle feed signature block (<!-- sparkle-signatures: ... -->).")
    }
    let payload = rawFeed[..<markerRange.lowerBound]
    guard let trailer = String(data: rawFeed[markerRange.lowerBound...], encoding: .utf8) else {
        stop("Appcast signature trailer is not valid UTF-8.")
    }
    let trimmedTrailer = trailer.trimmingCharacters(in: .whitespacesAndNewlines)
    guard trimmedTrailer.hasSuffix("-->") else {
        stop("Appcast has unexpected content after the Sparkle signature block.")
    }
    let innerEnd = trimmedTrailer.index(trimmedTrailer.endIndex, offsetBy: -3)
    let innerStart = trimmedTrailer.index(trimmedTrailer.startIndex, offsetBy: "<!-- sparkle-signatures:".count)
    let body = trimmedTrailer[innerStart..<innerEnd]
    if body.contains("-->") {
        stop("Malformed Sparkle signature block in appcast XML.")
    }

    var sigB64: String?
    var lengthStr: String?
    for rawLine in body.components(separatedBy: .newlines) {
        let line = rawLine.trimmingCharacters(in: .whitespaces)
        if line.isEmpty { continue }
        if line.hasPrefix("edSignature:") {
            guard sigB64 == nil else { stop("Duplicate edSignature in appcast signature block.") }
            sigB64 = line.dropFirst("edSignature:".count).trimmingCharacters(in: .whitespaces)
        } else if line.hasPrefix("length:") {
            guard lengthStr == nil else { stop("Duplicate length in appcast signature block.") }
            lengthStr = line.dropFirst("length:".count).trimmingCharacters(in: .whitespaces)
        }
    }

    guard let sigStr = sigB64, let feedSig = Data(base64Encoded: sigStr),
          let lenStr = lengthStr, let declaredLen = Int(lenStr), declaredLen == payload.count
    else {
        stop("Invalid or mismatched Sparkle feed signature metadata in appcast.xml.")
    }
    guard publicKey.isValidSignature(feedSig, for: payload) else {
        stop("Appcast XML feed signature verification failed. Re-sign appcast.xml with the matching Sparkle EdDSA key.")
    }
}

func verifyDelta(_ item: XMLElement, from previous: String?, app: String, build: String, version: String,
                 repo: String, feed: URL, archiveSize: Int, key: Curve25519.Signing.PublicKey) throws {
    let groups = item.children?.compactMap { $0 as? XMLElement }.filter { $0.localName == "deltas" } ?? []
    guard !groups.isEmpty else { return }
    guard groups.count == 1, groups[0].uri == "http://www.andymatuschak.org/xml-namespaces/sparkle",
          groups[0].elements(forName: "enclosure").count == 1,
          let entry = groups[0].elements(forName: "enclosure").first,
          let previous, let old = UInt64(previous), let current = UInt64(build), old < current,
          entry.attribute(forName: "sparkle:deltaFrom")?.stringValue == previous
    else { stop("Unexpected delta or invalid source build.") }
    let name = "\(app)\(build)-\(previous).delta"
    let file = feed.deletingLastPathComponent().appendingPathComponent(name)
    let properties = try file.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
    guard properties.isRegularFile == true, properties.isSymbolicLink != true,
          let count = properties.fileSize, count > 0, count < archiveSize,
          entry.attribute(forName: "length")?.stringValue == String(count),
          let base = URL(string: "https://github.com/\(repo)/releases/download/v\(version)/"),
          entry.attribute(forName: "url")?.stringValue == base.appendingPathComponent(name).absoluteString,
          let signature = entry.attribute(forName: "sparkle:edSignature")?.stringValue.flatMap({ Data(base64Encoded: $0) }),
          key.isValidSignature(signature, for: try Data(contentsOf: file, options: .mappedIfSafe))
    else { stop("Delta metadata or signature mismatch.") }
}

let args = CommandLine.arguments
guard (6...8).contains(args.count) else {
    stop("Expected <AppName> <Info.plist> <appcast.xml> <ZIP> <owner/repository> [expectedFeedURL [previousBuild | --archive-only]].")
}

let appName = args[1]
let infoPath = args[2]
let feedPath = args[3]
let zipPath = args[4]
let repo = args[5]
let expectedFeedURL = args.count >= 7
    ? args[6]
    : "https://github.com/\(repo)/releases/latest/download/appcast.xml"

do {
    let info = try Data(contentsOf: URL(fileURLWithPath: infoPath))
    guard let plist = try PropertyListSerialization.propertyList(from: info, options: [], format: nil) as? [String: Any],
          let build = plist["CFBundleVersion"] as? String,
          let version = plist["CFBundleShortVersionString"] as? String,
          let minimum = plist["LSMinimumSystemVersion"] as? String,
          let encoded = plist["SUPublicEDKey"] as? String, let data = Data(base64Encoded: encoded),
          plist["SURequireSignedFeed"] as? Bool == true,
          plist["SUVerifyUpdateBeforeExtraction"] as? Bool == true,
          plist["SUFeedURL"] as? String == expectedFeedURL
    else {
        stop("Verify the release repository, SUPublicEDKey, SURequireSignedFeed, SUVerifyUpdateBeforeExtraction, and SUFeedURL options.")
    }

    let key = try Curve25519.Signing.PublicKey(rawRepresentation: data)
    let rawFeed = try Data(contentsOf: URL(fileURLWithPath: feedPath))
    verifySignedFeed(rawFeed, publicKey: key)

    let feed = try XMLDocument(data: rawFeed, options: [.nodeLoadExternalEntitiesNever])
    let items = try feed.nodes(forXPath: "/rss/channel/item")
    let url = URL(fileURLWithPath: zipPath)
    let bytes = try Data(contentsOf: url, options: .mappedIfSafe)
    let expectedName = "\(appName)-\(version).zip"

    guard items.count == 1, let item = items.first as? XMLElement,
          item.elements(forName: "sparkle:version").first?.stringValue == build,
          item.elements(forName: "sparkle:shortVersionString").first?.stringValue == version,
          item.elements(forName: "sparkle:minimumSystemVersion").first?.stringValue == minimum,
          item.elements(forName: "enclosure").count == 1,
          let enclosure = item.elements(forName: "enclosure").first, url.lastPathComponent == expectedName,
          let encURLStr = enclosure.attribute(forName: "url")?.stringValue,
          let encURL = URL(string: encURLStr),
          encURL.scheme == "https",
          encURL.host == "github.com",
          encURL.query == nil,
          encURL.fragment == nil,
          encURL.path == "/\(repo)/releases/download/v\(version)/\(expectedName)",
          enclosure.attribute(forName: "length")?.stringValue == String(bytes.count),
          let signature = enclosure.attribute(forName: "sparkle:edSignature")?.stringValue.flatMap({ Data(base64Encoded: $0) })
    else {
        stop("Feed metadata does not match the release build. Recreate the ZIP and appcast.")
    }

    guard key.isValidSignature(signature, for: bytes) else {
        stop("ZIP signature mismatch. Check the archive and Sparkle key pair.")
    }
    if args.last != "--archive-only" {
        try verifyDelta(item, from: args.count == 8 ? args[7] : nil, app: appName, build: build, version: version,
                        repo: repo, feed: URL(fileURLWithPath: feedPath), archiveSize: bytes.count, key: key)
    }
    print("Verified \(appName) \(version) (\(build)), macOS \(minimum), \(bytes.count) bytes (archive + signed feed).")
} catch {
    stop("Could not verify release inputs. Check the plist, XML, and public key.")
}

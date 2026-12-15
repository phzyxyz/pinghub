// Local maintainer utility. Never call this with a real key in an automated build.
import CryptoKit
import Foundation
import Security
import Darwin

typealias SigningKey = SecureEnclave.P256.Signing.PrivateKey

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(1)
}

guard CommandLine.arguments.count == 3, SecureEnclave.isAvailable else {
    fail("Usage on a Secure Enclave Mac: release-key create|public|sign /private/directory/key.sekey")
}
let command = CommandLine.arguments[1]
let path = URL(fileURLWithPath: CommandLine.arguments[2]).standardizedFileURL
let parent = path.deletingLastPathComponent()
let files = FileManager.default
umask(0o077)

func checkAccess(_ url: URL, _ type: FileAttributeType) throws {
    let info = try files.attributesOfItem(atPath: url.path)
    guard info[.type] as? FileAttributeType == type,
          info[.ownerAccountID] as? UInt32 == getuid(),
          let mode = info[.posixPermissions] as? Int, mode & 0o077 == 0 else {
        fail("Use a private directory (0700) and a private handle (0600) owned by this user.")
    }
}

do {
    try checkAccess(parent, .typeDirectory)
    let key: SigningKey
    if command == "create" {
        guard let rule = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage], nil
        ) else { fail("Cannot set signing key access policy.") }
        key = try SigningKey(accessControl: rule)
        try key.dataRepresentation.write(to: path, options: .withoutOverwriting)
    } else {
        try checkAccess(path, .typeRegular)
        key = try SigningKey(dataRepresentation: Data(contentsOf: path))
    }
    switch command {
    case "create", "public":
        print(key.publicKey.pemRepresentation)
    case "sign":
        // Only one canonical Pinghub release checksum is accepted on stdin.
        let data = FileHandle.standardInput.readDataToEndOfFile()
        let pattern = #"\A[0-9a-f]{64}  pinghub-[0-9][0-9a-z.-]+-[0-9a-f]{12}-[a-z0-9_-]+\.tar(\.gz)?\n\z"#
        guard data.count < 256, let text = String(data: data, encoding: .ascii),
              text.range(of: pattern, options: .regularExpression) != nil else {
            fail("Expected one Pinghub release checksum.")
        }
        let signature = try key.signature(for: data)
        FileHandle.standardOutput.write(signature.derRepresentation)
    default:
        fail("Unknown operation.")
    }
} catch {
    fail("Signing key operation failed: \(error.localizedDescription)")
}

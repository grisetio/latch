import Darwin
import Foundation

private let vectorId = "doBaY6aYDBgHVCShPzJ3LQ"
private let vectorPublicKey = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAhfmF_C2RDkoJ4-WmZ5pojpPLBUr321s32bluAKC1O0ZSn3ry5dxLS3aPKhaqHZaVvRfx1hZllLyiXxlMG5XlA"
private let date = "2026-01-01T00:00:00Z"

private struct TestFailure: Error, CustomStringConvertible {
  let description: String
}

private func require(
  _ condition: @autoclosure () throws -> Bool, _ message: String, line: Int = #line
) throws {
  guard try condition() else {
    throw TestFailure(description: "EnrollmentTests.swift:\(line): \(message)")
  }
}

private func rejects(
  _ description: String, code: Int32 = 1, line: Int = #line, _ operation: () throws -> Void
) throws {
  do {
    try operation()
  } catch let error as ApproverError {
    try require(error.exitCode == code, "\(description): unexpected error \(error)", line: line)
    return
  }
  throw TestFailure(description: "EnrollmentTests.swift:\(line): accepted \(description)")
}

private func metadata(_ path: String) throws -> stat {
  var st = stat()
  try require(lstat(path, &st) == 0, "cannot inspect \(path)")
  return st
}

private func testArgumentsAndIdentity() throws {
  func parse(_ args: [String]) throws -> [String: String] {
    try parseOptions(args[...], allowed: ["--key-file", "--label"], flags: ["--reuse-existing", "--json"])
  }
  let args = try parse(["--json", "--label=Mac", "--reuse-existing", "--key-file", "local"])
  try require(args == ["--label": "Mac", "--key-file": "local", "--json": "", "--reuse-existing": ""], "options")
  for bad in [
    ["--label"], ["--key-file", "--reuse-existing"], ["--json=1"], ["--json", "--json"],
    ["--reuse-existing", "--reuse-existing"], ["--label=a", "--label", "b"], ["bad"], ["--output", "key"],
  ] {
    try rejects("options \(bad)", code: 2) { _ = try parse(bad) }
  }
  try require(defaultKeyPath(dataHome: "/data", home: "/home", uid: 42) == "/data/latch/se-approver.key", "XDG")
  try require(defaultKeyPath(dataHome: "", home: "/home", uid: 42) == "/home/.local/share/latch/se-approver.key", "home")
  try require(defaultKeyPath(dataHome: nil, home: nil, uid: 42) == "/tmp/latch-home-42/.local/share/latch/se-approver.key", "fallback")
  try require(defaultLabel(host: "host.example") == "host Touch ID", "short hostname")
  for host in ["", ".example", "a\nb", String(repeating: "a", count: 300)] {
    try require(validLabel(defaultLabel(host: host)), "unsafe default label")
  }
  let retry = retryCommand(path: "a'b", label: "Bob's Mac")
  try require(retry == #"latch-se-approver enroll --key-file 'a'\''b' --label 'Bob'\''s Mac' --reuse-existing"#, "shell quoting")
  try require(retryCommand(path: "--a", label: "--b").contains("--key-file='--a' --label='--b'"), "option-like values")
  for name in ["", ".", "..", "a/../b", "/a", "a b", "a\n", "a\\b", "é"] {
    try require(!safeUsername(name), "unsafe username \(name)")
  }
  try require(safeUsername("Test.a-b_0"), "safe username")
  let user = try username(for: getuid())
  try require(try sudoUsername(String(getuid()), expected: user) == user, "invoking account")
  for uid in [nil, "0", "-1", "abc", "+1", "1.0", "99999999999999"] {
    try rejects("invalid SUDO_UID") { _ = try sudoUsername(uid, expected: user) }
  }
  try rejects("wrong account") { _ = try sudoUsername(String(getuid()), expected: user + "x") }
}

private func testStrictKeyJSON() throws {
  let der = try validatedSPKI(vectorPublicKey)
  let key = LatchKeyFile(spkiDer: der, label: "Mac", enrolledAt: date)
  try require(key.keyId == vectorId, "pinned keyId")
  try require(computeComparisonCode(spkiDer: der) == "ET05M-RX6K0", "pinned comparison code")
  let json = String(decoding: try key.encoded(), as: UTF8.self)
  let expected = #"{"alg":"es256","enrolledAt":"\#(date)","keyId":"\#(vectorId)","label":"Mac","publicKey":"\#(vectorPublicKey)","securityLevel":"secure_enclave","version":1}"#
  try require(json == expected, "canonical public-only encoding")
  func parse(_ text: String) throws -> LatchKeyFile {
    try parsePublicKey(Data(text.utf8), expectedKeyId: vectorId)
  }
  let pretty = json.replacingOccurrences(of: ",", with: ",\n  ")
  try require(try parse(pretty).encoded() == key.encoded(), "canonical re-encoding")
  let quoted = #"Mac, {\"label\":\"X\"} \\ Test"#
  try require(try parse(json.replacingOccurrences(of: "Mac", with: quoted)).label == #"Mac, {"label":"X"} \ Test"#, "escaped string")
  for extra in [
    #""blob":"x""#, #""domainState":"x""#, #""comparisonCode":"x""#, #""other":1"#,
    #""label":"Mac""#, #""lab\u0065l":"duplicate""#, #""version":1"#, #""alg":"other""#,
  ] {
    try rejects(extra) { _ = try parse("{\(extra)," + json.dropFirst()) }
  }
  for (from, to) in [
    (#""version":1"#, #""version":1.0"#), (#""version":1"#, #""version":"1""#),
    (#""version":1"#, #""version":2"#), (#","version":1"#, ""), (#""label":"Mac","#, ""),
    ("es256", "ed25519"), ("secure_enclave", "unattested"), (vectorId, String(repeating: "a", count: 22)),
    (vectorPublicKey, "AA"), (vectorPublicKey, vectorPublicKey + "="),
    (vectorPublicKey, base64UrlEncode(der + Data([0]))), (vectorPublicKey, base64UrlEncode(der.suffix(65))),
    ("Mac", ""), ("Mac", " "), ("Mac", #"a\nb"#), ("Mac", String(repeating: "a", count: 129)),
    ("Mac", #"\q"#), (#""Mac""#, "null"), (#""Mac""#, "{}"), ("}", ",}"),
  ] {
    try rejects("substitution \(from) with \(to)") { _ = try parse(json.replacingOccurrences(of: from, with: to)) }
  }
  for invalid in ["", "[]", json + " ", json + "\n", json + "{}", json + "\0", json + "junk", String(json.dropLast()), "\u{FEFF}" + json] {
    try rejects("non-object or trailing bytes") { _ = try parse(invalid) }
  }
  try rejects("different expected keyId") {
    _ = try parsePublicKey(key.encoded(), expectedKeyId: "xSUbKpia35yr1zVk4gdg9Q")
  }
  try rejects("oversize public key") { _ = try parse(String(repeating: " ", count: maxPublicKeyBytes) + json) }
  for invalid in ["", "2026-02-29T00:00:00Z", "2026-01-01T24:00:00Z", "2026-01-01T00:00:00+01:60", date + "abc"] {
    try rejects("bad date \(invalid)") { _ = try parse(json.replacingOccurrences(of: date, with: invalid)) }
  }
  try require(validTimestamp("2024-02-29T23:59:59.125-04:00"), "fractional RFC3339 with offset")
}

private func testTrustedExecutable() throws {
  let path = "/opt/bin/helper"
  var visited: [String] = []
  func inspect(_ component: String) -> stat {
    var st = stat()
    st.st_mode = (component == path ? S_IFREG : S_IFDIR) | 0o755
    return st
  }
  try checkTrustedExecutable(path) { component in
    visited.append(component)
    return inspect(component)
  }
  try require(visited == [path, "/opt/bin", "/opt", "/"], "must inspect through /")
  for unsafe in visited {
    for mode: mode_t in [0o020, 0o002, 0, S_IFLNK] {
      try rejects("unsafe \(unsafe)") {
        try checkTrustedExecutable(path) { component in
          var st = inspect(component)
          if component == unsafe {
            if mode == 0 {
              st.st_uid = 501
            } else if mode == S_IFLNK {
              st.st_mode = mode
            } else {
              st.st_mode |= mode
            }
          }
          return st
        }
      }
    }
  }
  try checkTrustedExecutable("/nix/store/pkg/bin/helper") { component in
    var st = stat()
    if component == "/nix/store/pkg/bin/helper" {
      st.st_mode = S_IFREG | 0o555
    } else if component == "/nix/store" {
      st.st_mode = S_IFDIR | 0o1775
    } else {
      st.st_mode = S_IFDIR | 0o755
    }
    return st
  }
  try rejects("sticky world-writable ancestor") {
    try checkTrustedExecutable("/tmp/bin/helper") { component in
      var st = stat()
      st.st_mode = (component == "/tmp/bin/helper" ? S_IFREG | 0o555 : S_IFDIR | (component == "/tmp" ? 0o1777 : 0o755))
      return st
    }
  }
  try rejects("sticky group-writable executable") {
    try checkTrustedExecutable(path) { component in
      var st = inspect(component)
      if component == path { st.st_mode = S_IFREG | 0o1775 }
      return st
    }
  }
  try checkTrustedExecutable("/usr/bin/sudo", inspect: metadata)
  try rejects("development executable") { _ = try trustedExecutable() }
}

private func testLocalKey(_ root: String) throws {
  let directory = root + "/private"
  let path = directory + "/key"
  let der = try validatedSPKI(vectorPublicKey)
  let state = Data([1, 2, 3])
  let stored = LocalKeyBlob(version: 1, blob: Data([4, 5, 6]), publicKey: vectorPublicKey, domainState: base64UrlEncode(state))
  let local = try JSONEncoder().encode(stored) + Data([10])
  let legacy = try JSONDecoder().decode(LocalKeyBlob<String>.self, from: local)
  try require(legacy.blob == "BAUG", "keygen must preserve its base64 format")
  try require(!String(reflecting: legacy).contains("BAUG"), "debug output exposed the blob")
  try writeFileAtomicallyExclusive(local, to: path, requirePrivateParent: true)
  try require(try metadata(directory).st_mode & 0o777 == 0o700, "private directory mode")
  try require(try metadata(path).st_mode & 0o777 == 0o600, "private file mode")
  try rejects("local overwrite") { try writeFileAtomicallyExclusive(Data(), to: path, requirePrivateParent: true) }
  func read(_ file: String, _ domain: Data?) throws -> Data {
    try verifiedLocalSPKI(at: file, domainState: domain) { blob in
      try require(blob == Data([4, 5, 6]), "blob round trip")
      return der
    }
  }
  try require(try read(path, state) == der, "restored local key")
  try require(try readLocalKey(at: path).comparisonCode == "ET05M-RX6K0", "info and approve compatibility")
  try rejects("changed biometry") { _ = try read(path, Data([3])) }
  try rejects("missing current biometry") { _ = try read(path, nil) }
  try rejects("mismatched restored SPKI") { _ = try verifiedLocalSPKI(at: path, domainState: state) { _ in Data() } }
  let link = directory + "/link"
  try require(symlink(path, link) == 0, "create symlink")
  try rejects("local symlink") { _ = try read(link, state) }
  try rejects("local directory") { _ = try read(directory, state) }
  try require(chmod(path, 0o640) == 0, "change local mode")
  try rejects("group-readable local key") { _ = try read(path, state) }
  try require(chmod(path, 0o600) == 0, "restore local mode")
  let url = URL(fileURLWithPath: path)
  let noState = LocalKeyBlob(version: 1, blob: "BAUG", publicKey: vectorPublicKey, domainState: nil)
  try JSONEncoder().encode(noState).write(to: url)
  try require(try read(path, nil) == der, "optional domain state")
  try require(symlink(directory, root + "/private-link") == 0, "create parent symlink")
  try rejects("symlinked private parent") {
    try writeFileAtomicallyExclusive(local, to: root + "/private-link/second", requirePrivateParent: true)
  }
  try Data(repeating: 65, count: maxKeyFileBytes + 1).write(to: url)
  try rejects("oversize private file") { _ = try read(path, state) }
  try Data("raw blob".utf8).write(to: url)
  try rejects("raw legacy key") { _ = try read(path, state) }
  try require(chmod(directory, 0o755) == 0, "change parent mode")
  try rejects("non-private parent") {
    try writeFileAtomicallyExclusive(local, to: directory + "/second", requirePrivateParent: true)
  }
}

private func testInstallation(_ root: String) throws {
  let manager = FileManager.default
  let store = PublicKeyStore(owner: getuid(), group: try metadata(root).st_gid)
  let der = try validatedSPKI(vectorPublicKey)
  let key = LatchKeyFile(spkiDer: der, label: "Mac", enrolledAt: date)
  let dir = root + "/latch/keys/alice"
  let path = dir + "/" + key.keyId + ".json"
  let url = URL(fileURLWithPath: path)
  func install() throws { try store.install(key, user: "alice", under: root) }
  try rejects("unsafe username") { try store.install(key, user: "..", under: root) }
  try rejects("untrusted directory owner") { try PublicKeyStore.system.install(key, user: "alice", under: root) }
  try rejects("wrong directory group") {
    try PublicKeyStore(owner: getuid(), group: store.group ^ 1).install(key, user: "alice", under: root)
  }
  try install()
  let original = try metadata(path)
  try require(try metadata(dir).st_mode & 0o777 == 0o755, "public directory mode")
  try require(original.st_uid == store.owner && original.st_gid == store.group && original.st_mode & 0o777 == 0o644, "published metadata")
  try require(try Data(contentsOf: url) == key.encoded(), "installed canonical bytes")
  let retry = LatchKeyFile(spkiDer: der, label: "Renamed")
  try store.install(retry, user: "alice", under: root)
  try require(try metadata(path).st_ino == original.st_ino, "retry replaced original")
  try require(try store.read(path, matching: retry).label == key.label, "retry changed metadata")
  try require(chmod(path, 0o664) == 0, "change installed mode")
  try rejects("unsafe public key mode") { try install() }
  try require(chmod(path, 0o644) == 0, "restore installed mode")
  let other = try validatedSPKI("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWzaJDay9fJqWu3Sh7iiz0tdbcuCaIO8lz45v2KnwNQ0OFL7Y1GgqNNg1OL3_W5bommZm7A21dF0C-hIQBy33Wg")
  for invalid in [try LatchKeyFile(spkiDer: other, label: "Other").encoded(), Data("{}".utf8), Data(repeating: 32, count: maxPublicKeyBytes + 1)] {
    try invalid.write(to: url)
    try rejects("conflicting public key") { try install() }
    try require(try Data(contentsOf: url) == invalid, "existing file overwritten")
  }
  try manager.removeItem(at: url)
  let target = root + "/other.json"
  try key.encoded().write(to: URL(fileURLWithPath: target))
  try require(chmod(target, 0o644) == 0 && symlink(target, path) == 0, "create public symlink")
  try rejects("symlink at publication") { try install() }
  try rejects("symlink at verification") { _ = try store.read(path, matching: key) }
  try manager.removeItem(at: url)
  try require(mkfifo(path, 0o644) == 0, "create FIFO")
  try rejects("FIFO at publication") { try install() }
  try manager.removeItem(at: url)
  for component in [dir, root + "/latch/keys", root + "/latch"] {
    try require(chmod(component, 0o775) == 0, "change directory mode")
    try rejects("writable directory \(component)") { try install() }
    try require(chmod(component, 0o755) == 0, "restore directory mode")
    let moved = component + ".saved"
    try manager.moveItem(atPath: component, toPath: moved)
    try require(symlink(moved, component) == 0, "create directory symlink")
    try rejects("symlink at \(component)") { try install() }
    try manager.removeItem(atPath: component)
    try manager.moveItem(atPath: moved, toPath: component)
  }
  try require(try manager.contentsOfDirectory(atPath: dir).isEmpty, "temporary keys left behind")
}

private func testInstallerPipe() throws {
  let key = LatchKeyFile(spkiDer: try validatedSPKI(vectorPublicKey), label: "Mac")
  let receiver = Process()
  receiver.executableURL = URL(fileURLWithPath: "/bin/cat")
  let output = Pipe()
  receiver.standardOutput = output
  try runInstaller(receiver, publicKey: key)
  let data = try readBounded(fd: output.fileHandleForReading.fileDescriptor, limit: maxPublicKeyBytes)
  try require(try data == key.encoded(), "installer received more than canonical public JSON")
  let denied = Process()
  denied.executableURL = URL(fileURLWithPath: "/usr/bin/false")
  try rejects("installer denial") { try runInstaller(denied, publicKey: key) }
}

func runEnrollmentTests() throws {
  guard getuid() != 0, geteuid() != 0 else { throw TestFailure(description: "run tests without root") }
  let manager = FileManager.default
  let root = manager.currentDirectoryPath + "/.enrollment-tests-" + UUID().uuidString
  try manager.createDirectory(atPath: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
  defer { try? manager.removeItem(atPath: root) }
  let tests: [(String, () throws -> Void)] = [
    ("options, defaults and user identity", testArgumentsAndIdentity),
    ("strict public JSON and pinned SPKI", testStrictKeyJSON),
    ("trusted executable and ancestors", testTrustedExecutable),
    ("private local key and restore", { try testLocalKey(root) }),
    ("descriptor-relative installation, conflicts and symlinks", { try testInstallation(root) }),
    ("installer pipe, EOF and denial", testInstallerPipe),
  ]
  for (name, test) in tests {
    do { try test() } catch { throw TestFailure(description: "\(name): \(error)") }
    if CommandLine.arguments.contains("--verbose") { print("ok: \(name)") }
  }
  print("\(tests.count) enrollment test groups passed")
}

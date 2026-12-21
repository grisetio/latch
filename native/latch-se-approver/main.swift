import CryptoKit
import Darwin
import Dispatch
import Foundation
import LocalAuthentication
import Security

let latchCapabilityContext = Data("latch-capability-v1".utf8) + Data([0])
let maxNdjsonLineBytes = 65_536
let maxApprovalPayloadBytes = 16_384
let maxKeyFileBytes = 64 * 1024
let maxPublicKeyBytes = 8 * 1024
let maxApprovalWindowSeconds: Int64 = 300

private let crockfordAlphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
private let utf8Bom: [UInt8] = [0xEF, 0xBB, 0xBF]
private let biometricsOnlyHiddenPasswordFallbackTitle = ""

enum ApproverError: Error, CustomStringConvertible {
  case usage(String)
  case keyFileExists(String)
  case io(String)
  case invalidKeyFile(String)
  case unavailable(String)
  case invalidated(String)
  case invalidRequest(String)
  case invalidPayload(String)
  case expired(String)
  case keyMismatch(String)
  case crypto(String)

  var description: String {
    switch self {
    case .usage(let msg),
      .keyFileExists(let msg),
      .io(let msg),
      .invalidKeyFile(let msg),
      .unavailable(let msg),
      .invalidated(let msg),
      .invalidRequest(let msg),
      .invalidPayload(let msg),
      .expired(let msg),
      .keyMismatch(let msg),
      .crypto(let msg):
      return msg
    }
  }

  var exitCode: Int32 {
    switch self {
    case .usage:
      return 2
    default:
      return 1
    }
  }
}

func posixErrorMessage(_ code: Int32) -> String {
  String(cString: strerror(code))
}

func writeAll(fd: Int32, data: Data) throws {
  try data.withUnsafeBytes { rawBuffer in
    guard let base = rawBuffer.baseAddress else { return }
    var written = 0
    while written < rawBuffer.count {
      let result = Darwin.write(fd, base.advanced(by: written), rawBuffer.count - written)
      if result < 0 {
        if errno == EINTR {
          continue
        }
        throw ApproverError.io("write failed: \(posixErrorMessage(errno))")
      }
      if result == 0 {
        throw ApproverError.io("write returned 0 bytes")
      }
      written += result
    }
  }
}

func writeStderr(_ message: String) {
  let line = message.hasSuffix("\n") ? message : message + "\n"
  try? writeAll(fd: STDERR_FILENO, data: Data(line.utf8))
}

func writeStdoutLine<T: Encodable>(_ value: T) throws {
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.withoutEscapingSlashes]
  var encoded = try encoder.encode(value)
  encoded.append(0x0A)
  try writeAll(fd: STDOUT_FILENO, data: encoded)
}

func readBoundedLine(fd: Int32, maxBytes: Int) throws -> Data {
  var buffer = Data()
  buffer.reserveCapacity(min(maxBytes, 1024))
  var byte: UInt8 = 0

  while true {
    let n = Darwin.read(fd, &byte, 1)
    if n < 0 {
      if errno == EINTR {
        continue
      }
      throw ApproverError.io("stdin read failed: \(posixErrorMessage(errno))")
    }
    if n == 0 {
      if buffer.isEmpty {
        throw ApproverError.invalidRequest("stdin closed before receiving an approval request")
      }
      break
    }
    if byte == 0x0A {
      break
    }
    if buffer.count >= maxBytes {
      throw ApproverError.invalidRequest("request line exceeds \(maxBytes) bytes")
    }
    buffer.append(byte)
  }

  return buffer
}

func requireNewKeyFile(_ path: String) throws {
  var st = stat()
  if lstat(path, &st) == 0 {
    throw ApproverError.keyFileExists("refusing to overwrite existing key file: \(path)")
  } else if errno != ENOENT {
    throw ApproverError.io("cannot inspect \(path): \(posixErrorMessage(errno))")
  }
}

func writeFileAtomicallyExclusive(_ data: Data, to path: String, requirePrivateParent: Bool) throws {
  guard !path.isEmpty, !path.hasSuffix("/") else {
    throw ApproverError.usage("invalid --key-file path: \(path)")
  }
  try requireNewKeyFile(path)

  let fileURL = URL(fileURLWithPath: path)
  let parentURL = fileURL.deletingLastPathComponent()
  try FileManager.default.createDirectory(
    at: parentURL,
    withIntermediateDirectories: true,
    attributes: [.posixPermissions: 0o700]
  )
  if requirePrivateParent {
    var st = stat()
    guard lstat(parentURL.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR,
      st.st_uid == getuid(), (st.st_mode & 0o777) == 0o700
    else {
      throw ApproverError.io("key directory must be owned by you with mode 0700: \(parentURL.path)")
    }
  }

  var randomBytes = [UInt8](repeating: 0, count: 12)
  arc4random_buf(&randomBytes, randomBytes.count)
  let suffix = randomBytes.map { String(format: "%02x", $0) }.joined()
  let tmpPath = parentURL
    .appendingPathComponent(".\(fileURL.lastPathComponent).tmp.\(suffix)")
    .path

  let fd = open(tmpPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
  guard fd >= 0 else {
    throw ApproverError.io("cannot create temporary key file \(tmpPath): \(posixErrorMessage(errno))")
  }

  var fdOpen = true
  var renamed = false
  defer {
    if fdOpen {
      _ = Darwin.close(fd)
    }
    if !renamed {
      _ = Darwin.unlink(tmpPath)
    }
  }

  if requirePrivateParent && fchmod(fd, 0o600) != 0 {
    throw ApproverError.io("cannot set key file mode: \(posixErrorMessage(errno))")
  }
  try writeAll(fd: fd, data: data)
  if fsync(fd) != 0 {
    throw ApproverError.io("fsync failed for \(tmpPath): \(posixErrorMessage(errno))")
  }
  fdOpen = false
  if Darwin.close(fd) != 0 {
    throw ApproverError.io("close failed for \(tmpPath): \(posixErrorMessage(errno))")
  }

  if renamex_np(tmpPath, path, UInt32(RENAME_EXCL)) != 0 {
    if errno == EEXIST {
      throw ApproverError.keyFileExists("refusing to overwrite existing key file: \(path)")
    }
    throw ApproverError.io("cannot install key file at \(path): \(posixErrorMessage(errno))")
  }
  renamed = true
}

func base64UrlEncode(_ data: Data) -> String {
  data.base64EncodedString()
    .replacingOccurrences(of: "+", with: "-")
    .replacingOccurrences(of: "/", with: "_")
    .replacingOccurrences(of: "=", with: "")
}

func base64UrlDecode(_ text: String) -> Data? {
  guard text.utf8.allSatisfy({ b in
    (b >= 0x41 && b <= 0x5A)
      || (b >= 0x61 && b <= 0x7A)
      || (b >= 0x30 && b <= 0x39)
      || b == 0x2D
      || b == 0x5F
  }) else {
    return nil
  }
  let remainder = text.utf8.count % 4
  if remainder == 1 {
    return nil
  }
  var base64 = text
    .replacingOccurrences(of: "-", with: "+")
    .replacingOccurrences(of: "_", with: "/")
  if remainder > 0 {
    base64 += String(repeating: "=", count: 4 - remainder)
  }
  guard let decoded = Data(base64Encoded: base64) else {
    return nil
  }
  guard base64UrlEncode(decoded) == text else {
    return nil
  }
  return decoded
}

func isKeyId(_ text: String) -> Bool {
  guard text.utf8.count == 22 else { return false }
  return text.utf8.allSatisfy { b in
    (b >= 0x41 && b <= 0x5A)
      || (b >= 0x61 && b <= 0x7A)
      || (b >= 0x30 && b <= 0x39)
      || b == 0x2D
      || b == 0x5F
  }
}

func computeKeyId(spkiDer: Data) -> String {
  let digest = SHA256.hash(data: spkiDer)
  return base64UrlEncode(Data(digest.prefix(16)))
}

func computeComparisonCode(spkiDer: Data) -> String {
  let digest = Array(SHA256.hash(data: spkiDer))
  var bits: UInt64 = 0
  for byte in digest.prefix(7) {
    bits = (bits << 8) | UInt64(byte)
  }
  bits >>= 6
  var code = ""
  code.reserveCapacity(11)
  for index in stride(from: 9, through: 0, by: -1) {
    let idx = Int((bits >> UInt64(index * 5)) & 31)
    code.append(crockfordAlphabet[idx])
    if index == 5 {
      code.append("-")
    }
  }
  return code
}

func formatRFC3339UTC(_ date: Date = Date()) -> String {
  let formatter = ISO8601DateFormatter()
  formatter.formatOptions = [.withInternetDateTime]
  formatter.timeZone = TimeZone(secondsFromGMT: 0)
  return formatter.string(from: date)
}

struct LocalKeyBlob<Blob: Codable>: Codable, CustomDebugStringConvertible {
  let version: Int
  var blob: Blob
  let publicKey: String
  let domainState: String?

  var debugDescription: String { "LocalKeyBlob(<redacted>)" }
}

struct LoadedKey: CustomDebugStringConvertible {
  let blob: Data
  let spkiDer: Data
  let publicKeyB64Url: String
  let keyId: String
  let comparisonCode: String
  let domainState: String?

  var debugDescription: String { "LoadedKey(<redacted>)" }
}

struct LatchKeyFile: Codable {
  let version: UInt32
  let keyId: String
  let alg: String
  let publicKey: String
  let label: String
  let securityLevel: String
  let enrolledAt: String

  init(spkiDer: Data, label: String, enrolledAt: String = formatRFC3339UTC()) {
    self.version = 1
    self.keyId = computeKeyId(spkiDer: spkiDer)
    self.alg = "es256"
    self.publicKey = base64UrlEncode(spkiDer)
    self.label = label
    self.securityLevel = "secure_enclave"
    self.enrolledAt = enrolledAt
  }

  func encoded() throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    let data = try encoder.encode(self)
    guard data.count <= maxPublicKeyBytes else {
      throw ApproverError.invalidKeyFile("public key JSON exceeds \(maxPublicKeyBytes) bytes")
    }
    return data
  }
}

struct KeyInfoOutput: Encodable {
  let keyId: String
  let publicKey: String
  let comparisonCode: String
}

struct ExecApproverRequest: Decodable {
  let type: String
  let payload: String
}

struct ExecApproverCancelProbe: Decodable {
  let type: String
}

struct ApproveResponse: Encodable {
  let type = "response"
  let decision = "approve"
  let keyId: String
  let alg = "es256-der"
  let signature: String
}

struct DenyResponse: Encodable {
  let type = "response"
  let decision = "deny"
}

struct CancelResponse: Encodable {
  let type = "cancel"
  let reason: String
}

func encodeCanonicalJsonString(_ value: String) -> String {
  var out = "\""
  out.reserveCapacity(value.utf8.count + 2)
  for scalar in value.unicodeScalars {
    switch scalar.value {
    case 0x22: out.append("\\\"")
    case 0x5C: out.append("\\\\")
    case 0x08: out.append("\\b")
    case 0x0C: out.append("\\f")
    case 0x0A: out.append("\\n")
    case 0x0D: out.append("\\r")
    case 0x09: out.append("\\t")
    case 0x00..<0x20:
      out.append(String(format: "\\u%04x", scalar.value))
    default:
      out.unicodeScalars.append(scalar)
    }
  }
  out.append("\"")
  return out
}

func encodeCanonicalJsonStringArray(_ values: [String]) -> String {
  "[" + values.map(encodeCanonicalJsonString).joined(separator: ",") + "]"
}

func encodeCanonicalPayload(_ p: CapabilityApprovalPayload) -> Data {
  let host =
    "{\"name\":" + encodeCanonicalJsonString(p.host.name)
    + ",\"machineId\":" + encodeCanonicalJsonString(p.host.machineId)
    + "}"
  let cap =
    "{\"id\":" + encodeCanonicalJsonString(p.capability.id)
    + ",\"verb\":" + encodeCanonicalJsonString(p.capability.verb)
    + ",\"target\":" + encodeCanonicalJsonString(p.capability.target)
    + ",\"methods\":" + encodeCanonicalJsonStringArray(p.capability.methods)
    + ",\"leaseTtlSecs\":\(p.capability.leaseTtlSecs)"
    + ",\"maxUses\":\(p.capability.maxUses)"
    + "}"
  let json =
    "{\"v\":\(p.v)"
    + ",\"kind\":" + encodeCanonicalJsonString(p.kind)
    + ",\"nonce\":" + encodeCanonicalJsonString(p.nonce)
    + ",\"issuedAt\":\(p.issuedAt)"
    + ",\"expiresAt\":\(p.expiresAt)"
    + ",\"host\":" + host
    + ",\"brokerKeyId\":" + encodeCanonicalJsonString(p.brokerKeyId)
    + ",\"user\":" + encodeCanonicalJsonString(p.user)
    + ",\"callerUid\":\(p.callerUid)"
    + ",\"sessionId\":" + encodeCanonicalJsonString(p.sessionId)
    + ",\"capability\":" + cap
    + ",\"keyIds\":" + encodeCanonicalJsonStringArray(p.keyIds)
    + "}"
  return Data(json.utf8)
}

struct HostInfo: Decodable, Equatable {
  let name: String
  let machineId: String
}

struct CapabilityApprovalSpec: Decodable, Equatable {
  let id: String
  let verb: String
  let target: String
  let methods: [String]
  let leaseTtlSecs: UInt64
  let maxUses: UInt32
}

struct CapabilityApprovalPayload: Decodable, Equatable {
  let v: UInt32
  let kind: String
  let nonce: String
  let issuedAt: Int64
  let expiresAt: Int64
  let host: HostInfo
  let brokerKeyId: String
  let user: String
  let callerUid: UInt32
  let sessionId: String
  let capability: CapabilityApprovalSpec
  let keyIds: [String]
}

private let expectedPayloadKeys: Set<String> = [
  "v", "kind", "nonce", "issuedAt", "expiresAt", "host",
  "brokerKeyId", "user", "callerUid", "sessionId", "capability", "keyIds",
]
private let expectedHostKeys: Set<String> = ["name", "machineId"]
private let expectedCapabilityKeys: Set<String> = [
  "id", "verb", "target", "methods", "leaseTtlSecs", "maxUses",
]

func parseAndValidatePayload(
  _ payloadBytes: Data,
  expectedKeyId: String,
  nowUnixSecs: Int64
) throws -> CapabilityApprovalPayload {
  guard payloadBytes.count <= maxApprovalPayloadBytes else {
    throw ApproverError.invalidPayload(
      "approval payload exceeds maximum size of \(maxApprovalPayloadBytes) bytes")
  }
  if payloadBytes.starts(with: utf8Bom) {
    throw ApproverError.invalidPayload("UTF-8 BOM is not allowed in approval payload")
  }
  if payloadBytes.contains(0x0A) || payloadBytes.contains(0x0D) {
    throw ApproverError.invalidPayload("approval payload must be compact single-line JSON")
  }

  let rawObject: Any
  do {
    rawObject = try JSONSerialization.jsonObject(with: payloadBytes, options: [])
  } catch {
    throw ApproverError.invalidPayload("invalid payload JSON: \(error)")
  }
  guard let topDict = rawObject as? [String: Any] else {
    throw ApproverError.invalidPayload("approval payload must be a JSON object")
  }
  let topKeys = Set(topDict.keys)
  if topKeys != expectedPayloadKeys {
    let unknown = topKeys.subtracting(expectedPayloadKeys).sorted()
    let missing = expectedPayloadKeys.subtracting(topKeys).sorted()
    if !unknown.isEmpty {
      throw ApproverError.invalidPayload("unknown payload field(s): \(unknown.joined(separator: ", "))")
    }
    throw ApproverError.invalidPayload("missing payload field(s): \(missing.joined(separator: ", "))")
  }
  guard let hostDict = topDict["host"] as? [String: Any] else {
    throw ApproverError.invalidPayload("payload.host must be an object")
  }
  if Set(hostDict.keys) != expectedHostKeys {
    throw ApproverError.invalidPayload("payload.host has missing or unknown fields")
  }
  guard let capDict = topDict["capability"] as? [String: Any] else {
    throw ApproverError.invalidPayload("payload.capability must be an object")
  }
  if Set(capDict.keys) != expectedCapabilityKeys {
    throw ApproverError.invalidPayload("payload.capability has missing or unknown fields")
  }

  let payload: CapabilityApprovalPayload
  do {
    payload = try JSONDecoder().decode(CapabilityApprovalPayload.self, from: payloadBytes)
  } catch {
    throw ApproverError.invalidPayload("failed to decode capability payload: \(error)")
  }

  guard payload.v == 1 else {
    throw ApproverError.invalidPayload("unsupported payload version: \(payload.v)")
  }
  guard payload.kind == "capability" else {
    throw ApproverError.invalidPayload("unexpected payload kind: \(payload.kind)")
  }
  guard let nonceBytes = base64UrlDecode(payload.nonce), nonceBytes.count == 32 else {
    throw ApproverError.invalidPayload("payload.nonce must be 32-byte base64url")
  }
  guard payload.issuedAt >= 0,
    payload.expiresAt > payload.issuedAt,
    payload.expiresAt - payload.issuedAt <= maxApprovalWindowSeconds
  else {
    throw ApproverError.invalidPayload("payload timestamps are invalid")
  }
  guard payload.expiresAt > nowUnixSecs else {
    throw ApproverError.expired("approval payload has already expired")
  }
  guard !payload.host.name.isEmpty,
    let machineIdBytes = base64UrlDecode(payload.host.machineId),
    machineIdBytes.count == 32
  else {
    throw ApproverError.invalidPayload("payload.host is invalid")
  }
  guard isKeyId(payload.brokerKeyId) else {
    throw ApproverError.invalidPayload("payload.brokerKeyId is invalid")
  }
  guard !payload.user.isEmpty else {
    throw ApproverError.invalidPayload("payload.user must be non-empty")
  }
  guard !payload.capability.id.isEmpty,
    !payload.capability.verb.isEmpty,
    !payload.capability.target.isEmpty,
    !payload.capability.methods.contains(where: { $0.isEmpty }),
    payload.capability.leaseTtlSecs > 0,
    payload.capability.maxUses > 0
  else {
    throw ApproverError.invalidPayload("payload.capability is invalid")
  }
  guard !payload.keyIds.isEmpty else {
    throw ApproverError.invalidPayload("payload.keyIds must be non-empty")
  }
  for idx in 0..<payload.keyIds.count {
    let id = payload.keyIds[idx]
    guard isKeyId(id) else {
      throw ApproverError.invalidPayload("payload.keyIds contains invalid keyId")
    }
    if idx > 0, payload.keyIds[idx - 1] >= id {
      throw ApproverError.invalidPayload("payload.keyIds must be strictly sorted and unique")
    }
  }
  guard payload.keyIds.contains(expectedKeyId) else {
    throw ApproverError.keyMismatch(
      "local key \(expectedKeyId) is not listed in payload.keyIds")
  }
  guard encodeCanonicalPayload(payload) == payloadBytes else {
    throw ApproverError.invalidPayload("approval payload is not canonical compact JSON")
  }

  return payload
}

func sanitizeDisplayText(_ text: String, maxLength: Int) -> String {
  var out = ""
  out.reserveCapacity(min(text.count, maxLength))

  for scalar in text.unicodeScalars {
    let value = scalar.value
    let isDangerous: Bool
    switch scalar.properties.generalCategory {
    case .control, .format, .lineSeparator, .paragraphSeparator, .surrogate, .privateUse, .unassigned:
      isDangerous = true
    default:
      isDangerous = value == 0x7F
        || value == 0x061C
        || (value >= 0x200B && value <= 0x200F)
        || (value >= 0x202A && value <= 0x202E)
        || (value >= 0x2066 && value <= 0x2069)
        || value == 0xFEFF
        || value == 0x00AD
    }

    if isDangerous {
      switch value {
      case 0x0A: out += "\\n"
      case 0x0D: out += "\\r"
      case 0x09: out += "\\t"
      default: out += String(format: "\\u{%04X}", value)
      }
    } else if value == 0x20 || scalar.properties.isWhitespace {
      out.append(" ")
    } else {
      out.unicodeScalars.append(scalar)
    }

    if out.count > maxLength {
      let keep = max(0, maxLength - 3)
      return String(out.prefix(keep)) + "..."
    }
  }

  return out
}

func formatDuration(_ seconds: UInt64) -> String {
  if seconds < 60 {
    return "\(seconds)s"
  }
  let hours = seconds / 3600
  let minutes = (seconds % 3600) / 60
  let remSeconds = seconds % 60
  var parts: [String] = []
  if hours > 0 { parts.append("\(hours)h") }
  if minutes > 0 { parts.append("\(minutes)m") }
  if remSeconds > 0 { parts.append("\(remSeconds)s") }
  return parts.joined()
}

func formatApprovalReason(_ payload: CapabilityApprovalPayload) -> String {
  let capId = sanitizeDisplayText(payload.capability.id, maxLength: 64)
  let verb = sanitizeDisplayText(payload.capability.verb, maxLength: 32)
  let target = sanitizeDisplayText(payload.capability.target, maxLength: 96)
  let host = sanitizeDisplayText(payload.host.name, maxLength: 48)
  let user = sanitizeDisplayText(payload.user, maxLength: 32)
  let ttl = formatDuration(payload.capability.leaseTtlSecs)
  let usesLabel = payload.capability.maxUses == 1 ? "1 use" : "\(payload.capability.maxUses) uses"

  let verbClause: String
  if payload.capability.methods.isEmpty {
    verbClause = verb
  } else {
    let methods = payload.capability.methods
      .prefix(6)
      .map { sanitizeDisplayText($0, maxLength: 16) }
      .joined(separator: ", ")
    let suffix = payload.capability.methods.count > 6 ? ", ..." : ""
    verbClause = "\(verb): \(methods)\(suffix)"
  }

  return "approve Latch capability \(capId) (\(verbClause)) for \(target) on \(host) as \(user) (TTL \(ttl), max \(usesLabel))"
}

func readLocalKey(at path: String) throws -> LoadedKey {
  var st = stat()
  guard stat(path, &st) == 0 else {
    throw ApproverError.io("cannot stat key file \(path): \(posixErrorMessage(errno))")
  }
  guard (st.st_mode & S_IFMT) == S_IFREG else {
    throw ApproverError.invalidKeyFile("key file is not a regular file: \(path)")
  }
  if st.st_size > Int64(maxKeyFileBytes) {
    throw ApproverError.invalidKeyFile("key file exceeds \(maxKeyFileBytes) bytes: \(path)")
  }
  if (st.st_mode & 0o077) != 0 {
    writeStderr("warning: key file \(path) is accessible to group or other users; expected mode 0600")
  }

  let data: Data
  do {
    data = try Data(contentsOf: URL(fileURLWithPath: path))
  } catch {
    throw ApproverError.io("cannot read key file \(path): \(error)")
  }
  guard !data.isEmpty else {
    throw ApproverError.invalidKeyFile("key file is empty: \(path)")
  }

  if let stored = try? JSONDecoder().decode(LocalKeyBlob<String>.self, from: data) {
    guard stored.version == 1 else {
      throw ApproverError.invalidKeyFile("unsupported local key file version: \(stored.version)")
    }
    guard let blob = Data(base64Encoded: stored.blob), !blob.isEmpty else {
      throw ApproverError.invalidKeyFile("invalid base64 key blob in \(path)")
    }
    guard let spkiDer = base64UrlDecode(stored.publicKey),
      (try? P256.Signing.PublicKey(derRepresentation: spkiDer)) != nil
    else {
      throw ApproverError.invalidKeyFile("invalid P-256 SPKI public key in \(path)")
    }
    return LoadedKey(
      blob: blob,
      spkiDer: spkiDer,
      publicKeyB64Url: stored.publicKey,
      keyId: computeKeyId(spkiDer: spkiDer),
      comparisonCode: computeComparisonCode(spkiDer: spkiDer),
      domainState: stored.domainState
    )
  }

  do {
    let privateKey = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data)
    let spkiDer = privateKey.publicKey.derRepresentation
    return LoadedKey(
      blob: data,
      spkiDer: spkiDer,
      publicKeyB64Url: base64UrlEncode(spkiDer),
      keyId: computeKeyId(spkiDer: spkiDer),
      comparisonCode: computeComparisonCode(spkiDer: spkiDer),
      domainState: nil
    )
  } catch {
    throw ApproverError.invalidKeyFile("unrecognized key file format at \(path): \(error)")
  }
}

func checkBiometry(_ context: LAContext) -> (state: String, domainState: Data?) {
  var error: NSError?
  if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {
    let stateHash: Data?
    if #available(macOS 15.0, *) {
      stateHash = context.domainState.biometry.stateHash
    } else {
      stateHash = context.evaluatedPolicyDomainState
    }
    return ("available", stateHash)
  }
  switch (error as? LAError)?.code {
  case .biometryNotAvailable?: return ("not_available", nil)
  case .biometryNotEnrolled?: return ("not_enrolled", nil)
  case .biometryLockout?: return ("lockout", nil)
  case .biometryDisconnected?: return ("disconnected", nil)
  case .biometryNotPaired?: return ("not_paired", nil)
  default: return ("unavailable", nil)
  }
}

func isUserDenialError(_ error: Error) -> Bool {
  let ns = error as NSError
  if ns.domain == LAErrorDomain {
    let deniedCodes: Set<Int> = [
      LAError.userCancel.rawValue,
      LAError.authenticationFailed.rawValue,
      LAError.userFallback.rawValue,
    ]
    return deniedCodes.contains(ns.code)
  }
  if ns.domain == NSOSStatusErrorDomain {
    return ns.code == Int(errSecUserCanceled) || ns.code == Int(errSecAuthFailed)
  }
  return false
}

final class ApprovalCoordinator: @unchecked Sendable {
  let context: LAContext
  private let lock = NSLock()
  private var cancelled = false
  private var completed = false
  private var sources: [any DispatchSourceProtocol] = []
  private var savedStdinFlags: Int32?
  private var stdinBuffer = Data()

  init(context: LAContext) {
    self.context = context
  }

  var isCancelled: Bool {
    lock.withLock { cancelled }
  }

  private func restoreStdinFlagsLocked() {
    if let flags = savedStdinFlags {
      _ = fcntl(STDIN_FILENO, F_SETFL, flags)
      savedStdinFlags = nil
    }
  }

  func installCancellationMonitors(expiresAt: Int64, nowUnixSecs: Int64) {
    let queue = DispatchQueue(label: "dev.latch.se-approver.cancel")

    signal(SIGTERM, SIG_IGN)
    let sigterm = DispatchSource.makeSignalSource(signal: SIGTERM, queue: queue)
    sigterm.setEventHandler { [weak self] in
      self?.cancel(reason: "SIGTERM")
    }

    signal(SIGINT, SIG_IGN)
    let sigint = DispatchSource.makeSignalSource(signal: SIGINT, queue: queue)
    sigint.setEventHandler { [weak self] in
      self?.cancel(reason: "SIGINT")
    }

    let currentFlags = fcntl(STDIN_FILENO, F_GETFL)
    if currentFlags >= 0 {
      lock.withLock { savedStdinFlags = currentFlags }
      _ = fcntl(STDIN_FILENO, F_SETFL, currentFlags | O_NONBLOCK)
    }
    let stdinSource = DispatchSource.makeReadSource(fileDescriptor: STDIN_FILENO, queue: queue)
    stdinSource.setEventHandler { [weak self, weak stdinSource] in
      guard let self else { return }
      var chunk = [UInt8](repeating: 0, count: 512)
      while true {
        let n = Darwin.read(STDIN_FILENO, &chunk, chunk.count)
        if n == 0 {
          stdinSource?.cancel()
          self.cancel(reason: "stdin EOF")
          return
        }
        if n < 0 {
          if errno == EINTR {
            continue
          }
          if errno == EAGAIN || errno == EWOULDBLOCK {
            return
          }
          stdinSource?.cancel()
          self.cancel(reason: "stdin closed")
          return
        }
        if self.ingestStdinCancelBytes(Data(chunk.prefix(n))) {
          stdinSource?.cancel()
          self.cancel(reason: "cancel message")
          return
        }
      }
    }

    let remainingSecs = max(0, expiresAt - nowUnixSecs)
    let expiryTimer = DispatchSource.makeTimerSource(queue: queue)
    expiryTimer.schedule(deadline: .now() + .seconds(Int(min(remainingSecs, Int64(Int.max)))))
    expiryTimer.setEventHandler { [weak self] in
      self?.cancel(reason: "request expired")
    }

    lock.withLock {
      sources = [sigterm, sigint, stdinSource, expiryTimer]
    }
    sigterm.resume()
    sigint.resume()
    stdinSource.resume()
    expiryTimer.resume()
  }

  private func ingestStdinCancelBytes(_ chunk: Data) -> Bool {
    lock.withLock {
      for byte in chunk {
        if byte == 0x0A {
          let line = stdinBuffer
          stdinBuffer.removeAll(keepingCapacity: true)
          if let probe = try? JSONDecoder().decode(ExecApproverCancelProbe.self, from: line),
            probe.type == "cancel"
          {
            return true
          }
        } else if stdinBuffer.count < 4096 {
          stdinBuffer.append(byte)
        }
      }
      return false
    }
  }

  func cancel(reason: String) {
    let shouldInvalidate: Bool = lock.withLock {
      if completed || cancelled {
        return false
      }
      cancelled = true
      return true
    }
    guard shouldInvalidate else { return }

    context.invalidate()

    DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + .milliseconds(500)) {
      self.lock.withLock {
        self.restoreStdinFlagsLocked()
      }
      _ = reason
      exit(0)
    }
  }

  func finishWithApproval(keyId: String, signatureDer: Data) -> Never {
    lock.lock()
    if cancelled || completed {
      restoreStdinFlagsLocked()
      lock.unlock()
      exit(0)
    }
    completed = true
    restoreStdinFlagsLocked()
    lock.unlock()

    do {
      try writeStdoutLine(
        ApproveResponse(keyId: keyId, signature: base64UrlEncode(signatureDer)))
      exit(0)
    } catch {
      writeStderr("failed to write approval response: \(error)")
      exit(1)
    }
  }

  func finishWithError(_ error: Error) -> Never {
    lock.lock()
    if cancelled || completed {
      restoreStdinFlagsLocked()
      lock.unlock()
      exit(0)
    }
    completed = true
    restoreStdinFlagsLocked()
    lock.unlock()

    if isUserDenialError(error) {
      do {
        try writeStdoutLine(DenyResponse())
        exit(0)
      } catch {
        writeStderr("failed to write deny response: \(error)")
        exit(1)
      }
    }

    writeStderr("approval failed: \(error)")
    exit(1)
  }
}

func runKeygen(keyFilePath: String, label: String) throws {
  let trimmedLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
  guard !trimmedLabel.isEmpty else {
    throw ApproverError.usage("--label must be non-empty")
  }
  guard label.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F }) else {
    throw ApproverError.usage("--label must not contain ASCII control characters")
  }
  guard SecureEnclave.isAvailable else {
    throw ApproverError.unavailable("Secure Enclave is not available on this Mac")
  }

  try requireNewKeyFile(keyFilePath)
  let (biometryState, domainState) = checkBiometry(LAContext())
  if biometryState == "not_available" || biometryState == "not_enrolled" {
    throw ApproverError.unavailable("Touch ID is \(biometryState); enroll Touch ID before keygen")
  }
  let spkiDer = try generateLocalKey(at: keyFilePath, domainState: domainState, requirePrivateParent: false)
  try writeStdoutLine(LatchKeyFile(spkiDer: spkiDer, label: label))
  writeStderr("Comparison code: \(computeComparisonCode(spkiDer: spkiDer))")
}

func generateLocalKey(at keyFilePath: String, domainState: Data?, requirePrivateParent: Bool) throws -> Data {
  var cfError: Unmanaged<CFError>?
  guard
    let access = SecAccessControlCreateWithFlags(
      nil,
      kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
      [.privateKeyUsage, .biometryCurrentSet],
      &cfError)
  else {
    let detail = cfError?.takeRetainedValue().localizedDescription ?? "unknown error"
    throw ApproverError.crypto("failed to create Secure Enclave access control: \(detail)")
  }

  let privateKey: SecureEnclave.P256.Signing.PrivateKey
  do {
    privateKey = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
  } catch {
    throw ApproverError.crypto("failed to generate Secure Enclave key: \(error)")
  }

  let spkiDer = privateKey.publicKey.derRepresentation
  var stored = LocalKeyBlob(
    version: 1,
    blob: privateKey.dataRepresentation,
    publicKey: base64UrlEncode(spkiDer),
    domainState: domainState.map(base64UrlEncode)
  )
  defer { stored.blob.resetBytes(in: stored.blob.indices) }
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.withoutEscapingSlashes, .sortedKeys]
  var storedBytes = try encoder.encode(stored)
  defer { storedBytes.resetBytes(in: storedBytes.indices) }
  storedBytes.append(0x0A)

  try writeFileAtomicallyExclusive(storedBytes, to: keyFilePath, requirePrivateParent: requirePrivateParent)
  return spkiDer
}

func readBounded(fd: Int32, limit: Int) throws -> Data {
  var data = Data(count: limit + 1)
  var length = 0
  do {
    try data.withUnsafeMutableBytes { buffer in
      guard let base = buffer.baseAddress else { throw ApproverError.io("empty read buffer") }
      while length < buffer.count {
        let n = Darwin.read(fd, base.advanced(by: length), buffer.count - length)
        if n == 0 { return }
        if n < 0 {
          if errno == EINTR { continue }
          throw ApproverError.io("read failed: \(posixErrorMessage(errno))")
        }
        length += n
      }
      throw ApproverError.invalidKeyFile("key JSON exceeds \(limit) bytes")
    }
  } catch {
    data.resetBytes(in: data.indices)
    throw error
  }
  data.count = length
  return data
}

func decodeKeyObject<T: Decodable>(_ type: T.Type, from data: Data, allowed: Set<String>) throws -> T {
  let invalid = ApproverError.invalidKeyFile("expected a single version 1 key object with unique fields")
  var index = data.startIndex
  func consume(_ byte: UInt8) -> Bool {
    guard index < data.endIndex, data[index] == byte else { return false }
    index += 1
    return true
  }
  func whitespace() {
    while consume(32) || consume(9) || consume(10) || consume(13) {}
  }
  func stringToken() throws -> Range<Int> {
    let start = index
    guard consume(0x22) else { throw invalid }
    while index < data.endIndex {
      if consume(0x22) { return start..<index }
      if consume(0x5C) && index == data.endIndex { throw invalid }
      index += 1
    }
    throw invalid
  }

  var names = Set<String>()
  let decoder = JSONDecoder()
  whitespace()
  guard consume(0x7B) else { throw invalid }
  repeat {
    whitespace()
    let token = try stringToken()
    guard let name = try? decoder.decode(String.self, from: data[token]),
      name.utf8.allSatisfy({ $0 < 128 }), allowed.contains(name), names.insert(name).inserted
    else {
      throw ApproverError.invalidKeyFile("unknown or duplicate key field")
    }
    whitespace()
    guard consume(0x3A) else { throw invalid }
    whitespace()
    if name == "version" {
      guard consume(0x31) else { throw invalid }
    } else {
      _ = try stringToken()
    }
    whitespace()
  } while consume(0x2C)
  guard consume(0x7D), index == data.endIndex, let value = try? decoder.decode(type, from: data) else {
    throw invalid
  }
  return value
}

func validatedSPKI(_ text: String) throws -> Data {
  guard let der = base64UrlDecode(text),
    let publicKey = try? P256.Signing.PublicKey(derRepresentation: der),
    publicKey.derRepresentation == der
  else {
    throw ApproverError.invalidKeyFile("expected a P-256 X.509 SPKI public key")
  }
  return der
}

func validLabel(_ label: String) -> Bool {
  !label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    && label.unicodeScalars.count <= 128 && sanitizeDisplayText(label, maxLength: 128) == label
}

func validTimestamp(_ value: String) -> Bool {
  let pattern = #"\A[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt](?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]+)?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])\z"#
  guard value.range(of: pattern, options: .regularExpression) != nil else { return false }
  let formatter = DateFormatter()
  formatter.locale = Locale(identifier: "en_US_POSIX")
  formatter.timeZone = TimeZone(secondsFromGMT: 0)
  formatter.dateFormat = "yyyy-MM-dd"
  formatter.isLenient = false
  return formatter.date(from: String(value.prefix(10))) != nil
}

func parsePublicKey(_ data: Data, expectedKeyId: String) throws -> LatchKeyFile {
  guard data.count <= maxPublicKeyBytes else {
    throw ApproverError.invalidKeyFile("public key JSON exceeds \(maxPublicKeyBytes) bytes")
  }
  let parsed = try decodeKeyObject(LatchKeyFile.self, from: data, allowed: [
    "version", "keyId", "alg", "publicKey", "label", "securityLevel", "enrolledAt",
  ])
  let der = try validatedSPKI(parsed.publicKey)
  let key = LatchKeyFile(spkiDer: der, label: parsed.label, enrolledAt: parsed.enrolledAt)
  guard parsed.version == key.version, parsed.alg == key.alg, parsed.securityLevel == key.securityLevel,
    validLabel(parsed.label), validTimestamp(parsed.enrolledAt)
  else {
    throw ApproverError.invalidKeyFile("invalid Secure Enclave public key metadata")
  }
  guard isKeyId(parsed.keyId), isKeyId(expectedKeyId), parsed.keyId == key.keyId, key.keyId == expectedKeyId else {
    throw ApproverError.keyMismatch("public key does not match the expected keyId")
  }
  return key
}

func verifiedLocalSPKI(
  at path: String, domainState: Data?,
  restore: (Data) throws -> Data = { blob in
    try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob).publicKey.derRepresentation
  }
) throws -> Data {
  let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
  guard fd >= 0 else {
    throw ApproverError.io("cannot open local key \(path): \(posixErrorMessage(errno))")
  }
  defer { _ = Darwin.close(fd) }
  var st = stat()
  guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG,
    st.st_uid == getuid(), (st.st_mode & 0o077) == 0
  else {
    throw ApproverError.invalidKeyFile("local key must be a private regular file owned by you: \(path)")
  }
  var data = try readBounded(fd: fd, limit: maxKeyFileBytes)
  defer { data.resetBytes(in: data.indices) }
  if data.last == 10 { data.removeLast() }
  var stored = try decodeKeyObject(LocalKeyBlob<Data>.self, from: data, allowed: [
    "version", "blob", "publicKey", "domainState",
  ])
  defer { stored.blob.resetBytes(in: stored.blob.indices) }
  if let state = stored.domainState {
    guard let domainState, !domainState.isEmpty, base64UrlEncode(domainState) == state else {
      throw ApproverError.invalidated("local key does not match the current Touch ID fingerprints")
    }
  }
  let spkiDer = try validatedSPKI(stored.publicKey)
  guard !stored.blob.isEmpty else {
    throw ApproverError.invalidKeyFile("invalid Secure Enclave key blob")
  }
  guard try restore(stored.blob) == spkiDer else {
    throw ApproverError.keyMismatch("local public key does not match the Secure Enclave key")
  }
  return spkiDer
}

func safeUsername(_ name: String) -> Bool {
  !name.isEmpty && name != "." && name != ".." && name.utf8.allSatisfy {
    (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0)
      || $0 == 46 || $0 == 95 || $0 == 45
  }
}

func username(for uid: uid_t) throws -> String {
  guard uid != 0, let entry = getpwuid(uid), entry.pointee.pw_uid == uid,
    let name = String(validatingUTF8: entry.pointee.pw_name), safeUsername(name)
  else {
    throw ApproverError.unavailable("cannot resolve a safe non-root account for uid \(uid)")
  }
  return name
}

func sudoUsername(_ text: String?, expected: String) throws -> String {
  guard safeUsername(expected), let text, let uid = uid_t(text), String(uid) == text,
    try username(for: uid) == expected
  else {
    throw ApproverError.unavailable("SUDO_UID does not identify the expected non-root user")
  }
  return expected
}

func checkTrustedExecutable(_ path: String, inspect: (String) throws -> stat) throws {
  guard path.hasPrefix("/"), path != "/" else {
    throw ApproverError.unavailable("expected an absolute executable path")
  }
  var current = path
  while true {
    let st = try inspect(current)
    let isExecutable = current == path
    let kind = isExecutable ? S_IFREG : S_IFDIR
    let stickyGroupDir = !isExecutable && (st.st_mode & S_ISVTX) != 0
    let writeSafe = (st.st_mode & 0o002) == 0 && ((st.st_mode & 0o020) == 0 || stickyGroupDir)
    guard (st.st_mode & S_IFMT) == kind, st.st_uid == 0, writeSafe else {
      throw ApproverError.unavailable("unsafe executable or ancestor: \(current)")
    }
    if current == "/" { return }
    current = (current as NSString).deletingLastPathComponent
  }
}

func trustedExecutable() throws -> String {
  var size: UInt32 = 0
  _ = _NSGetExecutablePath(nil, &size)
  var buffer = [CChar](repeating: 0, count: Int(size))
  guard size > 0, _NSGetExecutablePath(&buffer, &size) == 0,
    let resolved = realpath(buffer, nil)
  else {
    throw ApproverError.io("cannot resolve the helper's executable path")
  }
  defer { free(resolved) }
  guard let path = String(validatingUTF8: resolved) else {
    throw ApproverError.io("invalid executable path")
  }
  try checkTrustedExecutable(path) { component in
    var st = stat()
    guard lstat(component, &st) == 0 else {
      throw ApproverError.io("cannot inspect \(component): \(posixErrorMessage(errno))")
    }
    return st
  }
  return path
}

struct PublicKeyStore {
  let owner: uid_t
  let group: gid_t
  static let system = PublicKeyStore(owner: 0, group: 0)

  private func directory(_ name: String, parent: Int32? = nil) throws -> Int32 {
    let flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC
    var created = false
    let fd: Int32
    if let parent {
      created = mkdirat(parent, name, 0o755) == 0
      guard created || errno == EEXIST else {
        throw ApproverError.io("cannot create directory \(name): \(posixErrorMessage(errno))")
      }
      fd = openat(parent, name, flags)
    } else {
      fd = open(name, flags)
    }
    guard fd >= 0 else {
      throw ApproverError.io("cannot open directory \(name): \(posixErrorMessage(errno))")
    }
    var st = stat()
    guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR,
      st.st_uid == owner, st.st_gid == group, (st.st_mode & 0o022) == 0,
      !created || fchmod(fd, 0o755) == 0
    else {
      _ = Darwin.close(fd)
      throw ApproverError.io("unsafe key directory: \(name)")
    }
    return fd
  }

  func read(_ path: String, parent: Int32? = nil, matching key: LatchKeyFile) throws -> LatchKeyFile {
    let flags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
    let fd = parent.map { openat($0, path, flags) } ?? open(path, flags)
    guard fd >= 0 else {
      throw ApproverError.io("cannot open installed key \(path): \(posixErrorMessage(errno))")
    }
    defer { _ = Darwin.close(fd) }
    var st = stat()
    guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG,
      st.st_uid == owner, st.st_gid == group, (st.st_mode & 0o777) == 0o644
    else {
      throw ApproverError.invalidKeyFile("unsafe installed key: \(path)")
    }
    var data = try readBounded(fd: fd, limit: maxPublicKeyBytes)
    if data.last == 10 { data.removeLast() }
    let installed = try parsePublicKey(data, expectedKeyId: key.keyId)
    guard installed.publicKey == key.publicKey else {
      throw ApproverError.keyMismatch("installed public key differs from the local key")
    }
    return installed
  }

  private func writeTemporary(_ data: Data, in dir: Int32, name: String) throws {
    let fd = openat(dir, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o644)
    guard fd >= 0 else {
      throw ApproverError.io("cannot create temporary public key: \(posixErrorMessage(errno))")
    }
    var closed = false
    do {
      guard fchown(fd, owner, group) == 0, fchmod(fd, 0o644) == 0 else {
        throw ApproverError.io("cannot set public key ownership or mode: \(posixErrorMessage(errno))")
      }
      try writeAll(fd: fd, data: data)
      guard fsync(fd) == 0 else {
        throw ApproverError.io("cannot sync public key: \(posixErrorMessage(errno))")
      }
      closed = true
      guard Darwin.close(fd) == 0 else {
        throw ApproverError.io("cannot close public key: \(posixErrorMessage(errno))")
      }
    } catch {
      if !closed { _ = Darwin.close(fd) }
      _ = unlinkat(dir, name, 0)
      throw error
    }
  }

  func install(_ key: LatchKeyFile, user: String, under etcPath: String) throws {
    guard safeUsername(user) else { throw ApproverError.invalidRequest("unsafe target user") }
    let data = try key.encoded()
    let etc = try directory(etcPath)
    defer { _ = Darwin.close(etc) }
    let latch = try directory("latch", parent: etc)
    defer { _ = Darwin.close(latch) }
    let keys = try directory("keys", parent: latch)
    defer { _ = Darwin.close(keys) }
    let dir = try directory(user, parent: keys)
    defer { _ = Darwin.close(dir) }
    let name = "\(key.keyId).json"
    let temporary = ".\(key.keyId).tmp.\(UUID().uuidString)"
    try writeTemporary(data, in: dir, name: temporary)
    if renameatx_np(dir, temporary, dir, name, UInt32(RENAME_EXCL)) != 0 {
      let code = errno
      guard unlinkat(dir, temporary, 0) == 0 else {
        throw ApproverError.io("cannot remove temporary public key: \(posixErrorMessage(errno))")
      }
      guard code == EEXIST else {
        throw ApproverError.io("cannot publish public key: \(posixErrorMessage(code))")
      }
      _ = try read(name, parent: dir, matching: key)
    }
    guard fsync(dir) == 0 else {
      throw ApproverError.io("cannot sync public key directory: \(posixErrorMessage(errno))")
    }
  }
}

func runInstallPublicKey(expectedUser: String, expectedKeyId: String) throws {
  guard geteuid() == 0 else {
    throw ApproverError.unavailable("install-public-key requires root via sudo")
  }
  _ = try trustedExecutable()
  let user = try sudoUsername(getenv("SUDO_UID").map { String(cString: $0) }, expected: expectedUser)
  guard isKeyId(expectedKeyId) else { throw ApproverError.invalidRequest("invalid expected keyId") }
  var data = try readBounded(fd: STDIN_FILENO, limit: maxPublicKeyBytes)
  defer { data.resetBytes(in: data.indices) }
  let key = try parsePublicKey(data, expectedKeyId: expectedKeyId)
  try PublicKeyStore.system.install(key, user: user, under: "/private/etc")
}

func runInstaller(_ process: Process, publicKey: LatchKeyFile) throws {
  let data = try publicKey.encoded()
  let pipe = Pipe()
  process.standardInput = pipe
  let writer = pipe.fileHandleForWriting
  guard fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1) == 0 else {
    throw ApproverError.io("cannot configure installer pipe: \(posixErrorMessage(errno))")
  }
  try process.run()
  do {
    try writeAll(fd: writer.fileDescriptor, data: data)
    try writer.close()
  } catch {
    try? writer.close()
    process.waitUntilExit()
    throw error
  }
  process.waitUntilExit()
  guard process.terminationReason == .exit, process.terminationStatus == 0 else {
    throw ApproverError.io("sudo installation failed or was denied (status \(process.terminationStatus))")
  }
}

func installWithSudo(_ key: LatchKeyFile, user: String) throws {
  let executable: String
  do {
    executable = try trustedExecutable()
  } catch {
    throw ApproverError.unavailable("""
      \(error)
      Refusing to run sudo on a potentially user-writable helper. Ask an administrator to install a trusted copy.
      The resolved executable must be root-owned and non-group/world-writable, and ancestor directories must be root-owned and non-world-writable (group-writable only with the sticky bit set).
      """)
  }
  let process = Process()
  process.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
  process.arguments = [
    "--", executable, "install-public-key", "--expected-user", user, "--expected-key-id", key.keyId,
  ]
  try runInstaller(process, publicKey: key)
}

func defaultKeyPath(dataHome: String?, home: String?, uid: uid_t) -> String {
  let base: String
  if let dataHome, !dataHome.isEmpty {
    base = dataHome
  } else {
    let root = home.flatMap { $0.isEmpty ? nil : $0 } ?? "/tmp/latch-home-\(uid)"
    base = (root as NSString).appendingPathComponent(".local/share")
  }
  return (base as NSString).appendingPathComponent("latch/se-approver.key")
}

func defaultLabel(host: String) -> String {
  let short = host.prefix { $0 != "." }.trimmingCharacters(in: .whitespacesAndNewlines)
  let safe = sanitizeDisplayText(String(short), maxLength: 119)
  return (safe.isEmpty ? "Mac" : String(safe.unicodeScalars.prefix(119))) + " Touch ID"
}

func retryCommand(path: String, label: String) -> String {
  func option(_ name: String, _ value: String) -> String {
    let separator = value.hasPrefix("--") ? "=" : " "
    return name + separator + "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
  }
  return "latch-se-approver enroll \(option("--key-file", path)) \(option("--label", label)) --reuse-existing"
}

struct EnrollmentReport: Encodable {
  let keyFile: String
  let keyId: String
  let comparisonCode: String
  let label: String
  let enrolledAt: String
  let target: String
}

func enrollPublicKey(
  spkiDer: Data, user: String, path: String, label: String, json: Bool
) throws {
  let key = LatchKeyFile(spkiDer: spkiDer, label: label)
  let code = computeComparisonCode(spkiDer: spkiDer)
  let target = "/etc/latch/keys/\(user)/\(key.keyId).json"
  writeStderr("""
    Local key: \(path)
    keyId: \(key.keyId)
    Comparison code: \(code)
    Label: \(label)
    enrolledAt: \(key.enrolledAt)
    Public key target: \(target)
    """)
  try installWithSudo(key, user: user)
  let installed = try PublicKeyStore.system.read(target, matching: key)
  let installedDER = try validatedSPKI(installed.publicKey)
  guard installedDER == spkiDer, computeComparisonCode(spkiDer: installedDER) == code else {
    throw ApproverError.keyMismatch("installed key does not match the local Touch ID key")
  }
  if json {
    try writeStdoutLine(EnrollmentReport(
      keyFile: path, keyId: installed.keyId, comparisonCode: code, label: installed.label,
      enrolledAt: installed.enrolledAt, target: target
    ))
  } else if installed.enrolledAt != key.enrolledAt || installed.label != label {
    writeStderr("Already enrolled: \(installed.label) at \(installed.enrolledAt). Verified \(target)")
  } else {
    writeStderr("Verified \(target)")
  }
}

func runEnroll(options: [String: String]) throws {
  let uid = getuid()
  let path = options["--key-file"] ?? defaultKeyPath(
    dataHome: getenv("XDG_DATA_HOME").map { String(cString: $0) },
    home: getenv("HOME").map { String(cString: $0) }, uid: uid)
  let label = options["--label"] ?? defaultLabel(host: ProcessInfo.processInfo.hostName)
  guard !path.isEmpty, !path.hasSuffix("/"), !path.unicodeScalars.contains(where: {
    CharacterSet.controlCharacters.contains($0)
  }) else {
    throw ApproverError.usage("invalid --key-file path")
  }
  guard validLabel(label) else {
    throw ApproverError.usage("--label must contain 1 to 128 printable characters")
  }
  guard geteuid() != 0, geteuid() == uid else {
    throw ApproverError.unavailable("run enroll as your interactive user, not as root or with sudo")
  }
  let user = try username(for: uid)
  let (state, domainState) = checkBiometry(LAContext())
  guard state == "available", SecureEnclave.isAvailable else {
    throw ApproverError.unavailable("Touch ID and Secure Enclave must be available (Touch ID: \(state))")
  }
  let retry = retryCommand(path: path, label: label)
  var generated: Data?
  if options["--reuse-existing"] == nil {
    do {
      try requireNewKeyFile(path)
      generated = try generateLocalKey(at: path, domainState: domainState, requirePrivateParent: true)
    } catch ApproverError.keyFileExists(let reason) {
      throw ApproverError.keyFileExists("\(reason)\nTo reuse this key: \(retry)")
    }
  }
  do {
    let spkiDer = try verifiedLocalSPKI(at: path, domainState: domainState)
    if let generated, generated != spkiDer {
      throw ApproverError.keyMismatch("local key differs from the newly generated key")
    }
    try enrollPublicKey(spkiDer: spkiDer, user: user, path: path, label: label, json: options["--json"] != nil)
  } catch {
    throw ApproverError.io("\(error)\nLocal key left untouched. Retry with: \(retry)")
  }
}

func runInfo(keyFilePath: String) throws {
  let loaded = try readLocalKey(at: keyFilePath)
  try writeStdoutLine(
    KeyInfoOutput(
      keyId: loaded.keyId,
      publicKey: loaded.publicKeyB64Url,
      comparisonCode: loaded.comparisonCode
    )
  )
}

func runApprove(keyFilePath: String) throws -> Never {
  let loaded = try readLocalKey(at: keyFilePath)
  guard SecureEnclave.isAvailable else {
    let reason = "Secure Enclave is not available on this Mac"
    try? writeStdoutLine(CancelResponse(reason: reason))
    throw ApproverError.unavailable(reason)
  }

  let requestLine: Data
  let payloadBytes: Data
  let payload: CapabilityApprovalPayload
  do {
    requestLine = try readBoundedLine(fd: STDIN_FILENO, maxBytes: maxNdjsonLineBytes)
    if requestLine.starts(with: utf8Bom) {
      throw ApproverError.invalidRequest("UTF-8 BOM is not allowed on stdin")
    }

    let request: ExecApproverRequest
    do {
      request = try JSONDecoder().decode(ExecApproverRequest.self, from: requestLine)
    } catch {
      throw ApproverError.invalidRequest("invalid approval request JSON: \(error)")
    }
    guard request.type == "request" else {
      throw ApproverError.invalidRequest("unexpected request type: \(request.type)")
    }
    guard let decodedPayload = base64UrlDecode(request.payload) else {
      throw ApproverError.invalidRequest("request.payload is not valid base64url")
    }
    payloadBytes = decodedPayload

    let nowUnixSecs = Int64(Date().timeIntervalSince1970)
    payload = try parseAndValidatePayload(
      payloadBytes,
      expectedKeyId: loaded.keyId,
      nowUnixSecs: nowUnixSecs
    )
  } catch let error as ApproverError {
    try? writeStdoutLine(CancelResponse(reason: error.description))
    throw error
  }

  let context = LAContext()
  context.localizedReason = formatApprovalReason(payload)
  context.localizedFallbackTitle = biometricsOnlyHiddenPasswordFallbackTitle

  let (biometryState, currentDomainState) = checkBiometry(context)
  guard biometryState == "available" else {
    let reason = "Touch ID is unavailable (\(biometryState))"
    try? writeStdoutLine(CancelResponse(reason: reason))
    throw ApproverError.unavailable(reason)
  }
  if let storedDomainState = loaded.domainState,
    let currentDomainState,
    base64UrlEncode(currentDomainState) != storedDomainState
  {
    let reason = "Secure Enclave key was invalidated because Touch ID fingerprints changed"
    try? writeStdoutLine(CancelResponse(reason: reason))
    throw ApproverError.invalidated(reason)
  }

  let coordinator = ApprovalCoordinator(context: context)
  coordinator.installCancellationMonitors(
    expiresAt: payload.expiresAt,
    nowUnixSecs: Int64(Date().timeIntervalSince1970)
  )

  let blob = loaded.blob
  let expectedSpkiDer = loaded.spkiDer
  let keyId = loaded.keyId
  let messageToSign = latchCapabilityContext + payloadBytes

  Thread.detachNewThread {
    if coordinator.isCancelled {
      exit(0)
    }
    do {
      let privateKey = try SecureEnclave.P256.Signing.PrivateKey(
        dataRepresentation: blob,
        authenticationContext: coordinator.context
      )
      guard privateKey.publicKey.derRepresentation == expectedSpkiDer else {
        throw ApproverError.invalidKeyFile(
          "key file public key does not match Secure Enclave private key")
      }
      let signature = try privateKey.signature(for: messageToSign)
      coordinator.finishWithApproval(keyId: keyId, signatureDer: signature.derRepresentation)
    } catch {
      coordinator.finishWithError(error)
    }
  }

  dispatchMain()
}

let usageText = """
Usage:
  latch-se-approver enroll [--key-file <path>] [--label <label>] [--reuse-existing] [--json]
  latch-se-approver keygen  --key-file <path> --label <label>
  latch-se-approver info    --key-file <path>
  latch-se-approver approve --key-file <path>
"""

func parseOptions(
  _ args: ArraySlice<String>, allowed: Set<String>, flags: Set<String> = []
) throws -> [String: String] {
  var result: [String: String] = [:]
  var index = args.startIndex
  while index < args.endIndex {
    let token = args[index]
    let name: String
    let value: String
    if flags.contains(token) {
      name = token
      value = ""
      index = args.index(after: index)
    } else if let eqIndex = token.firstIndex(of: "="), token.hasPrefix("--") {
      name = String(token[..<eqIndex])
      value = String(token[token.index(after: eqIndex)...])
      index = args.index(after: index)
    } else if token.hasPrefix("--") {
      name = token
      let valueIndex = args.index(after: index)
      guard valueIndex < args.endIndex, flags.isEmpty || !args[valueIndex].hasPrefix("--") else {
        throw ApproverError.usage("missing value for \(name)\n\(usageText)")
      }
      value = args[valueIndex]
      index = args.index(after: valueIndex)
    } else {
      throw ApproverError.usage("unexpected argument: \(token)\n\(usageText)")
    }

    guard allowed.contains(name) || flags.contains(token) else {
      throw ApproverError.usage("unknown option: \(name)\n\(usageText)")
    }
    guard result[name] == nil else {
      throw ApproverError.usage("duplicate option: \(name)\n\(usageText)")
    }
    result[name] = value
  }
  return result
}

func runCLI() throws {
  let args = CommandLine.arguments
  guard args.count >= 2 else {
    throw ApproverError.usage(usageText)
  }

  let command = args[1]
  let rest = args.dropFirst(2)

  switch command {
  case "-h", "--help", "help":
    try writeAll(fd: STDOUT_FILENO, data: Data((usageText + "\n").utf8))
  case "enroll":
    let opts = try parseOptions(rest, allowed: ["--key-file", "--label"], flags: ["--reuse-existing", "--json"])
    try runEnroll(options: opts)
  case "install-public-key":
    let opts = try parseOptions(rest, allowed: ["--expected-user", "--expected-key-id"])
    guard let user = opts["--expected-user"], let id = opts["--expected-key-id"] else {
      throw ApproverError.usage("install-public-key requires --expected-user and --expected-key-id")
    }
    try runInstallPublicKey(expectedUser: user, expectedKeyId: id)
  case "keygen":
    let opts = try parseOptions(rest, allowed: ["--key-file", "--label"])
    guard let keyFile = opts["--key-file"], let label = opts["--label"] else {
      throw ApproverError.usage("keygen requires --key-file <path> and --label <label>\n\(usageText)")
    }
    try runKeygen(keyFilePath: keyFile, label: label)
  case "info":
    let opts = try parseOptions(rest, allowed: ["--key-file"])
    guard let keyFile = opts["--key-file"] else {
      throw ApproverError.usage("info requires --key-file <path>\n\(usageText)")
    }
    try runInfo(keyFilePath: keyFile)
  case "approve":
    let opts = try parseOptions(rest, allowed: ["--key-file"])
    guard let keyFile = opts["--key-file"] else {
      throw ApproverError.usage("approve requires --key-file <path>\n\(usageText)")
    }
    try runApprove(keyFilePath: keyFile)
  default:
    throw ApproverError.usage("unknown subcommand: \(command)\n\(usageText)")
  }
}

do {
  #if LATCH_SE_TEST
  try runEnrollmentTests()
  #else
  try runCLI()
  #endif
} catch let error as ApproverError {
  writeStderr("error: \(error.description)")
  exit(error.exitCode)
} catch {
  writeStderr("error: \(error)")
  exit(1)
}

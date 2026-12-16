// Standalone macOS Secure Enclave local approver helper for Latch (`latch-approval-v1`).
//
// Zero-entitlement CryptoKit Secure Enclave P-256 signing key persisted as `dataRepresentation`
// in a `0600` local key file (no Keychain, no Apple Team ID or signing entitlements required).
//
// Subcommands:
//   latch-se-approver keygen  --key-file <path> --label <label>
//   latch-se-approver info    --key-file <path>
//   latch-se-approver approve --key-file <path>

import CryptoKit
import Darwin
import Dispatch
import Foundation
import LocalAuthentication
import Security

// MARK: - Protocol Constants

let latchCapabilityContext = Data("latch-capability-v1".utf8) + Data([0])
let maxNdjsonLineBytes = 65_536
let maxApprovalPayloadBytes = 16_384
let maxKeyFileBytes = 64 * 1024
let maxApprovalWindowSeconds: Int64 = 300

private let crockfordAlphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
private let utf8Bom: [UInt8] = [0xEF, 0xBB, 0xBF]

// MARK: - Errors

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

// MARK: - Low-Level POSIX I/O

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

/// Reads a single `\n`-terminated line from `fd` without buffering past `\n`,
/// enforcing `maxBytes` (excluding the terminating newline).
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

/// Writes `data` atomically to `path` with mode `0600` from creation and refuses to overwrite
/// an existing file, symlink, or directory (`O_EXCL` + `renamex_np(..., RENAME_EXCL)`).
func writeFileAtomicallyExclusive(_ data: Data, to path: String) throws {
  guard !path.isEmpty, !path.hasSuffix("/") else {
    throw ApproverError.usage("invalid --key-file path: \(path)")
  }

  var st = stat()
  if lstat(path, &st) == 0 {
    throw ApproverError.keyFileExists("refusing to overwrite existing key file: \(path)")
  } else if errno != ENOENT {
    throw ApproverError.io("cannot inspect \(path): \(posixErrorMessage(errno))")
  }

  let fileURL = URL(fileURLWithPath: path)
  let parentURL = fileURL.deletingLastPathComponent()
  try FileManager.default.createDirectory(
    at: parentURL,
    withIntermediateDirectories: true,
    attributes: [.posixPermissions: 0o700]
  )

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

// MARK: - Encoding & Key Identifiers

func base64UrlEncode(_ data: Data) -> String {
  data.base64EncodedString()
    .replacingOccurrences(of: "+", with: "-")
    .replacingOccurrences(of: "/", with: "_")
    .replacingOccurrences(of: "=", with: "")
}

/// Strict RFC 4648 §5 base64url decoder without padding, rejecting non-canonical trailing bits.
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
  // Reject non-canonical trailing bits (matches Rust `URL_SAFE_NO_PAD`).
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

/// `keyId = base64url_nopad(SHA-256(SPKI_DER)[0..16])` (22 chars).
func computeKeyId(spkiDer: Data) -> String {
  let digest = SHA256.hash(data: spkiDer)
  return base64UrlEncode(Data(digest.prefix(16)))
}

/// Crockford base32 of the first 50 bits of SHA-256(SPKI DER), formatted `XXXXX-XXXXX`.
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

// MARK: - Wire & Key File Models

/// Private key file stored on disk (`0600`) by `latch-se-approver`.
struct LocalKeyBlob: Codable {
  let version: Int
  /// CryptoKit `SecureEnclave.P256.Signing.PrivateKey.dataRepresentation` (standard base64).
  let blob: String
  /// X.509 SPKI DER public key (base64url without padding).
  let publicKey: String
  /// Biometry policy domain state at keygen time (base64url without padding).
  let domainState: String?
}

struct LoadedKey {
  let blob: Data
  let spkiDer: Data
  let publicKeyB64Url: String
  let keyId: String
  let comparisonCode: String
  let domainState: String?
}

/// Latch `KeyFile` JSON printed to stdout by `keygen` (matches `latch-protocol::approval::KeyFile`).
struct LatchKeyFile: Encodable {
  let version: UInt32
  let keyId: String
  let alg: String
  let publicKey: String
  let label: String
  let securityLevel: String
  let enrolledAt: String
}

/// Output printed to stdout by `info`.
struct KeyInfoOutput: Encodable {
  let keyId: String
  let publicKey: String
  let comparisonCode: String
}

/// Inbound NDJSON line on stdin for `approve`.
struct ExecApproverRequest: Decodable {
  let type: String
  let payload: String
}

struct ExecApproverCancelProbe: Decodable {
  let type: String
}

/// Outbound NDJSON approval line on stdout for `approve`.
struct ApproveResponse: Encodable {
  let type = "response"
  let decision = "approve"
  let keyId: String
  let alg = "es256-der"
  let signature: String
}

/// Outbound NDJSON denial line on stdout for `approve`.
struct DenyResponse: Encodable {
  let type = "response"
  let decision = "deny"
}

/// Outbound NDJSON cancel line on stdout for `approve` (validation, expiry, or key mismatch).
struct CancelResponse: Encodable {
  let type = "cancel"
  let reason: String
}

/// Serializes a string as compact JSON matching `serde_json::to_vec` byte-for-byte.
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

/// Serializes `CapabilityApprovalPayload` in exact canonical declaration order matching
/// `latch_protocol::CapabilityApprovalPayload::to_canonical_bytes()`.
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

// MARK: - Payload Validation & Prompt Formatting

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

  // Enforce `deny_unknown_fields` on the payload and nested objects.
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

/// Escapes control, line/paragraph separator, BiDi override, and invisible format scalars so
/// untrusted payload fields cannot spoof or break the Touch ID sheet layout.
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
      // Also catch explicit BiDi controls and DEL.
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
      // Normalize non-ASCII whitespace to a plain ASCII space.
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

/// Builds the localized Touch ID reason shown by macOS ("<app> is trying to <reason>.").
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

// MARK: - Key Loading & Biometry State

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

  if let stored = try? JSONDecoder().decode(LocalKeyBlob.self, from: data) {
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

  // Fallback for raw Secure Enclave dataRepresentation blobs.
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

/// Evaluates biometry availability without showing a prompt.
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

// MARK: - Approval Lifecycle Coordinator

/// Single owner of the Touch ID approval lifecycle and external cancellation state.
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

    // Monitor SIGTERM and SIGINT.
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

    // Monitor stdin EOF (or an explicit cancel NDJSON line) without blocking.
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

    // Dismiss the Touch ID sheet automatically if the payload expires while waiting.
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

    // Dismiss the Touch ID sheet immediately.
    context.invalidate()

    // Guarantee clean exit even if LocalAuthentication does not immediately unwind the worker.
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

// MARK: - Subcommands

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

  // Fail fast before creating a hardware key if destination already exists.
  var st = stat()
  if lstat(keyFilePath, &st) == 0 {
    throw ApproverError.keyFileExists("refusing to overwrite existing key file: \(keyFilePath)")
  } else if errno != ENOENT {
    throw ApproverError.io("cannot inspect \(keyFilePath): \(posixErrorMessage(errno))")
  }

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

  let context = LAContext()
  let (biometryState, domainState) = checkBiometry(context)
  if biometryState == "not_available" || biometryState == "not_enrolled" {
    throw ApproverError.unavailable("Touch ID is \(biometryState); enroll Touch ID before keygen")
  }

  let privateKey: SecureEnclave.P256.Signing.PrivateKey
  do {
    privateKey = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
  } catch {
    throw ApproverError.crypto("failed to generate Secure Enclave key: \(error)")
  }

  let spkiDer = privateKey.publicKey.derRepresentation
  let publicKeyB64Url = base64UrlEncode(spkiDer)
  let keyId = computeKeyId(spkiDer: spkiDer)
  let comparisonCode = computeComparisonCode(spkiDer: spkiDer)

  let stored = LocalKeyBlob(
    version: 1,
    blob: privateKey.dataRepresentation.base64EncodedString(),
    publicKey: publicKeyB64Url,
    domainState: domainState.map(base64UrlEncode)
  )
  let encoder = JSONEncoder()
  encoder.outputFormatting = [.withoutEscapingSlashes, .sortedKeys]
  var storedBytes = try encoder.encode(stored)
  storedBytes.append(0x0A)

  try writeFileAtomicallyExclusive(storedBytes, to: keyFilePath)

  let keyFile = LatchKeyFile(
    version: 1,
    keyId: keyId,
    alg: "es256",
    publicKey: publicKeyB64Url,
    label: label,
    securityLevel: "secure_enclave",
    enrolledAt: formatRFC3339UTC()
  )
  try writeStdoutLine(keyFile)
  writeStderr("Comparison code: \(comparisonCode)")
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
  // Biometrics only: a failed match must not offer a password button that cannot unlock this key.
  context.localizedFallbackTitle = ""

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

// MARK: - CLI Parsing

let usageText = """
Usage:
  latch-se-approver keygen  --key-file <path> --label <label>
  latch-se-approver info    --key-file <path>
  latch-se-approver approve --key-file <path>
"""

func parseOptions(_ args: ArraySlice<String>, allowed: Set<String>) throws -> [String: String] {
  var result: [String: String] = [:]
  var index = args.startIndex
  while index < args.endIndex {
    let token = args[index]
    let name: String
    let value: String
    if let eqIndex = token.firstIndex(of: "="), token.hasPrefix("--") {
      name = String(token[..<eqIndex])
      value = String(token[token.index(after: eqIndex)...])
      index = args.index(after: index)
    } else if token.hasPrefix("--") {
      name = token
      let valueIndex = args.index(after: index)
      guard valueIndex < args.endIndex else {
        throw ApproverError.usage("missing value for \(name)\n\(usageText)")
      }
      value = args[valueIndex]
      index = args.index(after: valueIndex)
    } else {
      throw ApproverError.usage("unexpected argument: \(token)\n\(usageText)")
    }

    guard allowed.contains(name) else {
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
  try runCLI()
} catch let error as ApproverError {
  writeStderr("error: \(error.description)")
  exit(error.exitCode)
} catch {
  writeStderr("error: \(error)")
  exit(1)
}

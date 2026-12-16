//! In-memory SOPS decryption (`<sops> -d --output-type json`) and JSON flattening for
//! `latch secret import-sops`. The binary comes from `--sops-bin`, then `SOPS_BIN`, then
//! `sops` on `PATH`, so alternative SOPS-compatible binaries work without Latch knowing about them.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroize as _;

/// The SOPS binary to run: `explicit`, else `$SOPS_BIN`, else `sops`.
pub fn resolve_sops_bin(explicit: Option<&Path>, env_value: Option<OsString>) -> PathBuf {
    explicit
        .map(Path::to_path_buf)
        .or_else(|| env_value.filter(|v| !v.is_empty()).map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("sops"))
}

/// Runs `<sops_bin> -d --output-type json <file>`, capturing plaintext in memory only (zero
/// temp files) and flattening JSON key-value pairs.
pub fn decrypt_and_parse_sops_file(
    path: &Path,
    sops_bin: Option<&Path>,
) -> Result<Vec<(String, String)>, String> {
    let bin = resolve_sops_bin(sops_bin, std::env::var_os("SOPS_BIN"));
    let output = Command::new(&bin)
        .args(["-d", "--output-type", "json"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            format!(
                "failed running `{} -d --output-type json`: {e}",
                bin.display()
            )
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "sops decryption failed (status {}): {}",
            output.status,
            stderr.trim()
        ));
    }

    let mut raw = output.stdout;
    let parsed = match std::str::from_utf8(&raw) {
        Ok(text) => parse_sops_json_kv(text),
        Err(_) => Err("decrypted sops output is not valid UTF-8".to_owned()),
    };
    raw.zeroize();
    parsed
}

/// Parses decrypted SOPS JSON into flattened `(key, value)` string pairs.
/// Nested JSON objects are flattened with `.` (`parent.child`).
pub fn parse_sops_json_kv(text: &str) -> Result<Vec<(String, String)>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("failed parsing decrypted SOPS JSON: {e}"))?;
    let mut out = Vec::new();
    flatten_json("", &val, &mut out)?;
    Ok(out)
}

fn flatten_json(
    prefix: &str,
    val: &serde_json::Value,
    out: &mut Vec<(String, String)>,
) -> Result<(), String> {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let full_key = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                match v {
                    serde_json::Value::Object(_) => flatten_json(&full_key, v, out)?,
                    serde_json::Value::String(s) => out.push((full_key, s.clone())),
                    serde_json::Value::Number(n) => out.push((full_key, n.to_string())),
                    serde_json::Value::Bool(b) => out.push((full_key, b.to_string())),
                    serde_json::Value::Null => {}
                    serde_json::Value::Array(_) => {
                        out.push((
                            full_key,
                            serde_json::to_string(v).map_err(|e| e.to_string())?,
                        ));
                    }
                }
            }
            Ok(())
        }
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_)
        | serde_json::Value::Array(_) => {
            Err("decrypted SOPS JSON root must be an object".to_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sops_bin_prefers_flag_then_env_then_default() {
        assert_eq!(
            resolve_sops_bin(Some(Path::new("/opt/custom-sops")), Some("env-sops".into())),
            PathBuf::from("/opt/custom-sops")
        );
        assert_eq!(
            resolve_sops_bin(None, Some("env-sops".into())),
            PathBuf::from("env-sops")
        );
        assert_eq!(
            resolve_sops_bin(None, Some("".into())),
            PathBuf::from("sops")
        );
        assert_eq!(resolve_sops_bin(None, None), PathBuf::from("sops"));
    }

    #[test]
    fn parses_sops_json_nested_objects_arrays_and_hash_values()
    -> Result<(), Box<dyn std::error::Error>> {
        let json = r#"{
            "api_key": "sk-live#123 # not a comment",
            "pem": "line1\nline2",
            "port": 5432,
            "enabled": true,
            "empty": null,
            "hosts": ["a.example.com", "b#2.example.com"],
            "nested": {
                "deep": {
                    "token": "nested#val"
                }
            }
        }"#;
        let kv = parse_sops_json_kv(json)?;
        assert_eq!(
            kv,
            vec![
                (
                    "api_key".to_owned(),
                    "sk-live#123 # not a comment".to_owned()
                ),
                ("enabled".to_owned(), "true".to_owned()),
                (
                    "hosts".to_owned(),
                    r#"["a.example.com","b#2.example.com"]"#.to_owned()
                ),
                ("nested.deep.token".to_owned(), "nested#val".to_owned()),
                ("pem".to_owned(), "line1\nline2".to_owned()),
                ("port".to_owned(), "5432".to_owned()),
            ]
        );
        assert!(parse_sops_json_kv("not: yaml").is_err());
        assert!(parse_sops_json_kv("[1, 2, 3]").is_err());
        Ok(())
    }
}

//! In-memory SOPS decryption (`sops-pq -d`, falling back to `sops -d`) and top-level
//! JSON/YAML key-value parsing for `latch secret import-sops`.

use std::io::ErrorKind;
use std::path::Path;
use std::process::{Command, Stdio};
use zeroize::Zeroize as _;

/// Runs `sops-pq -d <file>` (falling back to `sops -d <file>` if `sops-pq` is not found),
/// capturing plaintext in memory only (zero temp files) and parsing top-level key-value pairs.
pub fn decrypt_and_parse_sops_file(path: &Path) -> Result<Vec<(String, String)>, String> {
    let output = match Command::new("sops-pq")
        .arg("-d")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(out) => out,
        Err(e) if e.kind() == ErrorKind::NotFound => Command::new("sops")
            .arg("-d")
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|err| format!("failed running `sops -d`: {err}"))?,
        Err(e) => return Err(format!("failed running `sops-pq -d`: {e}")),
    };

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
        Ok(text) => parse_json_or_yaml_kv(text),
        Err(_) => Err("decrypted sops output is not valid UTF-8".to_owned()),
    };
    raw.zeroize();
    parsed
}

/// Parses decrypted SOPS JSON or YAML into top-level `(key, value)` string pairs.
/// Nested JSON objects are flattened with `.` (`parent.child`).
pub fn parse_json_or_yaml_kv(text: &str) -> Result<Vec<(String, String)>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    if trimmed.starts_with('{') {
        let val: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("failed parsing decrypted SOPS JSON: {e}"))?;
        let mut out = Vec::new();
        flatten_json("", &val, &mut out)?;
        return Ok(out);
    }

    parse_yaml_mapping(text)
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

fn parse_yaml_mapping(text: &str) -> Result<Vec<(String, String)>, String> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut idx = 0usize;

    while idx < lines.len() {
        let line = lines.get(idx).copied().unwrap_or("");
        let stripped = line.trim();
        if stripped.is_empty()
            || stripped.starts_with('#')
            || stripped == "---"
            || stripped == "..."
        {
            idx += 1;
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(format!(
                "unexpected top-level indentation in decrypted YAML at line {}",
                idx + 1
            ));
        }

        let Some((raw_key, raw_rest)) = line.split_once(':') else {
            return Err(format!(
                "invalid YAML key-value line {} in decrypted SOPS output",
                idx + 1
            ));
        };
        let key = unquote_scalar(raw_key.trim());
        if key.is_empty() {
            return Err(format!("empty YAML key at line {}", idx + 1));
        }
        let rest = raw_rest.trim();

        // Block scalar (`|`, `|-`, `|+`, `>`, `>-`, `>+`)
        if matches!(rest, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
            let folded = rest.starts_with('>');
            let strip_final_nl = rest.ends_with('-');
            idx += 1;
            let mut block_lines: Vec<String> = Vec::new();
            let mut base_indent: Option<usize> = None;

            while idx < lines.len() {
                let bline = lines.get(idx).copied().unwrap_or("");
                if bline.trim().is_empty() {
                    block_lines.push(String::new());
                    idx += 1;
                    continue;
                }
                let indent = bline.bytes().take_while(|b| *b == b' ').count();
                if indent == 0 {
                    break;
                }
                let eff_indent = match base_indent {
                    Some(b) => b,
                    None => {
                        base_indent = Some(indent);
                        indent
                    }
                };
                if indent < eff_indent {
                    break;
                }
                let content = bline.get(eff_indent..).unwrap_or("");
                block_lines.push(content.to_owned());
                idx += 1;
            }
            while block_lines.last().is_some_and(String::is_empty) {
                block_lines.pop();
            }
            let mut joined = if folded {
                block_lines.join(" ")
            } else {
                block_lines.join("\n")
            };
            if !strip_final_nl && !joined.is_empty() {
                joined.push('\n');
            }
            out.push((key, joined));
            continue;
        }

        // Nested YAML object (empty rest followed by indented child key: val lines)
        if rest.is_empty() {
            idx += 1;
            let mut sub_indent: Option<usize> = None;
            while idx < lines.len() {
                let sline = lines.get(idx).copied().unwrap_or("");
                let s_trim = sline.trim();
                if s_trim.is_empty() || s_trim.starts_with('#') {
                    idx += 1;
                    continue;
                }
                let indent = sline.bytes().take_while(|b| *b == b' ').count();
                if indent == 0 {
                    break;
                }
                let eff = *sub_indent.get_or_insert(indent);
                if indent < eff {
                    break;
                }
                let body = sline.get(eff..).unwrap_or("");
                if let Some((ck, cv)) = body.split_once(':') {
                    let child_key = format!("{key}.{}", unquote_scalar(ck.trim()));
                    let child_val = parse_inline_yaml_value(cv.trim());
                    out.push((child_key, child_val));
                }
                idx += 1;
            }
            continue;
        }

        let value = parse_inline_yaml_value(rest);
        out.push((key, value));
        idx += 1;
    }

    Ok(out)
}

fn parse_inline_yaml_value(raw: &str) -> String {
    if raw.starts_with('"') || raw.starts_with('\'') {
        return unquote_scalar(raw);
    }
    // Strip unquoted trailing comment (` # ...`)
    let cleaned = match raw.split_once(" #") {
        Some((before, _)) => before.trim_end(),
        None => raw,
    };
    cleaned.to_owned()
}

fn unquote_scalar(raw: &str) -> String {
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        if let Ok(parsed) = serde_json::from_str::<String>(raw) {
            return parsed;
        }
        return inner.to_owned();
    }
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return inner.replace("''", "'");
    }
    raw.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_yaml_and_json_sops_outputs() -> Result<(), Box<dyn std::error::Error>> {
        let yaml = r#"
---
# comment
api_key: "sk-live-123"
db_pass: 'it''s-a-secret'
plain: bare-value # trailing comment
pem: |-
  line1
  line2
nested:
  token: nested-val
"#;
        let kv = parse_json_or_yaml_kv(yaml)?;
        assert_eq!(
            kv,
            vec![
                ("api_key".to_owned(), "sk-live-123".to_owned()),
                ("db_pass".to_owned(), "it's-a-secret".to_owned()),
                ("plain".to_owned(), "bare-value".to_owned()),
                ("pem".to_owned(), "line1\nline2".to_owned()),
                ("nested.token".to_owned(), "nested-val".to_owned()),
            ]
        );

        let json = r#"{"a":"1","b":{"c":"2"}}"#;
        let jkv = parse_json_or_yaml_kv(json)?;
        assert_eq!(
            jkv,
            vec![
                ("a".to_owned(), "1".to_owned()),
                ("b.c".to_owned(), "2".to_owned()),
            ]
        );
        Ok(())
    }
}

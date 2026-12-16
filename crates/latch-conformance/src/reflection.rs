//! Exercise every registered Rust decoder. Expand tagged unions and flatten
//! compositions before measuring required keys by removing one field at a time.
use super::*;
use crate::schema_validate::Validator;
use std::collections::BTreeSet;

fn variants(schema: &Value, root: &Value) -> Result<Vec<Value>> {
    if let Some(path) = schema.get("$ref").and_then(Value::as_str) {
        return variants(
            root.pointer(path.trim_start_matches('#'))
                .ok_or("missing ref")?,
            root,
        );
    }
    for keyword in ["oneOf", "anyOf"] {
        if let Some(branches) = schema.get(keyword).and_then(Value::as_array) {
            let mut cases = Vec::new();
            for branch in branches {
                cases.extend(variants(branch, root)?);
            }
            return Ok(cases);
        }
    }
    if let Some(arms) = schema.get("allOf").and_then(Value::as_array) {
        let mut cases = vec![json!({"type":"object","properties":{},"required":[]})];
        for arm in arms {
            let mut merged = Vec::new();
            for next in variants(arm, root)? {
                for case in &cases {
                    let mut joined = case.clone();
                    joined["properties"]
                        .as_object_mut()
                        .ok_or("bad properties")?
                        .extend(
                            next["properties"]
                                .as_object()
                                .ok_or("expected object")?
                                .clone(),
                        );
                    joined["required"]
                        .as_array_mut()
                        .ok_or("bad required")?
                        .extend(next["required"].as_array().ok_or("expected keys")?.clone());
                    merged.push(joined);
                }
            }
            cases = merged;
        }
        return Ok(cases);
    }
    if let Some(values) = schema.get("enum").and_then(Value::as_array) {
        return Ok(values.iter().map(|v| json!({"const":v})).collect());
    }
    Ok(vec![schema.clone()])
}

fn sample(schema: &Value, root: &Value, full: bool) -> Result<Value> {
    let cases = variants(schema, root)?;
    let rule = cases.first().ok_or("empty schema union")?;
    if let Some(c) = rule.get("const") {
        return Ok(c.clone());
    }
    Ok(match rule["type"].as_str() {
        Some("boolean") => json!(true),
        Some("integer") => {
            if full {
                rule["maximum"].clone()
            } else {
                json!(1)
            }
        }
        Some("string") => match rule["pattern"].as_str() {
            Some(pattern) => json!(crate::pattern::Pattern::new(pattern)?.example()?),
            None => json!("ok"),
        },
        Some("array") => {
            if full || rule.get("minItems").is_some() {
                json!([sample(&rule["items"], root, full)?])
            } else {
                json!([])
            }
        }
        Some("object") => {
            let mut obj = json!({});
            if let Some(props) = rule.get("properties").and_then(Value::as_object) {
                for (key, child) in props {
                    if full
                        || rule["required"]
                            .as_array()
                            .is_some_and(|a| a.iter().any(|k| k == key))
                    {
                        obj[key] = sample(child, root, full)?;
                    }
                }
            } else if full {
                obj["EXAMPLE"] = json!("ok");
            }
            obj
        }
        _ => return Err(format!("cannot synthesize {rule}").into()),
    })
}

fn keys(v: &Value) -> Result<BTreeSet<String>> {
    Ok(v.as_object()
        .ok_or("expected object")?
        .keys()
        .cloned()
        .collect())
}

#[test]
fn rust_and_schema_agree_on_every_shape() -> Result {
    for (family, (registry, roots)) in families() {
        let root = registry.document(family, roots);
        let schema = Validator::new(&root)?;
        for (name, codec) in registry.codecs {
            for rule in variants(&root["$defs"][name], &root)? {
                let full = sample(&rule, &root, true)?;
                let minimal = sample(&rule, &root, false)?;
                for instance in [&minimal, &full] {
                    schema.validate_def(name, instance)?;
                    let serialized =
                        codec(instance.clone()).map_err(|e| format!("{name}: {e}, {instance}"))?;
                    schema.validate_def(name, &serialized)?;
                    assert_eq!(codec(serialized.clone())?, serialized, "unstable {name}");
                    if instance == &full {
                        assert_eq!(serialized, full, "wire mismatch in {name}");
                    }
                }
                let Some(props) = rule.get("properties") else {
                    continue;
                };
                assert_eq!(
                    keys(&codec(full.clone())?)?,
                    keys(props)?,
                    "properties of {name}"
                );
                let mut required = BTreeSet::new();
                let reject = |v: Value| {
                    assert!(
                        codec(v.clone()).is_err(),
                        "Rust accepted malformed {name}: {v}"
                    );
                    assert!(
                        schema.validate_def(name, &v).is_err(),
                        "schema accepted malformed {name}: {v}"
                    );
                };
                for k in keys(props)? {
                    let mut removed = full.clone();
                    removed.as_object_mut().ok_or("object")?.remove(&k);
                    let missing = codec(removed.clone()).is_err();
                    assert_eq!(
                        missing,
                        schema.validate_def(name, &removed).is_err(),
                        "omitting {name}.{k}"
                    );
                    if missing {
                        required.insert(k.clone());
                    }
                    let mut invalid = full.clone();
                    invalid[&k] = Value::Null;
                    assert_eq!(
                        codec(invalid.clone()).is_err(),
                        schema.validate_def(name, &invalid).is_err(),
                        "null {name}.{k}"
                    );
                    if matches!(k.as_str(), "op" | "mode" | "kind" | "type")
                        && props[&k].get("const").is_some()
                        && !(name.starts_with("ApproverTransport")
                            && name != "ApproverTransportMessage")
                        && name != "CapabilityApprovalPayload"
                    {
                        invalid[&k] = json!("invalid");
                        reject(invalid);
                    } else if k == "ok"
                        && name.ends_with("Response")
                        && name != "FillFailureResponse"
                        && name != "ListForOriginResponse"
                    {
                        // An ack only needs v/id/ok. A toggled failure with extra
                        // fields can therefore also be a valid success.
                        invalid[&k] = json!(full[&k] == false);
                        assert_eq!(
                            codec(invalid.clone()).is_ok(),
                            schema.validate_def(name, &invalid).is_ok(),
                            "flipped ok in {name}"
                        );
                        invalid[&k] = json!("true");
                        reject(invalid);
                    } else if full[&k].is_number() {
                        invalid[&k] = json!(18446744073709551616.0);
                        reject(invalid);
                    }
                }
                let declared: BTreeSet<String> = serde_json::from_value(rule["required"].clone())?;
                assert_eq!(required, declared, "required fields of {name}");
                assert_eq!(keys(&minimal)?, required, "minimal {name}");
                let mut unknown = full.clone();
                unknown["unexpected"] = json!(true);
                assert_eq!(
                    codec(unknown.clone()).is_err(),
                    rule["additionalProperties"] == false,
                    "unknown field in {name}"
                );
                assert_eq!(
                    schema.validate_def(name, &unknown).is_err(),
                    rule["additionalProperties"] == false
                );
            }
        }
    }
    Ok(())
}

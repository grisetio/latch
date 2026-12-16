//! A deliberately closed Draft 2020-12 subset. Check every schema node before
//! looking at the instance, including unused definitions and unselected arms.
use crate::{Result, pattern::Pattern};
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

pub struct Validator<'a> {
    root: &'a Value,
    patterns: BTreeMap<&'a str, Pattern>,
}

fn valid_type(ty: &str) -> bool {
    matches!(
        ty,
        "null" | "boolean" | "object" | "array" | "string" | "number" | "integer"
    )
}

fn has_type(ty: &str, v: &Value) -> bool {
    match ty {
        "null" => v.is_null(),
        "boolean" => v.is_boolean(),
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "number" => v.is_number(),
        "integer" => v.as_f64().is_some_and(|n| n.fract() == 0.0),
        _ => false,
    }
}

// Do not round integral bounds such as u64::MAX through f64.
fn compare(left: &Value, right: &Value) -> Option<Ordering> {
    let integer = |v: &Value| {
        v.as_u64()
            .map(i128::from)
            .or_else(|| v.as_i64().map(i128::from))
    };
    let compare_float = |n: i128, x: f64| {
        n.cmp(&(x as i128))
            .then_with(|| 0.0_f64.partial_cmp(&x.fract()).unwrap_or(Ordering::Equal))
    };
    Some(match (integer(left), integer(right)) {
        (Some(a), Some(b)) => a.cmp(&b),
        (Some(a), None) => compare_float(a, right.as_f64()?),
        (None, Some(b)) => compare_float(b, left.as_f64()?).reverse(),
        (None, None) => left.as_f64()?.partial_cmp(&right.as_f64()?)?,
    })
}

fn equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(_), Value::Number(_)) => compare(a, b) == Some(Ordering::Equal),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| equal(a, b))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len() && a.iter().all(|(k, v)| b.get(k).is_some_and(|w| equal(v, w)))
        }
        _ => a == b,
    }
}

fn unique_strings(v: &Value, predicate: fn(&str) -> bool) -> bool {
    let mut keys = BTreeSet::new();
    v.as_array().is_some_and(|a| {
        a.iter()
            .all(|v| v.as_str().is_some_and(|s| predicate(s) && keys.insert(s)))
    })
}

impl<'a> Validator<'a> {
    pub fn new(root: &'a Value) -> Result<Self> {
        let mut this = Self {
            root,
            patterns: BTreeMap::new(),
        };
        this.check(root, &mut BTreeSet::new(), 0)?;
        Ok(this)
    }

    fn resolve(&self, reference: &str) -> Option<&'a Value> {
        let name = reference.strip_prefix("#/$defs/")?;
        self.root.get("$defs")?.get(name)
    }

    fn check(&mut self, s: &'a Value, path: &mut BTreeSet<&'a str>, depth: usize) -> Result {
        if depth > 128 {
            return Err("schema reference depth exceeded".into());
        }
        if s.is_boolean() {
            return Ok(());
        }
        for (k, v) in s.as_object().ok_or("schema must be an object or boolean")? {
            match k.as_str() {
                "$schema" if depth == 0 && v == "https://json-schema.org/draft/2020-12/schema" => {}
                "$id" if depth == 0 && v.is_string() => (),
                "default" | "title" | "description" | "$comment" => (),
                "$ref" => {
                    let name = v.as_str().ok_or("expected reference string")?;
                    let target = self
                        .resolve(name)
                        .ok_or_else(|| format!("unresolved or unsupported $ref {name}"))?;
                    if !path.insert(name) {
                        return Err("recursive schema references are unsupported".into());
                    }
                    self.check(target, path, depth + 1)?;
                    path.remove(name);
                }
                "$defs" | "properties" => {
                    for child in v.as_object().ok_or("expected map of schemas")?.values() {
                        self.check(child, path, depth + 1)?;
                    }
                }
                "additionalProperties" | "items" => self.check(v, path, depth + 1)?,
                "oneOf" | "anyOf" | "allOf" => {
                    for child in v
                        .as_array()
                        .filter(|a| !a.is_empty())
                        .ok_or("expected nonempty schema array")?
                    {
                        self.check(child, path, depth + 1)?;
                    }
                }
                "pattern" => {
                    let text = v.as_str().ok_or("expected pattern string")?;
                    if !self.patterns.contains_key(text) {
                        self.patterns.insert(text, Pattern::new(text)?);
                    }
                }
                "type"
                    if v.as_str().is_some_and(valid_type)
                        || (v.as_array().is_some_and(|a| !a.is_empty())
                            && unique_strings(v, valid_type)) => {}
                "required" if unique_strings(v, |_| true) => (),
                "const" => (),
                "enum" if v.is_array() => (),
                "minItems" | "minLength" | "maxLength" if v.is_u64() => (),
                "uniqueItems" if v.is_boolean() => (),
                "minimum" | "maximum" if v.is_number() => (),
                _ => return Err(format!("unsupported or malformed schema keyword {k}").into()),
            }
        }
        Ok(())
    }

    pub fn validate(&self, v: &Value) -> Result {
        self.apply(self.root, v)
    }

    pub fn validate_def(&self, name: &str, v: &Value) -> Result {
        let schema = self
            .root
            .get("$defs")
            .and_then(|d| d.get(name))
            .ok_or_else(|| format!("missing definition {name}"))?;
        self.apply(schema, v)
            .map_err(|e| format!("{name}: {e}").into())
    }

    fn apply(&self, s: &Value, v: &Value) -> Result {
        if s == false {
            return Err("rejected by false schema".into());
        }
        if let Some(name) = s.get("$ref").and_then(Value::as_str) {
            self.apply(self.resolve(name).ok_or("invalid reference")?, v)?;
        }
        if let Some(ty) = s.get("type") {
            let accepts = |t: &Value| t.as_str().is_some_and(|t| has_type(t, v));
            if !accepts(ty) && !ty.as_array().is_some_and(|a| a.iter().any(accepts)) {
                return Err("wrong type".into());
            }
        }
        if s.get("const").is_some_and(|c| !equal(c, v)) {
            return Err("const mismatch".into());
        }
        if s.get("enum")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.iter().any(|c| equal(c, v)))
        {
            return Err("unknown enum value".into());
        }
        for op in ["allOf", "anyOf", "oneOf"] {
            if let Some(arms) = s.get(op).and_then(Value::as_array) {
                if op == "allOf" {
                    for arm in arms {
                        self.apply(arm, v)?;
                    }
                } else {
                    let mut matched = arms.iter().filter(|arm| self.apply(arm, v).is_ok());
                    if matched.next().is_none() || (op == "oneOf" && matched.next().is_some()) {
                        return Err(format!("{op} mismatch").into());
                    }
                }
            }
        }
        if let Some(obj) = v.as_object() {
            if let Some(required) = s.get("required").and_then(Value::as_array) {
                for key in required.iter().filter_map(Value::as_str) {
                    if !obj.contains_key(key) {
                        return Err(format!("missing {key}").into());
                    }
                }
            }
            for (key, value) in obj {
                if let Some(rule) = s
                    .get("properties")
                    .and_then(|p| p.get(key))
                    .or_else(|| s.get("additionalProperties"))
                {
                    self.apply(rule, value)
                        .map_err(|e| format!("property {key}: {e}"))?;
                }
            }
        }
        let limit = |k: &str| s.get(k).and_then(Value::as_u64);
        if let Some(items) = v.as_array() {
            if limit("minItems").is_some_and(|n| n > items.len() as u64) {
                return Err("too few items".into());
            }
            if s.get("uniqueItems").and_then(Value::as_bool) == Some(true)
                && items
                    .iter()
                    .enumerate()
                    .any(|(i, a)| items[..i].iter().any(|b| equal(a, b)))
            {
                return Err("duplicate items".into());
            }
            if let Some(rule) = s.get("items") {
                for (i, item) in items.iter().enumerate() {
                    self.apply(rule, item)
                        .map_err(|e| format!("item {i}: {e}"))?;
                }
            }
        }
        if let Some(text) = v.as_str() {
            let n = text.chars().count() as u64;
            if limit("minLength").is_some_and(|min| n < min)
                || limit("maxLength").is_some_and(|max| n > max)
            {
                return Err("invalid length".into());
            }
            if let Some(p) = s.get("pattern").and_then(Value::as_str)
                && !self.patterns[p].matches(text)
            {
                return Err("pattern mismatch".into());
            }
        }
        if v.is_number()
            && (s
                .get("minimum")
                .is_some_and(|m| compare(v, m) == Some(Ordering::Less))
                || s.get("maximum")
                    .is_some_and(|m| compare(v, m) == Some(Ordering::Greater)))
        {
            return Err("number out of range".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn constraints_are_checked_even_in_unused_branches() {
        for invalid in [
            json!({"$defs":{"x":{"format":"uri"}}}),
            json!({"anyOf":[true,{"not":false}]}),
            json!({"properties":{"x":{"minLenght":1}}}),
            json!({"$ref":"#/$defs/nope"}),
            json!({"$defs":{"loop":{"$ref":"#/$defs/loop"}}}),
            json!({"type":"int"}),
        ] {
            assert!(Validator::new(&invalid).is_err());
        }
    }

    #[test]
    fn bounds_composition_and_json_equality() -> Result {
        let schema = json!({"$defs":{"small":{"type":["string","integer"],"minimum":0,"maximum":u64::MAX,"minLength":1,"maxLength":1}},
            "type":"array","minItems":1,"uniqueItems":true,"items":{"$ref":"#/$defs/small"}});
        let v = Validator::new(&schema)?;
        v.validate(&json!(["🍐", u64::MAX, u64::MAX - 1]))?;
        for bad in [
            json!([]),
            json!(["ab"]),
            json!([1.0, 1]),
            json!([-1]),
            json!([18446744073709551616.0]),
        ] {
            assert!(v.validate(&bad).is_err());
        }
        assert!(
            Validator::new(&json!({"oneOf":[true,true]}))?
                .validate(&Value::Null)
                .is_err()
        );
        Ok(())
    }
}

//! A small JSON writer. Keys keep the order they were given and every number
//! has a fixed number of decimals, so equal results give equal bytes.

pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    /// A number and the decimals to print. Not finite values print as `null`.
    Num(f64, usize),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(&'static str, Json)>),
}

impl Json {
    pub fn str(text: impl Into<String>) -> Self {
        Self::Str(text.into())
    }

    pub fn uint(value: usize) -> Self {
        Self::Int(i64::try_from(value).unwrap_or(i64::MAX))
    }

    /// Pretty-printed with two spaces per level and a final newline.
    pub fn render(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, 0);
        out.push('\n');
        out
    }

    fn write(&self, out: &mut String, depth: usize) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
            Self::Int(value) => out.push_str(&value.to_string()),
            Self::Num(value, decimals) => out.push_str(&number(*value, *decimals)),
            Self::Str(text) => quote(out, text),
            Self::Arr(items) if items.is_empty() => out.push_str("[]"),
            Self::Arr(items) => {
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    indent(out, depth + 1);
                    item.write(out, depth + 1);
                    out.push_str(if i + 1 < items.len() { ",\n" } else { "\n" });
                }
                indent(out, depth);
                out.push(']');
            }
            Self::Obj(fields) if fields.is_empty() => out.push_str("{}"),
            Self::Obj(fields) => {
                out.push_str("{\n");
                for (i, (key, value)) in fields.iter().enumerate() {
                    indent(out, depth + 1);
                    quote(out, key);
                    out.push_str(": ");
                    value.write(out, depth + 1);
                    out.push_str(if i + 1 < fields.len() { ",\n" } else { "\n" });
                }
                indent(out, depth);
                out.push('}');
            }
        }
    }
}

fn indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

fn number(value: f64, decimals: usize) -> String {
    if !value.is_finite() {
        return "null".into();
    }
    let text = format!("{value:.decimals$}");
    // A tiny negative number rounds to "-0.000"; JSON readers want "0.000".
    match text.strip_prefix('-') {
        Some(rest) if rest.bytes().all(|b| b == b'0' || b == b'.') => rest.to_string(),
        _ => text,
    }
}

fn quote(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::Json;

    #[test]
    fn renders_fixed_decimals_and_escapes() {
        let value = Json::Obj(vec![
            ("name", Json::str("a \"b\"\n\u{1}")),
            ("x", Json::Num(0.1 + 0.2, 3)),
            ("tiny", Json::Num(-0.0000001, 3)),
            ("bad", Json::Num(f64::NAN, 3)),
            (
                "list",
                Json::Arr(vec![Json::Int(1), Json::Bool(true), Json::Null]),
            ),
            ("empty", Json::Arr(vec![])),
        ]);
        let text = value.render();
        assert!(text.contains("\"name\": \"a \\\"b\\\"\\n\\u0001\""));
        assert!(text.contains("\"x\": 0.300"));
        assert!(text.contains("\"tiny\": 0.000"));
        assert!(text.contains("\"bad\": null"));
        assert!(text.contains("\"empty\": []"));
        assert!(text.ends_with("}\n"));
    }
}

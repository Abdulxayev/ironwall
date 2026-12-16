// SPDX-License-Identifier: MIT OR Apache-2.0

/// Percent-decode up to twice so `%252e%252e` becomes `..`.
pub fn double_decode(input: &str, plus_is_space: bool) -> String {
    let once = percent_decode(input, plus_is_space);
    percent_decode(&once, plus_is_space)
}

pub fn percent_decode(input: &str, plus_is_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' if plus_is_space => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let hex = &input[index + 1..index + 3];
                if let Ok(value) = u8::from_str_radix(hex, 16) {
                    out.push(value);
                    index += 3;
                } else {
                    out.push(b'%');
                    index += 1;
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Lowercase, decode, strip `/* */`, and collapse whitespace. Patterns are written against this form.
pub fn normalize_text(input: &str, plus_is_space: bool) -> String {
    let decoded = double_decode(input, plus_is_space);
    let entities = decode_entities(&decoded);
    let without_nulls: String = entities.chars().filter(|c| *c != '\0').collect();
    let without_comments = strip_block_comments(&without_nulls);
    collapse_ws(&without_comments.to_lowercase())
}

pub fn has_traversal(raw: &str) -> bool {
    let decoded = double_decode(raw, false);
    if decoded.contains('\0') {
        return true;
    }
    let unified = decoded.replace('\\', "/");
    unified.split('/').any(is_dotdot_segment)
}

fn is_dotdot_segment(segment: &str) -> bool {
    let segment = segment.trim();
    segment == ".." || segment.starts_with("..;")
}

fn strip_block_comments(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '/' && chars.get(index + 1) == Some(&'*') {
            index += 2;
            while index + 1 < chars.len() && !(chars[index] == '*' && chars[index + 1] == '/') {
                index += 1;
            }
            if index + 1 < chars.len() {
                index += 2;
            } else {
                index = chars.len();
            }
            out.push(' ');
        } else {
            out.push(chars[index]);
            index += 1;
        }
    }
    out
}

fn collapse_ws(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut previous_space = false;
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !previous_space {
                out.push(' ');
                previous_space = true;
            }
        } else {
            out.push(ch);
            previous_space = false;
        }
    }
    out.trim().to_string()
}

fn decode_entities(input: &str) -> String {
    let mut current = input.to_string();
    for _ in 0..2 {
        current = decode_entities_once(&current);
    }
    current
}

fn decode_entities_once(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '&' {
            if let Some(end) = chars[index + 1..].iter().position(|c| *c == ';') {
                let body: String = chars[index + 1..index + 1 + end].iter().collect();
                if let Some(decoded) = decode_one_entity(&body) {
                    out.push(decoded);
                    index += end + 2;
                    continue;
                }
            }
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

fn decode_one_entity(body: &str) -> Option<char> {
    match body {
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "amp" => Some('&'),
        _ if body.starts_with("#x") || body.starts_with("#X") => {
            u32::from_str_radix(&body[2..], 16)
                .ok()
                .and_then(char::from_u32)
        }
        _ if let Some(rest) = body.strip_prefix('#') => {
            rest.parse::<u32>().ok().and_then(char::from_u32)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn double_encoding_and_comments() {
        assert_eq!(double_decode("%252e%252e/", false), "../");
        assert!(has_traversal("/%2e%2e/%2e%2e/etc/passwd"));
        assert!(has_traversal("/%252e%252e/%252e%252e/etc/passwd"));
        assert!(has_traversal("/files/..\\..\\windows\\win.ini"));
        assert!(!has_traversal("/assets/app.js"));
        assert!(!has_traversal("/search"));
        let normalized = normalize_text("UNION/**/SELECT", false);
        assert_eq!(normalized, "union select");
        assert_eq!(normalize_text("&lt;script&gt;", false), "<script>");
    }
}

//! Enough of JUnit XML to count tests, failures, and errors.

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Counts {
    pub tests: u64,
    pub failures: u64,
    pub errors: u64,
}

pub fn parse_junit(xml: &str) -> Counts {
    let mut totals = Counts::default();
    let mut saw_suite = false;
    let bytes = xml.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'<' {
            index += 1;
            continue;
        }
        let start = index;
        index += 1;
        if index < bytes.len() && (bytes[index] == b'/' || bytes[index] == b'!' || bytes[index] == b'?') {
            continue;
        }
        let name_end = bytes[index..]
            .iter()
            .position(|byte| byte.is_ascii_whitespace() || *byte == b'>' || *byte == b'/')
            .map(|offset| index + offset)
            .unwrap_or(bytes.len());
        let name = &xml[index..name_end];
        let tag_end = bytes[start..].iter().position(|byte| *byte == b'>').map(|offset| start + offset).unwrap_or(bytes.len());
        let tag = &xml[start..=tag_end.min(xml.len().saturating_sub(1))];
        if name == "testsuite" {
            if let Some(tests) = attr(tag, "tests") {
                saw_suite = true;
                totals.tests += tests;
                totals.failures += attr(tag, "failures").unwrap_or(0);
                totals.errors += attr(tag, "errors").unwrap_or(0);
            }
        }
        index = tag_end.saturating_add(1);
    }
    if saw_suite {
        return totals;
    }
    let mut fallback = Counts::default();
    let mut cursor = 0;
    while let Some(found) = xml[cursor..].find("<testcase") {
        fallback.tests += 1;
        let rest = &xml[cursor + found..];
        let close = rest.find("</testcase>").or_else(|| rest.find("/>")).unwrap_or(rest.len());
        let body = &rest[..close];
        if body.contains("<failure") {
            fallback.failures += 1;
        }
        if body.contains("<error") {
            fallback.errors += 1;
        }
        cursor += found + 9;
    }
    fallback
}

fn attr(tag: &str, name: &str) -> Option<u64> {
    let needle = format!("{name}=\"");
    let start = tag.find(&needle)? + needle.len();
    let end = tag[start..].find('"')? + start;
    tag[start..end].parse().ok()
}

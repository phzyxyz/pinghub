//! Check the size and shape of a Caddy export before allocating the routing tree.
//! Serde structs can also accept positional arrays. Those are not Caddy objects.
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use std::fmt;

use super::CaddyConfig;

const MAX_ITEMS: usize = 65_536;
// The supported 16 subroutes each add four containers, plus the outer document.
const MAX_DEPTH: usize = 80;

#[derive(Clone, Copy)]
enum Shape {
    Root,
    Servers,
    Object,
    Objects,
    Strings,
}

struct Check<'a> {
    shape: Shape,
    remaining: &'a mut usize,
    depth: usize,
}

impl Check<'_> {
    fn charge<E: de::Error>(&mut self) -> Result<(), E> {
        *self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or_else(|| E::custom("too many Caddy fields and list entries"))?;
        Ok(())
    }

    fn child(&mut self, shape: Shape) -> Check<'_> {
        Check {
            shape,
            remaining: self.remaining,
            depth: self.depth + 1,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Check<'_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        if self.depth > MAX_DEPTH {
            return Err(de::Error::custom("Caddy routing is nested too deeply"));
        }
        match self.shape {
            Shape::Objects | Shape::Strings => d.deserialize_seq(self),
            _ => d.deserialize_map(self),
        }
    }
}

impl<'de> Visitor<'de> for Check<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a Caddy routing object or list with the expected shape")
    }

    fn visit_map<M: MapAccess<'de>>(mut self, mut map: M) -> Result<(), M::Error> {
        while let Some(key) = map.next_key::<String>()? {
            self.charge()?;
            let shape = match (self.shape, key.as_str()) {
                // Server names are arbitrary and may themselves be field names.
                (Shape::Servers, _) | (Shape::Root, "apps") => Shape::Object,
                (Shape::Object, "servers") => Shape::Servers,
                (Shape::Object, "http" | "tls" | "automatic_https") => Shape::Object,
                (Shape::Object, "listen" | "host" | "path") => Shape::Strings,
                (
                    Shape::Object,
                    "routes" | "handle" | "match" | "upstreams" | "tls_connection_policies",
                ) => Shape::Objects,
                _ => {
                    // Scalar types and unknown fields are checked by the strict schema.
                    // Unused top-level metadata is never materialized.
                    map.next_value::<IgnoredAny>()?;
                    continue;
                }
            };
            map.next_value_seed(self.child(shape))?;
        }
        Ok(())
    }

    fn visit_seq<S: SeqAccess<'de>>(mut self, mut seq: S) -> Result<(), S::Error> {
        loop {
            let more = match self.shape {
                Shape::Strings => seq.next_element::<IgnoredAny>()?.is_some(),
                _ => seq.next_element_seed(self.child(Shape::Object))?.is_some(),
            };
            if !more {
                return Ok(());
            }
            self.charge()?;
        }
    }
}

pub(super) fn parse(text: &str) -> Result<CaddyConfig, String> {
    if text.len() > 2 * 1024 * 1024 {
        return Err("Caddy configuration exceeds the import limit.".into());
    }
    let mut remaining = MAX_ITEMS;
    let mut shape = serde_json::Deserializer::from_str(text);
    let check = Check {
        shape: Shape::Root,
        remaining: &mut remaining,
        depth: 0,
    };
    check
        .deserialize(&mut shape)
        .and_then(|()| shape.end())
        .map_err(|err| {
            format!(
                "Check the Caddy object and list structure at line {}, column {}. Imports allow up to 65,536 fields and list entries combined.",
                err.line(),
                err.column()
            )
        })?;

    // Read from the original bytes so duplicate keys remain visible to the
    // typed visitors. A generic JSON map would silently discard duplicates.
    let mut json = serde_json::Deserializer::from_str(text);
    let input = CaddyConfig::deserialize(&mut json).map_err(|err| format!(
        "Unsupported or invalid Caddy JSON at line {}, column {}. Custom routing and TLS policies including client authentication need manual review.",
        err.line(), err.column()
    ))?;
    json.end()
        .map_err(|_| "Trailing data after the Caddy configuration.")?;
    Ok(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_oversize_input_and_excess_nesting_without_echoing_data() {
        let oversized = " ".repeat(2 * 1024 * 1024 + 1);
        assert!(parse(&oversized).err().unwrap().contains("limit"));
        let text = format!(
            r#"{{"apps":{}{{"secret":"private-value"}}{}}}"#,
            r#"{"http":"#.repeat(MAX_DEPTH),
            "}".repeat(MAX_DEPTH)
        );
        let error = parse(&text).err().unwrap();
        assert!(error.contains("structure"));
        assert!(!error.contains("private-value"));
    }

    #[test]
    fn counts_entries_across_lists_before_materializing_the_config() {
        let input = |n: usize| {
            let listeners = vec!["\":80\""; n].join(",");
            format!(
                r#"{{"apps":{{"http":{{"servers":{{"a":{{"listen":[{listeners}],"routes":[]}},"b":{{"listen":[":81"],"routes":[]}}}}}}}}}}"#
            )
        };
        // Nine fields and one fixed listener across two servers.
        assert!(parse(&input(MAX_ITEMS - 10)).is_ok());
        assert!(parse(&input(MAX_ITEMS - 9)).is_err());
    }
}

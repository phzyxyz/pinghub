// Copyright 2026 Cloudflare, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Modified for Pinghub. HTTP/1 needs the original wire spelling, but a
// second hash table is unnecessary for small sets of distinct fields.
use super::{CaseHeaderName, HMap, HeaderName};
use http::header::{AsHeaderName, MaxSizeReached};

// The value map owns the normalized names. For distinct fields, store only
// wire spellings, in the same order. Even 32 slots use less space than the
// previous 20 pairs. Only reserve the field count we expect to use.
pub(super) const SHORT: usize = 32;

#[derive(Clone, Debug)]
pub(super) enum CaseMap {
    Short(Vec<CaseHeaderName>),
    Indexed(HMap<CaseHeaderName>),
}

impl CaseHeaderName {
    #[inline]
    pub(super) fn matches(&self, name: &HeaderName) -> bool {
        self.as_slice()
            .eq_ignore_ascii_case(name.as_str().as_bytes())
    }
}

impl CaseMap {
    pub(super) fn with_capacity(n: usize) -> Self {
        if n <= SHORT {
            Self::Short(Vec::with_capacity(n))
        } else {
            Self::Indexed(HMap::with_capacity(n))
        }
    }

    // A duplicate needs the indexed map's per-key value chains. Clone
    // normalized names only at promotion. keys() visits each key once,
    // even when the triggering append has already added a second value.
    fn indexed<T>(&mut self, values: &HMap<T>) -> &mut HMap<CaseHeaderName> {
        if let Self::Short(items) = self {
            assert_eq!(items.len(), values.keys_len());
            let mut map = HMap::with_capacity(items.len() + 1);
            for (key, wire) in values.keys().zip(items.drain(..)) {
                assert!(wire.matches(key), "header order changed");
                map.insert(key.clone(), wire);
            }
            *self = Self::Indexed(map);
        }
        let Self::Indexed(map) = self else {
            unreachable!()
        };
        map
    }

    pub(super) fn try_reserve(&mut self, extra: usize) -> Result<(), MaxSizeReached> {
        match self {
            Self::Short(items) => {
                items.reserve_exact(extra.min(SHORT - items.len()));
                Ok(())
            }
            Self::Indexed(map) => map.try_reserve(extra),
        }
    }

    #[inline]
    pub(super) fn append_field<T>(
        &mut self,
        values: &mut HMap<T>,
        name: HeaderName,
        wire: CaseHeaderName,
        value: T,
    ) -> Result<bool, MaxSizeReached> {
        if let Self::Short(items) = self {
            if items.len() < SHORT {
                if !values.try_append(name, value)? {
                    items.push(wire);
                    return Ok(false);
                }
                let key = values
                    .keys()
                    .find(|key| wire.matches(key))
                    .expect("just appended a duplicate field");
                self.indexed(values).try_append(key.clone(), wire)?;
                return Ok(true);
            }
        }
        let names = self.indexed(values);
        let repeated = values.try_append(name.clone(), value)?;
        names.try_append(name, wire)?;
        Ok(repeated)
    }

    #[inline]
    pub(super) fn insert_field<T>(
        &mut self,
        values: &mut HMap<T>,
        name: HeaderName,
        wire: CaseHeaderName,
        value: T,
    ) -> Result<(), MaxSizeReached> {
        if let Self::Short(items) = self {
            if items.len() < SHORT {
                if values.try_insert(name, value)?.is_none() {
                    items.push(wire);
                } else {
                    let old = items
                        .iter_mut()
                        .find(|old| old.as_slice().eq_ignore_ascii_case(wire.as_slice()))
                        .expect("just replaced an existing field");
                    *old = wire;
                }
                return Ok(());
            }
        }
        self.indexed(values).try_insert(name.clone(), wire)?;
        values.try_insert(name, value)?;
        Ok(())
    }

    // HeaderMap 1.5 fills a removed slot with the final key. Scan at most
    // SHORT entries and keep checking every key when writing to the wire.
    pub(super) fn remove<'a, T, N: ?Sized>(&mut self, name: &'a N, values: &HMap<T>)
    where
        &'a N: 'a + AsHeaderName,
    {
        match self {
            Self::Short(items) => {
                let slot = items
                    .iter()
                    .zip(values.keys())
                    .position(|(wire, after)| !wire.matches(after))
                    .unwrap_or(values.keys_len());
                items.swap_remove(slot);
            }
            Self::Indexed(map) => {
                map.remove(name);
            }
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &CaseHeaderName> {
        let (flat, indexed) = match self {
            Self::Short(items) => (items.as_slice(), None),
            Self::Indexed(map) => (&[][..], Some(map)),
        };
        flat.iter()
            .chain(indexed.into_iter().flat_map(|m| m.values()))
    }
}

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

// A browser request plus seven forwarding fields fits in this bound.
// Capacity is still based on the observed field count, never preallocated
// at the upper limit. Repeated keys promote regardless of count.
pub(super) const SHORT: usize = 20;

#[derive(Clone, Debug)]
pub(super) enum CaseMap {
    Short(Vec<(HeaderName, CaseHeaderName)>),
    Indexed(HMap<CaseHeaderName>),
}

impl CaseMap {
    pub(super) fn with_capacity(n: usize) -> Self {
        if n <= SHORT {
            Self::Short(Vec::with_capacity(n))
        } else {
            Self::Indexed(HMap::with_capacity(n))
        }
    }

    // Promote before a duplicate append. The ordinary map then manages
    // repeated values, replacement and removal together with their order.
    fn indexed(&mut self) -> &mut HMap<CaseHeaderName> {
        if let Self::Short(items) = self {
            let mut map = HMap::with_capacity(items.len() + 1);
            for (key, spelling) in items.drain(..) {
                map.insert(key, spelling);
            }
            *self = Self::Indexed(map);
        }
        let Self::Indexed(map) = self else {
            unreachable!()
        };
        map
    }

    pub(super) fn try_reserve(&mut self, extra: usize) -> Result<(), MaxSizeReached> {
        if let Self::Short(items) = self {
            if extra <= SHORT - items.len() {
                items.reserve_exact(extra);
                return Ok(());
            }
        }
        self.indexed().try_reserve(extra)
    }

    // Use the value map's occupied flag. New keys require no second
    // linear search. Promote a repeated name before adding its spelling.
    #[inline]
    pub(super) fn append_field<T>(
        &mut self,
        values: &mut HMap<T>,
        name: HeaderName,
        wire: CaseHeaderName,
        value: T,
    ) -> Result<bool, MaxSizeReached> {
        let repeated = values.try_append(name.clone(), value)?;
        if let Self::Short(items) = self {
            if !repeated && items.len() < SHORT {
                items.push((name, wire));
                return Ok(false);
            }
        }
        self.indexed().try_append(name, wire)?;
        Ok(repeated)
    }

    // On small maps the value table already distinguishes insertion from
    // replacement. Avoid scanning the spellings for every new field. Keep
    // the normal fallible path for promotions and indexed maps.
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
                if values.try_insert(name.clone(), value)?.is_none() {
                    items.push((name, wire));
                } else {
                    self.try_insert(name, wire)?;
                }
                return Ok(());
            }
        }
        self.try_insert(name.clone(), wire)?;
        values.try_insert(name, value)?;
        Ok(())
    }

    pub(super) fn try_insert(
        &mut self,
        name: HeaderName,
        wire: CaseHeaderName,
    ) -> Result<(), MaxSizeReached> {
        if let Self::Short(items) = self {
            if let Some((_, old)) = items.iter_mut().find(|(k, _)| k == &name) {
                *old = wire;
                return Ok(());
            }
            if items.len() < SHORT {
                items.push((name, wire));
                return Ok(());
            }
        }
        self.indexed().try_insert(name, wire).map(|_| ())
    }

    // Called only after a successful value removal. HeaderMap 1.5 swaps
    // the last key into the vacated slot. Match that slot, retaining the
    // key checks performed when serializing. Never scan more than SHORT.
    pub(super) fn remove<'a, T, N: ?Sized>(&mut self, name: &'a N, values: &HMap<T>)
    where
        &'a N: 'a + AsHeaderName,
    {
        match self {
            Self::Short(items) => {
                let slot = items
                    .iter()
                    .zip(values.keys())
                    .position(|((before, _), after)| before != after)
                    .unwrap_or(values.keys_len());
                items.swap_remove(slot);
            }
            Self::Indexed(map) => {
                map.remove(name);
            }
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&HeaderName, &CaseHeaderName)> {
        let (flat, indexed) = match self {
            Self::Short(items) => (items.as_slice(), None),
            Self::Indexed(map) => (&[][..], Some(map)),
        };
        flat.iter()
            .map(|(name, wire)| (name, wire))
            .chain(indexed.into_iter().flat_map(|m| m.iter()))
    }
}

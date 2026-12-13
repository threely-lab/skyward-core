use std::mem::size_of_val;

#[derive(Debug, Default)]
pub(crate) struct Domains {
    text: Box<str>,
    ends: Box<[usize]>,
}

impl Domains {
    pub(crate) fn new(mut values: Vec<String>) -> Self {
        values.sort_unstable();
        values.dedup();
        let mut text = String::with_capacity(values.iter().map(String::len).sum());
        let mut ends = Vec::with_capacity(values.len());
        for value in values {
            text.push_str(&value);
            ends.push(text.len());
        }
        Self { text: text.into_boxed_str(), ends: ends.into_boxed_slice() }
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        self.text.len() + size_of_val(&*self.ends)
    }

    pub(crate) fn contains(&self, host: &str) -> bool {
        let mut low = 0;
        let mut high = self.ends.len();
        while low < high {
            let mid = low + (high - low) / 2;
            let start = if mid == 0 { 0 } else { self.ends[mid - 1] };
            match self.text[start..self.ends[mid]].cmp(host) {
                std::cmp::Ordering::Less => low = mid + 1,
                std::cmp::Ordering::Greater => high = mid,
                std::cmp::Ordering::Equal => return true,
            }
        }
        false
    }

    pub(crate) fn matches_subdomain(&self, host: &str) -> bool {
        !self.ends.is_empty() && host.match_indices('.').any(|(i, _)| self.contains(&host[i + 1..]))
    }
}

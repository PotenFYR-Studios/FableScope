use serde::{Deserialize, Serialize};

const FNV_OFFSET: u64 = 0xCBF2_9CE4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01B3;

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn tokens(input: &str) -> Vec<&str> {
    input
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .collect()
}

/// 64-bit SimHash over case-insensitive alphanumeric tokens.
pub fn simhash(input: &str) -> u64 {
    let hashes: Vec<u64> = tokens(input)
        .into_iter()
        .map(|token| fnv1a(token.to_ascii_lowercase().as_bytes()))
        .collect();
    if hashes.is_empty() {
        return 0;
    }
    let mut result = 0u64;
    for bit in 0..64 {
        let votes: i64 = hashes
            .iter()
            .map(|hash| if (hash >> bit) & 1 == 1 { 1 } else { -1 })
            .sum();
        if votes > 0 {
            result |= 1u64 << bit;
        }
    }
    result
}

pub fn hamming_distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

pub fn simhash_similarity(a: u64, b: u64) -> f64 {
    1.0 - hamming_distance(a, b) as f64 / 64.0
}

/// MinHash-ish signature: the `k` smallest distinct token hashes, sorted.
pub fn minhash_signature(input: &str, k: usize) -> Vec<u64> {
    let mut hashes: Vec<u64> = tokens(input)
        .into_iter()
        .map(|token| fnv1a(token.to_ascii_lowercase().as_bytes()))
        .collect();
    hashes.sort_unstable();
    hashes.dedup();
    hashes.truncate(k);
    hashes
}

/// Jaccard estimate from two signatures. Two empty sets are considered equal.
pub fn jaccard_estimate(a: &[u64], b: &[u64]) -> f64 {
    let union: std::collections::BTreeSet<u64> = a.iter().chain(b).copied().collect();
    if union.is_empty() {
        return 1.0;
    }
    let left: std::collections::BTreeSet<u64> = a.iter().copied().collect();
    let right: std::collections::BTreeSet<u64> = b.iter().copied().collect();
    left.intersection(&right).count() as f64 / union.len() as f64
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentFingerprint {
    pub simhash: u64,
    pub minhash: Vec<u64>,
    pub token_count: usize,
}

impl ContentFingerprint {
    pub fn new(input: &str, minhash_size: usize) -> Self {
        Self {
            simhash: simhash(input),
            minhash: minhash_signature(input, minhash_size),
            token_count: tokens(input).len(),
        }
    }

    /// Mean of the SimHash and MinHash similarity estimates, in `[0, 1]`.
    pub fn similarity(&self, other: &Self) -> f64 {
        let minhash = jaccard_estimate(&self.minhash, &other.minhash);
        (simhash_similarity(self.simhash, other.simhash) + minhash) / 2.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simhash_is_deterministic_and_empty_is_zero() {
        assert_eq!(simhash("Alpha Beta! Gamma"), simhash("alpha beta gamma"));
        assert_eq!(simhash(""), 0);
        assert_eq!(simhash("!!! ???"), 0);
        assert_eq!(hamming_distance(0b1010, 0b1000), 1);
    }

    #[test]
    fn simhash_similarity_for_related_content_is_high() {
        let a = simhash("the quick brown fox jumps over the lazy dog");
        let b = simhash("the quick brown fox jumps over the lazy cat");
        let unrelated = simhash("database admin panel export credentials");
        assert_eq!(simhash_similarity(a, a), 1.0);
        assert!(simhash_similarity(a, b) > 0.6);
        assert!(simhash_similarity(a, b) > simhash_similarity(a, unrelated));
    }

    #[test]
    fn minhash_signature_is_sorted_unique_and_size_bounded() {
        let signature = minhash_signature("alpha beta alpha gamma", 8);
        let mut sorted = signature.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(signature, sorted);
        assert_eq!(signature.len(), 3);
        assert!(minhash_signature("alpha", 0).is_empty());
    }

    #[test]
    fn jaccard_estimate_handles_identical_disjoint_and_empty() {
        let a = minhash_signature("alpha beta gamma", 8);
        assert_eq!(jaccard_estimate(&a, &a), 1.0);
        let b = minhash_signature("delta epsilon zeta", 8);
        assert_eq!(jaccard_estimate(&a, &b), 0.0);
        assert_eq!(jaccard_estimate(&[], &[]), 1.0);
        let shared = minhash_signature("alpha beta delta", 8);
        let overlap = jaccard_estimate(&a, &shared);
        assert!(overlap > 0.0 && overlap < 1.0);
    }

    #[test]
    fn content_fingerprint_combines_both_estimates() {
        let a = ContentFingerprint::new("alpha beta gamma", 8);
        let b = ContentFingerprint::new("alpha beta gamma", 8);
        let c = ContentFingerprint::new("unrelated words here", 8);
        assert_eq!(a, b);
        assert_eq!(a.token_count, 3);
        assert_eq!(a.similarity(&b), 1.0);
        assert!(a.similarity(&c) < a.similarity(&b));
    }
}

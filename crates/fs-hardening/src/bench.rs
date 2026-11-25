//! Dependency-free benchmark-style helper for scope matching.
//!
//! It reports wall-clock elapsed time only; it is not a statistical benchmark
//! and does not require criterion.

use crate::checks::scope_matches;
use std::hint::black_box;
use std::time::{Duration, Instant};

/// Timing result for [`bench_scope_matches`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BenchResult {
    pub iterations: usize,
    pub pairs: usize,
    pub matches: usize,
    pub elapsed: Duration,
}

/// Runs `iterations` passes over every `(entry, value)` pair and returns the
/// elapsed time. The `matches` counter keeps the work observable so the
/// optimizer cannot elide the loop.
pub fn bench_scope_matches(
    entries: &[String],
    values: &[String],
    iterations: usize,
) -> BenchResult {
    let start = Instant::now();
    let mut matches = 0usize;
    for _ in 0..iterations {
        for entry in entries {
            for value in values {
                if scope_matches(black_box(entry), black_box(value)) {
                    matches = matches.saturating_add(1);
                }
            }
        }
    }
    BenchResult {
        iterations,
        pairs: entries.len().saturating_mul(values.len()),
        matches,
        elapsed: start.elapsed(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzz::scope_corpus;

    #[test]
    fn bench_reports_deterministic_counts() {
        let entries = scope_corpus(5, 4);
        let values = vec!["example.com".into(), "https://api.example.com/x".into()];
        let result = bench_scope_matches(&entries, &values, 3);
        assert_eq!(result.iterations, 3);
        assert_eq!(result.pairs, 8);
        assert_eq!(
            result.matches,
            bench_scope_matches(&entries, &values, 3).matches
        );
        assert_eq!(bench_scope_matches(&[], &values, 10).matches, 0);
    }
}

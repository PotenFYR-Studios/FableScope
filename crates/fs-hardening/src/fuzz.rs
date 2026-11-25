//! Deterministic, seeded generators and corpora.
//!
//! These are small hand-written generators: the same seed and configuration
//! always produce the same values, so failures can be replayed without an
//! external property-testing framework.

use crate::checks::{
    FuzzSummary, check_json_payload, check_scope_string, check_wordlist_line, normalize_scope,
    redact_json_payload, sanitize_wordlist_line, scope_matches, truncate_utf8,
};
use serde_json::{Map, Value};

/// A tiny xorshift64 generator used by every generator in this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeededRng {
    state: u64,
}

impl SeededRng {
    /// Creates a generator from a numeric seed. Zero is remapped to a
    /// non-zero state because xorshift64 has a fixed point at zero.
    pub fn new(seed: u64) -> Self {
        let state = if seed == 0 {
            0x2545_F491_4F6C_DD1D
        } else {
            seed
        };
        Self { state }
    }

    /// Creates a generator from arbitrary text (FNV-1a hashed to `u64`).
    pub fn from_seed_str(text: &str) -> Self {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for byte in text.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        Self::new(hash)
    }

    /// Returns the next raw `u64`.
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    /// Returns a value in `0..n` (or zero when `n == 0`).
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }

    /// Returns a coin flip.
    pub fn flip(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }

    /// Picks an element, or `None` for an empty slice.
    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> Option<&'a T> {
        if items.is_empty() {
            None
        } else {
            Some(&items[self.below(items.len())])
        }
    }
}

/// Hard ceilings applied by every generator, even when a caller supplies a
/// larger public configuration. These keep fuzz corpora cheap and bounded.
pub const MAX_GENERATED_LEN: usize = 4 * 1024;
pub const MAX_GENERATED_ITEMS: usize = 32;
pub const MAX_GENERATED_DEPTH: u8 = 8;
pub const MAX_GENERATED_CASES: usize = 100_000;

/// Bounds applied by all generators so corpora stay cheap to check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeneratorConfig {
    pub max_len: usize,
    pub max_depth: u8,
    pub max_items: usize,
}

impl Default for GeneratorConfig {
    fn default() -> Self {
        Self {
            max_len: 96,
            max_depth: 4,
            max_items: 8,
        }
    }
}

impl GeneratorConfig {
    /// Clamps every field to a safe ceiling before generation.
    pub fn bounded(&self) -> Self {
        Self {
            max_len: self.max_len.min(MAX_GENERATED_LEN),
            max_depth: self.max_depth.min(MAX_GENERATED_DEPTH),
            max_items: self.max_items.min(MAX_GENERATED_ITEMS),
        }
    }
}

const HOSTS: &[&str] = &[
    "example.com",
    "api.example.com",
    "10.0.0.1",
    "localhost",
    "sub.domain.example.org",
    "xn--bcher-kva.example",
];
const SCOPE_SHAPES: usize = 10;
const JSON_SHAPES: usize = 7;
const WORDLIST_SHAPES: usize = 8;

/// Generates one scope string, mixing valid and hostile shapes.
pub fn gen_scope_string(rng: &mut SeededRng, cfg: &GeneratorConfig) -> String {
    let bounded = cfg.bounded();
    let cfg = &bounded;
    let host = *rng.pick(HOSTS).unwrap_or(&"example.com");
    match rng.below(SCOPE_SHAPES) {
        0 => String::new(),
        1 => "  \t ".to_string(),
        2 => host.to_string(),
        3 => format!("*.{host}"),
        4 => format!("10.{}.0.0/{}", rng.below(256), rng.below(33)),
        5 => format!(
            "https://{host}:{}/path?q={}",
            1024 + rng.below(5000),
            rng.below(99)
        ),
        6 => format!("[::1]:{}", rng.below(65536)),
        7 => format!("{host}\u{0000}admin"),
        8 => "../etc/passwd".to_string(),
        _ => "a".repeat(cfg.max_len),
    }
}

/// Generates one JSON string with quotes, escapes, unicode and control bytes.
pub fn gen_json_string(rng: &mut SeededRng, cfg: &GeneratorConfig) -> String {
    let bounded = cfg.bounded();
    let cfg = &bounded;
    const TOKENS: &[&str] = &[
        "",
        "plain",
        "hello world",
        "quote\"and\\slash",
        "line\nbreak",
        "\u{0000}nul",
        "héllo-世界",
        "Bearer abcdef0123456789",
        "api_key",
        "password",
    ];
    let mut out = String::new();
    let pieces = 1 + rng.below(3);
    for _ in 0..pieces {
        if let Some(token) = rng.pick(TOKENS) {
            out.push_str(token);
        }
        if out.len() >= cfg.max_len {
            break;
        }
    }
    truncate_utf8(&out, cfg.max_len)
}

/// Generates an arbitrary JSON value with bounded depth and size.
pub fn gen_json_value(rng: &mut SeededRng, cfg: &GeneratorConfig, depth: u8) -> Value {
    let bounded = cfg.bounded();
    let cfg = &bounded;
    if depth >= cfg.max_depth {
        return Value::String(gen_json_string(rng, cfg));
    }
    match rng.below(JSON_SHAPES) {
        0 => Value::Null,
        1 => Value::Bool(rng.flip()),
        2 => Value::from(rng.below(1_000_000) as u64),
        3 => Value::from(rng.below(100_000) as f64 / 100.0),
        4 => Value::String(gen_json_string(rng, cfg)),
        5 => {
            let mut items = Vec::new();
            for _ in 0..rng.below(cfg.max_items.saturating_add(1)) {
                items.push(gen_json_value(rng, cfg, depth + 1));
            }
            Value::Array(items)
        }
        _ => {
            let mut map = Map::new();
            for i in 0..rng.below(cfg.max_items.saturating_add(1)) {
                let key = if i == 0 && rng.flip() {
                    "api_key".to_string()
                } else {
                    format!("k{i}_{}", gen_json_string(rng, cfg))
                };
                map.insert(key, gen_json_value(rng, cfg, depth + 1));
            }
            Value::Object(map)
        }
    }
}

/// Generates a JSON object resembling an evidence/tool payload.
pub fn gen_json_payload(rng: &mut SeededRng, cfg: &GeneratorConfig) -> Value {
    let mut map = Map::new();
    map.insert("scope".into(), Value::String(gen_scope_string(rng, cfg)));
    map.insert("token".into(), Value::String(gen_json_string(rng, cfg)));
    map.insert("findings".into(), gen_json_value(rng, cfg, 1));
    map.insert("note".into(), Value::String(gen_json_string(rng, cfg)));
    Value::Object(map)
}

/// Generates one wordlist line, including whitespace/control/hostile cases.
pub fn gen_wordlist_line(rng: &mut SeededRng, cfg: &GeneratorConfig) -> String {
    let bounded = cfg.bounded();
    let cfg = &bounded;
    let word = *rng.pick(HOSTS).unwrap_or(&"admin");
    let line = match rng.below(WORDLIST_SHAPES) {
        0 => String::new(),
        1 => word.to_string(),
        2 => format!("{word}:{}", gen_json_string(rng, cfg)),
        3 => format!("# comment {word}"),
        4 => format!("{word}\t\tshadowed"),
        5 => format!("{word}\u{0001}tail"),
        6 => format!("../{word}"),
        _ => "w".repeat(cfg.max_len),
    };
    truncate_utf8(&line, cfg.max_len)
}

/// Builds a reproducible scope-string corpus.
pub fn scope_corpus(seed: u64, cases: usize) -> Vec<String> {
    let cases = cases.min(MAX_GENERATED_CASES);
    let cfg = GeneratorConfig::default();
    let mut rng = SeededRng::new(seed);
    (0..cases)
        .map(|_| gen_scope_string(&mut rng, &cfg))
        .collect()
}

/// Builds a reproducible JSON payload corpus.
pub fn json_corpus(seed: u64, cases: usize) -> Vec<Value> {
    let cases = cases.min(MAX_GENERATED_CASES);
    let cfg = GeneratorConfig::default();
    let mut rng = SeededRng::new(seed);
    (0..cases)
        .map(|_| gen_json_payload(&mut rng, &cfg))
        .collect()
}

/// Builds a reproducible wordlist-line corpus.
pub fn wordlist_corpus(seed: u64, cases: usize) -> Vec<String> {
    let cases = cases.min(MAX_GENERATED_CASES);
    let cfg = GeneratorConfig::default();
    let mut rng = SeededRng::new(seed);
    (0..cases)
        .map(|_| gen_wordlist_line(&mut rng, &cfg))
        .collect()
}

/// Runs every checker over freshly generated values and records invariant
/// violations. Hostile inputs are expected to be *rejected* by the checkers;
/// a failure here means a checker was nondeterministic, panicked, or broke an
/// idempotence/round-trip invariant.
pub fn fuzz_no_panics(seed: u64, cases: usize) -> FuzzSummary {
    let cases = cases.min(MAX_GENERATED_CASES);
    let cfg = GeneratorConfig::default();
    let mut rng = SeededRng::new(seed);
    let mut summary = FuzzSummary {
        cases,
        ..FuzzSummary::default()
    };

    for index in 0..cases {
        let scope = gen_scope_string(&mut rng, &cfg);
        let json = gen_json_payload(&mut rng, &cfg);
        let line = gen_wordlist_line(&mut rng, &cfg);
        summary.checks += 3;

        let scope_result = std::panic::catch_unwind(|| {
            (
                check_scope_string(&scope),
                check_scope_string(&scope),
                scope_matches(&scope, &scope),
                normalize_scope(&normalize_scope(&scope)),
            )
        });
        match scope_result {
            Ok((first, second, matched, normalized)) => {
                if first != second {
                    summary
                        .failures
                        .push(format!("scope {index}: nondeterministic check"));
                }
                if normalize_scope(&normalized) != normalized {
                    summary
                        .failures
                        .push(format!("scope {index}: normalize not idempotent"));
                }
                if matched != scope_matches(&scope, &scope) {
                    summary
                        .failures
                        .push(format!("scope {index}: matcher nondeterministic"));
                }
                if !first.issues.is_empty() {
                    summary.rejected += 1;
                }
            }
            Err(_) => summary.failures.push(format!("scope {index}: panicked")),
        }

        let json_result = std::panic::catch_unwind(|| {
            let encoded = serde_json::to_string(&json).expect("generated JSON serializes");
            let decoded: Value = serde_json::from_str(&encoded).expect("generated JSON parses");
            let redacted = redact_json_payload(&json);
            let redacted_twice = redact_json_payload(&redacted);
            (
                check_json_payload(&json),
                check_json_payload(&json),
                decoded,
                redacted,
                redacted_twice,
            )
        });
        match json_result {
            Ok((first, second, decoded, redacted, redacted_twice)) => {
                if first != second {
                    summary
                        .failures
                        .push(format!("json {index}: nondeterministic check"));
                }
                if decoded != json {
                    summary
                        .failures
                        .push(format!("json {index}: round-trip changed payload"));
                }
                if redacted != redacted_twice {
                    summary
                        .failures
                        .push(format!("json {index}: redaction not idempotent"));
                }
                if !first.issues.is_empty() {
                    summary.rejected += 1;
                }
            }
            Err(_) => summary.failures.push(format!("json {index}: panicked")),
        }

        let line_result = std::panic::catch_unwind(|| {
            (
                check_wordlist_line(&line),
                check_wordlist_line(&line),
                sanitize_wordlist_line(&sanitize_wordlist_line(&line)),
            )
        });
        match line_result {
            Ok((first, second, sanitized_twice)) => {
                if first != second {
                    summary
                        .failures
                        .push(format!("wordlist {index}: nondeterministic check"));
                }
                if sanitize_wordlist_line(&sanitized_twice) != sanitized_twice {
                    summary
                        .failures
                        .push(format!("wordlist {index}: sanitize not idempotent"));
                }
                if !first.issues.is_empty() {
                    summary.rejected += 1;
                }
            }
            Err(_) => summary.failures.push(format!("wordlist {index}: panicked")),
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_reproduces_every_corpus() {
        assert_eq!(scope_corpus(42, 64), scope_corpus(42, 64));
        assert_eq!(json_corpus(42, 64), json_corpus(42, 64));
        assert_eq!(wordlist_corpus(42, 64), wordlist_corpus(42, 64));
        assert_ne!(scope_corpus(42, 32), scope_corpus(43, 32));
        assert_eq!(
            SeededRng::from_seed_str("abc"),
            SeededRng::from_seed_str("abc")
        );
    }

    #[test]
    fn seeded_corpora_never_panic_or_break_invariants() {
        for seed in [0u64, 1, 7, 1234, u64::MAX] {
            let summary = fuzz_no_panics(seed, 128);
            assert!(summary.is_ok(), "seed {seed}: {:?}", summary.failures);
            assert_eq!(summary.cases, 128);
            assert_eq!(summary.checks, 128 * 3);
        }
    }

    #[test]
    fn generators_respect_config_bounds() {
        let cfg = GeneratorConfig {
            max_len: 12,
            max_depth: 2,
            max_items: 2,
        };
        let mut rng = SeededRng::new(9);
        for _ in 0..64 {
            assert!(gen_json_string(&mut rng, &cfg).chars().count() <= 12);
            assert!(gen_wordlist_line(&mut rng, &cfg).chars().count() <= 12);
            let value = gen_json_value(&mut rng, &cfg, 0);
            assert!(crate::checks::json_depth(&value) <= cfg.max_depth as usize + 1);
            let _ = check_json_payload(&value);
        }

        let unbounded = GeneratorConfig {
            max_len: usize::MAX,
            max_depth: u8::MAX,
            max_items: usize::MAX,
        };
        let bounded = unbounded.bounded();
        assert_eq!(bounded.max_len, MAX_GENERATED_LEN);
        assert_eq!(bounded.max_depth, MAX_GENERATED_DEPTH);
        assert_eq!(bounded.max_items, MAX_GENERATED_ITEMS);
        let value = gen_json_value(&mut rng, &unbounded, 0);
        assert!(crate::checks::json_depth(&value) <= MAX_GENERATED_DEPTH as usize + 1);
    }
}

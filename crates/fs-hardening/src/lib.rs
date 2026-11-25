//! Deterministic fuzz/property harnesses, installer validation and a small
//! scope-match benchmark helper.
//!
//! Everything here is offline and non-executing: no module in this crate
//! launches installers, opens sockets or connects to a database.

pub mod bench;
pub mod checks;
pub mod fuzz;
pub mod installer;

pub use bench::{BenchResult, bench_scope_matches};
pub use checks::{
    CheckResult, FuzzSummary, MAX_JSON_BYTES, MAX_JSON_DEPTH, MAX_JSON_KEYS, MAX_SCOPE_LEN,
    MAX_WORDLIST_LEN, REDACTED, check_json_payload, check_scope_string, check_wordlist_line,
    json_depth, normalize_scope, redact_json_payload, sanitize_wordlist_line, scope_matches,
    truncate_utf8,
};
pub use fuzz::{
    GeneratorConfig, SeededRng, fuzz_no_panics, gen_json_payload, gen_json_string, gen_json_value,
    gen_scope_string, gen_wordlist_line, json_corpus, scope_corpus, wordlist_corpus,
};
pub use installer::{
    InstallerArtifact, InstallerCheck, InstallerFile, InstallerManifest,
    default_forbidden_patterns, sha256_hex, validate_installer, validate_installer_dir,
};

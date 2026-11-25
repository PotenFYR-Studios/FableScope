//! Deterministic, local ML-inspired helpers for FableScope.
//!
//! All algorithms are pure (apart from explicitly seeded models), require no
//! network access, and are safe to unit test with fixed inputs.

pub mod anomaly;
pub mod error;
pub mod feedback;
pub mod fingerprint;
pub mod priority;
pub mod ranking;
pub mod rng;
pub mod tech;

pub use anomaly::{
    AnomalyConfig, AnomalyScore, MAD_SCALE, Observation, mad, mean, median, modified_z_score,
    score as anomaly_score, score_series, stddev, z_score,
};
pub use error::{MlError, Result};
pub use feedback::{FeedbackModel, SignalFeedback};
pub use fingerprint::{
    ContentFingerprint, hamming_distance, jaccard_estimate, minhash_signature, simhash,
    simhash_similarity,
};
pub use priority::{ArmStats, PriorityModel, SelectionPolicy};
pub use ranking::{Candidate, RankedCandidate, rank, rank_top};
pub use rng::DeterministicRng;
pub use tech::{TechRule, detect as detect_tech, detect_default};

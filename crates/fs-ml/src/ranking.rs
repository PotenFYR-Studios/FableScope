use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A finding or asset with a base score and named signal values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Candidate {
    pub id: String,
    pub base_score: f64,
    pub signals: BTreeMap<String, f64>,
}

impl Candidate {
    pub fn new(id: impl Into<String>, base_score: f64) -> Self {
        Self {
            id: id.into(),
            base_score,
            signals: BTreeMap::new(),
        }
    }

    pub fn with_signal(mut self, key: impl Into<String>, value: f64) -> Self {
        self.signals.insert(key.into(), value);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RankedCandidate {
    pub id: String,
    pub score: f64,
    pub reasons: Vec<String>,
}

/// Score = base + sum(signal * weight). Reasons are emitted in signal-name
/// order; ties are broken by id so results are stable across runs.
pub fn rank(candidates: &[Candidate], weights: &BTreeMap<String, f64>) -> Vec<RankedCandidate> {
    let mut ranked: Vec<RankedCandidate> = candidates
        .iter()
        .map(|candidate| {
            let mut score = candidate.base_score;
            let mut reasons = vec![format!("base={:.2}", candidate.base_score)];
            for (name, value) in &candidate.signals {
                let weight = weights.get(name).copied().unwrap_or(0.0);
                if weight == 0.0 {
                    continue;
                }
                let contribution = value * weight;
                score += contribution;
                reasons.push(format!("{name}={contribution:+.2}"));
            }
            RankedCandidate {
                id: candidate.id.clone(),
                score,
                reasons,
            }
        })
        .collect();
    ranked.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
    ranked
}

pub fn rank_top(
    candidates: &[Candidate],
    weights: &BTreeMap<String, f64>,
    limit: usize,
) -> Vec<RankedCandidate> {
    let mut ranked = rank(candidates, weights);
    ranked.truncate(limit);
    ranked
}

#[cfg(test)]
mod tests {
    use super::*;

    fn weights() -> BTreeMap<String, f64> {
        BTreeMap::from([
            ("anomaly".to_string(), 2.0),
            ("fp".to_string(), -1.5),
            ("fingerprint".to_string(), 0.5),
        ])
    }

    #[test]
    fn ranks_by_weighted_score_with_reasons() {
        let candidates = vec![
            Candidate::new("low", 10.0).with_signal("anomaly", 1.0),
            Candidate::new("high", 10.0)
                .with_signal("anomaly", 2.0)
                .with_signal("fingerprint", 0.4),
        ];
        let ranked = rank(&candidates, &weights());
        assert_eq!(ranked[0].id, "high");
        assert_eq!(ranked[0].score, 14.2);
        assert_eq!(
            ranked[0].reasons,
            vec!["base=10.00", "anomaly=+4.00", "fingerprint=+0.20"]
        );
        assert_eq!(ranked[1].id, "low");
    }

    #[test]
    fn negative_weights_penalize_false_positive_signals() {
        let candidates = vec![Candidate::new("maybe", 50.0).with_signal("fp", 1.0)];
        let ranked = rank(&candidates, &weights());
        assert_eq!(ranked[0].score, 48.5);
        assert_eq!(ranked[0].reasons, vec!["base=50.00", "fp=-1.50"]);
    }

    #[test]
    fn ties_break_by_id_and_unknown_signals_are_ignored() {
        let candidates = vec![
            Candidate::new("b", 5.0).with_signal("unknown", 9.0),
            Candidate::new("a", 5.0),
        ];
        let ranked = rank(&candidates, &weights());
        assert_eq!(ranked[0].id, "a");
        assert_eq!(ranked[1].id, "b");
        assert_eq!(ranked[0].reasons, vec!["base=5.00"]);
    }

    #[test]
    fn empty_and_top_limiting() {
        assert!(rank(&[], &weights()).is_empty());
        let candidates = vec![Candidate::new("a", 1.0), Candidate::new("b", 2.0)];
        let top = rank_top(&candidates, &weights(), 1);
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].id, "b");
        assert!(rank_top(&candidates, &weights(), 0).is_empty());
    }
}

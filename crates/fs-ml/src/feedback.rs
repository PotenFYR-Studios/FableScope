use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignalFeedback {
    pub weight: f64,
    pub confirmed: u64,
    pub false_positives: u64,
}

impl Default for SignalFeedback {
    fn default() -> Self {
        Self {
            weight: 1.0,
            confirmed: 0,
            false_positives: 0,
        }
    }
}

/// Learns per-signal weights from confirmed findings and false-positive labels.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FeedbackModel {
    pub signals: BTreeMap<String, SignalFeedback>,
    pub confirmed_reward: f64,
    pub fp_penalty: f64,
    pub floor: f64,
    pub ceiling: f64,
}

impl Default for FeedbackModel {
    fn default() -> Self {
        Self {
            signals: BTreeMap::new(),
            confirmed_reward: 0.15,
            fp_penalty: 0.25,
            floor: 0.05,
            ceiling: 4.0,
        }
    }
}

impl FeedbackModel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_rates(confirmed_reward: f64, fp_penalty: f64, floor: f64, ceiling: f64) -> Self {
        Self {
            confirmed_reward,
            fp_penalty,
            floor,
            ceiling,
            ..Self::default()
        }
    }

    pub fn register(&mut self, key: impl Into<String>) {
        self.signals.entry(key.into()).or_default();
    }

    /// Update the weight for a signal; unknown keys start at neutral weight 1.
    pub fn learn(&mut self, key: &str, confirmed: bool) {
        let signal = self.signals.entry(key.to_string()).or_default();
        if confirmed {
            signal.confirmed += 1;
            signal.weight += self.confirmed_reward;
        } else {
            signal.false_positives += 1;
            signal.weight -= self.fp_penalty;
        }
        signal.weight = signal.weight.clamp(self.floor, self.ceiling);
    }

    /// Neutral default for signals that have never been labelled.
    pub fn weight(&self, key: &str) -> f64 {
        self.signals
            .get(key)
            .map(|signal| signal.weight)
            .unwrap_or(1.0)
    }

    /// Laplace-smoothed confirmed rate; neutral 0.5 without feedback.
    pub fn confidence(&self, key: &str) -> f64 {
        match self.signals.get(key) {
            Some(signal) => {
                (signal.confirmed + 1) as f64
                    / (signal.confirmed + signal.false_positives + 2) as f64
            }
            None => 0.5,
        }
    }

    pub fn stats(&self, key: &str) -> Option<&SignalFeedback> {
        self.signals.get(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_signal_is_neutral() {
        let model = FeedbackModel::new();
        assert_eq!(model.weight("x-powered-by"), 1.0);
        assert_eq!(model.confidence("x-powered-by"), 0.5);
        assert!(model.stats("x-powered-by").is_none());
    }

    #[test]
    fn false_positives_reduce_weight_down_to_floor() {
        let mut model = FeedbackModel::new();
        model.register("wordpress-body");
        for _ in 0..20 {
            model.learn("wordpress-body", false);
        }
        let stats = model.stats("wordpress-body").unwrap();
        assert_eq!(stats.false_positives, 20);
        assert_eq!(stats.confirmed, 0);
        assert_eq!(model.weight("wordpress-body"), model.floor);
        assert!(model.confidence("wordpress-body") < 0.5);
    }

    #[test]
    fn confirmed_feedback_increases_weight_up_to_ceiling() {
        let mut model = FeedbackModel::new();
        for _ in 0..40 {
            model.learn("cf-ray", true);
        }
        assert_eq!(model.weight("cf-ray"), model.ceiling);
        assert!(model.confidence("cf-ray") > 0.9);
    }

    #[test]
    fn custom_rates_are_applied_and_roundtrips() {
        let mut model = FeedbackModel::with_rates(0.5, 0.1, 0.2, 2.0);
        model.learn("react", false);
        assert!((model.weight("react") - 0.9).abs() < 1e-9);
        model.learn("react", true);
        assert!((model.weight("react") - 1.4).abs() < 1e-9);
        let json = serde_json::to_string(&model).unwrap();
        let decoded: FeedbackModel = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, model);
    }
}

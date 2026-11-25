use crate::error::{MlError, Result};
use crate::rng::DeterministicRng;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionPolicy {
    /// Sample Beta(successes + 1, failures + 1) for each arm.
    #[default]
    Thompson,
    /// Explore uniformly with probability `epsilon`, otherwise take the best
    /// empirical arm (ties go to the lowest index).
    EpsilonGreedy,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArmStats {
    pub id: String,
    pub successes: u64,
    pub trials: u64,
}

impl ArmStats {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            successes: 0,
            trials: 0,
        }
    }

    pub fn rate(&self) -> f64 {
        if self.trials == 0 {
            0.0
        } else {
            self.successes as f64 / self.trials as f64
        }
    }

    /// Laplace-smoothed rate used for ranking and weights.
    pub fn smoothed_rate(&self) -> f64 {
        (self.successes + 1) as f64 / (self.trials + 2) as f64
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PriorityModel {
    pub arms: Vec<ArmStats>,
    pub policy: SelectionPolicy,
    pub epsilon: f64,
    rng: DeterministicRng,
}

impl PriorityModel {
    pub fn new<I, S>(ids: I, policy: SelectionPolicy, epsilon: f64, seed: u64) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        if !(0.0..=1.0).contains(&epsilon) {
            return Err(MlError::InvalidInput("epsilon must be in 0.0..=1.0".into()));
        }
        Ok(Self {
            arms: ids.into_iter().map(|id| ArmStats::new(id)).collect(),
            policy,
            epsilon,
            rng: DeterministicRng::new(seed),
        })
    }

    pub fn seed(&self) -> u64 {
        self.rng.seed()
    }

    pub fn arms(&self) -> &[ArmStats] {
        &self.arms
    }

    /// Smoothed success rates, aligned with `arms`.
    pub fn weights(&self) -> Vec<f64> {
        self.arms.iter().map(ArmStats::smoothed_rate).collect()
    }

    /// Indices ordered by smoothed rate (descending), then id index ascending.
    pub fn rank(&self) -> Vec<usize> {
        let mut indices: Vec<usize> = (0..self.arms.len()).collect();
        indices.sort_by(|&a, &b| {
            self.arms[b]
                .smoothed_rate()
                .total_cmp(&self.arms[a].smoothed_rate())
                .then_with(|| a.cmp(&b))
        });
        indices
    }

    pub fn select(&mut self) -> Option<usize> {
        if self.arms.is_empty() {
            return None;
        }
        match self.policy {
            SelectionPolicy::EpsilonGreedy => {
                if self.rng.next_f64() < self.epsilon {
                    Some(self.rng.below(self.arms.len() as u64) as usize)
                } else {
                    self.rank().first().copied()
                }
            }
            SelectionPolicy::Thompson => {
                let mut best: Option<(usize, f64)> = None;
                for (index, arm) in self.arms.iter().enumerate() {
                    let alpha = (arm.successes + 1) as f64;
                    let beta = (arm.trials.saturating_sub(arm.successes) + 1) as f64;
                    let sample = sample_beta(alpha, beta, &mut self.rng);
                    if best.is_none_or(|(_, best_sample)| sample > best_sample) {
                        best = Some((index, sample));
                    }
                }
                best.map(|(index, _)| index)
            }
        }
    }

    pub fn observe(&mut self, index: usize, success: bool) -> Result<()> {
        let arm = self
            .arms
            .get_mut(index)
            .ok_or_else(|| MlError::InvalidInput(format!("arm index {index} out of range")))?;
        arm.trials += 1;
        if success {
            arm.successes += 1;
        }
        Ok(())
    }
}

fn normal(rng: &mut DeterministicRng) -> f64 {
    let u1 = 1.0 - rng.next_f64();
    let u2 = rng.next_f64();
    (-2.0 * u1.ln()).sqrt() * (std::f64::consts::TAU * u2).cos()
}

/// Marsaglia-Tsang gamma sampler; shape must be positive.
fn gamma(shape: f64, rng: &mut DeterministicRng) -> f64 {
    if shape < 1.0 {
        let u = rng.next_f64().max(f64::MIN_POSITIVE);
        return gamma(shape + 1.0, rng) * u.powf(1.0 / shape);
    }
    let d = shape - 1.0 / 3.0;
    let c = (1.0 / (9.0 * d)).sqrt();
    loop {
        let x = normal(rng);
        let v = (1.0 + c * x).powi(3);
        if v <= 0.0 {
            continue;
        }
        let u = rng.next_f64().max(f64::MIN_POSITIVE);
        if u.ln() < 0.5 * x * x + d - d * v + d * v.ln() {
            return d * v;
        }
    }
}

fn sample_beta(alpha: f64, beta: f64, rng: &mut DeterministicRng) -> f64 {
    let x = gamma(alpha, rng);
    let y = gamma(beta, rng);
    if x + y == 0.0 { 0.5 } else { x / (x + y) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_epsilon_and_out_of_range_observe_rejected() {
        assert!(PriorityModel::new(["a"], SelectionPolicy::Thompson, -0.1, 1).is_err());
        assert!(PriorityModel::new(["a"], SelectionPolicy::Thompson, 1.1, 1).is_err());
        let mut model = PriorityModel::new(["a"], SelectionPolicy::Thompson, 0.1, 1).unwrap();
        assert!(model.observe(1, true).is_err());
    }

    #[test]
    fn empty_model_selects_nothing() {
        let mut model =
            PriorityModel::new(Vec::<&str>::new(), SelectionPolicy::Thompson, 0.5, 1).unwrap();
        assert_eq!(model.select(), None);
        assert!(model.rank().is_empty());
    }

    #[test]
    fn epsilon_greedy_exploits_learned_best_arm() {
        let mut model =
            PriorityModel::new(["a", "b", "c"], SelectionPolicy::EpsilonGreedy, 0.0, 11).unwrap();
        for _ in 0..3 {
            model.observe(0, false).unwrap();
        }
        for _ in 0..8 {
            model.observe(2, true).unwrap();
        }
        assert_eq!(model.select(), Some(2));
        assert_eq!(model.rank(), vec![2, 1, 0]);
        assert_eq!(model.weights()[2], 9.0 / 10.0);
    }

    #[test]
    fn epsilon_one_explores_multiple_arms() {
        let mut model =
            PriorityModel::new(["a", "b", "c"], SelectionPolicy::EpsilonGreedy, 1.0, 5).unwrap();
        let picks: std::collections::BTreeSet<usize> =
            (0..40).map(|_| model.select().unwrap()).collect();
        assert!(picks.len() >= 2);
    }

    #[test]
    fn thompson_sampling_prefers_successful_arm() {
        let mut model =
            PriorityModel::new(["bad", "good"], SelectionPolicy::Thompson, 0.0, 99).unwrap();
        for _ in 0..20 {
            model.observe(0, false).unwrap();
            model.observe(1, true).unwrap();
        }
        let good = (0..100).filter(|_| model.select() == Some(1)).count();
        assert!(good > 70, "expected strong preference, got {good}");
    }

    #[test]
    fn identical_seeds_are_deterministic() {
        fn sequence(seed: u64) -> (Vec<usize>, Vec<f64>) {
            let mut model =
                PriorityModel::new(["a", "b"], SelectionPolicy::Thompson, 0.2, seed).unwrap();
            let mut picks = Vec::new();
            for round in 0..12 {
                let pick = model.select().unwrap();
                model.observe(pick, round % 3 == 0).unwrap();
                picks.push(pick);
            }
            (picks, model.weights())
        }
        assert_eq!(sequence(2026), sequence(2026));
    }
}

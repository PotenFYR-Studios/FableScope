use serde::{Deserialize, Serialize};

pub const MAD_SCALE: f64 = 0.6745;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Observation {
    pub size_bytes: f64,
    pub duration_ms: f64,
}

impl Observation {
    pub fn new(size_bytes: f64, duration_ms: f64) -> Self {
        Self {
            size_bytes,
            duration_ms,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AnomalyConfig {
    pub z_threshold: f64,
    pub mad_threshold: f64,
    pub min_samples: usize,
}

impl Default for AnomalyConfig {
    fn default() -> Self {
        Self {
            z_threshold: 3.0,
            mad_threshold: 3.5,
            min_samples: 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnomalyScore {
    pub size_z: f64,
    pub size_mad: f64,
    pub time_z: f64,
    pub time_mad: f64,
    pub anomalous: bool,
    pub reasons: Vec<String>,
}

pub fn mean(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.iter().sum::<f64>() / values.len() as f64
}

pub fn median(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 0 {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    } else {
        sorted[mid]
    }
}

/// Median absolute deviation around the median.
pub fn mad(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let center = median(values);
    let deviations: Vec<f64> = values.iter().map(|value| (value - center).abs()).collect();
    median(&deviations)
}

pub fn stddev(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let center = mean(values);
    let variance = values
        .iter()
        .map(|value| (value - center).powi(2))
        .sum::<f64>()
        / values.len() as f64;
    variance.sqrt()
}

/// Z-score; returns 0 for empty samples or zero variance to avoid false
/// positives on constant baselines.
pub fn z_score(value: f64, baseline: &[f64]) -> f64 {
    let spread = stddev(baseline);
    if baseline.is_empty() || spread == 0.0 {
        return 0.0;
    }
    (value - mean(baseline)) / spread
}

/// Modified z-score based on MAD; 0 for empty samples or zero MAD.
pub fn modified_z_score(value: f64, baseline: &[f64]) -> f64 {
    let center = median(baseline);
    let spread = mad(baseline);
    if baseline.is_empty() || spread == 0.0 {
        return 0.0;
    }
    MAD_SCALE * (value - center) / spread
}

pub fn score(
    observation: Observation,
    baseline: &[Observation],
    config: &AnomalyConfig,
) -> AnomalyScore {
    let sizes: Vec<f64> = baseline.iter().map(|item| item.size_bytes).collect();
    let times: Vec<f64> = baseline.iter().map(|item| item.duration_ms).collect();
    let size_z = z_score(observation.size_bytes, &sizes);
    let time_z = z_score(observation.duration_ms, &times);
    let size_mad = modified_z_score(observation.size_bytes, &sizes);
    let time_mad = modified_z_score(observation.duration_ms, &times);

    let mut reasons = Vec::new();
    if size_z.abs() >= config.z_threshold {
        reasons.push(format!("size_z={size_z:.2}"));
    }
    if time_z.abs() >= config.z_threshold {
        reasons.push(format!("time_z={time_z:.2}"));
    }
    if size_mad.abs() >= config.mad_threshold {
        reasons.push(format!("size_mad={size_mad:.2}"));
    }
    if time_mad.abs() >= config.mad_threshold {
        reasons.push(format!("time_mad={time_mad:.2}"));
    }
    let has_signal = size_z.abs() >= config.z_threshold
        || time_z.abs() >= config.z_threshold
        || size_mad.abs() >= config.mad_threshold
        || time_mad.abs() >= config.mad_threshold;
    let anomalous = baseline.len() >= config.min_samples && has_signal;
    if baseline.len() < config.min_samples {
        reasons.push("insufficient_baseline".into());
    }

    AnomalyScore {
        size_z,
        size_mad,
        time_z,
        time_mad,
        anomalous,
        reasons,
    }
}

/// Leave-one-out scoring: each observation is compared against all others.
pub fn score_series(series: &[Observation], config: &AnomalyConfig) -> Vec<AnomalyScore> {
    series
        .iter()
        .enumerate()
        .map(|(index, observation)| {
            let baseline: Vec<Observation> = series
                .iter()
                .enumerate()
                .filter(|(other, _)| *other != index)
                .map(|(_, item)| *item)
                .collect();
            score(*observation, &baseline, config)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn median_mean_mad_and_stddev_known_values() {
        assert_eq!(mean(&[1.0, 2.0, 3.0]), 2.0);
        assert_eq!(median(&[5.0, 1.0, 3.0]), 3.0);
        assert_eq!(median(&[4.0, 1.0, 3.0, 2.0]), 2.5);
        assert_eq!(mad(&[1.0, 2.0, 3.0, 4.0, 5.0]), 1.0);
        assert!((stddev(&[2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0]) - 2.0).abs() < 1e-9);
    }

    #[test]
    fn empty_and_zero_variance_baselines_are_safe() {
        assert_eq!(mean(&[]), 0.0);
        assert_eq!(median(&[]), 0.0);
        assert_eq!(mad(&[]), 0.0);
        assert_eq!(z_score(100.0, &[]), 0.0);
        assert_eq!(z_score(1000.0, &[10.0, 10.0, 10.0]), 0.0);
        assert_eq!(modified_z_score(1000.0, &[10.0, 10.0, 10.0]), 0.0);
    }

    #[test]
    fn clear_size_outlier_is_flagged_with_reasons() {
        let baseline: Vec<Observation> = [100.0, 102.0, 98.0, 101.0, 99.0, 100.0, 101.0]
            .into_iter()
            .map(|size| Observation::new(size, 50.0))
            .collect();
        let result = score(
            Observation::new(5000.0, 51.0),
            &baseline,
            &AnomalyConfig::default(),
        );
        assert!(result.anomalous);
        assert!(result.size_z > 3.0);
        assert!(
            result
                .reasons
                .iter()
                .any(|reason| reason.starts_with("size_z="))
        );
        let normal = score(
            Observation::new(101.0, 50.0),
            &baseline,
            &AnomalyConfig::default(),
        );
        assert!(!normal.anomalous);
    }

    #[test]
    fn insufficient_baseline_is_not_anomalous() {
        let result = score(
            Observation::new(9999.0, 9999.0),
            &[Observation::new(10.0, 10.0)],
            &AnomalyConfig::default(),
        );
        assert!(!result.anomalous);
        assert!(
            result
                .reasons
                .contains(&"insufficient_baseline".to_string())
        );
    }

    #[test]
    fn series_scoring_uses_leave_one_out_baseline() {
        let series: Vec<Observation> = [100.0, 101.0, 99.0, 100.0, 5000.0]
            .into_iter()
            .map(|size| Observation::new(size, 20.0))
            .collect();
        let scores = score_series(&series, &AnomalyConfig::default());
        assert_eq!(scores.len(), 5);
        assert!(!scores[..4].iter().any(|score| score.anomalous));
        assert!(scores[4].anomalous);
    }
}

//! CVSS base-score calculators.
//!
//! # Scope
//!
//! * **v3.1**: the classic base metric equations (AV/AC/PR/UI/S/C/I/A).
//! * **v4.0**: the FIRST CVSS v4.0 base metrics (AV/AC/AT/PR/UI/VC/VI/VA/
//!   SC/SI/SA) scored with the official MacroVector lookup table and the
//!   spec's interpolation algorithm. This is a **base-metric-only**
//!   implementation: Threat (E), Environmental (CR/IR/AR and modified
//!   metrics) and Supplemental metrics are deliberately ignored, which means
//!   the spec's default worst-case values are used for them. Vectors that
//!   contain those metrics parse successfully, but only the CVSS-B score is
//!   returned.
//!
//! CVSS is owned and managed by FIRST.Org, Inc. and used by permission. The
//! embedded MacroVector lookup data is derived from the FIRST reference
//! implementation (BSD-2-Clause, Copyright FIRST, Red Hat, and contributors).

use crate::{ReportError, Result};
use fs_core::Severity;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::OnceLock;

/// A calculated CVSS score. `version` is `"3.1"` or `"4.0"`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CvssScore {
    pub version: String,
    pub vector: String,
    pub base_score: f32,
    pub severity: Severity,
}

pub fn severity_from_score(score: f32) -> Severity {
    match score {
        s if s >= 9.0 => Severity::Critical,
        s if s >= 7.0 => Severity::High,
        s if s >= 4.0 => Severity::Medium,
        s if s > 0.0 => Severity::Low,
        _ => Severity::Info,
    }
}

/// Simplified CVSS v3.1 base score calculator for common vectors.
/// Supports AV,AC,PR,UI,S,C,I,A with standard values.
pub fn calculate_cvss_v31(vector: &str) -> Result<CvssScore> {
    let map = parse_pairs(vector)?;
    let av = match map.get("AV").map(|s| s.as_str()) {
        Some("N") => 0.85,
        Some("A") => 0.62,
        Some("L") => 0.55,
        Some("P") => 0.2,
        _ => return Err(ReportError::Invalid("AV".into())),
    };
    let ac = match map.get("AC").map(|s| s.as_str()) {
        Some("L") => 0.77,
        Some("H") => 0.44,
        _ => return Err(ReportError::Invalid("AC".into())),
    };
    let s = map.get("S").map(|s| s.as_str()).unwrap_or("U");
    let pr = match (map.get("PR").map(|s| s.as_str()), s) {
        (Some("N"), _) => 0.85,
        (Some("L"), "U") => 0.62,
        (Some("L"), _) => 0.68,
        (Some("H"), "U") => 0.27,
        (Some("H"), _) => 0.5,
        _ => return Err(ReportError::Invalid("PR".into())),
    };
    let ui = match map.get("UI").map(|s| s.as_str()) {
        Some("N") => 0.85,
        Some("R") => 0.62,
        _ => return Err(ReportError::Invalid("UI".into())),
    };
    let c = impact_value(&map, "C")?;
    let i = impact_value(&map, "I")?;
    let a = impact_value(&map, "A")?;

    let iss: f32 = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a));
    let impact: f32 = if s == "C" {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powf(15.0_f32)
    } else {
        6.42 * iss
    };
    let exploitability: f32 = 8.22 * av * ac * pr * ui;
    let base = if impact <= 0.0 {
        0.0_f32
    } else if s == "C" {
        roundup((1.08_f32 * (impact + exploitability)).min(10.0_f32))
    } else {
        roundup((impact + exploitability).min(10.0_f32))
    };
    Ok(CvssScore {
        version: "3.1".into(),
        vector: vector.to_string(),
        base_score: base,
        severity: severity_from_score(base),
    })
}

fn impact_value(map: &BTreeMap<String, String>, key: &str) -> Result<f32> {
    match map.get(key).map(|s| s.as_str()) {
        Some("H") => Ok(0.56),
        Some("L") => Ok(0.22),
        Some("N") => Ok(0.0),
        _ => Err(ReportError::Invalid(key.into())),
    }
}

fn parse_pairs(vector: &str) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for part in vector.split('/') {
        let mut kv = part.split(':');
        let k = kv.next().unwrap_or("");
        let v = kv.next().unwrap_or("");
        if !k.is_empty() {
            map.insert(k.to_string(), v.to_string());
        }
    }
    Ok(map)
}

fn roundup(v: f32) -> f32 {
    let i = (v * 100000.0) as i32;
    let rem = i % 10000;
    let base = i - rem;
    let bumped = if rem == 0 { base } else { base + 10000 };
    (bumped as f32 / 100000.0 * 10.0 * 10.0).round() / 10.0 / 10.0
}

/// Parsed CVSS v4.0 base vector with canonical building/rendering support.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CvssV4Vector {
    pub av: String,
    pub ac: String,
    pub at: String,
    pub pr: String,
    pub ui: String,
    pub vc: String,
    pub vi: String,
    pub va: String,
    pub sc: String,
    pub si: String,
    pub sa: String,
}

const BASE_KEYS: [&str; 11] = [
    "AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA",
];
/// Metrics outside of the base group are accepted but ignored (CVSS-B scope).
const IGNORED_KEYS: [&str; 21] = [
    "E", "CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI",
    "MSA", "S", "AU", "R", "V", "RE", "U",
];

impl CvssV4Vector {
    /// Parse a vector with or without the `CVSS:4.0/` prefix.
    pub fn parse(input: &str) -> Result<Self> {
        let mut body = input.trim();
        if let Some(rest) = body.strip_prefix("CVSS:4.0/") {
            body = rest;
        } else if body.starts_with("CVSS:") {
            return Err(ReportError::Invalid("cvss v4.0 prefix".into()));
        }
        let raw = parse_pairs(body)?;
        let map: BTreeMap<String, String> = raw
            .into_iter()
            .map(|(key, value)| (key.to_ascii_uppercase(), value.to_ascii_uppercase()))
            .collect();
        for key in map.keys() {
            if !BASE_KEYS.contains(&key.as_str()) && !IGNORED_KEYS.contains(&key.as_str()) {
                return Err(ReportError::Invalid(format!("unknown metric {key}")));
            }
        }
        let value = |key: &str| -> Result<String> {
            map.get(key)
                .cloned()
                .ok_or_else(|| ReportError::Invalid(format!("missing {key}")))
        };
        let vector = Self {
            av: value("AV")?,
            ac: value("AC")?,
            at: value("AT")?,
            pr: value("PR")?,
            ui: value("UI")?,
            vc: value("VC")?,
            vi: value("VI")?,
            va: value("VA")?,
            sc: value("SC")?,
            si: value("SI")?,
            sa: value("SA")?,
        };
        vector.validate()?;
        Ok(vector)
    }

    fn validate(&self) -> Result<()> {
        check_value("AV", &self.av, &["N", "A", "L", "P"])?;
        check_value("AC", &self.ac, &["L", "H"])?;
        check_value("AT", &self.at, &["N", "P"])?;
        check_value("PR", &self.pr, &["N", "L", "H"])?;
        check_value("UI", &self.ui, &["N", "P", "A"])?;
        check_value("VC", &self.vc, &["H", "L", "N"])?;
        check_value("VI", &self.vi, &["H", "L", "N"])?;
        check_value("VA", &self.va, &["H", "L", "N"])?;
        check_value("SC", &self.sc, &["H", "L", "N"])?;
        check_value("SI", &self.si, &["H", "L", "N"])?;
        check_value("SA", &self.sa, &["H", "L", "N"])?;
        Ok(())
    }

    /// Start building a vector with `CvssV4Builder`.
    pub fn builder() -> CvssV4Builder {
        CvssV4Builder::default()
    }

    /// Render the canonical vector string (base metrics only).
    pub fn to_vector_string(&self) -> String {
        let mut out = String::from("CVSS:4.0");
        for key in BASE_KEYS {
            let val = match key {
                "AV" => &self.av,
                "AC" => &self.ac,
                "AT" => &self.at,
                "PR" => &self.pr,
                "UI" => &self.ui,
                "VC" => &self.vc,
                "VI" => &self.vi,
                "VA" => &self.va,
                "SC" => &self.sc,
                "SI" => &self.si,
                "SA" => &self.sa,
                _ => unreachable!(),
            };
            out.push_str(&format!("/{key}:{val}"));
        }
        out
    }

    /// Calculate the CVSS-B base score using the FIRST v4.0 algorithm.
    pub fn score(&self) -> CvssScore {
        let base = base_score_v40(self) as f32;
        CvssScore {
            version: "4.0".into(),
            vector: self.to_vector_string(),
            base_score: base,
            severity: severity_from_score(base),
        }
    }
}

impl fmt::Display for CvssV4Vector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_vector_string())
    }
}

fn check_value(key: &str, value: &str, allowed: &[&str]) -> Result<()> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(ReportError::Invalid(format!("{key}:{value}")))
    }
}

/// Fluent builder for [`CvssV4Vector`]. Values are case-insensitive.
#[derive(Debug, Default, Clone)]
pub struct CvssV4Builder {
    av: Option<String>,
    ac: Option<String>,
    at: Option<String>,
    pr: Option<String>,
    ui: Option<String>,
    vc: Option<String>,
    vi: Option<String>,
    va: Option<String>,
    sc: Option<String>,
    si: Option<String>,
    sa: Option<String>,
}

macro_rules! setter {
    ($name:ident) => {
        pub fn $name(mut self, value: &str) -> Self {
            self.$name = Some(value.to_uppercase());
            self
        }
    };
}

impl CvssV4Builder {
    setter!(av);
    setter!(ac);
    setter!(at);
    setter!(pr);
    setter!(ui);
    setter!(vc);
    setter!(vi);
    setter!(va);
    setter!(sc);
    setter!(si);
    setter!(sa);

    pub fn build(self) -> Result<CvssV4Vector> {
        let pick = |opt: Option<String>, key: &str| -> Result<String> {
            opt.ok_or_else(|| ReportError::Invalid(format!("missing {key}")))
        };
        let vector = CvssV4Vector {
            av: pick(self.av, "AV")?,
            ac: pick(self.ac, "AC")?,
            at: pick(self.at, "AT")?,
            pr: pick(self.pr, "PR")?,
            ui: pick(self.ui, "UI")?,
            vc: pick(self.vc, "VC")?,
            vi: pick(self.vi, "VI")?,
            va: pick(self.va, "VA")?,
            sc: pick(self.sc, "SC")?,
            si: pick(self.si, "SI")?,
            sa: pick(self.sa, "SA")?,
        };
        vector.validate()?;
        Ok(vector)
    }
}

/// Calculate a CVSS-B base score from a v4.0 vector string.
pub fn calculate_cvss_v40(vector: &str) -> Result<CvssScore> {
    Ok(CvssV4Vector::parse(vector)?.score())
}

const LOOKUP_DATA: &str = "000000:10 000001:9.9 000010:9.8 000011:9.5 000020:9.5 000021:9.2 000100:10 000101:9.6 000110:9.3 000111:8.7 000120:9.1 000121:8.1 000200:9.3 000201:9 000210:8.9 000211:8 000220:8.1 000221:6.8 001000:9.8 001001:9.5 001010:9.5 001011:9.2 001020:9 001021:8.4 001100:9.3 001101:9.2 001110:8.9 001111:8.1 001120:8.1 001121:6.5 001200:8.8 001201:8 001210:7.8 001211:7 001220:6.9 001221:4.8 002001:9.2 002011:8.2 002021:7.2 002101:7.9 002111:6.9 002121:5 002201:6.9 002211:5.5 002221:2.7 010000:9.9 010001:9.7 010010:9.5 010011:9.2 010020:9.2 010021:8.5 010100:9.5 010101:9.1 010110:9 010111:8.3 010120:8.4 010121:7.1 010200:9.2 010201:8.1 010210:8.2 010211:7.1 010220:7.2 010221:5.3 011000:9.5 011001:9.3 011010:9.2 011011:8.5 011020:8.5 011021:7.3 011100:9.2 011101:8.2 011110:8 011111:7.2 011120:7 011121:5.9 011200:8.4 011201:7 011210:7.1 011211:5.2 011220:5 011221:3 012001:8.6 012011:7.5 012021:5.2 012101:7.1 012111:5.2 012121:2.9 012201:6.3 012211:2.9 012221:1.7 100000:9.8 100001:9.5 100010:9.4 100011:8.7 100020:9.1 100021:8.1 100100:9.4 100101:8.9 100110:8.6 100111:7.4 100120:7.7 100121:6.4 100200:8.7 100201:7.5 100210:7.4 100211:6.3 100220:6.3 100221:4.9 101000:9.4 101001:8.9 101010:8.8 101011:7.7 101020:7.6 101021:6.7 101100:8.6 101101:7.6 101110:7.4 101111:5.8 101120:5.9 101121:5 101200:7.2 101201:5.7 101210:5.7 101211:5.2 101220:5.2 101221:2.5 102001:8.3 102011:7 102021:5.4 102101:6.5 102111:5.8 102121:2.6 102201:5.3 102211:2.1 102221:1.3 110000:9.5 110001:9 110010:8.8 110011:7.6 110020:7.6 110021:7 110100:9 110101:7.7 110110:7.5 110111:6.2 110120:6.1 110121:5.3 110200:7.7 110201:6.6 110210:6.8 110211:5.9 110220:5.2 110221:3 111000:8.9 111001:7.8 111010:7.6 111011:6.7 111020:6.2 111021:5.8 111100:7.4 111101:5.9 111110:5.7 111111:5.7 111120:4.7 111121:2.3 111200:6.1 111201:5.2 111210:5.7 111211:2.9 111220:2.4 111221:1.6 112001:7.1 112011:5.9 112021:3 112101:5.8 112111:2.6 112121:1.5 112201:2.3 112211:1.3 112221:0.6 200000:9.3 200001:8.7 200010:8.6 200011:7.2 200020:7.5 200021:5.8 200100:8.6 200101:7.4 200110:7.4 200111:6.1 200120:5.6 200121:3.4 200200:7 200201:5.4 200210:5.2 200211:4 200220:4 200221:2.2 201000:8.5 201001:7.5 201010:7.4 201011:5.5 201020:6.2 201021:5.1 201100:7.2 201101:5.7 201110:5.5 201111:4.1 201120:4.6 201121:1.9 201200:5.3 201201:3.6 201210:3.4 201211:1.9 201220:1.9 201221:0.8 202001:6.4 202011:5.1 202021:2 202101:4.7 202111:2.1 202121:1.1 202201:2.4 202211:0.9 202221:0.4 210000:8.8 210001:7.5 210010:7.3 210011:5.3 210020:6 210021:5 210100:7.3 210101:5.5 210110:5.9 210111:4 210120:4.1 210121:2 210200:5.4 210201:4.3 210210:4.5 210211:2.2 210220:2 210221:1.1 211000:7.5 211001:5.5 211010:5.8 211011:4.5 211020:4 211021:2.1 211100:6.1 211101:5.1 211110:4.8 211111:1.8 211120:2 211121:0.9 211200:4.6 211201:1.8 211210:1.7 211211:0.7 211220:0.8 211221:0.2 212001:5.3 212011:2.4 212021:1.4 212101:2.4 212111:1.2 212121:0.5 212201:1 212211:0.3 212221:0.1";

static LOOKUP_TABLE: OnceLock<BTreeMap<&'static str, f64>> = OnceLock::new();

fn lookup_table() -> &'static BTreeMap<&'static str, f64> {
    LOOKUP_TABLE.get_or_init(|| {
        LOOKUP_DATA
            .split_whitespace()
            .filter_map(|entry| {
                let (key, value) = entry.split_once(':')?;
                Some((key, value.parse().ok()?))
            })
            .collect()
    })
}

fn levels(metric: &str) -> &'static [(&'static str, f64)] {
    match metric {
        "AV" => &[("N", 0.0), ("A", 0.1), ("L", 0.2), ("P", 0.3)],
        "PR" => &[("N", 0.0), ("L", 0.1), ("H", 0.2)],
        "UI" => &[("N", 0.0), ("P", 0.1), ("A", 0.2)],
        "VC" | "VI" | "VA" => &[("H", 0.0), ("L", 0.1), ("N", 0.2)],
        "AC" | "AT" => &[("L", 0.0), ("H", 0.1)],
        "SC" => &[("H", 0.1), ("L", 0.2), ("N", 0.3)],
        "SI" | "SA" => &[("S", 0.0), ("H", 0.1), ("L", 0.2), ("N", 0.3)],
        "CR" | "IR" | "AR" => &[("H", 0.0), ("M", 0.1), ("L", 0.2)],
        _ => &[],
    }
}

fn level(metric: &str, value: &str) -> f64 {
    levels(metric)
        .iter()
        .find(|(v, _)| *v == value)
        .map(|(_, n)| *n)
        .unwrap_or(0.0)
}

fn base_score_v40(v: &CvssV4Vector) -> f64 {
    if [&v.vc, &v.vi, &v.va, &v.sc, &v.si, &v.sa]
        .iter()
        .all(|m| m.as_str() == "N")
    {
        return 0.0;
    }

    // Threat/Environmental metrics use their spec defaults (worst case):
    // E=A and CR=IR=AR=H. No modified base metrics are applied.
    let eq1 = if v.av == "N" && v.pr == "N" && v.ui == "N" {
        0
    } else if (v.av == "N" || v.pr == "N" || v.ui == "N") && v.av != "P" {
        1
    } else {
        2
    };
    let eq2 = if v.ac == "L" && v.at == "N" { 0 } else { 1 };
    let eq3 = if v.vc == "H" && v.vi == "H" {
        0
    } else if v.vc == "H" || v.vi == "H" || v.va == "H" {
        1
    } else {
        2
    };
    let eq4 = if v.sc == "H" || v.si == "H" || v.sa == "H" {
        1
    } else {
        2
    };
    let eq5 = 0; // E defaults to Attacked.
    let eq6 = if v.vc == "H" || v.vi == "H" || v.va == "H" {
        0
    } else {
        1
    };
    let key = format!("{eq1}{eq2}{eq3}{eq4}{eq5}{eq6}");
    let table = lookup_table();
    let Some(&value) = table.get(key.as_str()) else {
        return 0.0;
    };

    // Maximal scoring difference for each EQ (next lower MacroVector).
    let lower = |index: usize| -> Option<f64> {
        let mut bytes = key.as_bytes().to_vec();
        bytes[index] += 1;
        let lower_key = std::str::from_utf8(&bytes).ok()?;
        table.get(lower_key).copied()
    };
    let lower_eq1 = lower(0);
    let lower_eq2 = lower(1);
    let lower_eq4 = lower(3);
    let lower_eq5 = lower(4);
    let lower_eq3eq6 = match (eq3, eq6) {
        // The reference takes the right-hand path unless the left-hand path is
        // strictly higher, including when the right-hand path is missing.
        (0, 0) => match (lower(5), lower(2)) {
            (Some(a), Some(b)) => Some(if a > b { a } else { b }),
            (_, right) => right,
        },
        (0, 1) | (1, 1) => lower(2),
        (1, 0) => lower(5),
        _ => None,
    };

    // Highest-severity vectors of the current MacroVector (FIRST maxComposed).
    const EQ3_EQ6_MAXES: [[&[&str]; 2]; 3] = [
        [
            &["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"],
            &[
                "VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/",
                "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/",
            ],
        ],
        [
            &[
                "VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/",
                "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/",
            ],
            &[
                "VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/",
                "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
                "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/",
                "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
                "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/",
            ],
        ],
        [&[], &["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"]],
    ];
    const EQ4_MAXES: [&str; 3] = ["SC:H/SI:S/SA:S/", "SC:H/SI:H/SA:H/", "SC:L/SI:L/SA:L/"];
    const EQ5_MAXES: [&str; 1] = ["E:A/"];

    let eq1_maxes: Vec<&str> = match eq1 {
        0 => vec!["AV:N/PR:N/UI:N/"],
        1 => vec!["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"],
        _ => vec!["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"],
    };
    let eq2_maxes: Vec<&str> = match eq2 {
        0 => vec!["AC:L/AT:N/"],
        _ => vec!["AC:H/AT:N/", "AC:L/AT:P/"],
    };
    let eq3eq6_maxes = EQ3_EQ6_MAXES[eq3 as usize][eq6 as usize];

    let mut distances = [0.0_f64; 5]; // eq1, eq2, eq3+eq6, eq4, eq5
    'outer: for m1 in &eq1_maxes {
        for m2 in &eq2_maxes {
            for m36 in eq3eq6_maxes {
                for m4 in &EQ4_MAXES[eq4 as usize..eq4 as usize + 1] {
                    for _m5 in &EQ5_MAXES {
                        // Only consider maxima that are at least as severe as
                        // the vector being scored in every metric.
                        let d = |metric: &str, selected: &str, max: &str| {
                            level(metric, selected) - level(metric, max)
                        };
                        let parts = [
                            d("AV", &v.av, frag(m1, "AV")),
                            d("PR", &v.pr, frag(m1, "PR")),
                            d("UI", &v.ui, frag(m1, "UI")),
                            d("AC", &v.ac, frag(m2, "AC")),
                            d("AT", &v.at, frag(m2, "AT")),
                            d("VC", &v.vc, frag(m36, "VC")),
                            d("VI", &v.vi, frag(m36, "VI")),
                            d("VA", &v.va, frag(m36, "VA")),
                            // Base-only scope: requirement metrics default to H.
                            d("CR", "H", frag(m36, "CR")),
                            d("IR", "H", frag(m36, "IR")),
                            d("AR", "H", frag(m36, "AR")),
                            d("SC", &v.sc, frag(m4, "SC")),
                            d("SI", &v.si, frag(m4, "SI")),
                            d("SA", &v.sa, frag(m4, "SA")),
                        ];
                        if parts.iter().any(|x| *x < 0.0) {
                            continue;
                        }
                        distances = [
                            parts[0] + parts[1] + parts[2],
                            parts[3] + parts[4],
                            parts[5] + parts[6] + parts[7] + parts[8] + parts[9] + parts[10],
                            parts[11] + parts[12] + parts[13],
                            0.0,
                        ];
                        break 'outer;
                    }
                }
            }
        }
    }

    let max_severity = [
        max_severity(1, eq1),
        max_severity(2, eq2),
        max_severity_eq3eq6(eq3, eq6),
        max_severity(4, eq4),
        Some(0.1_f64), // eq5 is always at its highest vector in base-only scope.
    ];
    let available = [lower_eq1, lower_eq2, lower_eq3eq6, lower_eq4, lower_eq5];
    let mut normalized_sum = 0.0_f64;
    let mut existing = 0_u8;
    for (idx, (available, max)) in available.iter().zip(max_severity.iter()).enumerate() {
        if let (Some(available), Some(max)) = (available, max) {
            existing += 1;
            normalized_sum += (value - *available) * (distances[idx] / *max);
        }
    }
    let mean = if existing == 0 {
        0.0
    } else {
        normalized_sum / existing as f64
    };
    ((value - mean).clamp(0.0, 10.0) * 10.0).round() / 10.0
}

fn frag<'a>(max_vector: &'a str, metric: &str) -> &'a str {
    let needle = format!("{metric}:");
    let start = max_vector
        .find(&needle)
        .map(|i| i + needle.len())
        .unwrap_or(0);
    max_vector[start..].split('/').next().unwrap_or("")
}

fn max_severity(eq: usize, level: usize) -> Option<f64> {
    let value = match (eq, level) {
        (1, 0) => 1.0,
        (1, 1) => 4.0,
        (1, 2) => 5.0,
        (2, 0) => 1.0,
        (2, 1) => 2.0,
        (4, 0) => 6.0,
        (4, 1) => 5.0,
        (4, 2) => 4.0,
        (5, _) => 1.0,
        _ => return None,
    };
    Some(value * 0.1)
}

fn max_severity_eq3eq6(eq3: usize, eq6: usize) -> Option<f64> {
    let value = match (eq3, eq6) {
        (0, 0) => 7.0,
        (0, 1) => 6.0,
        (1, 0) => 8.0,
        (1, 1) => 8.0,
        (2, 1) => 10.0,
        _ => return None,
    };
    Some(value * 0.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score(vector: &str) -> f32 {
        calculate_cvss_v40(vector).unwrap().base_score
    }

    #[test]
    fn v31_regression() {
        let s = calculate_cvss_v31("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").unwrap();
        assert_eq!(s.base_score, 9.8);
        assert_eq!(s.severity, Severity::Critical);
    }

    #[test]
    fn v40_matches_first_examples() {
        // FIRST v4.0 examples / calculator reference values (base metrics).
        assert_eq!(
            score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
            9.3
        );
        assert_eq!(
            score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"),
            10.0
        );
        assert_eq!(
            score("CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
            7.3
        );
        assert_eq!(
            score("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
            7.7
        );
        assert_eq!(
            score("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"),
            4.6
        );
        assert_eq!(
            score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N"),
            5.1
        );
        assert_eq!(
            score("CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:H/SA:N"),
            8.3
        );
    }

    #[test]
    fn v40_no_impact_and_ignored_metrics() {
        assert_eq!(
            score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"),
            0.0
        );
        let with_threat =
            score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:U/CR:L");
        let without = score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N");
        assert_eq!(with_threat, without);
    }

    #[test]
    fn v40_parse_build_roundtrip_and_validation() {
        let vector =
            CvssV4Vector::parse("av:n/ac:l/at:n/pr:n/ui:n/vc:h/vi:h/va:h/sc:n/si:n/sa:n").unwrap();
        assert_eq!(
            vector.to_vector_string(),
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        );
        let built = CvssV4Vector::builder()
            .av("N")
            .ac("L")
            .at("N")
            .pr("N")
            .ui("N")
            .vc("H")
            .vi("H")
            .va("H")
            .sc("N")
            .si("N")
            .sa("N")
            .build()
            .unwrap();
        assert_eq!(built, vector);
        assert!(
            CvssV4Vector::parse("AV:F/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N").is_err()
        );
        assert!(CvssV4Vector::builder().av("N").build().is_err());
    }
}

//! Smart pack builder: chooses wordlist packs for an engagement from the target
//! type, detected technology tags, engagement terms and historical hit-rate
//! feedback. Every returned entry carries provenance (source, version, hash,
//! license/attribution) and the pack includes a human-readable explanation so
//! an operator can review *why* each list was selected.

use crate::registry::{WordlistRegistry, WordlistSource};
use crate::{WordlistEntry, hash_bytes};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Engagement surface the pack is being built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetType {
    Web,
    Api,
    Ad,
    Wifi,
    Mobile,
    Redteam,
    Cloud,
}

impl Default for TargetType {
    fn default() -> Self {
        Self::Web
    }
}

impl TargetType {
    pub fn key(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Api => "api",
            Self::Ad => "ad",
            Self::Wifi => "wifi",
            Self::Mobile => "mobile",
            Self::Redteam => "redteam",
            Self::Cloud => "cloud",
        }
    }
}

/// Historical effectiveness of a candidate pack. High hit rates boost a pack;
/// consistently poor packs are suppressed (but can still be forced by a tech
/// tag match).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HitRateFeedback {
    pub hits: u32,
    pub misses: u32,
}

impl HitRateFeedback {
    pub fn rate(self) -> f64 {
        let total = self.hits + self.misses;
        if total == 0 {
            0.5
        } else {
            self.hits as f64 / total as f64
        }
    }
}

/// Inputs to the smart pack builder.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackRequest {
    #[serde(default)]
    pub name: String,
    pub target_type: TargetType,
    #[serde(default)]
    pub tech_tags: Vec<String>,
    /// Engagement-specific words (product names, local terminology, …).
    #[serde(default)]
    pub engagement_terms: Vec<String>,
    /// Pack name -> observed hit/miss counters.
    #[serde(default)]
    pub feedback: BTreeMap<String, HitRateFeedback>,
    #[serde(default = "default_max_packs")]
    pub max_packs: usize,
}

fn default_max_packs() -> usize {
    8
}

impl Default for PackRequest {
    fn default() -> Self {
        Self {
            name: String::new(),
            target_type: TargetType::default(),
            tech_tags: Vec::new(),
            engagement_terms: Vec::new(),
            feedback: BTreeMap::new(),
            max_packs: default_max_packs(),
        }
    }
}

/// Why an entry appears in a pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceKind {
    Builtin,
    Registry,
    EngagementTerm,
    HitRate,
}

/// Provenance labels attached to every selected entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryProvenance {
    pub kind: ProvenanceKind,
    pub source_id: String,
    pub source_name: String,
    pub version: String,
    pub sha256: String,
    pub license: Option<String>,
    pub attribution: Option<String>,
    pub signature_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartPackEntry {
    pub wordlist: WordlistEntry,
    pub provenance: EntryProvenance,
    pub score: i32,
    pub reason: String,
}

/// Explanation of the selection, suitable for UI/reporting/audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackExplanation {
    pub target_type: TargetType,
    pub tech_tags: Vec<String>,
    pub engagement_terms: Vec<String>,
    pub reasons: Vec<String>,
    pub excluded: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartPack {
    pub name: String,
    pub entries: Vec<SmartPackEntry>,
    pub words: Vec<String>,
    pub explanation: PackExplanation,
}

struct CandidatePack {
    name: &'static str,
    source_id: &'static str,
    words: &'static [&'static str],
    tags: &'static [&'static str],
    targets: &'static [&'static str],
}

const CANDIDATES: &[CandidatePack] = &[
    CandidatePack {
        name: "web-common",
        source_id: "seclists",
        words: &[
            "admin",
            "api",
            "login",
            "dashboard",
            "graphql",
            "swagger",
            ".env",
            "config",
            "backup",
        ],
        tags: &["web", "discovery", "http"],
        targets: &["web", "api"],
    },
    CandidatePack {
        name: "params-common",
        source_id: "seclists",
        words: &[
            "id", "q", "search", "redirect", "url", "next", "file", "page", "debug",
        ],
        tags: &["web", "params", "fuzzing"],
        targets: &["web", "api"],
    },
    CandidatePack {
        name: "api-routes",
        source_id: "payloadsallthethings",
        words: &[
            "api", "v1", "v2", "graphql", "swagger", "openapi", "docs", "oauth", "token", "metrics",
        ],
        tags: &["api", "graphql", "swagger", "openapi", "rest"],
        targets: &["api", "cloud", "mobile"],
    },
    CandidatePack {
        name: "ad-terms",
        source_id: "seclists",
        words: &[
            "admin", "domain", "users", "groups", "dc", "kerberos", "ldap", "srv", "service",
            "backup",
        ],
        tags: &["ad", "windows", "kerberos", "ldap"],
        targets: &["ad", "redteam"],
    },
    CandidatePack {
        name: "wifi-terms",
        source_id: "custom",
        words: &[
            "wifi", "guest", "router", "office", "corp", "iot", "printer", "camera",
        ],
        tags: &["wifi", "80211", "network"],
        targets: &["wifi"],
    },
    CandidatePack {
        name: "mobile-backend",
        source_id: "assetnote",
        words: &[
            "api", "mobile", "oauth", "firebase", "app", "android", "ios", "push", "auth",
        ],
        tags: &["mobile", "android", "ios", "api"],
        targets: &["mobile", "api"],
    },
    CandidatePack {
        name: "redteam-terms",
        source_id: "custom",
        words: &[
            "intranet",
            "vpn",
            "admin",
            "mail",
            "sharepoint",
            "owa",
            "rdp",
            "backup",
        ],
        tags: &["redteam", "windows", "vpn"],
        targets: &["redteam", "ad"],
    },
    CandidatePack {
        name: "cloud-assets",
        source_id: "assetnote",
        words: &[
            "s3",
            "bucket",
            "storage",
            "azure",
            "gcp",
            "lambda",
            "kubernetes",
            "dashboard",
        ],
        tags: &["cloud", "aws", "azure", "gcp", "kubernetes"],
        targets: &["cloud", "web"],
    },
    CandidatePack {
        name: "tech-wordpress",
        source_id: "fuzzdb",
        words: &[
            "wp-content",
            "wp-admin",
            "xmlrpc.php",
            "readme.html",
            "uploads",
        ],
        tags: &["wordpress", "php", "cms"],
        targets: &["web"],
    },
    CandidatePack {
        name: "tech-node",
        source_id: "payloadsallthethings",
        words: &["node_modules", "package.json", "server.js", ".git", "npm"],
        tags: &["node", "javascript", "npm"],
        targets: &["web", "api"],
    },
];

/// Fluent builder around [`PackRequest`] with optional live registry metadata.
pub struct SmartPackBuilder<'a> {
    request: PackRequest,
    registry: Option<&'a WordlistRegistry>,
}

impl<'a> SmartPackBuilder<'a> {
    pub fn new(request: PackRequest) -> Self {
        Self {
            request,
            registry: None,
        }
    }

    /// When supplied, active source versions supply real provenance (hash,
    /// version, license, attribution) instead of built-in labels.
    pub fn with_registry(mut self, registry: &'a WordlistRegistry) -> Self {
        self.registry = Some(registry);
        self
    }

    pub fn build(&self) -> SmartPack {
        let req = &self.request;
        let name = if req.name.trim().is_empty() {
            "smart-pack".to_string()
        } else {
            req.name.clone()
        };
        let tech_tags: BTreeSet<String> = req
            .tech_tags
            .iter()
            .map(|t| t.trim().to_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        let mut scored: Vec<(i32, &CandidatePack, Vec<String>)> = Vec::new();
        let mut excluded = Vec::new();

        for candidate in CANDIDATES {
            let mut score = 0;
            let mut reasons = Vec::new();
            if candidate
                .targets
                .iter()
                .any(|t| *t == req.target_type.key())
            {
                score += 30;
                reasons.push(format!(
                    "target '{}' matches pack '{}'",
                    req.target_type.key(),
                    candidate.name
                ));
            }
            for tag in &tech_tags {
                if candidate.tags.iter().any(|t| t == tag) {
                    score += 12;
                    reasons.push(format!(
                        "detected tech tag '{tag}' matches pack '{}'",
                        candidate.name
                    ));
                }
            }
            if let Some(fb) = req.feedback.get(candidate.name) {
                if fb.rate() >= 0.5 {
                    score += 20;
                    reasons.push(format!(
                        "historical hit rate {:.0}% favours '{}'",
                        fb.rate() * 100.0,
                        candidate.name
                    ));
                } else {
                    score -= 25;
                    reasons.push(format!(
                        "historical hit rate {:.0}% suppresses '{}'",
                        fb.rate() * 100.0,
                        candidate.name
                    ));
                }
            }
            if score >= 12 {
                scored.push((score, candidate, reasons));
            } else {
                excluded.push(format!("{} (score {score})", candidate.name));
            }
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.name.cmp(b.1.name)));
        scored.truncate(req.max_packs.max(1));

        let mut entries = Vec::new();
        let mut words: BTreeSet<String> = BTreeSet::new();
        let mut reasons: Vec<String> = Vec::new();
        for (score, candidate, candidate_reasons) in &scored {
            let pack_words: Vec<String> =
                candidate.words.iter().map(|w| (*w).to_string()).collect();
            for w in &pack_words {
                words.insert(w.clone());
            }
            reasons.extend(candidate_reasons.clone());
            let (wordlist, provenance) = self.label(candidate, pack_words);
            entries.push(SmartPackEntry {
                wordlist,
                provenance,
                score: *score,
                reason: candidate_reasons.join("; "),
            });
        }

        if !req.engagement_terms.is_empty() {
            let mut term_words = Vec::new();
            for term in &req.engagement_terms {
                let trimmed = term.trim();
                if trimmed.is_empty() {
                    continue;
                }
                words.insert(trimmed.to_string());
                term_words.push(trimmed.to_string());
            }
            if !term_words.is_empty() {
                let digest = hash_bytes(term_words.join("\n").as_bytes());
                let epoch = DateTime::from_timestamp(0, 0).unwrap_or_else(Utc::now);
                entries.push(SmartPackEntry {
                    wordlist: WordlistEntry {
                        id: "engagement-terms".into(),
                        name: "Engagement terms".into(),
                        source: "engagement".into(),
                        path: None,
                        tags: vec!["engagement".into(), "scoped".into()],
                        version: "project".into(),
                        sha256: Some(digest.clone()),
                        updated_at: epoch,
                    },
                    provenance: EntryProvenance {
                        kind: ProvenanceKind::EngagementTerm,
                        source_id: "engagement".into(),
                        source_name: "Engagement scope".into(),
                        version: "project".into(),
                        sha256: digest,
                        license: Some("Private / scoped".into()),
                        attribution: Some("Operator-provided".into()),
                        signature_url: None,
                    },
                    score: 100,
                    reason: "engagement term included from scope/naming conventions".into(),
                });
                reasons.push("engagement terms added as a private, scoped entry".into());
            }
        }

        SmartPack {
            name,
            entries,
            words: words.into_iter().collect(),
            explanation: PackExplanation {
                target_type: req.target_type,
                tech_tags: tech_tags.into_iter().collect(),
                engagement_terms: req.engagement_terms.clone(),
                reasons,
                excluded,
            },
        }
    }

    fn label(
        &self,
        candidate: &CandidatePack,
        pack_words: Vec<String>,
    ) -> (WordlistEntry, EntryProvenance) {
        let digest = hash_bytes(pack_words.join("\n").as_bytes());
        let epoch = DateTime::from_timestamp(0, 0).unwrap_or_else(Utc::now);
        let source: Option<&WordlistSource> =
            self.registry.and_then(|r| r.source(candidate.source_id));
        let active = self
            .registry
            .and_then(|r| r.active_version(candidate.source_id).ok());

        let (version, sha256, updated_at, kind) = match &active {
            Some(v) => (
                v.version.clone(),
                v.sha256.clone(),
                v.fetched_at,
                ProvenanceKind::Registry,
            ),
            None => (
                format!("builtin-{}", digest[..8].to_string()),
                digest.clone(),
                epoch,
                ProvenanceKind::Builtin,
            ),
        };
        let source_name = source
            .map(|s| s.name.clone())
            .unwrap_or_else(|| candidate.source_id.to_string());
        let wordlist = WordlistEntry {
            id: candidate.name.to_string(),
            name: candidate.name.to_string(),
            source: candidate.source_id.to_string(),
            path: None,
            tags: candidate.tags.iter().map(|t| (*t).to_string()).collect(),
            version: version.clone(),
            sha256: Some(sha256.clone()),
            updated_at,
        };
        let provenance = EntryProvenance {
            kind,
            source_id: candidate.source_id.to_string(),
            source_name,
            version,
            sha256,
            license: source.and_then(|s| s.license.clone()),
            attribution: source.and_then(|s| s.attribution.clone()),
            signature_url: source.and_then(|s| s.signature_url.clone()),
        };
        (wordlist, provenance)
    }
}

/// Convenience wrapper for callers that do not have a registry at hand.
pub fn build_smart_pack(request: PackRequest) -> SmartPack {
    SmartPackBuilder::new(request).build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::builtin_sources;

    #[test]
    fn target_type_selects_relevant_packs() {
        let pack = build_smart_pack(PackRequest {
            target_type: TargetType::Web,
            ..Default::default()
        });
        let names: Vec<_> = pack
            .entries
            .iter()
            .map(|e| e.wordlist.name.as_str())
            .collect();
        assert!(names.contains(&"web-common"));
        assert!(names.contains(&"params-common"));
        assert!(!names.contains(&"wifi-terms"));
        assert!(pack.words.contains(&"admin".to_string()));
    }

    #[test]
    fn tech_tags_boost_matching_packs() {
        let pack = build_smart_pack(PackRequest {
            target_type: TargetType::Api,
            tech_tags: vec!["GraphQL".into(), "swagger".into()],
            ..Default::default()
        });
        assert!(pack.entries.iter().any(|e| e.wordlist.name == "api-routes"));
        assert!(
            pack.explanation
                .reasons
                .iter()
                .any(|r| r.contains("tech tag 'graphql'"))
        );
        assert_eq!(pack.explanation.tech_tags, vec!["graphql", "swagger"]);
    }

    #[test]
    fn engagement_terms_are_labeled_private() {
        let pack = build_smart_pack(PackRequest {
            target_type: TargetType::Web,
            engagement_terms: vec!["AcmeCorp".into(), " portal ".into()],
            ..Default::default()
        });
        let entry = pack
            .entries
            .iter()
            .find(|e| e.provenance.kind == ProvenanceKind::EngagementTerm)
            .unwrap();
        assert_eq!(entry.provenance.source_id, "engagement");
        assert_eq!(
            entry.wordlist.sha256.as_deref(),
            Some(entry.provenance.sha256.as_str())
        );
        assert!(pack.words.contains(&"AcmeCorp".to_string()));
        assert!(pack.words.contains(&"portal".to_string()));
    }

    #[test]
    fn hit_rate_feedback_suppresses_poor_packs() {
        let mut feedback = BTreeMap::new();
        feedback.insert(
            "web-common".to_string(),
            HitRateFeedback {
                hits: 1,
                misses: 20,
            },
        );
        feedback.insert(
            "params-common".to_string(),
            HitRateFeedback {
                hits: 18,
                misses: 2,
            },
        );
        let pack = build_smart_pack(PackRequest {
            target_type: TargetType::Web,
            feedback,
            ..Default::default()
        });
        assert!(!pack.entries.iter().any(|e| e.wordlist.name == "web-common"));
        assert!(
            pack.entries
                .iter()
                .any(|e| e.wordlist.name == "params-common")
        );
        assert!(
            pack.explanation
                .excluded
                .iter()
                .any(|e| e.contains("web-common"))
        );
    }

    #[test]
    fn registry_provenance_is_used_when_available() {
        let mut reg = WordlistRegistry::with_builtin_sources();
        let v = reg
            .add_version(
                "seclists",
                "2026.11",
                b"admin\napi\n",
                Some("abc123".into()),
            )
            .unwrap();
        let pack = SmartPackBuilder::new(PackRequest {
            target_type: TargetType::Web,
            ..Default::default()
        })
        .with_registry(&reg)
        .build();
        let entry = pack
            .entries
            .iter()
            .find(|e| e.wordlist.name == "web-common")
            .unwrap();
        assert_eq!(entry.provenance.kind, ProvenanceKind::Registry);
        assert_eq!(entry.provenance.sha256, v.sha256);
        assert_eq!(entry.provenance.version, "2026.11");
        assert_eq!(entry.provenance.license.as_deref(), Some("MIT"));
        assert!(entry.provenance.signature_url.is_some());
    }

    #[test]
    fn all_target_types_produce_a_pack() {
        for target in [
            TargetType::Web,
            TargetType::Api,
            TargetType::Ad,
            TargetType::Wifi,
            TargetType::Mobile,
            TargetType::Redteam,
            TargetType::Cloud,
        ] {
            let pack = build_smart_pack(PackRequest {
                target_type: target,
                ..Default::default()
            });
            assert!(!pack.entries.is_empty(), "{}", target.key());
            assert!(!pack.explanation.reasons.is_empty(), "{}", target.key());
        }
        // Sanity: builtin source metadata still has signatures enabled.
        assert_eq!(builtin_sources().len(), 5);
    }
}

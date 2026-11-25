use super::*;

const KEY: &[u8] = b"test-signing-key";

fn host() -> HostContext {
    HostContext::new(
        "1.4.2",
        [
            Capability::ReadFiles,
            Capability::Network,
            Capability::Http,
            Capability::Reporting,
        ],
    )
}

fn manifest() -> PluginManifest {
    PluginManifest::new(
        "demo",
        "Demo Plugin",
        "0.2.0",
        "1.0.0",
        [Capability::ReadFiles, Capability::Http],
    )
    .signed(KEY)
    .expect("signing succeeds")
}

#[test]
fn good_signature_verifies() {
    let report = verify_manifest(&manifest(), &host(), KEY).expect("valid manifest");
    assert!(report.signature_valid);
    assert!(report.compatible);
    assert_eq!(report.plugin_id, "demo");
    assert_eq!(report.granted_capabilities.len(), 2);
    assert_eq!(report.payload_hash.len(), 64);
    assert!(report.to_audit_line().contains("signature=valid"));
}

#[test]
fn bad_signature_rejected() {
    let mut tampered = manifest();
    tampered
        .capabilities
        .push(Capability::Custom("extra".into()));
    assert!(matches!(
        verify_manifest(&tampered, &host(), KEY),
        Err(PluginError::InvalidSignature(_))
    ));

    let wrong_key_error = verify_manifest(&manifest(), &host(), b"wrong-key");
    assert!(matches!(
        wrong_key_error,
        Err(PluginError::InvalidSignature(_))
    ));

    let mut unsigned = manifest();
    unsigned.signature.digest.clear();
    assert!(
        !unsigned
            .signature
            .verify(KEY, &unsigned.canonical_bytes().expect("canonical bytes"))
    );
}

#[test]
fn unknown_capability_is_reported_and_rejected_by_registry() {
    let manifest = PluginManifest::new(
        "experimental",
        "Experimental",
        "0.1.0",
        "1.0.0",
        [Capability::Custom("quantum_access".into())],
    )
    .signed(KEY)
    .expect("signing succeeds");

    let report = verify_manifest(&manifest, &host(), KEY).expect("signature valid");
    assert!(!report.compatible);
    assert_eq!(
        report.unknown_capabilities,
        vec![Capability::Custom("quantum_access".into())]
    );
    assert!(report.granted_capabilities.is_empty());
    assert!(report.reasons.iter().any(|r| r.contains("quantum_access")));

    let mut registry = PluginRegistry::new(host(), KEY);
    assert!(matches!(
        registry.register(manifest),
        Err(PluginError::Incompatible(_))
    ));
    assert!(registry.list().is_empty());
}

#[test]
fn disabled_plugin_is_skipped_in_plan() {
    let mut registry = PluginRegistry::new(host(), KEY);
    registry.register(manifest()).expect("register");
    assert!(registry.is_enabled("demo").expect("known plugin") == false);

    registry.enable("demo").expect("enable");
    assert!(registry.is_enabled("demo").expect("known plugin"));

    registry.disable("demo").expect("disable");
    assert!(!registry.is_enabled("demo").expect("known plugin"));
    assert_eq!(
        registry.build_plan().skipped,
        vec![SkippedPlugin {
            id: "demo".into(),
            reason: "plugin disabled".into()
        }]
    );

    registry.enable("demo").expect("re-enable");
    let plan = registry.build_plan();
    assert_eq!(plan.planned.len(), 1);
    assert_eq!(plan.planned[0].id, "demo");
}

#[test]
fn host_version_incompatibility_is_reported() {
    let too_new = PluginManifest::new("new", "New", "1.0.0", "2.0.0", [Capability::Network])
        .signed(KEY)
        .expect("signing succeeds");
    let report = verify_manifest(&too_new, &host(), KEY).expect("signature valid");
    assert!(!report.version_compatible);
    assert!(!report.compatible);

    let too_old = PluginManifest::new("old", "Old", "1.0.0", "1.0.0", [Capability::Network])
        .with_max_host_version("1.2.0")
        .signed(KEY)
        .expect("signing succeeds");
    let report = verify_manifest(&too_old, &host(), KEY).expect("signature valid");
    assert!(!report.version_compatible);
    assert!(report.reasons.iter().any(|r| r.contains("1.4.2")));

    let mut registry = PluginRegistry::new(host(), KEY);
    assert!(matches!(
        registry.register(too_new),
        Err(PluginError::Incompatible(_))
    ));
}

#[test]
fn audit_and_plan_output_are_inert() {
    let mut registry = PluginRegistry::new(host(), KEY);
    registry.register(manifest()).expect("register");
    registry.enable("demo").expect("enable");
    registry
        .register(
            PluginManifest::new(
                "reader",
                "Reader",
                "0.1.0",
                "1.0.0",
                [Capability::ReadFiles],
            )
            .signed(KEY)
            .expect("signing succeeds"),
        )
        .expect("register reader");

    let audit = registry.audit();
    assert!(audit.contains("host=1.4.2 registered=2 loaded_modules=0"));
    assert!(audit.contains("demo v0.2.0"));
    assert!(audit.contains("enabled=true"));
    assert!(audit.contains("registered "));

    let plan = registry.build_plan();
    assert_eq!(plan.planned.len(), 1);
    assert_eq!(plan.skipped.len(), 1);
    assert_eq!(plan.loaded_module_count(), 0);
    assert!(!plan.execution_enabled());

    let plan_audit = plan.audit();
    assert!(plan_audit.contains("planned=1 skipped=1 loaded_modules=0 execution_enabled=false"));
    assert!(plan_audit.contains("plan: demo v0.2.0 granted=[read_files, http]"));
    assert!(plan_audit.contains("skip: reader (plugin disabled)"));
}

#[test]
fn duplicate_registration_is_rejected() {
    let mut registry = PluginRegistry::new(host(), KEY);
    registry.register(manifest()).expect("first registration");
    assert!(matches!(
        registry.register(manifest()),
        Err(PluginError::Duplicate(_))
    ));
    assert_eq!(registry.list().len(), 1);
}

#[test]
fn signature_helper_is_deterministic() {
    let a = sign_bytes(KEY, b"payload");
    let b = sign_bytes(KEY, b"payload");
    assert_eq!(a, b);
    assert_ne!(a, sign_bytes(KEY, b"other"));
    assert_eq!(a.len(), 64);
}

#[test]
fn deserialized_plan_cannot_claim_execution() {
    let plan: PluginLoadPlan = serde_json::from_value(serde_json::json!({
        "host_version": "1.4.2",
        "planned": [],
        "skipped": [],
        "loaded_modules": 42,
        "execution_enabled": true,
        "note": "attempted forgery"
    }))
    .expect("valid plan shape");
    assert_eq!(plan.loaded_module_count(), 0);
    assert!(!plan.execution_enabled());
}

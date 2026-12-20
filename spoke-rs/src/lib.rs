#![forbid(unsafe_code)]

pub mod bundle_crypto;
pub mod config;
pub mod crypto;
pub mod prepared;
pub mod probes;
pub mod reconcile;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;

    use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
    use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use tempfile::tempdir;

    use crate::config::{
        load_spoke_runtime_config, parse_flags, prune_archive_cache, read_local_state,
    };
    use crate::crypto::{
        assert_step_matches_release_signature, build_fleet_report, canonical_json,
        default_migration_mode, is_valid_oci_image, sha256_hex, sign_artifact_headers,
        sign_ed25519_base64,
        validate_evolve_provenance, verify_ed25519_base64, verify_release_attestation,
        FleetReportInput, PublisherKeys, RolloutStepSpec, RELEASE_SIGNATURE_FORMAT,
    };

    fn deterministic_keypair(seed_byte: u8) -> (String, String) {
        let secret = [seed_byte; 32];
        let sk = SigningKey::from_bytes(&secret);
        let vk = sk.verifying_key();
        let priv_pem = sk
            .to_pkcs8_pem(LineEnding::LF)
            .expect("encode pkcs8")
            .to_string();
        let pub_pem = vk
            .to_public_key_pem(LineEnding::LF)
            .expect("encode spki")
            .to_string();
        (priv_pem, pub_pem)
    }

    #[test]
    fn canonical_json_matches_js_key_order_escaping_and_ecmascript_numbers() {
        let input = json!({
            "z": 1,
            "nums": [0.0, -0.0, 1.0, 0.000001, 0.0000001, 1e20, 1e21, 123.45],
            "a": { "d": true, "b": null, "c": [3, "hello\n\"world\""] }
        });
        assert_eq!(
            canonical_json(&input),
            r#"{"a":{"b":null,"c":[3,"hello\n\"world\""],"d":true},"nums":[0,0,1,0.000001,1e-7,100000000000000000000,1e+21,123.45],"z":1}"#
        );
    }

    #[test]
    fn canonical_json_matches_shared_mdn_jcs_v1_vectors() {
        let document: serde_json::Value = serde_json::from_str(include_str!(
            "../../contracts/canonical-json/mdn-jcs-v1.json"
        ))
        .expect("vector file parses");
        assert_eq!(document["contract"], "mdn-jcs-v1");
        let cases = document["cases"].as_array().expect("cases array");
        assert!(cases.len() >= 20, "vector file lost cases: {}", cases.len());
        for case in cases {
            let name = case["name"].as_str().expect("case name");
            let input: serde_json::Value =
                serde_json::from_str(case["input"].as_str().expect("case input"))
                    .unwrap_or_else(|error| panic!("{name}: input does not parse: {error}"));
            let canonical = canonical_json(&input);
            assert_eq!(canonical, case["canonical"].as_str().expect("canonical"), "{name}");
            assert_eq!(
                sha256_hex(canonical.as_bytes()),
                case["sha256"].as_str().expect("sha256"),
                "{name}"
            );
        }
    }

    #[test]
    fn ed25519_fleet_report_and_artifact_headers_roundtrip() {
        let (priv_pem, pub_pem) = deterministic_keypair(7);
        let digest = "a".repeat(64);
        let report = build_fleet_report(&FleetReportInput {
            installation_id: "inst-1".to_string(),
            customer: "acme".to_string(),
            stage: "production".to_string(),
            solution: "eigos".to_string(),
            solution_version: "1.2.0".to_string(),
            archive_digest: Some(digest.clone()),
            oci_image: None,
            foundry_version: Some("0.12.0".to_string()),
            ontology_release: Some("rel-1".to_string()),
            projection_fingerprint: None,
            pipeline_digests: serde_json::Map::new(),
            overlay_digest: None,
            overlay_config_digest: None,
            config_digest: None,
            secret_digests: None,
            entities: None,
            components: None,
            active_candidate_digest: None,
            active_proposal_id: None,
            active_eval_run_id: None,
            evolve_provenance: None,
            health_status: "healthy".to_string(),
            checks: json!({ "gateway": { "ok": true } }),
            metrics: None,
            blocked_reason: None,
            reported_at: "2026-12-02T00:00:00.000Z".to_string(),
            last_verified_at: Some("2026-12-02T00:00:00.000Z".to_string()),
            private_key_pem: priv_pem.clone(),
            key_id: "spoke-default".to_string(),
        })
        .expect("build report");

        let sig_b64 = report["signature"]["value"].as_str().unwrap();
        let mut unsigned = report.as_object().unwrap().clone();
        unsigned.remove("signature");
        let canonical = canonical_json(&serde_json::Value::Object(unsigned));
        assert!(verify_ed25519_base64(canonical.as_bytes(), sig_b64, &pub_pem).unwrap());

        let hdrs = sign_artifact_headers(
            "inst-1",
            &digest,
            &priv_pem,
            "2026-12-02T00:00:05.000Z",
        )
        .expect("sign headers");
        let expected_msg = format!("inst-1\n2026-12-02T00:00:05.000Z\n{digest}");
        assert!(verify_ed25519_base64(expected_msg.as_bytes(), &hdrs[2].1, &pub_pem).unwrap());
    }

    #[test]
    fn release_signature_binds_oci_image_and_agent_pack_migration_mode() {
        assert_eq!(default_migration_mode("agent-pack"), "online");
        assert_eq!(default_migration_mode("agent"), "maintenance");
        assert!(is_valid_oci_image(
            "ghcr.io/mdn/eigos@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
        assert!(!is_valid_oci_image("ghcr.io/mdn/eigos:latest"));

        let (priv_pem, pub_pem) = deterministic_keypair(42);
        let digest = "b".repeat(64);
        let oci = format!("ghcr.io/mdn/agent@sha256:{}", "c".repeat(64));

        let payload = json!({
            "format": RELEASE_SIGNATURE_FORMAT,
            "solution": "mdn-agents",
            "solutionVersion": "0.9.0",
            "kind": "agent",
            "archiveDigest": digest,
            "ociImage": oci,
            "channel": "release",
            "foundryVersion": null,
            "dependencies": {},
            "compatibility": null,
            "migration": { "mode": "online" },
            "signedAt": "2026-12-02T01:00:00.000Z",
        });
        let sig = sign_ed25519_base64(canonical_json(&payload).as_bytes(), &priv_pem).unwrap();
        let mut env_obj = payload.as_object().unwrap().clone();
        env_obj.insert(
            "signature".to_string(),
            json!({ "algorithm": "ed25519", "keyId": "ci-key", "value": sig }),
        );
        let envelope = serde_json::Value::Object(env_obj);

        let mut keyring = BTreeMap::new();
        keyring.insert("ci-key".to_string(), pub_pem);
        let verified =
            verify_release_attestation(&envelope, &PublisherKeys::Keyring(keyring)).unwrap();
        assert_eq!(verified.key_id, "ci-key");

        let valid_step = RolloutStepSpec {
            order: 1,
            product: "mdn-agents".to_string(),
            kind: "agent".to_string(),
            to_version: "0.9.0".to_string(),
            archive_digest: digest.clone(),
            artifact_path: None,
            migration_mode: "online".to_string(),
            reversible: Some(true),
            oci_image: Some(oci),
            evolve_provenance: None,
            release_signature: Some(envelope.clone()),
            sealed: false,
            plaintext_sha256: None,
        };
        assert_step_matches_release_signature(&valid_step, &envelope).unwrap();

        let tampered_oci_step = RolloutStepSpec {
            oci_image: Some(format!("ghcr.io/evil/agent@sha256:{}", "d".repeat(64))),
            ..valid_step
        };
        let err = assert_step_matches_release_signature(&tampered_oci_step, &envelope).unwrap_err();
        assert!(err.contains("ociImage"));
    }

    #[test]
    fn config_flags_and_cache_pruning_respect_pinned_digests() {
        let dir = tempdir().unwrap();
        let (priv_pem, _) = deterministic_keypair(9);
        let key_path = dir.path().join("spoke.pem");
        fs::write(&key_path, &priv_pem).unwrap();

        let argv = vec![
            "--once".to_string(),
            "--interval-ms=250".to_string(),
        ];
        let flags = parse_flags(&argv);
        let mut env = BTreeMap::new();
        env.insert("APOLLO_HUB_URL".to_string(), "http://127.0.0.1:8080".to_string());
        env.insert("APOLLO_INSTALLATION_ID".to_string(), "inst-rs".to_string());
        env.insert("APOLLO_CUSTOMER".to_string(), "acme".to_string());
        env.insert(
            "APOLLO_SPOKE_PRIVATE_KEY".to_string(),
            key_path.to_string_lossy().into_owned(),
        );
        env.insert("APOLLO_DAEMON".to_string(), "true".to_string());

        let cfg = load_spoke_runtime_config(&flags, &env).unwrap();
        assert!(!cfg.daemon, "--once must override APOLLO_DAEMON=true");
        assert_eq!(cfg.interval_ms, 250);

        let cache = dir.path().join("cache");
        fs::create_dir_all(&cache).unwrap();
        let d1 = "1".repeat(64);
        let d2 = "2".repeat(64);
        let d3 = "3".repeat(64);
        for d in [&d1, &d2, &d3] {
            fs::write(cache.join(format!("{d}.tar.gz")), b"tar").unwrap();
        }
        let removed = prune_archive_cache(&cache, &[d1.clone(), d2.clone()], 2).unwrap();
        assert_eq!(removed, vec![format!("{d3}.tar.gz")]);
        assert!(cache.join(format!("{d1}.tar.gz")).exists());
        assert!(cache.join(format!("{d2}.tar.gz")).exists());
    }

    #[test]
    fn evolve_provenance_validation_signature_binding_and_report_readback() {
        let (priv_pem, pub_pem) = deterministic_keypair(91);
        let digest = "e".repeat(64);
        let prov = json!({
            "candidate_digest": digest,
            "proposal_id": "prop-91-uuid",
            "eval_run_id": "eval-91-pass",
            "holdout_eval_run_id": "holdout-91-pass",
            "agent_version_id": "agent-ver-91",
            "delivery_mode": "artifact_backed",
        });
        assert!(validate_evolve_provenance(&prov).is_ok());
        assert!(validate_evolve_provenance(&json!({
            "candidate_digest": "not-sha256",
            "proposal_id": "p",
            "eval_run_id": "e",
            "delivery_mode": "artifact_backed",
        }))
        .is_err());
        assert!(validate_evolve_provenance(&json!({
            "candidate_digest": digest,
            "proposal_id": "p",
            "eval_run_id": "e",
            "delivery_mode": "invalid_mode",
        }))
        .is_err());

        let payload = json!({
            "format": RELEASE_SIGNATURE_FORMAT,
            "solution": "MDNCompany",
            "solutionVersion": "2.0.0",
            "kind": "solution",
            "archiveDigest": digest,
            "channel": "release",
            "foundryVersion": null,
            "dependencies": {},
            "compatibility": null,
            "migration": { "mode": "online", "reversible": true },
            "evolve_provenance": prov,
            "signedAt": "2026-12-09T00:00:00.000Z",
        });
        let sig = sign_ed25519_base64(canonical_json(&payload).as_bytes(), &priv_pem).unwrap();
        let mut env_obj = payload.as_object().unwrap().clone();
        env_obj.insert(
            "signature".to_string(),
            json!({ "algorithm": "ed25519", "keyId": "evolve-pub", "value": sig }),
        );
        let envelope = serde_json::Value::Object(env_obj);
        let verified =
            verify_release_attestation(&envelope, &PublisherKeys::SinglePem(pub_pem)).unwrap();
        assert_eq!(verified.archive_digest, digest);

        let valid_step = RolloutStepSpec {
            order: 1,
            product: "MDNCompany".to_string(),
            kind: "solution".to_string(),
            to_version: "2.0.0".to_string(),
            archive_digest: digest.clone(),
            artifact_path: None,
            migration_mode: "online".to_string(),
            reversible: Some(true),
            oci_image: None,
            evolve_provenance: Some(prov.clone()),
            release_signature: Some(envelope.clone()),
            sealed: false,
            plaintext_sha256: None,
        };
        assert_step_matches_release_signature(&valid_step, &envelope).unwrap();

        let tampered_step = RolloutStepSpec {
            evolve_provenance: Some(json!({
                "candidate_digest": "f".repeat(64),
                "proposal_id": "prop-91-uuid",
                "eval_run_id": "eval-91-pass",
                "delivery_mode": "artifact_backed",
            })),
            ..valid_step
        };
        let err = assert_step_matches_release_signature(&tampered_step, &envelope).unwrap_err();
        assert!(err.contains("evolve_provenance"));

        let report = build_fleet_report(&FleetReportInput {
            installation_id: "inst-evolve-1".to_string(),
            customer: "acme".to_string(),
            stage: "production".to_string(),
            solution: "MDNCompany".to_string(),
            solution_version: "2.0.0".to_string(),
            archive_digest: Some(digest.clone()),
            oci_image: None,
            foundry_version: None,
            ontology_release: Some("MDNCompany-2.0.0".to_string()),
            projection_fingerprint: None,
            pipeline_digests: serde_json::Map::new(),
            overlay_digest: None,
            overlay_config_digest: None,
            config_digest: None,
            secret_digests: None,
            entities: None,
            components: None,
            active_candidate_digest: Some(digest.clone()),
            active_proposal_id: Some("prop-91-uuid".to_string()),
            active_eval_run_id: Some("eval-91-pass".to_string()),
            evolve_provenance: Some(prov),
            health_status: "healthy".to_string(),
            checks: json!({}),
            metrics: None,
            blocked_reason: None,
            reported_at: "2026-12-09T00:00:05.000Z".to_string(),
            last_verified_at: Some("2026-12-09T00:00:05.000Z".to_string()),
            private_key_pem: priv_pem,
            key_id: "spoke-default".to_string(),
        })
        .expect("build evolve report");
        assert_eq!(report["actual"]["active_candidate_digest"], digest);
        assert_eq!(report["actual"]["active_proposal_id"], "prop-91-uuid");
        assert_eq!(report["actual"]["active_eval_run_id"], "eval-91-pass");
    }

    #[test]
    fn prepared_first_onboarding_validation_and_rejection_sanitization() {
        use crate::config::{LocalState, VerifiedTimestamp};
        use crate::prepared::{
            extract_prepared_rejection, extract_prepared_rejection_from_error,
            is_first_onboarding_held_receipt, rollout_diagnostics, validate_prepared_forward,
            validate_prepared_recovery, validate_prepared_unlock, PREPARED_RECOVERY_PRODUCT,
        };

        let now = 1_800_000_000_000_i64;
        let exp = "2027-01-15T08:01:00.000Z";
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let sha_c = "c".repeat(64);
        let sha_d = "d".repeat(64);
        let sha_e = "e".repeat(64);
        let sha_f = "f".repeat(64);
        let req_id = "11111111-1111-4111-8111-111111111111";
        let prep_id = "22222222-2222-4222-8222-222222222222";
        let anchor_id = "33333333-3333-4333-8333-333333333333";
        let unlock_id = "44444444-4444-4444-8444-444444444444";

        let base_req = json!({
            "requestId": req_id,
            "approvalName": "First onboarding forward",
            "customer": "mdn",
            "stage": "production",
            "anchorInstallationId": anchor_id,
            "installationId": "mdn-company-local",
            "target": "mdn-company-local",
            "digest": sha_a,
            "receiptSha256": sha_b,
            "baselineRelease": sha_c,
            "firstOnboarding": true,
            "prepared": {
                "installationId": prep_id,
                "release": sha_d,
                "bundleDigest": sha_e,
            },
            "signatureSha256": sha_f,
            "expiresAt": exp,
        });
        let ok_fwd = validate_prepared_forward(&base_req, now).expect("valid forward with firstOnboarding");
        assert_eq!(ok_fwd["firstOnboarding"], json!(true));

        // Ordinary recovery rejects firstOnboarding
        assert!(validate_prepared_recovery(&base_req, now, false).is_err());

        // baselineRelease: null rejected
        let mut null_base = base_req.clone();
        null_base["baselineRelease"] = serde_json::Value::Null;
        assert!(validate_prepared_forward(&null_base, now).is_err());

        // Non-boolean firstOnboarding rejected
        let mut bad_fo = base_req.clone();
        bad_fo["firstOnboarding"] = json!("yes");
        assert!(validate_prepared_forward(&bad_fo, now).is_err());

        // Unlock binds firstOnboarding only for forward scope
        let mut unlock_req = base_req.clone();
        unlock_req["recoveryId"] = json!(req_id);
        unlock_req["requestId"] = json!(unlock_id);
        unlock_req["installationSha256"] = json!(sha_a);
        let ok_unlock = validate_prepared_unlock(&unlock_req, now).expect("valid forward unlock");
        assert_eq!(ok_unlock["firstOnboarding"], json!(true));

        let mut non_fwd_unlock = unlock_req.clone();
        non_fwd_unlock.as_object_mut().unwrap().remove("anchorInstallationId");
        assert!(validate_prepared_unlock(&non_fwd_unlock, now).is_err());

        // First-onboarding local receipt strictness
        let fo_state = LocalState {
            solution: PREPARED_RECOVERY_PRODUCT.into(),
            solution_version: "0.0.0".into(),
            archive_digest: None,
            oci_image: None,
            foundry_version: None,
            ontology_release: None,
            projection_fingerprint: None,
            pipeline_digests: serde_json::Map::new(),
            overlay_digest: None,
            overlay_config_digest: None,
            config_digest: None,
            secret_digests: None,
            entities: None,
            components: None,
            active_candidate_digest: None,
            active_proposal_id: None,
            active_eval_run_id: None,
            evolve_provenance: None,
            health_status: "unhealthy".into(),
            last_verified_at: VerifiedTimestamp::ExplicitNone,
            checks: json!({}),
            blocked_reason: Some("foundry_recovery_hold: FOUNDRY_RECOVERY_NOT_VERIFIED".into()),
            failed_target_digest: Some(sha_a.clone()),
            last_resume_generation: 0,
            plaintext_sha256: None,
        };
        let fo_receipt = json!({
            "solution": PREPARED_RECOVERY_PRODUCT,
            "solutionVersion": "0.0.0",
            "digest": null,
            "blockedReason": "foundry_recovery_hold: FOUNDRY_RECOVERY_NOT_VERIFIED",
        });
        assert!(is_first_onboarding_held_receipt(&fo_receipt, &fo_state));

        let mut bad_receipt = fo_receipt.clone();
        bad_receipt["release"] = json!(sha_c);
        assert!(!is_first_onboarding_held_receipt(&bad_receipt, &fo_state));

        let mut non_fo_state = fo_state.clone();
        non_fo_state.archive_digest = Some(sha_a.clone());
        assert!(!is_first_onboarding_held_receipt(&fo_receipt, &non_fo_state));

        // Sanitized rejection extraction strips untrusted PII and keeps allowlisted fields
        let raw_result = json!({
            "status": "recovery_required",
            "diagnostics": {
                "preflight": {
                    "phase": "preflight",
                    "reason": "STALE_CASE_EVIDENCE",
                    "failedStage": "release_evaluation",
                    "foundryStatus": 409,
                    "secret": "bearer-do-not-leak",
                },
                "restore": { "phase": "restore", "reason": "NOT_RUN", "failedStage": "untrusted" }
            }
        });
        let diag = rollout_diagnostics(&raw_result);
        assert_eq!(diag["preflight"], json!({
            "phase": "preflight",
            "reason": "STALE_CASE_EVIDENCE",
            "failedStage": "release_evaluation",
            "foundryStatus": 409,
        }));
        assert_eq!(diag["restore"], json!({ "phase": "restore", "reason": "NOT_RUN" }));
        assert_eq!(extract_prepared_rejection(&raw_result, &diag, "apply"), diag["preflight"]);

        let (err_rej, _) = extract_prepared_rejection_from_error(
            "Command failed (/secret/path): Forge runtime preflight blocked: RECOVERY_EVALUATION_GUARD_MISMATCH token=xyz",
            "preflight",
        );
        assert_eq!(err_rej, json!({ "phase": "preflight", "reason": "RECOVERY_EVALUATION_GUARD_MISMATCH" }));

        let (opaque_rej, _) = extract_prepared_rejection_from_error(
            "unexpected stderr containing customer@example.com secret=abc",
            "apply",
        );
        assert_eq!(opaque_rej, json!({ "phase": "apply", "reason": "PREPARED_RECOVERY_NOT_VERIFIED" }));

        // Unified prepared-recovery lock uses <receipt>.prepared-recovery.sqlite and blocks re-entry
        use std::os::unix::fs::PermissionsExt;
        use crate::prepared::{current_account_uid, lock_prepared_receipt};
        let lock_dir = tempdir().unwrap();
        let canonical_dir = fs::canonicalize(lock_dir.path()).unwrap();
        fs::set_permissions(&canonical_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let receipt = canonical_dir.join("spoke-receipt.json");
        fs::write(&receipt, "{}").unwrap();
        fs::set_permissions(&receipt, fs::Permissions::from_mode(0o600)).unwrap();
        let uid = current_account_uid().unwrap();
        let guard = lock_prepared_receipt(&receipt, uid).expect("initial lock succeeds");
        assert!(canonical_dir.join("spoke-receipt.json.prepared-recovery.sqlite").exists());
        assert!(lock_prepared_receipt(&receipt, uid).is_err());
        drop(guard);
        let guard2 = lock_prepared_receipt(&receipt, uid).expect("re-acquire after release succeeds");
        drop(guard2);
    }

    #[test]
    fn read_local_state_reads_hot_package_digests_with_priority() {
        let dir = tempdir().unwrap();
        let (priv_pem, _) = deterministic_keypair(11);
        let key_path = dir.path().join("spoke.pem");
        fs::write(&key_path, &priv_pem).unwrap();

        let d_base = "a".repeat(64);
        let d_ov = "b".repeat(64);
        let d_pack = "c".repeat(64);
        let d_fn = "d".repeat(64);

        let make_cfg = |receipt_path: std::path::PathBuf| {
            let mut env = BTreeMap::new();
            env.insert(
                "APOLLO_HUB_URL".to_string(),
                "http://127.0.0.1:8080".to_string(),
            );
            env.insert("APOLLO_INSTALLATION_ID".to_string(), "inst-rs".to_string());
            env.insert("APOLLO_CUSTOMER".to_string(), "acme".to_string());
            env.insert(
                "APOLLO_SPOKE_PRIVATE_KEY".to_string(),
                key_path.to_string_lossy().into_owned(),
            );
            env.insert(
                "APOLLO_RECEIPT_FILE".to_string(),
                receipt_path.to_string_lossy().into_owned(),
            );
            load_spoke_runtime_config(&BTreeMap::new(), &env).unwrap()
        };

        // 1. Receipt with only agentPackDigest (e.g. direct mdn-rollout installation.json)
        let pack_only = dir.path().join("pack-only.json");
        fs::write(
            &pack_only,
            serde_json::to_string(&json!({
                "solution": "mdn-agents",
                "solutionVersion": "0.1.0",
                "digest": d_base,
                "agentPackDigest": d_pack
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            read_local_state(&make_cfg(pack_only))
                .unwrap()
                .overlay_digest
                .as_deref(),
            Some(d_pack.as_str())
        );

        // 2. Receipt with only functionDigest
        let fn_only = dir.path().join("fn-only.json");
        fs::write(
            &fn_only,
            serde_json::to_string(&json!({
                "solution": "eigos",
                "solutionVersion": "0.2.0",
                "digest": d_base,
                "functionDigest": d_fn
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            read_local_state(&make_cfg(fn_only))
                .unwrap()
                .overlay_digest
                .as_deref(),
            Some(d_fn.as_str())
        );

        // 3. Receipt with overlayDigest + agentPackDigest + functionDigest prefers overlayDigest
        let all_fields = dir.path().join("all-fields.json");
        fs::write(
            &all_fields,
            serde_json::to_string(&json!({
                "solution": "mdn-agents",
                "solutionVersion": "0.1.0",
                "digest": d_base,
                "overlayDigest": d_ov,
                "agentPackDigest": d_pack,
                "functionDigest": d_fn
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            read_local_state(&make_cfg(all_fields))
                .unwrap()
                .overlay_digest
                .as_deref(),
            Some(d_ov.as_str())
        );
    }

    #[test]
    fn evolve_provenance_camel_case_and_conflict_rejection() {
        let digest = "a".repeat(64);
        let other_digest = "b".repeat(64);

        let camel = json!({
            "candidateDigest": digest,
            "proposalId": "prop-1",
            "evalRunId": "eval-1",
            "holdoutEvalRunId": "holdout-1",
            "agentVersionId": "agent-v1",
            "deliveryMode": "artifact_backed",
        });
        let norm = validate_evolve_provenance(&camel).expect("camelCase accepted");
        assert_eq!(norm["candidate_digest"], digest);
        assert_eq!(norm["proposal_id"], "prop-1");
        assert_eq!(norm["eval_run_id"], "eval-1");
        assert_eq!(norm["holdout_eval_run_id"], "holdout-1");
        assert_eq!(norm["agent_version_id"], "agent-v1");
        assert_eq!(norm["delivery_mode"], "artifact_backed");

        // Conflicting snake_case and camelCase MUST fail closed
        let conflict = json!({
            "candidate_digest": digest,
            "candidateDigest": other_digest,
            "proposal_id": "prop-1",
            "eval_run_id": "eval-1",
            "delivery_mode": "artifact_backed",
        });
        assert!(validate_evolve_provenance(&conflict).is_err());

        // Matching snake_case and camelCase succeeds
        let matching = json!({
            "candidate_digest": digest,
            "candidateDigest": digest,
            "proposal_id": "prop-1",
            "evalRunId": "eval-1",
            "deliveryMode": "behavior_config_only",
        });
        let norm2 = validate_evolve_provenance(&matching).expect("matching aliases accepted");
        assert_eq!(norm2["delivery_mode"], "behavior_config_only");
    }

    #[test]
    fn prepared_successor_scope_and_predecessor_validation() {
        use crate::prepared::{
            recovery_fingerprint, require_predecessor_signature, validate_prepared_forward,
            validate_prepared_recovery, validate_prepared_unlock, PREPARED_RECOVERY_PRODUCT,
        };

        let now = 1_800_000_000_000_i64;
        let exp = "2027-01-15T08:01:00.000Z";
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let sha_c = "c".repeat(64);
        let sha_d = "d".repeat(64);
        let sha_e = "e".repeat(64);
        let sha_f = "f".repeat(64);
        let sha_1 = "1".repeat(64);
        let sha_2 = "2".repeat(64);
        let sha_3 = "3".repeat(64);

        let req_id = "11111111-1111-4111-8111-111111111111";
        let prep_id = "22222222-2222-4222-8222-222222222222";
        let anchor_id = "33333333-3333-4333-8333-333333333333";
        let unlock_id = "44444444-4444-4444-8444-444444444444";
        let static_id = "55555555-5555-4555-8555-555555555555";
        let scenario_id = "66666666-6666-4666-8666-666666666666";

        let successor = json!({
            "previousDigest": sha_1,
            "previousSignatureSha256": sha_2,
            "evaluationPlanDigest": sha_3,
            "staticEvaluationId": static_id,
            "scenarioEvaluationId": scenario_id,
            "previousVersion": "1.0.0",
            "version": "1.1.0",
        });

        let fwd_req = json!({
            "requestId": req_id,
            "approvalName": "First onboarding successor",
            "customer": "mdn",
            "stage": "production",
            "anchorInstallationId": anchor_id,
            "installationId": "mdn-company-local",
            "target": "mdn-company-local",
            "digest": sha_a,
            "receiptSha256": sha_b,
            "baselineRelease": sha_c,
            "firstOnboarding": true,
            "successor": successor,
            "prepared": {
                "installationId": prep_id,
                "release": sha_d,
                "bundleDigest": sha_e,
            },
            "signatureSha256": sha_f,
            "expiresAt": exp,
        });
        let ok_fwd = validate_prepared_forward(&fwd_req, now).expect("valid successor forward");
        assert_eq!(ok_fwd["successor"]["version"], "1.1.0");

        // Ordinary recovery rejects successor
        assert!(validate_prepared_recovery(&fwd_req, now, false).is_err());

        // Non-firstOnboarding rejects successor
        let mut no_fo = fwd_req.clone();
        no_fo["firstOnboarding"] = json!(false);
        assert!(validate_prepared_forward(&no_fo, now).is_err());

        // Downgrade/same version rejected
        let mut bad_ver = fwd_req.clone();
        bad_ver["successor"]["version"] = json!("1.0.0");
        assert!(validate_prepared_forward(&bad_ver, now).is_err());

        // Identical static/scenario evaluation IDs rejected
        let mut same_eval = fwd_req.clone();
        same_eval["successor"]["scenarioEvaluationId"] = json!(static_id);
        assert!(validate_prepared_forward(&same_eval, now).is_err());

        // Extra key in successor rejected
        let mut extra_key = fwd_req.clone();
        extra_key["successor"]["extra"] = json!("nope");
        assert!(validate_prepared_forward(&extra_key, now).is_err());

        // Unlock with successor succeeds when forward scope present
        let mut unlock_req = fwd_req.clone();
        unlock_req["recoveryId"] = json!(req_id);
        unlock_req["requestId"] = json!(unlock_id);
        unlock_req["installationSha256"] = json!(sha_a);
        assert!(validate_prepared_unlock(&unlock_req, now).is_ok());

        // Predecessor signature verification
        let prev_sig = json!({
            "format": RELEASE_SIGNATURE_FORMAT,
            "solution": PREPARED_RECOVERY_PRODUCT,
            "solutionVersion": "1.0.0",
            "kind": "solution",
            "archiveDigest": sha_1,
            "dependencies": {},
            "signedAt": "2026-12-09T00:00:00.000Z",
        });
        let prev_sig_fp = recovery_fingerprint(&prev_sig);
        let mut succ_with_fp = successor.clone();
        succ_with_fp["previousSignatureSha256"] = json!(prev_sig_fp);
        require_predecessor_signature(&succ_with_fp, &prev_sig).expect("matching predecessor sig");

        let mut wrong_ver_sig = prev_sig.clone();
        wrong_ver_sig["solutionVersion"] = json!("0.9.0");
        assert!(require_predecessor_signature(&succ_with_fp, &wrong_ver_sig).is_err());
    }

    #[test]
    fn fleet_report_includes_actual_oci_image_and_structured_revoked_keys_rejected() {
        let (priv_pem, pub_pem) = deterministic_keypair(55);
        let digest = "a".repeat(64);
        let oci = format!("ghcr.io/mdn/eigos@sha256:{}", "b".repeat(64));

        let report = build_fleet_report(&FleetReportInput {
            installation_id: "inst-oci".to_string(),
            customer: "acme".to_string(),
            stage: "production".to_string(),
            solution: "eigos".to_string(),
            solution_version: "1.0.0".to_string(),
            archive_digest: Some(digest.clone()),
            oci_image: Some(oci.clone()),
            foundry_version: None,
            ontology_release: None,
            projection_fingerprint: None,
            pipeline_digests: serde_json::Map::new(),
            overlay_digest: None,
            overlay_config_digest: None,
            config_digest: None,
            secret_digests: None,
            entities: None,
            components: None,
            active_candidate_digest: None,
            active_proposal_id: None,
            active_eval_run_id: None,
            evolve_provenance: None,
            health_status: "healthy".to_string(),
            checks: json!({}),
            metrics: None,
            blocked_reason: None,
            reported_at: "2026-12-10T00:00:00.000Z".to_string(),
            last_verified_at: Some("2026-12-10T00:00:00.000Z".to_string()),
            private_key_pem: priv_pem.clone(),
            key_id: "spoke-default".to_string(),
        })
        .expect("build report with ociImage");
        assert_eq!(report["actual"]["ociImage"], oci);

        // Structured keyring with revokedKeyIds rejects revoked key
        let mut keys = BTreeMap::new();
        keys.insert("revoked-key".to_string(), pub_pem);
        let structured = PublisherKeys::Structured {
            keys,
            revoked_key_ids: vec!["revoked-key".to_string()],
        };
        let err = structured.resolve_key_checked("revoked-key").unwrap_err();
        assert!(err.contains("revoked_key_id"));
    }
}

#![forbid(unsafe_code)]

pub mod config;
pub mod crypto;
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

    use crate::config::{load_spoke_runtime_config, parse_flags, prune_archive_cache};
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
            foundry_version: Some("0.12.0".to_string()),
            ontology_release: Some("rel-1".to_string()),
            projection_fingerprint: None,
            pipeline_digests: serde_json::Map::new(),
            overlay_digest: None,
            overlay_config_digest: None,
            components: None,
            active_candidate_digest: None,
            active_proposal_id: None,
            active_eval_run_id: None,
            evolve_provenance: None,
            health_status: "healthy".to_string(),
            checks: json!({ "gateway": { "ok": true } }),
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
            foundry_version: None,
            ontology_release: Some("MDNCompany-2.0.0".to_string()),
            projection_fingerprint: None,
            pipeline_digests: serde_json::Map::new(),
            overlay_digest: None,
            overlay_config_digest: None,
            components: None,
            active_candidate_digest: Some(digest.clone()),
            active_proposal_id: Some("prop-91-uuid".to_string()),
            active_eval_run_id: Some("eval-91-pass".to_string()),
            evolve_provenance: Some(prov),
            health_status: "healthy".to_string(),
            checks: json!({}),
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
}

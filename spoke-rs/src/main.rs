#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use apollo_spoke::config::{load_spoke_runtime_config, parse_flags};
use apollo_spoke::reconcile::{build_spoke_http_client, reconcile_once};
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

async fn drain_active_tick(active_handle: Option<JoinHandle<()>>, grace_ms: u64) -> bool {
    let Some(mut h) = active_handle else {
        return true;
    };
    let grace = Duration::from_millis(grace_ms.max(100));
    if tokio::time::timeout(grace, &mut h).await.is_ok() {
        true
    } else {
        h.abort();
        let _ = h.await;
        false
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flags = parse_flags(&args);
    let env_map: BTreeMap<String, String> = std::env::vars().collect();

    let runtime_cfg = match load_spoke_runtime_config(&flags, &env_map) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("{}", json!({ "error": err }));
            std::process::exit(1);
        }
    };

    let client = match build_spoke_http_client() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{}", json!({ "error": format!("HTTP client init failed: {err}") }));
            std::process::exit(1);
        }
    };

    if runtime_cfg.daemon {
        #[cfg(unix)]
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("register SIGTERM handler");
        #[cfg(unix)]
        let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
            .expect("register SIGINT handler");

        let in_flight = Arc::new(Mutex::new(()));
        let last_noop_sig: Arc<std::sync::Mutex<Option<String>>> =
            Arc::new(std::sync::Mutex::new(None));

        let spawn_tick = |client: reqwest::Client,
                          cfg: apollo_spoke::config::SpokeRuntimeConfig,
                          lock: Arc<Mutex<()>>,
                          noop_sig: Arc<std::sync::Mutex<Option<String>>>|
         -> Option<JoinHandle<()>> {
            let Ok(guard) = lock.try_lock_owned() else {
                return None;
            };
            Some(tokio::spawn(async move {
                let _guard = guard;
                match reconcile_once(&client, &cfg).await {
                    Ok(res) => {
                        let action = res.get("action").and_then(Value::as_str).unwrap_or("noop");
                        if !cfg.verbose && action == "noop" {
                            let reason = res.get("reason").and_then(Value::as_str).unwrap_or("none");
                            let sig = format!("{action}:{reason}");
                            let mut prev = noop_sig.lock().unwrap_or_else(|e| e.into_inner());
                            if prev.as_deref() != Some(sig.as_str()) {
                                *prev = Some(sig);
                                println!("{}", json!({ "action": action, "reason": reason }));
                                let _ = std::io::stdout().flush();
                            }
                        } else {
                            let mut prev = noop_sig.lock().unwrap_or_else(|e| e.into_inner());
                            *prev = None;
                            println!("{res}");
                            let _ = std::io::stdout().flush();
                        }
                    }
                    Err(err) => {
                        let mut prev = noop_sig.lock().unwrap_or_else(|e| e.into_inner());
                        *prev = None;
                        eprintln!("{}", json!({ "error": err }));
                        let _ = std::io::stderr().flush();
                    }
                }
            }))
        };

        let mut active_handle = spawn_tick(
            client.clone(),
            runtime_cfg.clone(),
            in_flight.clone(),
            last_noop_sig.clone(),
        );

        let mut ticker = tokio::time::interval(Duration::from_millis(runtime_cfg.interval_ms));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume immediate tick since we already spawned the initial reconciliation above.
        ticker.tick().await;

        let drained = loop {
            #[cfg(unix)]
            tokio::select! {
                _ = sigint.recv() => {
                    break drain_active_tick(active_handle.take(), runtime_cfg.shutdown_grace_ms).await;
                }
                _ = sigterm.recv() => {
                    break drain_active_tick(active_handle.take(), runtime_cfg.shutdown_grace_ms).await;
                }
                _ = ticker.tick() => {
                    if let Some(new_handle) = spawn_tick(
                        client.clone(),
                        runtime_cfg.clone(),
                        in_flight.clone(),
                        last_noop_sig.clone(),
                    ) {
                        active_handle = Some(new_handle);
                    }
                }
            }

            #[cfg(not(unix))]
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    break drain_active_tick(active_handle.take(), runtime_cfg.shutdown_grace_ms).await;
                }
                _ = ticker.tick() => {
                    if let Some(new_handle) = spawn_tick(
                        client.clone(),
                        runtime_cfg.clone(),
                        in_flight.clone(),
                        last_noop_sig.clone(),
                    ) {
                        active_handle = Some(new_handle);
                    }
                }
            }
        };
        if !drained {
            std::process::exit(1);
        }
    } else {
        match reconcile_once(&client, &runtime_cfg).await {
            Ok(res) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).unwrap_or_else(|_| res.to_string())
                );
            }
            Err(err) => {
                eprintln!("{}", json!({ "error": err }));
                std::process::exit(1);
            }
        }
    }
}

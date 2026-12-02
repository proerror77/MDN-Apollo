#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use apollo_spoke::config::{load_spoke_runtime_config, parse_flags};
use apollo_spoke::reconcile::reconcile_once;
use serde_json::json;
use tokio::sync::Mutex;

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

    let client = match reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::limited(5))
        .connect_timeout(Duration::from_secs(15))
        .build()
    {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{}", json!({ "error": format!("HTTP client init failed: {err}") }));
            std::process::exit(1);
        }
    };

    if runtime_cfg.daemon {
        // Register OS signal handlers BEFORE the initial reconciliation tick so SIGTERM/SIGINT
        // arriving during or immediately after the first tick is queued cleanly instead of
        // terminating with the default signal disposition.
        #[cfg(unix)]
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("register SIGTERM handler");
        #[cfg(unix)]
        let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
            .expect("register SIGINT handler");

        let in_flight = Arc::new(Mutex::new(()));

        let run_tick = |client: reqwest::Client,
                        cfg: apollo_spoke::config::SpokeRuntimeConfig,
                        lock: Arc<Mutex<()>>| async move {
            let Ok(_guard) = lock.try_lock() else {
                return;
            };
            match reconcile_once(&client, &cfg).await {
                Ok(res) => {
                    println!("{res}");
                    let _ = std::io::stdout().flush();
                }
                Err(err) => {
                    eprintln!("{}", json!({ "error": err }));
                    let _ = std::io::stderr().flush();
                }
            }
        };

        run_tick(client.clone(), runtime_cfg.clone(), in_flight.clone()).await;

        let mut ticker = tokio::time::interval(Duration::from_millis(runtime_cfg.interval_ms));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume immediate tick since we already ran the initial reconciliation above.
        ticker.tick().await;

        loop {
            #[cfg(unix)]
            tokio::select! {
                _ = sigint.recv() => {
                    break;
                }
                _ = sigterm.recv() => {
                    break;
                }
                _ = ticker.tick() => {
                    run_tick(client.clone(), runtime_cfg.clone(), in_flight.clone()).await;
                }
            }

            #[cfg(not(unix))]
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    break;
                }
                _ = ticker.tick() => {
                    run_tick(client.clone(), runtime_cfg.clone(), in_flight.clone()).await;
                }
            }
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

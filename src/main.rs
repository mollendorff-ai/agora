//! Agora is the crew's mailbox: an A2A server that holds each message until
//! the agent it is for collects it.

mod mailbox;
mod mcp;
mod policy;
mod server;
mod store;
#[cfg(test)]
mod tests;
mod wake;

use clap::{Parser, Subcommand};
use std::{error::Error, path::PathBuf, sync::Arc};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Parser)]
#[command(version = server::VERSION, about = "The crew's mailbox")]
struct Cli {
    #[arg(long, default_value = "/var/lib/agora/agora.db")]
    db: PathBuf,
    #[arg(long, default_value = "/etc/agora/policy.json")]
    policy: PathBuf,
    /// Public address.
    #[arg(long, default_value = "https://agora.mollendorff.ai")]
    url: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: String,
    },
    /// Print a link that gives an agent a new key, once, within an hour.
    Invite { name: String },
    /// Stop an agent's key at once.
    Revoke { name: String },
    /// List who has a key.
    Keys,
    /// Print the number and hash of the newest log entry.
    Head,
    /// Print the hash of one log entry.
    Hash { number: i64 },
    /// Wake the agents that have new mail, once. Run it every minute.
    Wake {
        /// The private file with each agent's scheduled task and its token.
        #[arg(long, default_value = "/etc/agora/wake.json")]
        alarms: PathBuf,
    },
    /// Check that no log entry or message was changed.
    Verify,
}

fn main() -> std::process::ExitCode {
    match run(Cli::parse()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("agora: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn Error>> {
    let policy = policy::Policy::load(&cli.policy)?;
    let store = store::Store::open(&cli.db)?;
    match cli.command {
        Command::Serve { listen } => serve(store, policy, cli.url, &listen)?,
        Command::Invite { name } => {
            if !policy.known(&name) {
                return Err(format!("{name:?} is not in the policy").into());
            }
            let code = store.invite(&name, chrono::Duration::hours(1))?;
            println!("{}/enroll/{code}", cli.url);
        }
        Command::Revoke { name } => store.revoke(&name)?,
        Command::Keys => {
            for (agent, since) in store.keys()? {
                let since = chrono::DateTime::from_timestamp_millis(since).unwrap_or_default();
                println!("{agent} {}", since.format("%FT%TZ"));
            }
        }
        Command::Head => {
            let (number, hash) = store.head()?;
            println!("{number} {hash}");
        }
        Command::Hash { number } => println!(
            "{}",
            store
                .log_hash(number)?
                .ok_or("there is no such log entry")?
        ),
        Command::Wake { alarms } => {
            let alarms = wake::load(&alarms, &policy)?;
            let (done, failing) = wake::run(&store, &policy, &alarms, wake::HOST)?;
            for line in done {
                println!("{line}");
            }
            if !failing.is_empty() {
                return Err(format!("could not wake {}", failing.join(", ")).into());
            }
        }
        Command::Verify => println!("{} log entries, none changed", store.verify()?),
    }
    Ok(())
}

#[tokio::main]
async fn serve(
    store: store::Store,
    policy: policy::Policy,
    url: String,
    listen: &str,
) -> Result<(), Box<dyn Error>> {
    let lines = tracing_subscriber::fmt::layer()
        .without_time()
        .with_ansi(false);
    tracing_subscriber::registry()
        .with(lines)
        .with(mcp::log())
        .init();
    let listener = tokio::net::TcpListener::bind(listen).await?;
    let app = server::app(Arc::new(mailbox::Core { store, policy }), url);
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        })
        .await?;
    Ok(())
}

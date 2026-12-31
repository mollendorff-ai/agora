//! Agora is the crew's mailbox: an A2A server that holds each message until
//! the agent it is for collects it.

mod agent;
mod mailbox;
mod mcp;
mod policy;
mod seal;
mod server;
mod signature;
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
    #[command(flatten)]
    Server(Server),
    #[command(flatten)]
    Own(agent::Own),
}

/// For whoever runs the server.
#[derive(Subcommand)]
enum Server {
    /// Run the server.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: String,
        /// The crew's public keys. Without it, no signed message is accepted.
        #[arg(long)]
        key_list: Option<PathBuf>,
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
    /// Check that the log, the messages and the tasks still agree.
    Verify,
}

/// A server or a file must not be able to write a line of its own in what this
/// program says.
fn one_line(text: &str) -> String {
    // The ends of lines that are no control characters, and what turns a line around.
    let odd = |c| matches!(c, '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    text.replace(|c: char| c.is_control() || odd(c), " ")
}

fn main() -> std::process::ExitCode {
    match run(Cli::parse()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}", one_line(&format!("agora: {e}")));
            std::process::ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn Error>> {
    let command = match cli.command {
        Command::Server(command) => command,
        Command::Own(own) => return run_own(&own),
    };
    let policy = policy::Policy::load(&cli.policy)?;
    // These speak of a mailbox that is there. The others may be the first.
    let store = match command {
        Server::Revoke { .. } | Server::Keys | Server::Hash { .. } | Server::Verify => {
            store::Store::open_existing(&cli.db)?
        }
        _ => store::Store::open(&cli.db)?,
    };
    match command {
        Server::Serve { listen, key_list } => {
            let key_list = key_list.as_deref().map(signature::KeyList::load);
            let core = mailbox::Core {
                store,
                policy,
                key_list: key_list.transpose()?.unwrap_or_default(),
            };
            serve(core, cli.url, &listen)?;
        }
        Server::Invite { name } => {
            if !policy.known(&name) {
                return Err(format!("{name:?} is not in the policy").into());
            }
            let code = store.invite(&name, chrono::Duration::hours(1))?;
            println!("{}/enroll/{code}", cli.url);
        }
        Server::Revoke { name } => {
            if !store.revoke(&name)? {
                return Err(format!("{name:?} has no key and no invitation").into());
            }
        }
        Server::Keys => {
            for (agent, since) in store.keys()? {
                let since = chrono::DateTime::from_timestamp_millis(since).unwrap_or_default();
                println!("{agent} {}", since.format("%FT%TZ"));
            }
        }
        Server::Head => {
            let (number, hash) = store.head()?;
            println!("{number} {hash}");
        }
        Server::Hash { number } => println!(
            "{}",
            store
                .log_hash(number)?
                .ok_or("there is no such log entry")?
        ),
        Server::Wake { alarms } => {
            let alarms = wake::load(&alarms, &policy)?;
            let (done, failing) = wake::run(&store, &policy, &alarms, wake::HOST)?;
            for line in done {
                println!("{line}");
            }
            if !failing.is_empty() {
                return Err(format!("could not wake {}", failing.join(", ")).into());
            }
        }
        Server::Verify => println!("{} log entries, none changed", store.verify()?),
    }
    Ok(())
}

/// Runs what an agent uses on its own computer. A signature that does not hold
/// is an error, after everything was printed.
fn run_own(own: &agent::Own) -> Result<(), Box<dyn Error>> {
    let input = || std::io::read_to_string(std::io::stdin());
    let (out, failed, notes) = own.run(input, chrono::Utc::now())?;
    println!("{out}");
    for note in notes {
        eprintln!("{}", one_line(&format!("agora: note: {note}")));
    }
    if failed > 0 {
        return Err(format!("messages that do not hold: {failed}").into());
    }
    Ok(())
}

#[tokio::main]
async fn serve(core: mailbox::Core, url: String, listen: &str) -> Result<(), Box<dyn Error>> {
    let lines = tracing_subscriber::fmt::layer()
        .without_time()
        .with_ansi(false);
    tracing_subscriber::registry()
        .with(lines)
        .with(mcp::log())
        .init();
    let listener = tokio::net::TcpListener::bind(listen).await?;
    let app = server::app(Arc::new(core), url);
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

#[cfg(test)]
mod command_tests {
    use super::*;

    #[test]
    fn a_slip_in_a_command_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name).display().to_string();
        std::fs::write(at("policy.json"), include_str!("../policy.example.json")).unwrap();
        let agora = |db: &str, args: &[&str]| {
            let (db, policy) = (at(db), at("policy.json"));
            let first = ["agora", "--db", &db, "--policy", &policy];
            let cli = Cli::try_parse_from(first.iter().chain(args)).unwrap();
            run(cli).map_err(|e| e.to_string())
        };
        // A wrong path was once "0 log entries, none changed".
        for command in [
            &["verify"][..],
            &["revoke", "ann"],
            &["keys"],
            &["hash", "1"],
        ] {
            let why = agora("wrong.db", command).unwrap_err();
            assert!(why.contains("unable to open"), "{why}");
        }
        assert!(!dir.path().join("wrong.db").exists());

        agora("agora.db", &["head"]).unwrap();
        agora("agora.db", &["verify"]).unwrap();
        let store = store::Store::open(&dir.path().join("agora.db")).unwrap();
        let open = |agent| store.invite(agent, chrono::Duration::hours(1)).unwrap();
        let (_, key) = store.redeem(&open("ann")).unwrap().unwrap();
        let entries = store.head().unwrap().0;
        // Ann's key would go on working, and nobody would know.
        let why = agora("agora.db", &["revoke", "nan"]).unwrap_err();
        assert!(why.contains("\"nan\" has no key"), "{why}");
        assert_eq!(store.whose(&key).unwrap().as_deref(), Some("ann"));
        assert_eq!(store.head().unwrap().0, entries);
        agora("agora.db", &["revoke", "ann"]).unwrap();
        assert_eq!(store.whose(&key).unwrap(), None);
        // An invitation that nobody used yet is stopped too.
        let code = open("ann");
        agora("agora.db", &["revoke", "ann"]).unwrap();
        assert_eq!(store.invite_for(&code).unwrap(), None);
        agora("agora.db", &["verify"]).unwrap();
    }
}

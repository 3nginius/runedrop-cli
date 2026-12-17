//! The `runedrop` binary: argument parsing and output on top of the `runedrop_cli` library.
//!
//! It sends and downloads RuneDrop links and manages the account's Drive from a terminal or a script. All
//! encryption and decryption happens locally, in the library.

use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use clap::{Args, Parser, Subcommand};
use runedrop_cli::api::{Api, Authorization};
use runedrop_cli::files::{Account, Drive, Target, local_target};
use runedrop_cli::key::{self, Source as KeySource};
use runedrop_cli::names::shown;
use runedrop_cli::net::Http;
use runedrop_cli::receive::{self, Watch};
use runedrop_cli::send::{self, Lifetime, Progress, Sent};
use runedrop_cli::{DEFAULT_SERVER, Error};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "runedrop",
    version,
    about = "Send and receive RuneDrop links, and use your Drive. Files are encrypted and decrypted on this computer.",
    after_help = "A key is made on the account page (runedrop.app/account), on a paid plan. Run `runedrop login` once, or give the key in RUNEDROP_KEY or with --key-file."
)]
struct Cli {
    /// The RuneDrop server.
    #[arg(long, global = true, env = "RUNEDROP_SERVER", default_value = DEFAULT_SERVER)]
    server: String,
    /// Read the API key from this file instead.
    #[arg(long, global = true, value_name = "FILE")]
    key_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Keep an API key on this computer. It is read from the terminal without being shown, or
    /// from standard input.
    Login,
    /// Forget the key `login` kept.
    Logout,
    /// Show the account and the key in use.
    Whoami,
    /// Send files or folders as a link.
    Send(SendArgs),
    /// Download the files of a link.
    Get(GetArgs),
    /// The links this computer sent.
    Links {
        #[arg(long)]
        json: bool,
    },
    /// Stop a link this computer sent: it opens nothing from then on.
    Delete {
        /// The link, or its id.
        link: String,
    },
    /// Your Drive: the files the account keeps for itself.
    #[command(subcommand)]
    Files(FilesCommand),
}

#[derive(Args)]
struct SendArgs {
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    /// Keep the link on the account's plan until it is deleted. What a plan that keeps files
    /// does unless told otherwise, as the site does.
    #[arg(long, conflicts_with_all = ["expires", "temporary"])]
    keep: bool,
    /// Let the link end 10 days after its last download, as links without a plan do.
    #[arg(long, conflicts_with = "expires")]
    temporary: bool,
    /// End the link after this long: from 5m to 7d, as 30m, 12h or 7d.
    #[arg(long, value_name = "TIME")]
    expires: Option<String>,
    /// End the link after this many downloads.
    #[arg(long, value_name = "N")]
    downloads: Option<u32>,
    /// Ask for a password for the link.
    #[arg(long)]
    password: bool,
    /// Read the link's password from the first line of this file.
    #[arg(long, value_name = "FILE", conflicts_with = "password")]
    password_file: Option<PathBuf>,
    /// Do not list the link with the account's links.
    #[arg(long)]
    no_note: bool,
    /// Print what was sent as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct GetArgs {
    link: String,
    /// Where to write the files. A link with several files or with folders gets a folder of
    /// its own: this one, or a new `runedrop-...` folder in the current one.
    #[arg(short, long, value_name = "FOLDER")]
    output: Option<PathBuf>,
    /// Write into a folder that has other things in it, and over files that are there already.
    #[arg(long)]
    force: bool,
    /// Write names that start with a dot into a folder that has other things in it.
    #[arg(long)]
    hidden: bool,
    /// Download without asking first. Needed when there is no terminal to ask on.
    #[arg(short, long)]
    yes: bool,
    /// Read the link's password from the first line of this file.
    #[arg(long, value_name = "FILE")]
    password_file: Option<PathBuf>,
}

#[derive(Subcommand)]
enum FilesCommand {
    /// List a folder, or the Trash.
    Ls {
        path: Option<String>,
        #[arg(long)]
        trash: bool,
        #[arg(long)]
        json: bool,
    },
    /// Upload files or folders.
    Put {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// The folder of your Drive to put them in.
        #[arg(long, value_name = "FOLDER", default_value = "")]
        to: String,
    },
    /// Download files or folders.
    Get {
        #[arg(required = true)]
        paths: Vec<String>,
        #[arg(short, long, value_name = "FOLDER", default_value = ".")]
        output: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Make a folder, and any on the way to it.
    Mkdir { path: String },
    /// Rename or move. Into a folder that is there, or to a new name.
    Mv { from: String, to: String },
    /// Put in the Trash, or delete for good.
    Rm {
        #[arg(required = true)]
        paths: Vec<String>,
        #[arg(long)]
        for_good: bool,
    },
    /// Bring back from the Trash.
    Restore {
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Share files or folders as one link.
    Share {
        #[arg(required = true)]
        paths: Vec<String>,
        /// When the link ends: from 1h to 365d, as 12h or 7d, or never.
        #[arg(long, value_name = "TIME", default_value = "7d")]
        expires: String,
        #[arg(long, value_name = "N")]
        downloads: Option<u32>,
        #[arg(long)]
        password: bool,
    },
    /// The share links of your Drive.
    Shares {
        #[arg(long)]
        json: bool,
    },
    /// Stop a share link.
    Unshare {
        /// The link, or its id.
        link: String,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("runedrop: {error}");
            ExitCode::FAILURE
        }
    }
}

/// API client for the chosen server, plus the API key if one was found.
struct Session {
    api: Api<Http>,
    server: String,
    key: Option<(runedrop_core::api_key::ApiKey, KeySource)>,
}

fn session(cli: &Cli, need_key: bool) -> Result<Session, Error> {
    let server = cli.server.trim_end_matches('/').to_owned();
    let transport = Http::new(&server).map_err(Error::Local)?;
    let key = key::find(cli.key_file.as_deref())?;
    if need_key && key.is_none() {
        return Err(Error::Local(
            "There is no API key. Make one on the account page, then run `runedrop login`."
                .to_owned(),
        ));
    }
    let authorization: Option<Authorization> = key.as_ref().map(|(key, _)| key::authorization(key));
    Ok(Session {
        api: Api::new(Arc::new(transport), authorization),
        server,
        key,
    })
}

async fn run(cli: Cli) -> Result<(), Error> {
    match &cli.command {
        Command::Login => login(&cli).await,
        Command::Logout => {
            if key::remove()? {
                eprintln!(
                    "The key is no longer kept on this computer. It still works until it is revoked on the account page."
                );
            } else {
                eprintln!("No key was kept on this computer.");
            }
            Ok(())
        }
        Command::Whoami => whoami(&cli).await,
        Command::Send(args) => send_files(&cli, args).await,
        Command::Get(args) => get(&cli, args).await,
        Command::Links { json } => links(*json),
        Command::Delete { link } => delete(&cli, link).await,
        Command::Files(command) => files(&cli, command).await,
    }
}

/// Reads a secret from the terminal without echo. When stdin is not a terminal, takes the first
/// line of stdin instead.
fn secret_line(prompt: &str) -> Result<Zeroizing<String>, Error> {
    if std::io::stdin().is_terminal() {
        return rpassword::prompt_password(prompt)
            .map(Zeroizing::new)
            .map_err(|error| Error::Local(format!("Could not read from the terminal: {error}")));
    }
    let mut text = Zeroizing::new(String::new());
    std::io::stdin()
        .read_to_string(&mut text)
        .map_err(|error| Error::Local(format!("Could not read standard input: {error}")))?;
    Ok(Zeroizing::new(text.lines().next().unwrap_or("").to_owned()))
}

fn first_line(path: &Path) -> Result<Zeroizing<String>, Error> {
    let text = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|error| Error::Local(format!("{}: {error}", path.display())))?,
    );
    Ok(Zeroizing::new(text.lines().next().unwrap_or("").to_owned()))
}

async fn login(cli: &Cli) -> Result<(), Error> {
    let text = match &cli.key_file {
        Some(path) => Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|error| Error::Local(format!("{}: {error}", path.display())))?,
        ),
        None => secret_line("API key (it is not shown): ")?,
    };
    let key = key::parse(&text)?;
    let server = cli.server.trim_end_matches('/');
    let api = Api::new(
        Arc::new(Http::new(server).map_err(Error::Local)?),
        Some(key::authorization(&key)),
    );
    let account = Account::read(&api, &key).await?;
    let path = key::save(&key)?;
    eprintln!(
        "Signed in with the key \"{}\" ({}). It is kept in {}.",
        account.key_name,
        account.access.join(", "),
        path.display()
    );
    Ok(())
}

async fn whoami(cli: &Cli) -> Result<(), Error> {
    let session = session(cli, true)?;
    let (key, source) = session.key.as_ref().expect("asked for");
    let account = Account::read(&session.api, key).await?;
    println!("server     {}", session.server);
    println!("key        {} (from {source})", account.key_name);
    println!("may        {}", account.access.join(", "));
    println!("plan       {}", account.plan);
    println!(
        "expires    {}",
        account.key_expires_at.map_or("never".to_owned(), day)
    );
    println!(
        "requests   {} an hour for all the account's keys",
        account.requests_per_hour
    );
    Ok(())
}

/// Formats a Unix timestamp as a UTC date, `YYYY-MM-DD`.
fn day(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    // Howard Hinnant's `civil_from_days`: days since the epoch to a proleptic Gregorian date.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Lifetimes in seconds that the server accepts for a link sent with `--expires`.
const SEND_SECONDS: std::ops::RangeInclusive<u64> = 5 * 60..=7 * 86_400;
/// Lifetimes in seconds that the server accepts for a share link.
const SHARE_SECONDS: std::ops::RangeInclusive<u64> = 3_600..=365 * 86_400;

/// Parses `text` with `duration` and checks it against `allowed`. A value out of range fails
/// with `refusal`, so the user sees the bounds up front instead of a bare server error.
fn within(text: &str, allowed: std::ops::RangeInclusive<u64>, refusal: &str) -> Result<u64, Error> {
    let seconds = duration(text)?;
    if allowed.contains(&seconds) {
        Ok(seconds)
    } else {
        Err(Error::Local(refusal.to_owned()))
    }
}

/// Parses a time such as `30m`, `12h` or `7d` into seconds. Zero and overflow are errors.
fn duration(text: &str) -> Result<u64, Error> {
    let wrong = || Error::Local(format!("{text} is not a time: write it as 30m, 12h or 7d."));
    // The unit is the last character, which need not be one byte: `5é` must be an error, not
    // a split inside `é`.
    let Some(unit) = text.chars().next_back() else {
        return Err(wrong());
    };
    let number: u64 = text[..text.len() - unit.len_utf8()]
        .parse()
        .map_err(|_| wrong())?;
    let unit = match unit {
        'm' => 60,
        'h' => 3600,
        'd' => 86_400,
        _ => return Err(wrong()),
    };
    number
        .checked_mul(unit)
        .filter(|&seconds| seconds > 0)
        .ok_or_else(wrong)
}

fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KB", "MB", "GB", "TB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit + 1 < UNITS.len() {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} bytes")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Progress meter drawn on stderr as one line rewritten in place. Silent when stderr is not a
/// terminal.
struct Meter {
    started: Instant,
    shown: AtomicU64,
    label: &'static str,
    on: bool,
}

impl Meter {
    fn new(label: &'static str) -> Arc<Self> {
        Arc::new(Self {
            started: Instant::now(),
            shown: AtomicU64::new(0),
            label,
            on: std::io::stderr().is_terminal(),
        })
    }

    fn show(&self, done: u64, total: u64) {
        if !self.on {
            return;
        }
        // Redraw at most once per 100 ms. The final update always draws.
        let tenth = self.started.elapsed().as_millis() as u64 / 100;
        if done < total && self.shown.swap(tenth, Ordering::Relaxed) == tenth {
            return;
        }
        let seconds = self.started.elapsed().as_secs_f64().max(0.001);
        let speed = done as f64 / seconds;
        let percent = (done * 100).checked_div(total).unwrap_or(100);
        let mut line = format!(
            "\r{} {percent:>3}%  {} of {}  {}/s",
            self.label,
            bytes(done),
            bytes(total),
            bytes(speed as u64)
        );
        if done >= total {
            line.push('\n');
        } else {
            line.push_str("    ");
        }
        let _ = std::io::stderr().write_all(line.as_bytes());
    }
}

impl Watch for Meter {
    fn received(&self, bytes: u64, total: u64) {
        self.show(bytes, total);
    }

    fn slowed(&self, lifted: bool) {
        if lifted {
            eprintln!("Downloads at full speed on the account's plan.");
        } else {
            eprintln!(
                "This download is slowed for now: today's free downloads are used up. A key of an account on a plan brings it to full speed."
            );
        }
    }
}

fn progress(meter: &Arc<Meter>) -> Progress {
    let meter = Arc::clone(meter);
    Arc::new(move |done, total| meter.show(done, total))
}

/// Local record of a sent link, kept in `sent.json` in the config directory. It holds enough to
/// list and delete the link. The link's decryption key is never stored.
#[derive(Serialize, Deserialize)]
struct Record {
    id: String,
    owner: String,
    created: i64,
    expires_at: Option<i64>,
    kept: bool,
    idle: bool,
    names: Vec<String>,
    count: usize,
    bytes: u64,
}

fn records_path() -> Option<PathBuf> {
    key::config_dir().map(|dir| dir.join("sent.json"))
}

/// The links this computer sent. No file yet means none. A file that can't be read is an error
/// and is left alone: it holds the owner tokens that stop those links, so it is never replaced
/// unread.
fn read_records() -> Result<Vec<Record>, Error> {
    let Some(path) = records_path() else {
        return Ok(Vec::new());
    };
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(Error::Local(format!("{}: {error}", path.display()))),
    };
    serde_json::from_slice(&bytes).map_err(|error| {
        Error::Local(format!(
            "{} could not be read ({error}). It lists the links this computer sent, with what \
             stops them, so it was left as it is. Repair it, or move it elsewhere to start a new \
             list.",
            path.display()
        ))
    })
}

fn write_records(records: &[Record]) -> Result<(), Error> {
    let path = records_path().ok_or_else(|| {
        Error::Local("This system does not say where to keep what was sent.".to_owned())
    })?;
    let dir = path.parent().expect("in a folder");
    std::fs::create_dir_all(dir)
        .map_err(|error| Error::Local(format!("{}: {error}", dir.display())))?;
    let fresh = dir.join(format!(
        "sent.{}.new",
        runedrop_core::encoding::encode(&runedrop_cli::random::<6>())
    ));
    let bytes = serde_json::to_vec_pretty(records).expect("plain values");
    key::write_private(&fresh, &bytes)
        .and_then(|()| std::fs::rename(&fresh, &path))
        .map_err(|error| {
            let _ = std::fs::remove_file(&fresh);
            Error::Local(format!("{}: {error}", path.display()))
        })
}

async fn send_files(cli: &Cli, args: &SendArgs) -> Result<(), Error> {
    let session = session(cli, true)?;
    let (key, _) = session.key.as_ref().expect("asked for");
    let lifetime = match (&args.expires, args.keep, args.temporary) {
        (_, true, _) => Some(Lifetime::Kept),
        (Some(text), _, _) => Some(Lifetime::For(within(
            text,
            SEND_SECONDS,
            "A link sent with --expires ends from 5m to 7d after it is sent; --keep keeps it on the plan instead.",
        )?)),
        (None, false, true) => Some(Lifetime::Idle),
        (None, false, false) => None,
    };
    let password = match (&args.password_file, args.password) {
        (Some(path), _) => Some(first_line(path)?),
        (None, true) => {
            let first = secret_line("Password for the link: ")?;
            if std::io::stdin().is_terminal() && *secret_line("Once more: ")? != *first {
                return Err(Error::Local("The two passwords differ.".to_owned()));
            }
            Some(first)
        }
        (None, false) => None,
    };
    let sources = send::gather(&args.paths)?;
    // Read the account before encrypting anything, so a key the server rejects fails early.
    let account = Account::read(&session.api, key).await?;
    // With no lifetime given, follow the site: keep the link if the plan keeps files, otherwise
    // let it end 10 days after its last download.
    let lifetime = match lifetime {
        Some(chosen) => chosen,
        None => {
            #[derive(Deserialize)]
            struct Plan {
                active: bool,
                keeping: bool,
            }
            let plan: Plan = session
                .api
                .call("/api/v1/plan", &serde_json::json!({}))
                .await?;
            if plan.active && plan.keeping {
                Lifetime::Kept
            } else {
                Lifetime::Idle
            }
        }
    };
    let meter = Meter::new("Sending");
    let options = send::Options {
        lifetime: Some(lifetime),
        download_limit: args.downloads,
        password,
    };
    let sent = send::send(
        &session.api,
        &sources,
        &options,
        &session.server,
        progress(&meter),
    )
    .await?;
    remember(&sent);
    let noted = if args.no_note {
        None
    } else {
        Some(account.note(&session.api, &sent).await)
    };
    if args.json {
        let value = serde_json::json!({
            "link": sent.link.as_str(),
            "id": sent.id,
            "expires_at": sent.expires_at,
            "kept": sent.kept,
            "files": sent.names.len(),
            "bytes": sent.bytes,
        });
        println!("{value}");
    } else {
        println!("{}", sent.link.as_str());
        let end = match (sent.kept, sent.idle, sent.expires_at) {
            (true, _, _) => "Kept on the plan until it is deleted.".to_owned(),
            (_, true, Some(at)) => format!(
                "Lasts until 10 days after its last download; {} if nobody downloads it.",
                day(at)
            ),
            (_, _, Some(at)) => format!("Ends {}.", day(at)),
            _ => String::new(),
        };
        eprintln!("{} file(s), {}. {end}", sent.names.len(), bytes(sent.bytes));
    }
    if let Some(Err(error)) = noted {
        eprintln!("The link works, but the account's pages were not told of it: {error}");
    }
    Ok(())
}

fn remember(sent: &Sent) {
    let mut records = match read_records() {
        Ok(records) => records,
        Err(error) => {
            eprintln!(
                "The link works, but this computer could not note it to stop it later: {error}"
            );
            return;
        }
    };
    records.push(Record {
        id: sent.id.clone(),
        owner: sent.owner.clone(),
        created: runedrop_cli::unix_now(),
        expires_at: sent.expires_at,
        kept: sent.kept,
        idle: sent.idle,
        names: sent.names.iter().take(3).cloned().collect(),
        count: sent.names.len(),
        bytes: sent.bytes,
    });
    if let Err(error) = write_records(&records) {
        eprintln!("The link works, but this computer could not note it to stop it later: {error}");
    }
}

fn links(json: bool) -> Result<(), Error> {
    let records = read_records()?;
    if json {
        let list: Vec<_> = records
            .iter()
            .map(|record| serde_json::json!({ "id": record.id, "created": record.created, "expires_at": record.expires_at, "kept": record.kept, "names": record.names, "count": record.count, "bytes": record.bytes }))
            .collect();
        println!("{}", serde_json::Value::Array(list));
        return Ok(());
    }
    if records.is_empty() {
        eprintln!(
            "This computer has sent no links. The account page lists every link of the account."
        );
    }
    for record in records.iter().rev() {
        let end = if record.kept {
            "kept".to_owned()
        } else {
            record
                .expires_at
                .map_or(String::new(), |at| format!("ends {}", day(at)))
        };
        println!(
            "{}  {}  {} file(s), {}  {}",
            record.id,
            day(record.created),
            record.count,
            bytes(record.bytes),
            end
        );
        println!("    {}", record.names.join(", "));
    }
    Ok(())
}

/// Extracts the ID from a link URL. A bare ID comes back unchanged apart from trimming.
fn id_of(text: &str) -> String {
    let text = text.trim();
    let before = text.split('#').next().unwrap_or(text);
    before
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(before)
        .to_owned()
}

async fn delete(cli: &Cli, link: &str) -> Result<(), Error> {
    let session = session(cli, true)?;
    let id = id_of(link);
    let mut records = read_records()?;
    let Some(at) = records.iter().position(|record| record.id == id) else {
        return Err(Error::Local(
            "This computer did not send that link, so it cannot stop it. The account page can."
                .to_owned(),
        ));
    };
    let path = format!("/api/v1/transfers/{id}/delete");
    session
        .api
        .call_once::<_, serde_json::Value>(
            &path,
            &serde_json::json!({ "owner": records[at].owner }),
        )
        .await?;
    records.remove(at);
    write_records(&records)?;
    eprintln!("The link is stopped, and its files are deleted.");
    Ok(())
}

async fn get(cli: &Cli, args: &GetArgs) -> Result<(), Error> {
    let session = session(cli, false)?;
    let link = receive::parse_link(&args.link, &session.server)?;
    let mut password = args.password_file.as_deref().map(first_line).transpose()?;
    let opened = loop {
        match receive::open(&session.api, &link, password.as_deref().map(|p| p.as_str())).await? {
            Some(opened) => break opened,
            None if std::io::stdin().is_terminal() => {
                password = Some(secret_line("This link has a password: ")?)
            }
            None => {
                return Err(Error::Local(
                    "This link has a password: give it with --password-file.".to_owned(),
                ));
            }
        }
    };
    let options = receive::Options {
        folder: args.output.as_deref(),
        force: args.force,
        hidden: args.hidden,
        windows: cfg!(windows),
    };
    let plan = receive::plan(&opened, &options)?;
    announce(&opened.manifest.files, &plan);
    if !args.yes && !agreed()? {
        return Err(Error::Local("Nothing was downloaded.".to_owned()));
    }
    let meter = Meter::new("Receiving");
    receive::download(&session.api, &link, &opened, &plan, meter).await?;
    for path in &plan.paths {
        println!("{}", path.display());
    }
    Ok(())
}

/// Names listed before a download into a new or empty folder. Into a folder that has other
/// things in it, every name is listed.
const LISTED: usize = 20;

/// Says what a link holds and where it will be written, before anything is downloaded.
fn announce(files: &[runedrop_core::manifest::FileEntry], plan: &receive::Plan) {
    let total: u64 = files.iter().map(|file| file.size).sum();
    eprintln!("{} file(s), {}:", files.len(), bytes(total));
    let listed = if plan.fresh { LISTED } else { files.len() };
    for file in files.iter().take(listed) {
        eprintln!("  {}  ({})", shown(&file.name), bytes(file.size));
    }
    if files.len() > listed {
        eprintln!("  ... and {} more", files.len() - listed);
    }
    match plan.paths.as_slice() {
        [path] => eprintln!("To be written to {}", path.display()),
        _ => eprintln!("To be written into {}", plan.folder.display()),
    }
}

/// Asks on the terminal whether to download. Only `y` or `yes` is a yes. Where there is no
/// terminal nobody can answer, and the command line has to say `--yes`.
fn agreed() -> Result<bool, Error> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(Error::Local(
            "There is no terminal to ask on. Give --yes to download without being asked."
                .to_owned(),
        ));
    }
    eprint!("Download? [y/N] ");
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|error| Error::Local(format!("Could not read from the terminal: {error}")))?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

async fn files(cli: &Cli, command: &FilesCommand) -> Result<(), Error> {
    let session = session(cli, true)?;
    let (key, _) = session.key.as_ref().expect("asked for");
    let account = Account::read(&session.api, key).await?;
    let mut drive = Drive::load(&session.api, &account).await?;
    match command {
        FilesCommand::Ls { path, trash, json } => {
            if *trash {
                let (folders, files) = drive.trashed();
                for folder in folders {
                    println!("{}/", folder.entry.as_ref().expect("listed").name);
                }
                for file in files {
                    let entry = file.entry.as_ref().expect("listed");
                    println!("{}  {}", entry.name, bytes(entry.size));
                }
                eprintln!("The Trash is emptied after {} days.", drive.trash_days);
                return Ok(());
            }
            let folder = drive.resolve_folder(path.as_deref().unwrap_or(""))?;
            let (folders, files) = drive.children(&folder);
            if *json {
                let list: Vec<_> = folders
                    .iter()
                    .map(|each| serde_json::json!({ "kind": "folder", "name": each.entry.as_ref().expect("listed").name }))
                    .chain(files.iter().map(|file| {
                        let entry = file.entry.as_ref().expect("listed");
                        serde_json::json!({ "kind": "file", "name": entry.name, "size": entry.size, "modified": entry.modified, "ready": file.ready, "blocked": file.blocked })
                    }))
                    .collect();
                println!("{}", serde_json::Value::Array(list));
                return Ok(());
            }
            for each in folders {
                println!("{}/", each.entry.as_ref().expect("listed").name);
            }
            for file in files {
                let entry = file.entry.as_ref().expect("listed");
                let note = match (file.ready, file.blocked) {
                    (_, true) => "  (blocked)",
                    (false, _) => "  (still uploading)",
                    _ => "",
                };
                println!("{}  {}{note}", entry.name, bytes(entry.size));
            }
            Ok(())
        }
        FilesCommand::Put { paths, to } => {
            let root = drive.mkdir(to).await?;
            for path in paths {
                let sources = send::gather(std::slice::from_ref(path))?;
                for source in sources {
                    let folder_path = source
                        .name
                        .rsplit_once('/')
                        .map(|(folder, _)| folder)
                        .unwrap_or("");
                    let mut folder = root.clone();
                    if !folder_path.is_empty() {
                        let prefix = drive.path_of(&root);
                        let full = if prefix.is_empty() {
                            folder_path.to_owned()
                        } else {
                            format!("{prefix}/{folder_path}")
                        };
                        folder = drive.mkdir(&full).await?;
                    }
                    let meter = Meter::new("Uploading");
                    let name = drive.put(&source, &folder, progress(&meter)).await?;
                    let at = drive.path_of(&folder);
                    println!(
                        "{}",
                        if at.is_empty() {
                            name
                        } else {
                            format!("{at}/{name}")
                        }
                    );
                }
            }
            Ok(())
        }
        FilesCommand::Get {
            paths,
            output,
            force,
        } => {
            for path in paths {
                let wanted: Vec<(String, _)> = match drive.resolve(path)? {
                    Target::File(id) => {
                        let file = drive
                            .files
                            .iter()
                            .find(|file| file.id == id)
                            .expect("resolved");
                        vec![(file.entry.as_ref().expect("listed").name.clone(), file)]
                    }
                    Target::Folder(id) => {
                        let name = drive
                            .path_of(&id)
                            .rsplit('/')
                            .next()
                            .unwrap_or("")
                            .to_owned();
                        drive.files_below(&id, &name)
                    }
                    Target::Top => drive.files_below("", ""),
                };
                for (relative, file) in wanted {
                    let target = local_target(output, &relative)?;
                    if let Some(parent) = target.parent() {
                        std::fs::create_dir_all(parent).map_err(|error| {
                            Error::Local(format!("{}: {error}", parent.display()))
                        })?;
                    }
                    let meter = Meter::new("Downloading");
                    drive.get(file, &target, *force, &*meter).await?;
                    println!("{}", target.display());
                }
            }
            Ok(())
        }
        FilesCommand::Mkdir { path } => {
            drive.mkdir(path).await?;
            Ok(())
        }
        FilesCommand::Mv { from, to } => {
            let target = drive.resolve(from)?;
            let (into, name) = match drive.resolve(to) {
                Ok(Target::Folder(folder)) => (folder, last_name(from)),
                Ok(Target::Top) => (String::new(), last_name(from)),
                Ok(Target::File(_)) => {
                    return Err(Error::Local(format!("A file is called {to} already.")));
                }
                Err(_) => {
                    let (parent, name) = to.rsplit_once('/').unwrap_or(("", to.as_str()));
                    (drive.resolve_folder(parent)?, name.to_owned())
                }
            };
            drive.rename(&target, &into, &name).await
        }
        FilesCommand::Rm { paths, for_good } => {
            let targets = paths
                .iter()
                .map(|path| drive.resolve(path))
                .collect::<Result<Vec<_>, _>>()?;
            if *for_good {
                drive.delete(&targets).await?;
                eprintln!("Deleted for good.");
            } else {
                drive.trash(&targets).await?;
                eprintln!(
                    "Put in the Trash, which is emptied after {} days. `runedrop files restore NAME` brings it back.",
                    drive.trash_days
                );
            }
            Ok(())
        }
        FilesCommand::Restore { names } => {
            for name in names {
                drive.restore(name).await?;
            }
            Ok(())
        }
        FilesCommand::Share {
            paths,
            expires,
            downloads,
            password,
        } => {
            let expires_in = match expires.as_str() {
                "never" => None,
                text => Some(within(
                    text,
                    SHARE_SECONDS,
                    "A share link ends from 1h to 365d after it is made, or never.",
                )? as i64),
            };
            let mut chosen = Vec::new();
            for path in paths {
                match drive.resolve(path)? {
                    Target::File(id) => {
                        let file = drive
                            .files
                            .iter()
                            .find(|file| file.id == id)
                            .expect("resolved");
                        chosen.push((file.entry.as_ref().expect("listed").name.clone(), file));
                    }
                    Target::Folder(id) => {
                        let name = drive
                            .path_of(&id)
                            .rsplit('/')
                            .next()
                            .unwrap_or("")
                            .to_owned();
                        chosen.extend(drive.files_below(&id, &name));
                    }
                    Target::Top => chosen.extend(drive.files_below("", "")),
                }
            }
            let password = if *password {
                Some(secret_line("Password for the link: ")?)
            } else {
                None
            };
            let (link, expires_at) = drive
                .share(
                    &session.server,
                    &chosen,
                    expires_in,
                    *downloads,
                    password.as_deref().map(|p| p.as_str()),
                )
                .await?;
            println!("{link}");
            eprintln!(
                "{} file(s). {}",
                chosen.len(),
                expires_at.map_or("Works until it is stopped.".to_owned(), |at| format!(
                    "Ends {}.",
                    day(at)
                ))
            );
            Ok(())
        }
        FilesCommand::Shares { json } => {
            let mut list = Vec::new();
            for share in &drive.shares {
                let names = drive.share_names(share);
                let link = share
                    .key
                    .as_ref()
                    .map(|key| format!("{}/d/{}#{key}", session.server, share.id));
                if *json {
                    list.push(serde_json::json!({ "id": share.id, "link": link, "files": names, "created": share.created_at, "expires_at": share.expires_at, "downloads": share.downloads, "download_limit": share.download_limit, "password": share.password }));
                } else {
                    println!("{}", link.unwrap_or_else(|| share.id.clone()));
                    let end = share
                        .expires_at
                        .map_or("until stopped".to_owned(), |at| format!("ends {}", day(at)));
                    println!(
                        "    {}  ({end}, {} download(s))",
                        names.join(", "),
                        share.downloads
                    );
                }
            }
            if *json {
                println!("{}", serde_json::Value::Array(list));
            }
            Ok(())
        }
        FilesCommand::Unshare { link } => {
            drive.unshare(&id_of(link)).await?;
            eprintln!("The link is stopped. The files stay in your Drive.");
            Ok(())
        }
    }
}

fn last_name(path: &str) -> String {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(path)
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_and_days_read_and_print_as_people_write_them() {
        assert_eq!(duration("30m").unwrap(), 1800);
        assert_eq!(duration("12h").unwrap(), 43_200);
        assert_eq!(duration("7d").unwrap(), 604_800);
        for wrong in [
            "",
            "7",
            "d",
            "0d",
            "-1d",
            "7w",
            "99999999999999999999d",
            "5é",
            "é",
            "7дн",
            "30m\u{301}",
        ] {
            assert!(duration(wrong).is_err(), "{wrong}");
        }
        assert_eq!(day(0), "1970-01-01");
        assert_eq!(day(1_800_000_000), "2027-01-15");
        assert_eq!(
            id_of("https://runedrop.app/d/AAAAAAAAAAAAAAAAAAAAAA#key"),
            "AAAAAAAAAAAAAAAAAAAAAA"
        );
        assert_eq!(id_of("AAAAAAAAAAAAAAAAAAAAAA"), "AAAAAAAAAAAAAAAAAAAAAA");
    }

    /// The bounds match the server's limits for sent links and share links, inclusive at both
    /// ends. Anything outside them fails locally with the given message.
    #[test]
    fn a_time_the_server_would_refuse_is_refused_here() {
        assert_eq!(within("5m", SEND_SECONDS, "no").unwrap(), 300);
        assert_eq!(within("7d", SEND_SECONDS, "no").unwrap(), 604_800);
        assert!(within("4m", SEND_SECONDS, "no").is_err());
        assert!(within("8d", SEND_SECONDS, "no").is_err());
        assert_eq!(within("1h", SHARE_SECONDS, "no").unwrap(), 3_600);
        assert_eq!(within("365d", SHARE_SECONDS, "no").unwrap(), 31_536_000);
        assert!(
            matches!(within("30m", SHARE_SECONDS, "no"), Err(Error::Local(text)) if text == "no")
        );
        assert!(within("366d", SHARE_SECONDS, "no").is_err());
    }
}

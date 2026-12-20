#[cfg(feature = "create")]
use claviger_portable_cli::client::CreateDraft;
#[cfg(feature = "lifecycle")]
use claviger_portable_cli::client::LifecycleAction;
#[cfg(feature = "attachment-write")]
use claviger_portable_cli::client::{AttachmentDraft, MAX_ATTACHMENT_PLAN};
#[cfg(feature = "edit")]
use claviger_portable_cli::client::{EditChange, valid_revision};
use claviger_native_sdk::claviger_import::{
    ImportFormat, ImportOptions, MAX_INPUT_BYTES, parse_import, preview_import,
};
use claviger_portable_cli::client::{
    ConnectedVault, Endpoint, Failure, available_destination, origin, parse_env_file,
    parse_secret_ref, resolve_env_entries, save_attachment, valid_attachment_id,
};
use claviger_portable_cli::local_vault::import_into_local_vault;
use serde::Deserialize;
use std::{
    env,
    fs::{self, OpenOptions},
    io::{self, IsTerminal, Read, Write},
    path::PathBuf,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};
use url::Url;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const USAGE: &str = "Usage: claviger-cli list (--biometric | --vault FILE [--keyfile FILE] | --server HTTPS --email EMAIL) [--credentials-stdin]\n       claviger-cli health [--check-breaches] (--vault FILE [--keyfile FILE] | --server HTTPS --email EMAIL) [--credentials-stdin]\n       claviger-cli search QUERY (--vault FILE [--keyfile FILE] | --server HTTPS --email EMAIL) [--credentials-stdin]\n       claviger-cli get ITEM [--field FIELD] (--biometric | --vault FILE [--keyfile FILE] | --server HTTPS --email EMAIL) [--credentials-stdin]\n       claviger-cli read claviger://ITEM/FIELD (--biometric | --vault FILE [--keyfile FILE] | --server HTTPS --email EMAIL) [--credentials-stdin]\n       claviger-cli run [--env-file FILE] (--biometric | --vault FILE [--keyfile FILE] | --server HTTPS --email EMAIL) [--credentials-stdin] -- COMMAND [ARGS...]\n       claviger-cli totp ITEM_ID (--biometric | --vault FILE [--keyfile FILE] | --server HTTPS --email EMAIL) [--credentials-stdin]\n       claviger-cli import [--format auto|1pux|1pif|bitwarden-json|bitwarden-csv|chrome-csv|apple-csv] [--dry-run] [--vault FILE [--keyfile FILE]] [--credentials-stdin] FILE\n       claviger-cli ssh-keygen [--type ed25519|ecdsa-p256] [--comment TEXT]\n       claviger-cli ssh-agent [--socket PATH] (--vault FILE [--keyfile FILE] | --server HTTPS --email EMAIL) [--credentials-stdin]\n       claviger-cli attachments ITEM_ID (--vault FILE [--keyfile FILE] | --server HTTPS --email EMAIL) [--credentials-stdin]\n       claviger-cli download ITEM_ID ATTACHMENT_ID --output FILE --server HTTPS --email EMAIL [--credentials-stdin]\n       claviger-cli --version\n       (Set CLAVIGER_VAULT / CLAVIGER_KEYFILE / CLAVIGER_CLI_SOCKET env vars as defaults)";
#[cfg(feature = "lifecycle")]
const WRITE_USAGE: &str = "\n       claviger-cli <archive|unarchive|trash|restore> ITEM_ID --server HTTPS --email EMAIL [--credentials-stdin]";
#[cfg(feature = "edit")]
const EDIT_USAGE: &str = "\n       claviger-cli edit-info ITEM_ID --server HTTPS --email EMAIL [--credentials-stdin]\n       claviger-cli edit ITEM_ID --revision REVISION --server HTTPS --email EMAIL --credentials-stdin";

#[cfg(feature = "create")]
const CREATE_USAGE: &str = "\n       claviger-cli create-plan --output FILE --server HTTPS --email EMAIL --credentials-stdin\n       claviger-cli create-submit FILE --server HTTPS --email EMAIL [--credentials-stdin]";

#[cfg(feature = "attachment-write")]
const ATTACHMENT_WRITE_USAGE: &str = "\n       claviger-cli attachment-upload-plan ITEM_ID FILE --output PLAN --server HTTPS --email EMAIL [--credentials-stdin]\n       claviger-cli attachment-remove-plan ITEM_ID ATTACHMENT_ID --output PLAN --server HTTPS --email EMAIL [--credentials-stdin]\n       claviger-cli attachment-submit PLAN --server HTTPS --email EMAIL [--credentials-stdin]";

enum Command {
    List,
    Search(String),
    Health {
        check_breaches: bool,
    },
    Get(String, Option<String>),
    Read(String),
    Run {
        env_file: Option<PathBuf>,
        command: Vec<String>,
    },
    Totp(Uuid),
    Import {
        file: PathBuf,
        format: ImportFormat,
        dry_run: bool,
    },
    SshKeygen {
        key_type: claviger_native_sdk::claviger_ssh_agent::SshKeyType,
        comment: String,
    },
    #[cfg(unix)]
    SshAgent {
        socket: Option<PathBuf>,
    },
    Attachments(Uuid),
    Download(Uuid, String),
    #[cfg(feature = "attachment-write")]
    AttachmentUploadPlan(Uuid, PathBuf),
    #[cfg(feature = "attachment-write")]
    AttachmentRemovePlan(Uuid, String),
    #[cfg(feature = "attachment-write")]
    AttachmentSubmit(PathBuf),
    #[cfg(feature = "lifecycle")]
    Lifecycle(Uuid, LifecycleAction),
    #[cfg(feature = "edit")]
    EditInfo(Uuid),
    #[cfg(feature = "edit")]
    Edit(Uuid),
    #[cfg(feature = "create")]
    CreatePlan,
    #[cfg(feature = "create")]
    CreateSubmit(PathBuf),
}

enum VaultTarget {
    Remote {
        origin: Url,
        email: String,
        fixture_ca: Option<PathBuf>,
    },
    Local {
        path: PathBuf,
        keyfile: Option<PathBuf>,
    },
    #[cfg(unix)]
    Biometric {
        socket: PathBuf,
    },
    None,
}

struct Options {
    command: Command,
    target: VaultTarget,
    credentials_stdin: bool,
    output: Option<PathBuf>,
    #[cfg(feature = "edit")]
    revision: Option<String>,
}

impl Options {
    fn parse(args: impl IntoIterator<Item = String>) -> Option<Self> {
        let mut args = args.into_iter();
        let mut command = match args.next()?.as_str() {
            "list" => Command::List,
            "search" => {
                let query = args.next()?;
                if query.trim().is_empty() {
                    return None;
                }
                Command::Search(query)
            }
            "health" => Command::Health {
                check_breaches: false,
            },
            "get" => {
                let query = args.next()?;
                if query.trim().is_empty() {
                    return None;
                }
                Command::Get(query, None)
            }
            "read" => {
                let reference = args.next()?;
                if parse_secret_ref(&reference).is_none() {
                    return None;
                }
                Command::Read(reference)
            }
            "run" => Command::Run {
                env_file: None,
                command: Vec::new(),
            },
            "totp" => Command::Totp(Uuid::parse_str(&args.next()?).ok()?),
            "import" => Command::Import {
                file: PathBuf::new(),
                format: ImportFormat::Auto,
                dry_run: false,
            },
            "ssh-keygen" => Command::SshKeygen {
                key_type: claviger_native_sdk::claviger_ssh_agent::SshKeyType::Ed25519,
                comment: String::new(),
            },
            #[cfg(unix)]
            "ssh-agent" => Command::SshAgent { socket: None },
            "attachments" => Command::Attachments(Uuid::parse_str(&args.next()?).ok()?),
            "download" => {
                let item = Uuid::parse_str(&args.next()?).ok()?;
                let attachment = args.next()?;
                if !valid_attachment_id(&attachment) {
                    return None;
                }
                Command::Download(item, attachment)
            }
            #[cfg(feature = "attachment-write")]
            "attachment-upload-plan" => {
                let item = Uuid::parse_str(&args.next()?).ok()?;
                Command::AttachmentUploadPlan(item, PathBuf::from(args.next()?))
            }
            #[cfg(feature = "attachment-write")]
            "attachment-remove-plan" => {
                let item = Uuid::parse_str(&args.next()?).ok()?;
                let id = args.next()?;
                if !valid_attachment_id(&id) {
                    return None;
                }
                Command::AttachmentRemovePlan(item, id)
            }
            #[cfg(feature = "attachment-write")]
            "attachment-submit" => Command::AttachmentSubmit(PathBuf::from(args.next()?)),
            #[cfg(feature = "lifecycle")]
            "archive" => Command::Lifecycle(
                Uuid::parse_str(&args.next()?).ok()?,
                LifecycleAction::Archive,
            ),
            #[cfg(feature = "lifecycle")]
            "unarchive" => Command::Lifecycle(
                Uuid::parse_str(&args.next()?).ok()?,
                LifecycleAction::Unarchive,
            ),
            #[cfg(feature = "lifecycle")]
            "trash" => {
                Command::Lifecycle(Uuid::parse_str(&args.next()?).ok()?, LifecycleAction::Trash)
            }
            #[cfg(feature = "lifecycle")]
            "restore" => Command::Lifecycle(
                Uuid::parse_str(&args.next()?).ok()?,
                LifecycleAction::Restore,
            ),
            #[cfg(feature = "edit")]
            "edit-info" => Command::EditInfo(Uuid::parse_str(&args.next()?).ok()?),
            #[cfg(feature = "edit")]
            "edit" => Command::Edit(Uuid::parse_str(&args.next()?).ok()?),
            #[cfg(feature = "create")]
            "create-plan" => Command::CreatePlan,
            #[cfg(feature = "create")]
            "create-submit" => Command::CreateSubmit(PathBuf::from(args.next()?)),
            _ => return None,
        };
        let mut host = None;
        let mut email = None;
        let mut vault_path: Option<PathBuf> = None;
        let mut keyfile_path: Option<PathBuf> = None;
        let mut biometric = false;
        let mut ca = None;
        let mut input = false;
        let mut output = None;
        let mut import_format_seen = false;
        #[cfg(feature = "edit")]
        let mut revision = None;
        while let Some(option) = args.next() {
            match option.as_str() {
                "--server" if host.is_none() => host = args.next(),
                "--email" if email.is_none() => email = args.next(),
                "--vault" if vault_path.is_none() => {
                    let v = args.next()?;
                    if v.trim().is_empty() {
                        return None;
                    }
                    vault_path = Some(PathBuf::from(v));
                }
                "--keyfile" if keyfile_path.is_none() => {
                    let kf = args.next()?;
                    if kf.trim().is_empty() {
                        return None;
                    }
                    keyfile_path = Some(PathBuf::from(kf));
                }
                "--biometric" if !biometric => biometric = true,
                "--check-breaches" => {
                    let Command::Health {
                        ref mut check_breaches,
                    } = command
                    else {
                        return None;
                    };
                    if *check_breaches {
                        return None;
                    }
                    *check_breaches = true;
                }
                "--format" if !import_format_seen => {
                    let Command::Import { ref mut format, .. } = command else {
                        return None;
                    };
                    let val = args.next()?;
                    *format = ImportFormat::parse_str(&val)?;
                    import_format_seen = true;
                }
                "--dry-run" => {
                    let Command::Import { ref mut dry_run, .. } = command else {
                        return None;
                    };
                    if *dry_run {
                        return None;
                    }
                    *dry_run = true;
                }
                "--type" => {
                    let Command::SshKeygen { ref mut key_type, .. } = command else {
                        return None;
                    };
                    let val = args.next()?;
                    *key_type =
                        claviger_native_sdk::claviger_ssh_agent::SshKeyType::parse_str(&val)?;
                }
                "--comment" => {
                    let Command::SshKeygen { ref mut comment, .. } = command else {
                        return None;
                    };
                    *comment = args.next()?;
                }
                #[cfg(unix)]
                "--socket" => {
                    let Command::SshAgent { ref mut socket } = command else {
                        return None;
                    };
                    if socket.is_some() {
                        return None;
                    }
                    let val = args.next()?;
                    if val.trim().is_empty() {
                        return None;
                    }
                    *socket = Some(PathBuf::from(val));
                }
                "--credentials-stdin" if !input => input = true,
                "--output" if output.is_none() => output = Some(PathBuf::from(args.next()?)),
                "--field" => {
                    let Command::Get(_, ref mut field) = command else {
                        return None;
                    };
                    if field.is_some() {
                        return None;
                    }
                    let value = args.next()?;
                    if value.trim().is_empty() {
                        return None;
                    }
                    *field = Some(value);
                }
                "--env-file" => {
                    let Command::Run {
                        ref mut env_file, ..
                    } = command
                    else {
                        return None;
                    };
                    if env_file.is_some() {
                        return None;
                    }
                    *env_file = Some(PathBuf::from(args.next()?));
                }
                "--" => {
                    let Command::Run {
                        command: ref mut child_cmd,
                        ..
                    } = command
                    else {
                        return None;
                    };
                    *child_cmd = args.collect();
                    if child_cmd.is_empty() {
                        return None;
                    }
                    break;
                }
                #[cfg(feature = "edit")]
                "--revision" if revision.is_none() => revision = Some(args.next()?),
                "--fixture-ca" if cfg!(feature = "fixture") && ca.is_none() => {
                    ca = Some(PathBuf::from(args.next()?));
                }
                positional if !positional.starts_with('-') => {
                    let Command::Import { ref mut file, .. } = command else {
                        return None;
                    };
                    if !file.as_os_str().is_empty() {
                        return None;
                    }
                    *file = PathBuf::from(positional);
                }
                _ => return None,
            }
        }
        if matches!(&command, Command::Import { file, .. } if file.as_os_str().is_empty()) {
            return None;
        }
        if matches!(&command, Command::Run { command, .. } if command.is_empty()) {
            return None;
        }
        #[cfg(feature = "edit")]
        if revision.is_some() != matches!(command, Command::Edit(_))
            || revision
                .as_deref()
                .is_some_and(|value| !input || !valid_revision(value))
        {
            return None;
        }
        let needs_output = matches!(command, Command::Download(..));
        #[cfg(feature = "create")]
        let needs_output = needs_output || matches!(command, Command::CreatePlan);
        #[cfg(feature = "create")]
        if (!input && matches!(command, Command::CreatePlan))
            || matches!(&command, Command::CreateSubmit(path) if path.file_name().is_none())
        {
            return None;
        }
        #[cfg(feature = "attachment-write")]
        let needs_output = needs_output
            || matches!(
                command,
                Command::AttachmentUploadPlan(..) | Command::AttachmentRemovePlan(..)
            );
        #[cfg(feature = "attachment-write")]
        if matches!(&command, Command::AttachmentUploadPlan(_, path) | Command::AttachmentSubmit(path) if path.file_name().is_none())
        {
            return None;
        }
        if output.is_some() != needs_output
            || output
                .as_ref()
                .is_some_and(|path| path.file_name().is_none())
        {
            return None;
        }
        // Resolve vault target: explicit --vault, or CLAVIGER_VAULT env (when --server/--email absent), or remote --server/--email.
        if vault_path.is_none() && host.is_none() && email.is_none() {
            if let Ok(env_vault) = env::var("CLAVIGER_VAULT") {
                if !env_vault.trim().is_empty() {
                    vault_path = Some(PathBuf::from(env_vault));
                }
            }
        }
        if keyfile_path.is_none() {
            if let Ok(env_kf) = env::var("CLAVIGER_KEYFILE") {
                if !env_kf.trim().is_empty() {
                    keyfile_path = Some(PathBuf::from(env_kf));
                }
            }
        }

        let target = if biometric {
            #[cfg(unix)]
            {
                if host.is_some() || email.is_some() || vault_path.is_some() {
                    return None;
                }
                if !matches!(
                    command,
                    Command::List
                        | Command::Get(..)
                        | Command::Read(..)
                        | Command::Totp(..)
                        | Command::Run { .. }
                ) {
                    return None;
                }
                let socket = claviger_portable_cli::local_vault::biometric_agent::detect_socket_path()
                    .or_else(|| {
                        claviger_portable_cli::local_vault::biometric_agent::candidate_socket_paths()
                            .into_iter()
                            .next()
                    })?;
                VaultTarget::Biometric { socket }
            }
            #[cfg(not(unix))]
            {
                return None;
            }
        } else if let Some(path) = vault_path {
            if host.is_some() || email.is_some() || ca.is_some() {
                return None;
            }
            if matches!(command, Command::Download(..)) {
                return None;
            }
            VaultTarget::Local {
                path,
                keyfile: keyfile_path,
            }
        } else if host.is_some() || email.is_some() {
            let origin = origin(&host?)?;
            let email = email?.trim().to_ascii_lowercase();
            if email.split('@').count() != 2
                || email.chars().any(char::is_whitespace)
                || email.starts_with('@')
                || email.ends_with('@')
            {
                return None;
            }
            if ca.is_some()
                && (origin.host_str() != Some("localhost")
                    || origin.port().is_none()
                    || !email.ends_with("@claviger.invalid"))
            {
                return None;
            }
            VaultTarget::Remote {
                origin,
                email,
                fixture_ca: ca,
            }
        } else if matches!(command, Command::Import { .. } | Command::SshKeygen { .. }) {
            VaultTarget::None
        } else {
            #[cfg(unix)]
            {
                if matches!(
                    command,
                    Command::List
                        | Command::Get(..)
                        | Command::Read(..)
                        | Command::Totp(..)
                        | Command::Run { .. }
                ) {
                    if let Some(socket) =
                        claviger_portable_cli::local_vault::biometric_agent::detect_socket_path()
                    {
                        VaultTarget::Biometric { socket }
                    } else {
                        return None;
                    }
                } else {
                    return None;
                }
            }
            #[cfg(not(unix))]
            {
                return None;
            }
        };

        Some(Self {
            command,
            target,
            credentials_stdin: input,
            output,
            #[cfg(feature = "edit")]
            revision,
        })
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct Credentials {
    password: String,
    authenticator_code: Option<String>,
    verification_password: Option<String>,
    #[cfg(feature = "edit")]
    change: Option<EditChange>,
    #[cfg(feature = "create")]
    #[zeroize(skip)]
    draft: Option<CreateDraft>,
}

fn prompt(label: &str) -> Result<String, Failure> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err(Failure::Input);
    }
    {
        let mut stderr = io::stderr().lock();
        write!(stderr, "{label}").map_err(|_| Failure::Input)?;
        stderr.flush().map_err(|_| Failure::Input)?;
    }
    let mut secret = rpassword::read_password().map_err(|_| Failure::Input)?;
    if secret.is_empty() || secret.len() > 8192 {
        secret.zeroize();
        return Err(Failure::Input);
    }
    Ok(secret)
}

fn read_credentials(standard_input: bool, limit: usize) -> Result<Credentials, Failure> {
    if !standard_input {
        return Ok(Credentials {
            password: prompt("Master password: ")?,
            authenticator_code: None,
            verification_password: None,
            #[cfg(feature = "edit")]
            change: None,
            #[cfg(feature = "create")]
            draft: None,
        });
    }
    let input = io::stdin();
    if input.is_terminal() {
        return Err(Failure::Input);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    input
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::Input)?;
    if bytes.len() > limit {
        return Err(Failure::Input);
    }
    let parsed: Credentials = serde_json::from_slice(&bytes).map_err(|_| Failure::Input)?;
    if parsed.password.is_empty() {
        return Err(Failure::Input);
    }
    Ok(parsed)
}

fn device_identifier(fixture: bool) -> Result<Uuid, Failure> {
    if fixture {
        return Ok(Uuid::new_v4());
    }
    let root = if cfg!(target_os = "windows") {
        env::var_os("LOCALAPPDATA").map(PathBuf::from)
    } else {
        env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")))
    }
    .ok_or(Failure::Schema)?;
    let directory = root.join("claviger-cli");
    fs::create_dir_all(&directory).map_err(|_| Failure::Schema)?;
    let file = directory.join("device-id");
    match fs::read_to_string(&file) {
        Ok(saved) => return Uuid::parse_str(saved.trim()).map_err(|_| Failure::Schema),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(Failure::Schema),
    };
    let id = Uuid::new_v4();
    let stage = directory.join(format!(".device-id-{id}"));
    let mut staged = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&stage)
        .map_err(|_| Failure::Schema)?;
    let written = staged
        .write_all(id.to_string().as_bytes())
        .and_then(|_| staged.sync_all());
    drop(staged);
    let published = written.and_then(|_| fs::hard_link(&stage, &file));
    let _ = fs::remove_file(stage);
    match published {
        Ok(()) => Ok(id),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let saved = fs::read_to_string(file).map_err(|_| Failure::Schema)?;
            Uuid::parse_str(saved.trim()).map_err(|_| Failure::Schema)
        }
        Err(_) => Err(Failure::Schema),
    }
}

#[cfg(feature = "attachment-write")]
fn read_attachment_plan(path: &std::path::Path) -> Result<String, Failure> {
    let metadata = fs::symlink_metadata(path).map_err(|_| Failure::AttachmentPlan)?;
    if !metadata.is_file() || metadata.len() > MAX_ATTACHMENT_PLAN {
        return Err(Failure::AttachmentPlan);
    }
    let file = fs::File::open(path).map_err(|_| Failure::AttachmentPlan)?;
    if !file
        .metadata()
        .map_err(|_| Failure::AttachmentPlan)?
        .is_file()
    {
        return Err(Failure::AttachmentPlan);
    }
    let mut plan = String::new();
    file.take(MAX_ATTACHMENT_PLAN + 1)
        .read_to_string(&mut plan)
        .map_err(|_| Failure::AttachmentPlan)?;
    if plan.is_empty() || plan.len() as u64 > MAX_ATTACHMENT_PLAN {
        return Err(Failure::AttachmentPlan);
    }
    Ok(plan)
}

fn resolve_import_path(file: &std::path::Path) -> Result<PathBuf, Failure> {
    if fs::metadata(file).map(|m| m.is_dir()).unwrap_or(false) {
        let candidate = file.join("data.1pif");
        if candidate.is_file() {
            Ok(candidate)
        } else {
            Err(Failure::ImportInvalid)
        }
    } else {
        Ok(file.to_path_buf())
    }
}

async fn run(options: Options) -> Result<ExitCode, Failure> {
    #[cfg(unix)]
    if let VaultTarget::Biometric { ref socket } = options.target {
        use claviger_portable_cli::local_vault::biometric_agent;
        let token = biometric_agent::request_session_grant(socket)?;
        let out = match options.command {
            Command::List => biometric_agent::cli_list(socket, &token)?.to_string(),
            Command::Get(query, field) => {
                let v = biometric_agent::cli_get(socket, &token, &query, field.as_deref())?;
                v.as_str().map(str::to_owned).unwrap_or_else(|| v.to_string())
            }
            Command::Read(reference) => {
                let v = biometric_agent::cli_read(socket, &token, &reference)?;
                v.as_str().map(str::to_owned).unwrap_or_else(|| v.to_string())
            }
            Command::Totp(id) => {
                let v = biometric_agent::cli_totp(socket, &token, id)?;
                v["code"].as_str().ok_or(Failure::Schema)?.to_owned()
            }
            Command::Run { env_file, command } => {
                let mut merged: Vec<(String, String)> = env::vars_os()
                    .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
                    .collect();
                if let Some(path) = env_file {
                    let metadata = fs::symlink_metadata(&path).map_err(|_| Failure::Input)?;
                    if !metadata.is_file() || metadata.len() > 1024 * 1024 {
                        return Err(Failure::Input);
                    }
                    let contents = fs::read_to_string(&path).map_err(|_| Failure::Input)?;
                    for (k, v) in parse_env_file(&contents)? {
                        if let Some(existing) = merged.iter_mut().find(|(ek, _)| ek == &k) {
                            existing.1 = v;
                        } else {
                            merged.push((k, v));
                        }
                    }
                }
                let resolved = resolve_env_entries(merged, |secret_ref| {
                    let v = biometric_agent::cli_get(
                        socket,
                        &token,
                        &secret_ref.item,
                        Some(&secret_ref.field),
                    )?;
                    Ok(Zeroizing::new(
                        v.as_str().map(str::to_owned).unwrap_or_else(|| v.to_string()),
                    ))
                })?;
                let status = std::process::Command::new(&command[0])
                    .args(&command[1..])
                    .env_clear()
                    .envs(resolved.iter().map(|(k, v)| (k.as_str(), v.as_str())))
                    .status()
                    .map_err(|_| Failure::Input)?;
                let code = status.code().unwrap_or(1).clamp(0, 255) as u8;
                return Ok(ExitCode::from(code));
            }
            _ => return Err(Failure::Input),
        };
        writeln!(io::stdout().lock(), "{out}").map_err(|_| Failure::Schema)?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Command::SshKeygen { key_type, comment } = &options.command {
        let generated = claviger_native_sdk::claviger_ssh_agent::generate_ssh_key(*key_type, comment)
            .map_err(|_| Failure::Schema)?;
        let out = serde_json::to_string_pretty(&generated).map_err(|_| Failure::Schema)?;
        writeln!(io::stdout().lock(), "{out}").map_err(|_| Failure::Schema)?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Command::Import {
        file,
        format,
        dry_run,
    } = &options.command
    {
        let resolved_file = resolve_import_path(file)?;
        let meta = fs::metadata(&resolved_file).map_err(|_| Failure::ImportInvalid)?;
        if !meta.is_file() || meta.len() as usize > MAX_INPUT_BYTES {
            return Err(Failure::ImportInvalid);
        }
        let mut raw = Vec::with_capacity((meta.len() as usize).min(1024 * 1024));
        fs::File::open(&resolved_file)
            .map_err(|_| Failure::ImportInvalid)?
            .take((MAX_INPUT_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|_| Failure::ImportInvalid)?;
        if raw.len() > MAX_INPUT_BYTES {
            return Err(Failure::ImportInvalid);
        }
        let import_options = ImportOptions {
            format: *format,
            existing_keys: Vec::new(),
        };
        let output = if *dry_run {
            let preview =
                preview_import(&raw, &import_options).map_err(|_| Failure::ImportInvalid)?;
            serde_json::to_string_pretty(&preview).map_err(|_| Failure::Schema)?
        } else {
            match &options.target {
                VaultTarget::Local { path, keyfile } => {
                    let credentials = read_credentials(options.credentials_stdin, 16_384)?;
                    let summary = import_into_local_vault(
                        path,
                        &credentials.password,
                        keyfile.as_deref(),
                        &raw,
                        *format,
                        true,
                    )?;
                    serde_json::to_string_pretty(&summary).map_err(|_| Failure::Schema)?
                }
                VaultTarget::None => {
                    let parsed =
                        parse_import(&raw, &import_options).map_err(|_| Failure::ImportInvalid)?;
                    serde_json::to_string_pretty(&parsed).map_err(|_| Failure::Schema)?
                }
                VaultTarget::Remote { .. } => return Err(Failure::Input),
                #[cfg(unix)]
                VaultTarget::Biometric { .. } => return Err(Failure::Input),
            }
        };
        writeln!(io::stdout().lock(), "{output}").map_err(|_| Failure::Schema)?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(destination) = &options.output {
        available_destination(destination)?;
    }
    #[cfg(feature = "edit")]
    let editing = matches!(options.command, Command::Edit(_));
    #[cfg(not(feature = "edit"))]
    let editing = false;
    #[cfg(feature = "create")]
    let planning = matches!(options.command, Command::CreatePlan);
    #[cfg(not(feature = "create"))]
    let planning = false;
    let mut credentials = read_credentials(
        options.credentials_stdin,
        if editing || planning { 65_536 } else { 16_384 },
    )?;
    #[cfg(feature = "edit")]
    let change = credentials.change.take();
    #[cfg(feature = "edit")]
    if editing != change.is_some() {
        return Err(Failure::Input);
    }
    #[cfg(feature = "create")]
    let draft = credentials.draft.take();
    #[cfg(feature = "create")]
    if planning != draft.is_some() {
        return Err(Failure::Input);
    }
    #[cfg(feature = "create")]
    let create_plan = match &options.command {
        Command::CreateSubmit(path) => {
            const MAX_PLAN: u64 = 128 * 1024;
            let metadata = fs::symlink_metadata(path).map_err(|_| Failure::CreatePlan)?;
            if !metadata.is_file() || metadata.len() > MAX_PLAN {
                return Err(Failure::CreatePlan);
            }
            let mut sealed = String::new();
            fs::File::open(path)
                .map_err(|_| Failure::CreatePlan)?
                .take(MAX_PLAN + 1)
                .read_to_string(&mut sealed)
                .map_err(|_| Failure::CreatePlan)?;
            if sealed.is_empty() || sealed.len() as u64 > MAX_PLAN {
                return Err(Failure::CreatePlan);
            }
            Some(sealed)
        }
        _ => None,
    };
    let vault = match options.target {
        VaultTarget::Local { path, keyfile } => {
            ConnectedVault::open_local(&path, &credentials.password, keyfile.as_deref())?
        }
        VaultTarget::Remote {
            origin,
            email,
            fixture_ca,
        } => {
            let anchor = fixture_ca
                .as_ref()
                .map(|path| {
                    let pem = fs::read_to_string(path).map_err(|_| Failure::Network)?;
                    let encoded: String = pem
                        .lines()
                        .filter(|line| !line.starts_with("-----"))
                        .collect();
                    use base64::Engine;
                    base64::engine::general_purpose::STANDARD
                        .decode(encoded)
                        .map_err(|_| Failure::Network)
                })
                .transpose()?;
            let device = device_identifier(anchor.is_some())?;
            let endpoint = Endpoint::new(origin, anchor.as_deref())?;
            let open = async |code: &str| {
                #[cfg(feature = "lifecycle")]
                if let Command::Lifecycle(item, _) = &options.command {
                    return endpoint
                        .sign_in_for_lifecycle(&email, &credentials.password, code, device, *item)
                        .await;
                }
                #[cfg(feature = "edit")]
                if let Command::EditInfo(item) | Command::Edit(item) = &options.command {
                    return endpoint
                        .sign_in_for_edit(&email, &credentials.password, code, device, *item)
                        .await;
                }
                #[cfg(feature = "create")]
                if matches!(
                    options.command,
                    Command::CreatePlan | Command::CreateSubmit(_)
                ) {
                    return endpoint
                        .sign_in_for_create(&email, &credentials.password, code, device)
                        .await;
                }
                #[cfg(feature = "attachment-write")]
                match &options.command {
                    Command::AttachmentUploadPlan(item, _)
                    | Command::AttachmentRemovePlan(item, _) => {
                        return endpoint
                            .sign_in_for_attachment_write(
                                &email,
                                &credentials.password,
                                code,
                                device,
                                Some(*item),
                            )
                            .await;
                    }
                    Command::AttachmentSubmit(_) => {
                        return endpoint
                            .sign_in_for_attachment_write(
                                &email,
                                &credentials.password,
                                code,
                                device,
                                None,
                            )
                            .await;
                    }
                    _ => {}
                }
                let attachment_item = match &options.command {
                    Command::Download(item, _) => Some(*item),
                    _ => None,
                };
                endpoint
                    .sign_in_for_attachment(
                        &email,
                        &credentials.password,
                        code,
                        device,
                        attachment_item,
                    )
                    .await
            };
            let opened = open(
                credentials
                    .authenticator_code
                    .as_deref()
                    .unwrap_or_default(),
            )
            .await;
            match opened {
                Err(Failure::AuthenticatorRequired) if !options.credentials_stdin => {
                    let code = Zeroizing::new(prompt("Authenticator code: ")?);
                    open(&code).await?
                }
                result => result?,
            }
        }
        #[cfg(unix)]
        VaultTarget::Biometric { .. } => unreachable!("handled before password prompt"),
        VaultTarget::None => return Err(Failure::Input),
    };
    let verification_password = credentials.verification_password.take().map(Zeroizing::new);
    drop(credentials);
    #[cfg(feature = "attachment-write")]
    let prepare_attachment = async |item: Uuid, draft: AttachmentDraft<'_>| {
        let proof = verification_password.as_deref().map(String::as_str);
        let sealed = match vault.prepare_attachment(item, draft, proof).await {
            Err(Failure::Protected) if !options.credentials_stdin => {
                let proof = Zeroizing::new(prompt(
                    "Confirm the attachment change with your master password: ",
                )?);
                vault.prepare_attachment(item, draft, Some(&proof)).await?
            }
            result => result?,
        };
        save_attachment(
            options.output.as_deref().ok_or(Failure::Input)?,
            sealed.as_bytes(),
        )?;
        Ok("Encrypted attachment plan saved.".to_owned())
    };
    let timestamp = || {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Failure::Schema)?
            .as_secs();
        i64::try_from(seconds).map_err(|_| Failure::Schema)
    };
    let output = match options.command {
        Command::List => vault.list()?.to_string(),
        Command::Search(query) => vault.search(&query)?.to_string(),
        Command::Health { check_breaches } => {
            let mut report = vault.health_watchtower(timestamp()?)?;
            if check_breaches {
                let breached = vault.check_hibp_breaches().await?;
                if let Some(obj) = report.as_object_mut() {
                    obj.insert("breached".to_owned(), serde_json::Value::Array(breached));
                }
            }
            report.to_string()
        }
        Command::Get(query, field) => {
            let proof = verification_password.as_deref().map(String::as_str);
            let ts = timestamp()?;
            let value = match vault.get_item(&query, field.as_deref(), ts, proof) {
                Err(Failure::Protected) if !options.credentials_stdin => {
                    let proof =
                        Zeroizing::new(prompt("Master password for this protected item: ")?);
                    vault.get_item(&query, field.as_deref(), ts, Some(&proof))?
                }
                result => result?,
            };
            writeln!(io::stdout().lock(), "{}", value.as_str()).map_err(|_| Failure::Schema)?;
            return Ok(ExitCode::SUCCESS);
        }
        Command::Read(reference) => {
            let proof = verification_password.as_deref().map(String::as_str);
            let ts = timestamp()?;
            let value = match vault.read_secret(&reference, ts, proof) {
                Err(Failure::Protected) if !options.credentials_stdin => {
                    let proof =
                        Zeroizing::new(prompt("Master password for this protected item: ")?);
                    vault.read_secret(&reference, ts, Some(&proof))?
                }
                result => result?,
            };
            writeln!(io::stdout().lock(), "{}", value.as_str()).map_err(|_| Failure::Schema)?;
            return Ok(ExitCode::SUCCESS);
        }
        Command::Run { env_file, command } => {
            let mut merged: Vec<(String, String)> = env::vars_os()
                .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
                .collect();
            if let Some(path) = env_file {
                let metadata = fs::symlink_metadata(&path).map_err(|_| Failure::Input)?;
                if !metadata.is_file() || metadata.len() > 1024 * 1024 {
                    return Err(Failure::Input);
                }
                let contents = fs::read_to_string(&path).map_err(|_| Failure::Input)?;
                for (k, v) in parse_env_file(&contents)? {
                    if let Some(existing) = merged.iter_mut().find(|(ek, _)| ek == &k) {
                        existing.1 = v;
                    } else {
                        merged.push((k, v));
                    }
                }
            }
            let ts = timestamp()?;
            let mut proof = verification_password;
            let resolved = resolve_env_entries(merged, |secret_ref| {
                let current = proof.as_deref().map(String::as_str);
                match vault.get_item(&secret_ref.item, Some(&secret_ref.field), ts, current) {
                    Err(Failure::Protected) if !options.credentials_stdin => {
                        let entered =
                            Zeroizing::new(prompt("Master password for this protected item: ")?);
                        let value = vault.get_item(
                            &secret_ref.item,
                            Some(&secret_ref.field),
                            ts,
                            Some(&entered),
                        )?;
                        proof = Some(entered);
                        Ok(value)
                    }
                    result => result,
                }
            })?;
            drop(vault);
            drop(proof);
            let status = std::process::Command::new(&command[0])
                .args(&command[1..])
                .env_clear()
                .envs(resolved.iter().map(|(k, v)| (k.as_str(), v.as_str())))
                .status()
                .map_err(|_| Failure::Input)?;
            let code = status.code().unwrap_or(1).clamp(0, 255) as u8;
            return Ok(ExitCode::from(code));
        }
        Command::Import { .. } | Command::SshKeygen { .. } => {
            unreachable!("handled before vault unlock")
        }
        #[cfg(unix)]
        Command::SshAgent { socket } => {
            let sock_path = socket.unwrap_or_else(|| {
                env::var_os("HOME")
                    .map(|h| PathBuf::from(h).join(".claviger/agent.sock"))
                    .unwrap_or_else(|| PathBuf::from(".claviger-agent.sock"))
            });
            let keys = vault.ssh_signing_keys()?;
            let count = keys.len();
            let state = std::sync::Arc::new(
                claviger_native_sdk::claviger_ssh_agent::SshAgentState::new(keys, None),
            );
            drop(vault);
            writeln!(
                io::stdout().lock(),
                "SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK; # {} key(s) loaded",
                sock_path.display(),
                count
            )
            .map_err(|_| Failure::Schema)?;
            claviger_native_sdk::claviger_ssh_agent::serve_unix_socket(&sock_path, state)
                .map_err(|_| Failure::Destination)?;
            return Ok(ExitCode::SUCCESS);
        }
        Command::Attachments(id) => vault.attachments(id)?.to_string(),
        Command::Download(item, id) => {
            let proof = verification_password.as_ref().map(|value| value.as_str());
            let data = match vault.download_attachment(item, &id, proof).await {
                Err(Failure::Protected) if !options.credentials_stdin => {
                    let proof =
                        Zeroizing::new(prompt("Master password for this protected item: ")?);
                    vault.download_attachment(item, &id, Some(&proof)).await?
                }
                result => result?,
            };
            save_attachment(options.output.as_deref().ok_or(Failure::Input)?, &data)?;
            "Attachment saved.".to_owned()
        }
        Command::Totp(id) => {
            let timestamp = || {
                let seconds = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| Failure::Schema)?
                    .as_secs();
                i64::try_from(seconds).map_err(|_| Failure::Schema)
            };
            let code = match vault.totp_with_proof(
                id,
                timestamp()?,
                verification_password.as_ref().map(|proof| proof.as_str()),
            ) {
                Err(Failure::Protected) if !options.credentials_stdin => {
                    let proof =
                        Zeroizing::new(prompt("Master password for this protected item: ")?);
                    vault.totp_with_proof(id, timestamp()?, Some(&proof))?
                }
                result => result?,
            };
            code["code"].as_str().ok_or(Failure::Schema)?.to_owned()
        }
        #[cfg(feature = "lifecycle")]
        Command::Lifecycle(id, action) => {
            let proof = verification_password.as_deref().map(String::as_str);
            let state = match vault.change_lifecycle(action, proof).await {
                Err(Failure::Protected) if !options.credentials_stdin => {
                    let proof =
                        Zeroizing::new(prompt("Confirm this change with your master password: ")?);
                    vault.change_lifecycle(action, Some(&proof)).await?
                }
                result => result?,
            };
            serde_json::json!({ "id": id, "state": state }).to_string()
        }
        #[cfg(feature = "edit")]
        Command::EditInfo(_) => {
            let proof = verification_password.as_deref().map(String::as_str);
            match vault.edit_info(proof).await {
                Err(Failure::Protected) if !options.credentials_stdin => {
                    let proof =
                        Zeroizing::new(prompt("Confirm this item with your master password: ")?);
                    vault.edit_info(Some(&proof)).await?
                }
                result => result?,
            }
            .to_string()
        }
        #[cfg(feature = "edit")]
        Command::Edit(_) => vault
            .conditional_edit(
                options.revision.as_deref().ok_or(Failure::Input)?,
                change.as_ref().ok_or(Failure::Input)?,
                verification_password.as_deref().map(String::as_str),
            )
            .await?
            .to_string(),
        #[cfg(feature = "attachment-write")]
        Command::AttachmentUploadPlan(item, path) => {
            prepare_attachment(item, AttachmentDraft::Upload(&path)).await?
        }
        #[cfg(feature = "attachment-write")]
        Command::AttachmentRemovePlan(item, id) => {
            prepare_attachment(item, AttachmentDraft::Remove(&id)).await?
        }
        #[cfg(feature = "attachment-write")]
        Command::AttachmentSubmit(path) => {
            let sealed = read_attachment_plan(&path)?;
            let proof = verification_password.as_deref().map(String::as_str);
            let id = match vault.submit_attachment(&sealed, proof).await {
                Err(Failure::Protected) if !options.credentials_stdin => {
                    let proof = Zeroizing::new(prompt(
                        "Confirm the attachment change with your master password: ",
                    )?);
                    vault.submit_attachment(&sealed, Some(&proof)).await?
                }
                result => result?,
            };
            serde_json::json!({ "attachmentId": id }).to_string()
        }
        #[cfg(feature = "create")]
        Command::CreatePlan => {
            let sealed = vault.prepare_create(
                draft.as_ref().ok_or(Failure::Input)?,
                verification_password.as_deref().map(String::as_str),
            )?;
            save_attachment(
                options.output.as_deref().ok_or(Failure::Input)?,
                sealed.as_bytes(),
            )?;
            "Encrypted create plan saved.".to_owned()
        }
        #[cfg(feature = "create")]
        Command::CreateSubmit(_) => {
            let sealed = create_plan.as_deref().ok_or(Failure::CreatePlan)?;
            let proof = verification_password.as_deref().map(String::as_str);
            let id = match vault.submit_create(sealed, proof).await {
                Err(Failure::Protected) if !options.credentials_stdin => {
                    let proof =
                        Zeroizing::new(prompt("Confirm creation with your master password: ")?);
                    vault.submit_create(sealed, Some(&proof)).await?
                }
                result => result?,
            };
            serde_json::json!({ "id": id }).to_string()
        }
    };
    writeln!(io::stdout().lock(), "{output}").map_err(|_| Failure::Schema)?;
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let Ok(args) = env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect::<Result<Vec<_>, _>>()
    else {
        eprintln!("{USAGE}");
        return ExitCode::from(64);
    };
    if args == ["--help"] {
        #[cfg(feature = "create")]
        println!("{USAGE}{WRITE_USAGE}{EDIT_USAGE}{CREATE_USAGE}");
        #[cfg(all(feature = "edit", not(feature = "create")))]
        println!("{USAGE}{WRITE_USAGE}{EDIT_USAGE}");
        #[cfg(all(feature = "lifecycle", not(feature = "edit")))]
        println!("{USAGE}{WRITE_USAGE}");
        #[cfg(not(feature = "lifecycle"))]
        println!("{USAGE}");
        #[cfg(feature = "attachment-write")]
        println!("{}", ATTACHMENT_WRITE_USAGE.trim_start_matches('\n'));
        return ExitCode::SUCCESS;
    }
    if args == ["--version"] {
        println!("claviger-cli {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let Some(options) = Options::parse(args) else {
        eprintln!("{USAGE}");
        return ExitCode::from(64);
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let result = runtime
        .map_err(|_| Failure::Network)
        .and_then(|runtime| runtime.block_on(run(options)));
    match result {
        Ok(code) => code,
        Err(error) => {
            let (status, message) = match error {
                Failure::Input => (
                    65,
                    "Use a terminal or provide JSON with --credentials-stdin.",
                ),
                Failure::VaultNotFound => (
                    66,
                    "The vault or keyfile path does not exist or cannot be read.",
                ),
                Failure::ImportInvalid => (
                    65,
                    "The import file is missing, unreadable, encrypted, or in an unsupported format.",
                ),
                Failure::AuthenticatorRequired => {
                    (77, "Enter the code from your authenticator app.")
                }
                Failure::Credentials => (
                    77,
                    "Sign-in was rejected or input credentials were unavailable.",
                ),
                Failure::Network => (69, "Vaultwarden could not be reached over verified HTTPS."),
                Failure::Schema => (
                    1,
                    "Claviger could not process the vault response or requested item.",
                ),
                Failure::Protected => (77, "This item requires a separate master-password proof."),
                Failure::Destination => (
                    73,
                    "Choose a writable output path that does not already exist.",
                ),
                #[cfg(feature = "lifecycle")]
                Failure::LifecycleUnavailable => (
                    69,
                    "Lifecycle changes are unavailable for this item or server.",
                ),
                #[cfg(feature = "lifecycle")]
                Failure::LifecycleConflict => (
                    75,
                    "The item state or revision changed. Check the vault before retrying.",
                ),
                #[cfg(feature = "lifecycle")]
                Failure::LifecycleUncertain => (
                    75,
                    "The result could not be confirmed. Check the vault before retrying.",
                ),
                #[cfg(all(feature = "desktop", feature = "lifecycle"))]
                Failure::LifecycleSyncNeeded => (
                    75,
                    "The change was saved. Sync the vault before acting again.",
                ),
                #[cfg(feature = "edit")]
                Failure::EditUnavailable => (
                    69,
                    "Conditional edits are unavailable for this item or server.",
                ),
                #[cfg(feature = "edit")]
                Failure::EditConflict => (
                    75,
                    "The item revision changed. Inspect the current item before retrying.",
                ),
                #[cfg(feature = "edit")]
                Failure::EditUncertain => (
                    75,
                    "The edit could not be confirmed. Check the vault before retrying.",
                ),
                #[cfg(feature = "create")]
                Failure::CreatePlan => (
                    65,
                    "The encrypted create plan cannot be opened for this vault.",
                ),
                #[cfg(feature = "create")]
                Failure::CreateUnavailable => {
                    (69, "Receipt-based creation is unavailable on this server.")
                }
                #[cfg(feature = "create")]
                Failure::CreateConflict => (75, "The server refused this create plan."),
                #[cfg(feature = "create")]
                Failure::CreateUncertain => (
                    75,
                    "Creation could not be confirmed. Resubmit the same encrypted plan to recover its receipt.",
                ),
                #[cfg(feature = "attachment-write")]
                Failure::AttachmentPlan => (
                    65,
                    "This encrypted attachment plan cannot be opened for this vault.",
                ),
                #[cfg(feature = "attachment-write")]
                Failure::AttachmentSource => (
                    66,
                    "Choose a readable regular file with a valid name that fits the 16 MiB encrypted limit.",
                ),
                #[cfg(feature = "attachment-write")]
                Failure::AttachmentWriteUnavailable => (
                    69,
                    "Conditional attachments are unavailable for this item or server.",
                ),
                #[cfg(feature = "attachment-write")]
                Failure::AttachmentWriteConflict => (
                    75,
                    "The server refused the attachment change. Inspect the current item before preparing a new plan.",
                ),
                #[cfg(feature = "attachment-write")]
                Failure::AttachmentWriteUncertain => (
                    75,
                    "The attachment change could not be confirmed. Resubmit the same encrypted plan to recover its receipt.",
                ),
            };
            eprintln!("{message}");
            ExitCode::from(status)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!(
            "claviger-cli-{label}-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn resolve_import_path_resolves_1pif_bundle_directory() {
        let root = unique_temp_dir("1pif-valid");
        let bundle = root.join("Export.1pif");
        fs::create_dir_all(&bundle).expect("create .1pif bundle dir");
        let data_file = bundle.join("data.1pif");
        let sample = concat!(
            "{\"uuid\":\"11111111111111111111111111111111\",",
            "\"typeName\":\"webforms.WebForm\",",
            "\"title\":\"GitHub\",",
            "\"location\":\"https://github.com\",",
            "\"secureContents\":{\"fields\":[",
            "{\"designation\":\"username\",\"value\":\"alice\"},",
            "{\"designation\":\"password\",\"value\":\"s3cr3t\"}",
            "]}}\n",
            "***5642bee8-a5ff-11dc-8314-0800200c9a66***\n"
        );
        fs::write(&data_file, sample).expect("write data.1pif");

        let resolved = resolve_import_path(&bundle).expect("should resolve bundle to data.1pif");
        assert_eq!(resolved, data_file);

        let raw = fs::read(&resolved).expect("read resolved data.1pif");
        let parsed = parse_import(
            &raw,
            &ImportOptions {
                format: ImportFormat::Auto,
                existing_keys: Vec::new(),
            },
        )
        .expect("parse resolved 1pif bundle");
        assert_eq!(parsed.preview.format, ImportFormat::OnePif.as_str());
        assert_eq!(parsed.ciphers.len(), 1);
        assert_eq!(parsed.ciphers[0].name, "GitHub");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_import_path_rejects_directory_without_data_1pif() {
        let root = unique_temp_dir("1pif-missing");
        let empty_bundle = root.join("Empty.1pif");
        fs::create_dir_all(&empty_bundle).expect("create empty .1pif dir");

        let result = resolve_import_path(&empty_bundle);
        assert!(matches!(result, Err(Failure::ImportInvalid)));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_import_path_passes_regular_file_through() {
        let root = unique_temp_dir("1pif-file");
        let file = root.join("export.1pif");
        fs::write(&file, b"{}\n").expect("write regular file");

        let resolved = resolve_import_path(&file).expect("regular file should pass through");
        assert_eq!(resolved, file);

        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(feature = "create")]
use claviger_portable_cli::client::CreateDraft;
#[cfg(feature = "lifecycle")]
use claviger_portable_cli::client::LifecycleAction;
#[cfg(feature = "attachment-write")]
use claviger_portable_cli::client::{AttachmentDraft, MAX_ATTACHMENT_PLAN};
#[cfg(feature = "edit")]
use claviger_portable_cli::client::{EditChange, valid_revision};
use claviger_portable_cli::client::{
    Endpoint, Failure, available_destination, origin, parse_env_file, parse_secret_ref,
    resolve_env_entries, save_attachment, valid_attachment_id,
};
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

const USAGE: &str = "Usage: claviger-cli <list|health> --server HTTPS --email EMAIL [--credentials-stdin]\n       claviger-cli search QUERY --server HTTPS --email EMAIL [--credentials-stdin]\n       claviger-cli get ITEM [--field FIELD] --server HTTPS --email EMAIL [--credentials-stdin]\n       claviger-cli read claviger://ITEM/FIELD --server HTTPS --email EMAIL [--credentials-stdin]\n       claviger-cli run [--env-file FILE] --server HTTPS --email EMAIL [--credentials-stdin] -- COMMAND [ARGS...]\n       claviger-cli totp ITEM_ID --server HTTPS --email EMAIL [--credentials-stdin]\n       claviger-cli attachments ITEM_ID --server HTTPS --email EMAIL [--credentials-stdin]\n       claviger-cli download ITEM_ID ATTACHMENT_ID --output FILE --server HTTPS --email EMAIL [--credentials-stdin]\n       claviger-cli --version";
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
    Health,
    Get(String, Option<String>),
    Read(String),
    Run {
        env_file: Option<PathBuf>,
        command: Vec<String>,
    },
    Totp(Uuid),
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

struct Options {
    command: Command,
    origin: Url,
    email: String,
    fixture_ca: Option<PathBuf>,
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
            "health" => Command::Health,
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
        let mut ca = None;
        let mut input = false;
        let mut output = None;
        #[cfg(feature = "edit")]
        let mut revision = None;
        while let Some(option) = args.next() {
            match option.as_str() {
                "--server" if host.is_none() => host = args.next(),
                "--email" if email.is_none() => email = args.next(),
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
                _ => return None,
            }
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
        Some(Self {
            command,
            origin,
            email,
            fixture_ca: ca,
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

async fn run(options: Options) -> Result<ExitCode, Failure> {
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
    let anchor = options
        .fixture_ca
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
    let endpoint = Endpoint::new(options.origin, anchor.as_deref())?;
    let open = async |code: &str| {
        #[cfg(feature = "lifecycle")]
        if let Command::Lifecycle(item, _) = &options.command {
            return endpoint
                .sign_in_for_lifecycle(&options.email, &credentials.password, code, device, *item)
                .await;
        }
        #[cfg(feature = "edit")]
        if let Command::EditInfo(item) | Command::Edit(item) = &options.command {
            return endpoint
                .sign_in_for_edit(&options.email, &credentials.password, code, device, *item)
                .await;
        }
        #[cfg(feature = "create")]
        if matches!(
            options.command,
            Command::CreatePlan | Command::CreateSubmit(_)
        ) {
            return endpoint
                .sign_in_for_create(&options.email, &credentials.password, code, device)
                .await;
        }
        #[cfg(feature = "attachment-write")]
        match &options.command {
            Command::AttachmentUploadPlan(item, _) | Command::AttachmentRemovePlan(item, _) => {
                return endpoint
                    .sign_in_for_attachment_write(
                        &options.email,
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
                        &options.email,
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
                &options.email,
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
    let vault = match opened {
        Err(Failure::AuthenticatorRequired) if !options.credentials_stdin => {
            let code = Zeroizing::new(prompt("Authenticator code: ")?);
            open(&code).await?
        }
        result => result?,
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
        Command::Health => vault.health()?.to_string(),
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

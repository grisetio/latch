//! `latch generate`: blind login, secret, and email-alias generation inside latchd.
//!
//! Every subcommand only describes how latchd should generate a value. The generated
//! password or secret never reaches this process: logins go straight into the vault (and
//! optionally a blind capture), and secrets become blind captures for `latch run --capture`.

use crate::client::{send_admin_request, send_agent_request};
use crate::{
    EXIT_ERROR, EXIT_USAGE, MAX_WAIT_SECS, admin_decision_exit_code, decision_to_exit_code,
    fail_broker_down, format_capture_summary, print_json, report_action_refusal, terminal_safe,
    tier_name,
};
use clap::{Args, Subcommand, ValueEnum};
use latch_protocol::{
    AdminRequest, AdminResponse, AgentRequest, AgentResponse, AgentResponsePayload,
    AliasProviderOnboardRequest, ByteEncoding, CaptureSummary, DecisionCode, EmailSpec,
    LoginIdentifierSlot, PassphraseCapitalize, PassphraseSpec, PasswordPreset, PasswordSpec,
    RandomPasswordSpec, SecretPreset, SecretSpec, UsernameSpec,
};
use std::collections::BTreeMap;
use std::io::{BufRead as _, IsTerminal as _, Read as _};
use std::path::Path;
use zeroize::Zeroizing;

/// Alias provider kind for DuckDuckGo Email Protection.
pub(crate) const DUCKDUCKGO_PROVIDER: &str = "duckduckgo";

#[derive(Subcommand, Debug)]
pub(crate) enum GenerateCommand {
    /// Generate a login for an HTTPS origin and save it to the vault (the password is never shown).
    Login(LoginArgs),
    /// Generate a secret into a blind capture for `latch run --capture` (the value is never shown).
    Secret(SecretArgs),
    /// Mint an email alias through a configured alias provider.
    Alias(AliasArgs),
    /// Shorthand for `latch alias onboard duckduckgo`: request a DuckDuckGo Email Protection
    /// passphrase or save the API token directly to the vault.
    OnboardDdg {
        /// DuckDuckGo username or full @duck.com address.
        #[arg(long)]
        user: String,
        /// Read the emailed one-time passphrase from stdin to finish onboarding.
        #[arg(long)]
        otp_stdin: bool,
        /// New Secure Note name (default DuckDuckGo Email Protection).
        #[arg(long)]
        name: Option<String>,
        /// Hidden custom field for the token (default token).
        #[arg(long)]
        field: Option<String>,
    },
    /// List configured alias providers and the generation security floor.
    Providers,
}

/// Inline approval flags shared by the subcommands that can need hardware approval.
#[derive(Args, Debug, Default, Clone, PartialEq, Eq)]
#[group(skip)]
pub(crate) struct ApprovalArgs {
    /// When hardware approval is required, wait inline up to SECS (`--wait` or `--wait=SECS`, default 300, clamped to 1..=300).
    #[arg(
        long,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "300",
        value_name = "SECS"
    )]
    pub(crate) wait: Option<u64>,
    /// Lease token from `latch wait` after approving a pending request.
    #[arg(long, value_name = "TOKEN", allow_hyphen_values = true)]
    pub(crate) lease: Option<String>,
}

impl ApprovalArgs {
    fn wait_timeout_secs(&self) -> Option<u64> {
        self.wait.map(|s| s.clamp(1, MAX_WAIT_SECS))
    }
}

/// Character-class password flags. Any of them selects random mode.
#[derive(Args, Debug, Default, Clone, PartialEq, Eq)]
#[group(id = "random_flags", multiple = true)]
pub(crate) struct RandomArgs {
    /// Password length (default 24).
    #[arg(long, value_name = "N")]
    pub(crate) length: Option<u16>,
    /// Leave out lowercase letters.
    #[arg(long)]
    pub(crate) no_lowercase: bool,
    /// Leave out uppercase letters.
    #[arg(long)]
    pub(crate) no_uppercase: bool,
    /// Leave out digits.
    #[arg(long)]
    pub(crate) no_digits: bool,
    /// Leave out symbols.
    #[arg(long, conflicts_with = "symbols")]
    pub(crate) no_symbols: bool,
    /// Use this symbol alphabet instead of the default `!#$%&*+-=?@^_~`.
    #[arg(long, value_name = "SET")]
    pub(crate) symbols: Option<String>,
    /// Characters removed from every enabled class.
    #[arg(long, value_name = "CHARS")]
    pub(crate) exclude: Option<String>,
    /// Remove look-alike characters (`0O1lI|`).
    #[arg(long)]
    pub(crate) avoid_ambiguous: bool,
    /// Minimum number of lowercase letters.
    #[arg(long, value_name = "N")]
    pub(crate) min_lowercase: Option<u8>,
    /// Minimum number of uppercase letters.
    #[arg(long, value_name = "N")]
    pub(crate) min_uppercase: Option<u8>,
    /// Minimum number of digits.
    #[arg(long, value_name = "N")]
    pub(crate) min_digits: Option<u8>,
    /// Minimum number of symbols.
    #[arg(long, value_name = "N")]
    pub(crate) min_symbols: Option<u8>,
}

impl RandomArgs {
    /// The random-mode spec, or `None` when no random flag was given.
    fn spec(&self) -> Option<RandomPasswordSpec> {
        let spec = RandomPasswordSpec {
            length: self.length,
            lowercase: self.no_lowercase.then_some(false),
            uppercase: self.no_uppercase.then_some(false),
            digits: self.no_digits.then_some(false),
            symbols: if self.no_symbols {
                Some(false)
            } else {
                self.symbols.as_ref().map(|_| true)
            },
            symbol_set: self.symbols.clone(),
            exclude: self.exclude.clone(),
            avoid_ambiguous: self.avoid_ambiguous.then_some(true),
            min_lowercase: self.min_lowercase,
            min_uppercase: self.min_uppercase,
            min_digits: self.min_digits,
            min_symbols: self.min_symbols,
        };
        (spec != RandomPasswordSpec::default()).then_some(spec)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum CapitalizeArg {
    None,
    Title,
    Random,
}

impl CapitalizeArg {
    const fn to_protocol(self) -> PassphraseCapitalize {
        match self {
            Self::None => PassphraseCapitalize::None,
            Self::Title => PassphraseCapitalize::Title,
            Self::Random => PassphraseCapitalize::Random,
        }
    }
}

/// EFF Large Wordlist passphrase flags; the tuning flags need `--passphrase`.
#[derive(Args, Debug, Default, Clone, PartialEq, Eq)]
#[group(
    id = "passphrase_flags",
    multiple = true,
    conflicts_with = "random_flags"
)]
pub(crate) struct PassphraseArgs {
    /// Generate an EFF Large Wordlist passphrase instead of a random password.
    #[arg(long)]
    pub(crate) passphrase: bool,
    /// Number of words (default 8, minimum 7).
    #[arg(long, value_name = "N", requires = "passphrase")]
    pub(crate) words: Option<u8>,
    /// Word separator (default `-`).
    #[arg(long, value_name = "SEP", requires = "passphrase")]
    pub(crate) separator: Option<String>,
    /// Word capitalization (default `title`).
    #[arg(long, value_enum, requires = "passphrase")]
    pub(crate) capitalize: Option<CapitalizeArg>,
    /// Append a random digit to one word.
    #[arg(long, requires = "passphrase")]
    pub(crate) include_number: bool,
}

impl PassphraseArgs {
    fn spec(&self) -> Option<PassphraseSpec> {
        self.passphrase.then(|| PassphraseSpec {
            words: self.words,
            separator: self.separator.clone(),
            capitalize: self.capitalize.map(CapitalizeArg::to_protocol),
            include_number: self.include_number.then_some(true),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum PasswordPresetArg {
    Default,
    Strong,
    Alnum,
    Legacy16,
    Passphrase,
}

impl PasswordPresetArg {
    const fn to_protocol(self) -> PasswordPreset {
        match self {
            Self::Default => PasswordPreset::Default,
            Self::Strong => PasswordPreset::Strong,
            Self::Alnum => PasswordPreset::Alnum,
            Self::Legacy16 => PasswordPreset::Legacy16,
            Self::Passphrase => PasswordPreset::Passphrase,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum SecretPresetArg {
    Default,
    Strong,
    Alnum,
    Legacy16,
    Passphrase,
    Token,
}

impl SecretPresetArg {
    const fn to_protocol(self) -> SecretPreset {
        match self {
            Self::Default => SecretPreset::Default,
            Self::Strong => SecretPreset::Strong,
            Self::Alnum => SecretPreset::Alnum,
            Self::Legacy16 => SecretPreset::Legacy16,
            Self::Passphrase => SecretPreset::Passphrase,
            Self::Token => SecretPreset::Token,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum EncodingArg {
    Hex,
    Base64url,
}

impl EncodingArg {
    const fn to_protocol(self) -> ByteEncoding {
        match self {
            Self::Hex => ByteEncoding::Hex,
            Self::Base64url => ByteEncoding::Base64url,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum LoginWithArg {
    #[default]
    Username,
    Email,
}

impl LoginWithArg {
    const fn to_protocol(self) -> LoginIdentifierSlot {
        match self {
            Self::Username => LoginIdentifierSlot::Username,
            Self::Email => LoginIdentifierSlot::Email,
        }
    }
}

#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoginArgs {
    /// Strict page origin, e.g. `https://newsite.example`.
    pub(crate) origin: String,
    /// Vault item name.
    #[arg(long)]
    pub(crate) name: String,
    /// Use this exact username.
    #[arg(long, value_name = "VALUE", group = "username_mode")]
    pub(crate) username: Option<String>,
    /// Generate a word-based username (the default when no email is chosen).
    #[arg(long, group = "username_mode")]
    pub(crate) username_words: bool,
    /// Number of words in a `--username-words` username.
    #[arg(long, value_name = "N", requires = "username_words")]
    pub(crate) username_words_count: Option<u8>,
    /// Number of trailing digits in a `--username-words` username.
    #[arg(long, value_name = "N", requires = "username_words")]
    pub(crate) username_digits: Option<u8>,
    /// Separator between `--username-words` words.
    #[arg(long, value_name = "SEP", requires = "username_words")]
    pub(crate) username_separator: Option<String>,
    /// Maximum length of a `--username-words` username.
    #[arg(long, value_name = "N", requires = "username_words")]
    pub(crate) username_max_len: Option<u8>,
    /// Generate a random lowercase handle username.
    #[arg(long, group = "username_mode")]
    pub(crate) username_handle: bool,
    /// Length of a `--username-handle` username.
    #[arg(long, value_name = "N", requires = "username_handle")]
    pub(crate) handle_length: Option<u8>,
    /// Use this exact email address.
    #[arg(long, value_name = "VALUE", group = "email_mode")]
    pub(crate) email: Option<String>,
    /// Mint the email as an alias from this configured provider (see `latch generate providers`).
    #[arg(long, value_name = "ID", group = "email_mode")]
    pub(crate) email_provider: Option<String>,
    /// Mint the email as an alias from the default alias provider.
    #[arg(long, group = "email_mode")]
    pub(crate) email_alias: bool,
    /// Which identifier the site's login form takes.
    #[arg(long, value_enum, default_value_t = LoginWithArg::Username)]
    pub(crate) login_with: LoginWithArg,
    /// Named password policy (default: 24-character random).
    #[arg(long, value_enum, conflicts_with_all = ["random_flags", "passphrase_flags"])]
    pub(crate) preset: Option<PasswordPresetArg>,
    #[command(flatten)]
    pub(crate) passphrase: PassphraseArgs,
    #[command(flatten)]
    pub(crate) random: RandomArgs,
    /// Also hold the password as a blind capture for `latch run --capture`.
    #[arg(long)]
    pub(crate) capture: bool,
    /// Retry a failed create by its `generation_id`, reusing the staged alias and password.
    #[arg(long, value_name = "GEN_ID")]
    pub(crate) resume: Option<String>,
    #[command(flatten)]
    pub(crate) approval: ApprovalArgs,
}

impl LoginArgs {
    fn username(&self) -> Option<UsernameSpec> {
        if let Some(value) = &self.username {
            return Some(UsernameSpec::Literal {
                value: value.clone(),
            });
        }
        if self.username_words {
            return Some(UsernameSpec::Words {
                words: self.username_words_count,
                digits: self.username_digits,
                separator: self.username_separator.clone(),
                max_len: self.username_max_len,
            });
        }
        self.username_handle.then_some(UsernameSpec::Handle {
            length: self.handle_length,
        })
    }

    fn email(&self) -> Option<EmailSpec> {
        if let Some(value) = &self.email {
            return Some(EmailSpec::Literal {
                value: value.clone(),
            });
        }
        if let Some(provider) = &self.email_provider {
            return Some(EmailSpec::Provider {
                provider: Some(provider.clone()),
            });
        }
        self.email_alias
            .then_some(EmailSpec::Provider { provider: None })
    }

    fn password(&self) -> Option<PasswordSpec> {
        if let Some(preset) = self.preset {
            return Some(PasswordSpec::Preset {
                preset: preset.to_protocol(),
            });
        }
        if let Some(spec) = self.passphrase.spec() {
            return Some(PasswordSpec::Passphrase(spec));
        }
        self.random.spec().map(PasswordSpec::Random)
    }

    pub(crate) fn request(&self) -> AgentRequest {
        AgentRequest::GenerateLogin {
            origin: self.origin.clone(),
            name: self.name.clone(),
            username: self.username(),
            email: self.email(),
            login_with: self.login_with.to_protocol(),
            password: self.password(),
            capture: self.capture,
            resume: self.resume.clone(),
            wait_timeout_secs: self.approval.wait_timeout_secs(),
            lease_token: self.approval.lease.clone(),
        }
    }
}

/// Random-byte secret flags; `--encoding` alone keeps the default 32 bytes.
#[derive(Args, Debug, Default, Clone, PartialEq, Eq)]
#[group(
    id = "bytes_flags",
    multiple = true,
    conflicts_with_all = ["random_flags", "passphrase_flags"]
)]
pub(crate) struct BytesArgs {
    /// Random byte count (default 32, minimum 16).
    #[arg(long, value_name = "N")]
    pub(crate) bytes: Option<u16>,
    /// Text encoding for `--bytes` (default `base64url`).
    #[arg(long, value_enum)]
    pub(crate) encoding: Option<EncodingArg>,
}

#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub(crate) struct SecretArgs {
    /// Capture label shown by `latch capture list`.
    #[arg(long)]
    pub(crate) label: Option<String>,
    /// Strict HTTPS origin the secret belongs to.
    #[arg(long)]
    pub(crate) origin: Option<String>,
    /// Named secret policy (default: 24-character random password).
    #[arg(
        long,
        value_enum,
        conflicts_with_all = ["random_flags", "passphrase_flags", "bytes_flags"]
    )]
    pub(crate) preset: Option<SecretPresetArg>,
    #[command(flatten)]
    pub(crate) bytes: BytesArgs,
    #[command(flatten)]
    pub(crate) passphrase: PassphraseArgs,
    #[command(flatten)]
    pub(crate) random: RandomArgs,
}

impl SecretArgs {
    fn spec(&self) -> Option<SecretSpec> {
        if let Some(preset) = self.preset {
            return Some(SecretSpec::Preset {
                preset: preset.to_protocol(),
            });
        }
        if self.bytes.bytes.is_some() || self.bytes.encoding.is_some() {
            return Some(SecretSpec::Bytes {
                bytes: self.bytes.bytes,
                encoding: self
                    .bytes
                    .encoding
                    .unwrap_or(EncodingArg::Base64url)
                    .to_protocol(),
            });
        }
        if let Some(spec) = self.passphrase.spec() {
            return Some(SecretSpec::Passphrase(spec));
        }
        self.random.spec().map(SecretSpec::Random)
    }

    // latchd never prompts for a secret and refuses a lease on this call, so
    // the request carries neither a wait nor a lease.
    pub(crate) fn request(&self) -> AgentRequest {
        AgentRequest::GenerateSecret {
            label: self.label.clone(),
            origin: self.origin.clone(),
            spec: self.spec(),
            wait_timeout_secs: None,
            lease_token: None,
        }
    }
}

#[derive(Args, Debug, Clone, PartialEq, Eq)]
pub(crate) struct AliasArgs {
    /// Alias provider ID (default: the configured default provider).
    #[arg(long, value_name = "ID")]
    pub(crate) provider: Option<String>,
    /// Strict HTTPS origin the alias is for (some providers use it as a hint).
    #[arg(long)]
    pub(crate) origin: Option<String>,
    /// Site or account name passed to the provider as a description.
    #[arg(long)]
    pub(crate) name: Option<String>,
    #[command(flatten)]
    pub(crate) approval: ApprovalArgs,
}

impl AliasArgs {
    pub(crate) fn request(&self) -> AgentRequest {
        AgentRequest::GenerateAlias {
            provider: self.provider.clone(),
            origin: self.origin.clone(),
            name: self.name.clone(),
            wait_timeout_secs: self.approval.wait_timeout_secs(),
            lease_token: self.approval.lease.clone(),
        }
    }
}

fn read_onboard_otp() -> Option<Zeroizing<String>> {
    let stdin = std::io::stdin();
    let line = if stdin.is_terminal() {
        Zeroizing::new(latch_platform::read_secret_line("One-time passphrase: ").ok()?)
    } else {
        // Allow a 256-byte passphrase plus CRLF and detect truncation.
        let mut line = Zeroizing::new(String::with_capacity(259));
        stdin.lock().take(259).read_line(&mut line).ok()?;
        if line.len() > 258 {
            return None;
        }
        while line.ends_with(['\r', '\n']) {
            line.pop();
        }
        line
    };
    (1..=256).contains(&line.trim().len()).then_some(line)
}

/// `latch alias onboard <provider>` (and the `latch generate onboard-ddg` shorthand): an
/// email-alias provider exchange that runs entirely inside latchd. Tokens and one-time
/// passphrases never come back to this process; the passphrase is read from stdin only.
pub(crate) struct OnboardArgs<'a> {
    pub(crate) provider: &'a str,
    pub(crate) username: &'a str,
    pub(crate) otp_stdin: bool,
    pub(crate) name: Option<&'a str>,
    pub(crate) field: Option<&'a str>,
}

pub(crate) fn onboard_alias_provider(
    admin_sock: &Path,
    args: &OnboardArgs<'_>,
    json_mode: bool,
) -> u8 {
    let otp = if args.otp_stdin {
        let Some(mut line) = read_onboard_otp() else {
            eprintln!("latch: --otp-stdin requires one one-time passphrase on stdin");
            return EXIT_USAGE;
        };
        Some(std::mem::take(&mut *line))
    } else {
        None
    };
    let request = AdminRequest::AliasProviderOnboard(AliasProviderOnboardRequest {
        provider_kind: args.provider.to_owned(),
        inputs: BTreeMap::new(),
        username: Some(args.username.to_owned()),
        otp,
        item_name: args.name.map(str::to_owned),
        field_name: args.field.map(str::to_owned),
    });
    let resp = match send_admin_request(admin_sock, request) {
        Ok(resp) => resp,
        Err(e) => return fail_broker_down(&e.to_string()),
    };
    if json_mode {
        print_json(&resp);
    } else if resp.code == DecisionCode::Ok && print_onboard(&resp).is_none() {
        eprintln!("latch: unexpected alias provider onboarding reply");
        return EXIT_ERROR;
    }
    admin_decision_exit_code(resp.code, resp.message.as_deref())
}

fn print_onboard(resp: &AdminResponse) -> Option<()> {
    let detail = |key: &str| resp.details.get(key)?.as_str().map(terminal_safe);
    match detail("status")?.as_str() {
        "otp_sent" => {
            println!("otp_sent username={}", detail("username")?);
            eprintln!(
                "Run the same command with --otp-stdin and supply the emailed passphrase on stdin."
            );
        }
        "saved" => println!(
            "saved item_id={} name={} field={} backend={}",
            detail("item_id")?,
            detail("name")?,
            detail("field_name")?,
            detail("backend")?
        ),
        _ => return None,
    }
    Some(())
}

pub(crate) fn generate_command(
    agent_sock: &Path,
    admin_sock: &Path,
    session_id: &str,
    command: &GenerateCommand,
    json_mode: bool,
) -> u8 {
    let (request, retry) = match command {
        GenerateCommand::Login(args) => (args.request(), "rerun `latch generate login`"),
        GenerateCommand::Secret(args) => (args.request(), "rerun `latch generate secret`"),
        GenerateCommand::Alias(args) => (args.request(), "rerun `latch generate alias`"),
        GenerateCommand::OnboardDdg {
            user,
            otp_stdin,
            name,
            field,
        } => {
            return onboard_alias_provider(
                admin_sock,
                &OnboardArgs {
                    provider: DUCKDUCKGO_PROVIDER,
                    username: user,
                    otp_stdin: *otp_stdin,
                    name: name.as_deref(),
                    field: field.as_deref(),
                },
                json_mode,
            );
        }
        GenerateCommand::Providers => (
            AgentRequest::ListGenerateProviders,
            "rerun `latch generate providers`",
        ),
    };
    let resp = match send_agent_request(agent_sock, session_id, request) {
        Ok(r) => r,
        Err(e) => return fail_broker_down(&e.to_string()),
    };
    if resp.code != DecisionCode::Ok {
        return report_action_refusal(&resp, json_mode, retry);
    }
    if json_mode {
        print_json(&resp);
        return decision_to_exit_code(&resp);
    }
    match print_generated(&resp) {
        Some(()) => decision_to_exit_code(&resp),
        None => {
            eprintln!("latch: unexpected reply payload from daemon");
            EXIT_ERROR
        }
    }
}

/// Prints a value-free human summary; `None` when the payload is not a generation reply.
fn print_generated(resp: &AgentResponse) -> Option<()> {
    match resp.payload.as_ref()? {
        AgentResponsePayload::LoginGenerated {
            item,
            origin,
            username,
            email,
            fill_fields,
            backend,
            browser_fill_enabled,
            password_mode,
            password_bits,
            generation_id,
            capture,
            resumed,
        } => {
            println!("item_id={}", item.id);
            println!("name={}", terminal_safe(&item.name));
            println!("origin={}", terminal_safe(origin));
            println!("username={}", terminal_safe(username));
            if let Some(email) = email {
                println!("email={}", terminal_safe(email));
            }
            println!("fill_fields={}", terminal_safe(&fill_fields.join(",")));
            println!("backend={backend}");
            println!("password_mode={}", terminal_safe(password_mode));
            println!("password_bits={password_bits}");
            println!("generation_id={generation_id}");
            if let Some(capture) = capture {
                println!("capture_id={}", capture.capture_id);
            }
            if *resumed {
                println!("resumed=true");
            }
            if !browser_fill_enabled {
                eprintln!(
                    "note: latchd will not browser-fill this login under the current policy (see `allow_vault_browser_fill` and `default_browser_fill_tier` in `latch doctor`)"
                );
            }
            if let Some(capture) = capture {
                print_capture_hints(capture, None);
            }
        }
        AgentResponsePayload::SecretGenerated {
            capture,
            mode,
            entropy_bits,
        } => {
            println!(
                "capture_id={} mode={} entropy_bits={entropy_bits} byte_len={} expires_in_secs={} max_uses={}",
                capture.capture_id,
                terminal_safe(mode),
                capture.byte_len,
                capture.remaining_ttl_secs,
                capture.remaining_uses,
            );
            print_capture_hints(capture, Some("<name>"));
        }
        AgentResponsePayload::AliasGenerated {
            address,
            provider,
            external,
        } => println!(
            "address={} provider={} external={external}",
            terminal_safe(address),
            terminal_safe(provider)
        ),
        AgentResponsePayload::GenerateProviders {
            providers,
            min_password_bits,
            min_password_length,
            min_passphrase_words,
            min_secret_bytes,
            presets,
        } => {
            if providers.is_empty() {
                println!("no alias providers configured");
            }
            for p in providers {
                let domains = if p.allowed_domains.is_empty() {
                    "-".to_owned()
                } else {
                    p.allowed_domains.join(",")
                };
                let mut line = format!(
                    "{}\tkind={}\texternal={}\tdefault={}\tapproval_tier={}\tallowed_domains={}\tready={}",
                    terminal_safe(&p.id),
                    terminal_safe(&p.kind),
                    p.external,
                    p.default,
                    tier_name(p.approval_tier),
                    terminal_safe(&domains),
                    p.ready,
                );
                if let Some(detail) = &p.status_detail {
                    line.push_str("\tstatus_detail=");
                    line.push_str(&terminal_safe(detail));
                }
                println!("{line}");
            }
            println!(
                "floor: min_password_bits={min_password_bits} min_password_length={min_password_length} min_passphrase_words={min_passphrase_words} min_secret_bytes={min_secret_bytes} presets={}",
                terminal_safe(&presets.join(","))
            );
        }
        AgentResponsePayload::Catalog { .. }
        | AgentResponsePayload::LeaseGranted { .. }
        | AgentResponsePayload::ApprovalPending { .. }
        | AgentResponsePayload::Status { .. }
        | AgentResponsePayload::Leases { .. }
        | AgentResponsePayload::ReauthStarted { .. }
        | AgentResponsePayload::OriginLogins { .. }
        | AgentResponsePayload::Captures { .. }
        | AgentResponsePayload::CaptureDropped { .. }
        | AgentResponsePayload::CaptureSaved { .. }
        | AgentResponsePayload::VaultItems { .. }
        | AgentResponsePayload::SessionRevoked { .. }
        | AgentResponsePayload::RunOpened(_)
        | AgentResponsePayload::RunActive { .. }
        | AgentResponsePayload::RunClosed { .. }
        | AgentResponsePayload::BrowserFillStatus { .. }
        | AgentResponsePayload::InjectResolved(_)
        | AgentResponsePayload::CredentialResolved(_) => return None,
    }
    Some(())
}

/// Next steps for a capture, on stderr so stdout stays one record.
fn print_capture_hints(capture: &CaptureSummary, save_name: Option<&str>) {
    let id = &capture.capture_id;
    eprintln!("capture: {}", format_capture_summary(capture));
    eprintln!("deliver it with `latch run --capture {id} (--stdin | --env VAR) -- <cmd...>`");
    if let Some(name) = save_name {
        eprintln!("save it with `latch capture save {id} --name \"{name}\"`");
    }
}

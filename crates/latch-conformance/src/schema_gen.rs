//! Schema definitions double as exhaustive Rust witnesses. Each declaration
//! checks the field types and supplies the Serde codec used by conformance tests.
use crate::Result;
use latch_policy::{AuditEvent, AuditRecord};
use latch_protocol::*;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;

type Codec = fn(Value) -> serde_json::Result<Value>;

#[derive(Default)]
pub(crate) struct Family {
    pub(crate) defs: BTreeMap<&'static str, Value>,
    pub(crate) codecs: BTreeMap<&'static str, Codec>,
}

impl Family {
    fn add<T: Serialize + DeserializeOwned>(&mut self, name: &'static str, definition: Value) {
        self.defs.insert(name, definition);
        self.codecs.insert(name, |v| {
            serde_json::from_value::<T>(v).and_then(serde_json::to_value)
        });
    }

    pub(crate) fn document(&self, name: &str, roots: &[&str]) -> Value {
        json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": format!("https://latch.dev/schemas/v1/{name}-v1.schema.json"),
            "$defs": self.defs,
            "anyOf": roots.iter().map(|name| reference(name)).collect::<Vec<_>>(),
        })
    }
}

pub fn schemas() -> BTreeMap<String, Value> {
    families()
        .into_iter()
        .map(|(name, (family, roots))| {
            (
                format!("{name}-v1.schema.json"),
                family.document(name, roots),
            )
        })
        .collect()
}

pub fn generate(out: &Path) -> Result {
    std::fs::create_dir_all(out)?;
    for (name, schema) in schemas() {
        crate::schema_validate::Validator::new(&schema)?;
        std::fs::write(
            out.join(name),
            format!("{}\n", serde_json::to_string_pretty(&schema)?),
        )?;
    }
    Ok(())
}

pub(crate) fn families() -> BTreeMap<&'static str, (Family, &'static [&'static str])> {
    let mut families = BTreeMap::new();
    let mut add = |name, family, roots: &'static [&'static str]| {
        families.insert(name, (family, roots));
    };
    add("agent", agent(), &["AgentEnvelope", "AgentResponse"]);
    // Some op names occur in both directions. A caller that knows the
    // direction should select the corresponding $def.
    add(
        "browser",
        browser(),
        &[
            "BrowserRequest",
            "BrowserServerMessage",
            "ListForOriginResponse",
            "ResolveFillResponse",
            "SignPasskeyResponse",
            "CookieReadResponse",
            "CaptureCheckResponse",
            "CaptureSecretResponse",
            "BrowserHostHelloResponse",
            "BrowserAckResponse",
        ],
    );
    add(
        "approval",
        approval(),
        &[
            "CapabilityApprovalPayload",
            "KeyFile",
            "ApprovalResponse",
            "ApproverTransportRequest",
            "ApproverTransportMessage",
            "ApproverTransportResult",
        ],
    );
    add(
        "vault-exec",
        vault_exec(),
        &["VaultExecRequest", "VaultExecAnswer"],
    );
    add("audit", audit(), &["AuditRecord"]);
    families
}

fn reference(name: &str) -> Value {
    json!({"$ref": format!("#/$defs/{name}")})
}

trait Field {
    const OPTIONAL: bool = false;
    fn schema() -> Value;
}

impl Field for String {
    fn schema() -> Value {
        json!({"type":"string"})
    }
}
impl Field for bool {
    fn schema() -> Value {
        json!({"type":"boolean"})
    }
}
impl<T: Field> Field for Vec<T> {
    fn schema() -> Value {
        json!({"type":"array","items": T::schema()})
    }
}
impl<T: Field> Field for Option<T> {
    const OPTIONAL: bool = true;
    fn schema() -> Value {
        json!({"anyOf":[T::schema(),{"type":"null"}]})
    }
}
impl Field for BTreeMap<String, String> {
    fn schema() -> Value {
        json!({"type":"object","additionalProperties":String::schema()})
    }
}
macro_rules! numbers {
    ($($t:ty),*) => { $(impl Field for $t {
        fn schema() -> Value { json!({"type":"integer","minimum":Self::MIN,"maximum":Self::MAX}) }
    })* };
}
numbers!(u8, u16, u32, u64, i64);

impl Field for usize {
    fn schema() -> Value {
        // The wire range is independent of the generator's pointer width.
        u64::schema()
    }
}

macro_rules! references {
    ($($t:ident),* $(,)?) => { $(impl Field for $t {
        fn schema() -> Value { reference(stringify!($t)) }
    })* };
}

#[derive(Default)]
struct Object {
    properties: BTreeMap<&'static str, Value>,
    required: Vec<&'static str>,
}

impl Object {
    fn field<T: Field>(&mut self, name: &'static str, defaulted: bool, constraint: Option<Value>) {
        self.properties
            .insert(name, constraint.unwrap_or_else(T::schema));
        if !defaulted && !T::OPTIONAL {
            self.required.push(name);
        }
    }

    fn finish(self, strict: bool) -> Value {
        let mut obj =
            json!({"type":"object","properties":self.properties, "required": self.required});
        if strict {
            obj["additionalProperties"] = json!(false);
        }
        obj
    }
}

// `default` means a non-Option field may be omitted. An explicit wire
// name follows => and a narrower protocol constraint follows =.
macro_rules! fields {
    ($strict:expr;) => {Object::default().finish($strict)};
    ($strict:expr; $($f:ident : $t:ty $(=> $name:literal)? $( [$default:ident] )? $(= $rule:expr)?),* $(,)?) => {{
        let mut obj = Object::default();
        $(obj.field::<$t>(
            fields!(@name $f $($name)?), fields!(@default $($default)?),
            None$(.or(Some($rule)))?
        );)*
        obj.finish($strict)
    }};
    (@name $f:ident $name:literal) => { $name };
    (@name $f:ident) => { stringify!($f) };
    (@default default) => { true };
    (@default) => { false };
}

macro_rules! record {
    ($d:ident, $ty:ident, $strict:expr, {
        $($f:ident : $t:ty $(=> $name:literal)? $( [$default:ident] )? $(= $rule:expr)?),* $(,)?}) => {
        let _: fn(&$ty) = |$ty { $($f),* }| { $(let _: &$t = $f;)* };
        $d.add::<$ty>(stringify!($ty),
            fields!($strict; $($f: $t $(=> $name)? $( [$default] )? $(= $rule)?),*));
    };
}

macro_rules! flattened {
    ($d:ident, $ty:ident, $flat:ident: $inner:ident, {$($f:ident: $t:ty $(= $rule:expr)?),*}) => {
        let _: fn(&$ty) = |$ty { $flat, $($f),* }| {
            let _: &$inner = $flat;
            $(let _: &$t = $f;)*
        };
        $d.add::<$ty>(stringify!($ty), json!({"allOf":[
            reference(stringify!($inner)),fields!(false; $($f: $t $(= $rule)?),*)
        ]}));
    };
}

fn tagged(mut obj: Value, tag: &str, variant: &str) -> Value {
    obj["properties"][tag] = json!({"const":variant});
    if let Some(keys) = obj["required"].as_array_mut() {
        keys.push(json!(tag));
    }
    obj
}

macro_rules! tagged_enum {
    ($d:ident, $ty:ident, $tag:literal, $strict:expr, {
        $($variant:ident => $wire:literal {
            $($f:ident : $t:ty $(=> $name:literal)? $( [$default:ident] )? $(= $rule:expr)?),* $(,)?
        }),* $(,)?
    }, {$($newtype:ident($inner:ident) => $key:literal),* $(,)?}) => {
        let _: fn(&$ty) = |value| match value {
            $($ty::$variant { $($f),* } => { $(let _: &$t = $f;)* },)*
            $($ty::$newtype(inner) => {let _: &$inner = inner;},)*
        };
        // Inline newtype properties so a closed object sees its own tag.
        let variants = vec![
            $(tagged(fields!($strict; $($f: $t $(=> $name)? $( [$default] )? $(= $rule)?),*), $tag, $wire),)*
            $(tagged($d.defs[stringify!($inner)].clone(), $tag, $key),)*
        ];
        $d.add::<$ty>(stringify!($ty), json!({"oneOf":variants}));
    };
}

macro_rules! string_enum {
    ($d:ident, $ty:ident, $($variant:ident),+) => {
        let _: fn(&$ty) = |v| match v { $($ty::$variant => ()),+ };
        $d.add::<$ty>(stringify!($ty), json!({"enum":[$($ty::$variant),+]}));
    };
}

macro_rules! response {
    ($d:ident, $ty:ident, $success:ident) => {
        let _: fn(&$ty) = |v| match v {
            $ty::Ok(ok) => {let _: &$success = ok;},
            $ty::Err(err) => {let _: &FillFailureResponse = err;},
        };
        $d.add::<$ty>(stringify!($ty), json!({"oneOf":[reference(stringify!($success)),reference("FillFailureResponse")]}));
    };
}

fn decision_codes() -> Value {
    use DecisionCode::*;
    let _: fn(DecisionCode) = |v| match v {
        Ok | NoCapability | NeedsApproval | Denied | PathDenied | OriginMismatch | Expired
        | ReauthRequired | LeaseRevoked | BrokerDown | Forbidden | Unknown => (),
    };
    json!({"enum":[Ok,NoCapability,NeedsApproval,Denied,PathDenied,OriginMismatch,Expired,
        ReauthRequired,LeaseRevoked,BrokerDown,Forbidden]})
}

fn identifier(max_len: usize) -> Value {
    json!({"type":"string","maxLength":max_len, "pattern":r"^[a-z0-9_-]+(\.[a-z0-9_-]+)*$"})
}

references!(
    AdhocRouteSpec,
    AgentRequest,
    AgentResponsePayload,
    AliasProviderSummary,
    ApprovalTier,
    AttestationSummary,
    AuditEvent,
    AuthScheme,
    BrowserFillState,
    BrowserTabCandidate,
    ByteEncoding,
    CapId,
    CapVerb,
    CapabilityApprovalSpec,
    CaptureSummary,
    CatalogEntry,
    DecisionCode,
    DomainCookie,
    EmailSpec,
    EnvRefSpec,
    FillFailureCode,
    HostInfo,
    HttpRunMode,
    InjectTarget,
    ItemCandidate,
    LeaseSummary,
    LoginIdentifierSlot,
    OriginItemSummary,
    OriginPasskeySummary,
    PassphraseCapitalize,
    PasswordPreset,
    PasswordSpec,
    PendingState,
    RedactedExecEnv,
    ResolvedFillValues,
    SecretPreset,
    SecretSpec,
    UsernameSpec,
    VaultExecError,
    VaultExecListItem,
    VaultExecOp,
    VaultExecValueKind,
    VaultItemKind,
    VaultItemListEntry,
    VaultItemSummary,
    WebauthnAssertion,
    WebauthnBinding
);

fn bounded(min: u64, max: impl Serialize) -> Value {
    json!({"type":"integer","minimum":min,"maximum":max})
}

fn nonempty() -> Value {
    json!({"type":"string","minLength":1})
}

fn capability(d: &mut Family) {
    d.add::<CapId>("CapId", identifier(CapId::MAX_LEN));
    string_enum!(
        d,
        CapVerb,
        Discover,
        Http,
        Exec,
        Ssh,
        BrowserFill,
        BrowserPasskey,
        BrowserCapture,
        BrowserSession,
        Generate,
        Reveal
    );
}

fn origin_items(d: &mut Family) {
    record!(d, OriginPasskeySummary, false, {
        credential_id: String,
        rp_id: String,
    });
    record!(d, OriginItemSummary, false, {
        item_id: String,
        name: String,
        origin: String,
        fields: Vec<String>,
        has_passkey: bool,
        requires_approval: bool,
        match_kind: Option<String>,
        saved_host: Option<String>,
        source: Option<String>,
        revision_date: Option<String>,
        passkey_credential_ids: Vec<String> [default],
        vault_id: Option<String>,
        passkeys: Vec<OriginPasskeySummary> [default],
    });
    string_enum!(
        d,
        BrowserFillState,
        Pending,
        Filled,
        Submitted,
        SignedIn,
        Needs2fa,
        Captcha,
        Refused
    );
}

fn vault_kind(d: &mut Family) {
    string_enum!(d, VaultItemKind, Login, SecureNote, Secret);
}

fn agent() -> Family {
    let mut d = Family::default();
    capability(&mut d);
    origin_items(&mut d);
    vault_kind(&mut d);
    let _: fn(&AuthScheme) = |v| match v {
        AuthScheme::None
        | AuthScheme::Bearer
        | AuthScheme::Header
        | AuthScheme::Basic
        | AuthScheme::PlaceholderSwap
        | AuthScheme::AwsSigV4
        | AuthScheme::OciRsaSha256
        | AuthScheme::GitHubApp
        | AuthScheme::OAuth2ClientCredentials
        | AuthScheme::OAuth2AuthorizationCode
        | AuthScheme::TailscaleOAuth
        | AuthScheme::Mtls
        | AuthScheme::Custom(_) => (),
    };
    d.add::<AuthScheme>("AuthScheme", identifier(AuthScheme::MAX_LEN));
    let _: fn(&InjectTarget) = |v| match v {
        InjectTarget::Stdout | InjectTarget::File(_) => (),
    };
    d.add::<InjectTarget>(
        "InjectTarget",
        json!({"oneOf":[{"const":"-"},
        {"type":"string","pattern":r"^/[^\x00-\x1f\x7f-\x9f]*$"}]}),
    );
    d.defs.insert("DecisionCodeEmitted", decision_codes());
    d.add::<DecisionCode>("DecisionCodeWire", String::schema());
    d.defs.insert("DecisionCode", reference("DecisionCodeWire"));
    string_enum!(d, ApprovalTier, Auto, SignedApproval, Deny);
    string_enum!(d, PendingState, Active, PendingOnboarding);
    record!(d, CatalogEntry, false, {
        id: CapId,
        verb: CapVerb,
        description: String,
        target: Option<String>,
        methods: Vec<String>,
        approval_tier: ApprovalTier,
        state: PendingState,
        default_ttl_secs: u64,
        default_max_uses: Option<u32>,
        auth_scheme: Option<AuthScheme>,
    });
    record!(d, LeaseSummary, false, {
        lease_id: String,
        cap_id: CapId,
        verb: CapVerb,
        thread_id: String,
        remaining_ttl_secs: u64,
        remaining_uses: Option<u32>,
        approved_by_key_id: Option<String>,
    });
    string_enum!(
        d,
        PasswordPreset,
        Default,
        Strong,
        Alnum,
        Legacy16,
        Passphrase
    );
    string_enum!(
        d,
        SecretPreset,
        Default,
        Strong,
        Alnum,
        Legacy16,
        Passphrase,
        Token
    );
    string_enum!(d, ByteEncoding, Hex, Base64url);
    string_enum!(d, PassphraseCapitalize, None, Title, Random);
    string_enum!(d, LoginIdentifierSlot, Username, Email);
    record!(d, RandomPasswordSpec, true, {
        length: Option<u16>,
        lowercase: Option<bool>,
        uppercase: Option<bool>,
        digits: Option<bool>,
        symbols: Option<bool>,
        symbol_set: Option<String>,
        exclude: Option<String>,
        avoid_ambiguous: Option<bool>,
        min_lowercase: Option<u8>,
        min_uppercase: Option<u8>,
        min_digits: Option<u8>,
        min_symbols: Option<u8>,
    });
    record!(d, PassphraseSpec, true, {
        words: Option<u8>,
        separator: Option<String>,
        capitalize: Option<PassphraseCapitalize>,
        include_number: Option<bool>,
    });
    tagged_enum!(d, PasswordSpec, "mode", true, {
        Preset => "preset" {
            preset: PasswordPreset,
        }
    }, {
        Random(RandomPasswordSpec) => "random",
        Passphrase(PassphraseSpec) => "passphrase"
    });
    tagged_enum!(d, SecretSpec, "mode", true, {
        Bytes => "bytes" {
            bytes: Option<u16>,
            encoding: ByteEncoding,
        },
        Preset => "preset" {
            preset: SecretPreset,
        }
    }, {
        Random(RandomPasswordSpec) => "random",
        Passphrase(PassphraseSpec) => "passphrase"
    });
    tagged_enum!(d, UsernameSpec, "mode", true, {
        Literal => "literal" {
            value: String,
        },
        Words => "words" {
            words: Option<u8>,
            digits: Option<u8>,
            separator: Option<String>,
            max_len: Option<u8>,
        },
        Handle => "handle" {
            length: Option<u8>,
        }
    }, {});
    tagged_enum!(d, EmailSpec, "mode", true, {
        Literal => "literal" {
            value: String,
        },
        Provider => "provider" {
            provider: Option<String>,
        }
    }, {});
    record!(d, AliasProviderSummary, false, {
        id: String,
        kind: String,
        external: bool,
        default: bool,
        approval_tier: ApprovalTier,
        allowed_domains: Vec<String> [default],
        ready: bool,
        status_detail: Option<String>,
    });
    string_enum!(d, HttpRunMode, Auto, BaseUrl, ForwardProxy);
    record!(d, AdhocRouteSpec, false, {
        alias: String,
        upstream_url: String,
        auth_scheme: AuthScheme,
        secret_ref: String,
        header_name: Option<String>,
        env_var: Option<String>,
        base_url_env: Option<String>,
        methods: Vec<String> [default],
        path_prefixes: Vec<String> [default],
        path_globs: Vec<String> [default],
        aws_region: Option<String>,
        aws_service: Option<String>,
        secondary_secret_ref: Option<String>,
        session_token_ref: Option<String>,
        max_body_bytes: Option<usize>,
    });
    record!(d, EnvRefSpec, false, {
        env_var: String,
        secret_ref: String,
    });
    record!(d, RunOpenedPayload, false, {
        run_id: String,
        mode: HttpRunMode,
        env: BTreeMap<String, String> [default],
        proxy_url: Option<String>,
        ca_cert_pem: Option<String>,
        exec_env: Option<RedactedExecEnv>,
        lease_ids: Vec<String> [default],
    });
    record!(d, RedactedInjectValues, false, {
        values: BTreeMap<String, String>,
        scrub_values: Vec<String> [default],
    });
    record!(d, RedactedCredential, false, {
        username: Option<String>,
        secret: String,
    });
    record!(d, RedactedExecEnv, false, {
        env: BTreeMap<String, String>,
        scrub_values: Vec<String>,
        stdin_secret: Option<String>,
    });
    record!(d, CaptureSummary, false, {
        capture_id: String,
        origin: String,
        label: Option<String>,
        byte_len: usize,
        expires_at: i64,
        remaining_ttl_secs: u64,
        remaining_uses: u32,
    });
    record!(d, VaultItemSummary, false, {
        id: String,
        name: String,
        kind: VaultItemKind,
        uris: Vec<String> [default],
        field_names: Vec<String> [default],
        browser_fillable: bool,
    });
    record!(d, VaultItemListEntry, false, {
        item_id: String,
        name: String,
        kind: VaultItemKind,
        fields: Vec<String> [default],
        hosts: Vec<String> [default],
        approval_tier: ApprovalTier,
        revision_date: Option<String>,
        vault_id: Option<String>,
    });
    tagged_enum!(d, AgentRequest, "op", false, {
        Catalog => "catalog" {},
        Status => "status" {},
        RequestApproval => "request_approval" {
            cap_id: CapId,
            verb: CapVerb,
            purpose: String,
            host: Option<String>,
            methods: Option<Vec<String>>,
            ttl_secs: Option<u64>,
            max_uses: Option<u32>,
        },
        WaitApproval => "wait_approval" {
            request_id: String,
            timeout_secs: u64,
        },
        LeaseStatus => "lease_status" {
            lease_id: Option<String>,
        },
        Reauth => "reauth" {
            cap_id: CapId,
        },
        ListOriginLogins => "list_origin_logins" {
            origin: String,
            fields: Vec<String> [default],
            refresh: bool [default],
        },
        CaptureList => "capture_list" {},
        CaptureDrop => "capture_drop" {
            capture_id: String,
        },
        CaptureSave => "capture_save" {
            capture_id: String,
            name: String,
            field_name: Option<String>,
            drop_after: bool [default],
            lease_token: Option<String>,
            wait_timeout_secs: Option<u64>,
        },
        GenerateLogin => "generate_login" {
            origin: String,
            name: String,
            username: Option<UsernameSpec>,
            email: Option<EmailSpec>,
            login_with: LoginIdentifierSlot [default],
            password: Option<PasswordSpec>,
            capture: bool [default],
            resume: Option<String>,
            wait_timeout_secs: Option<u64>,
            lease_token: Option<String>,
        },
        GenerateSecret => "generate_secret" {
            label: Option<String>,
            origin: Option<String>,
            spec: Option<SecretSpec>,
            wait_timeout_secs: Option<u64>,
            lease_token: Option<String>,
        },
        GenerateAlias => "generate_alias" {
            provider: Option<String>,
            origin: Option<String>,
            name: Option<String>,
            wait_timeout_secs: Option<u64>,
            lease_token: Option<String>,
        },
        ListGenerateProviders => "list_generate_providers" {},
        ListVaultItems => "list_vault_items" {
            query: Option<String>,
            refresh: bool [default],
        },
        SessionRevoke => "session_revoke" {},
        RunOpen => "run_open" {
            cap_ids: Vec<CapId>,
            adhoc_routes: Vec<AdhocRouteSpec> [default],
            mode: HttpRunMode [default],
            env_refs: Vec<EnvRefSpec> [default],
            lease_token: Option<String>,
            wait_timeout_secs: Option<u64>,
            capture_id: Option<String>,
            item_id: Option<String>,
            field: Option<String>,
            env_var: Option<String>,
            stdin: bool [default],
            command: Vec<String> [default],
            vault_id: Option<String>,
        },
        RunBegin => "run_begin" {
            run_id: String,
        },
        RunClose => "run_close" {
            run_id: String,
        },
        BrowserFill => "browser_fill" {
            origin: String,
            item: Option<String>,
            match_query: Option<String>,
            purpose: String,
            wait_timeout_secs: Option<u64>,
            vault_id: Option<String>,
        },
        InjectPrepare => "inject_prepare" {
            refs: Vec<String>,
            output_path: InjectTarget,
            lease_token: Option<String>,
            wait_timeout_secs: Option<u64>,
        },
        CredentialHelper => "credential_helper" {
            protocol: String,
            host: String,
            path: Option<String>,
            username: Option<String>,
            wait_timeout_secs: Option<u64>,
            lease_token: Option<String>,
        }
    }, {});
    tagged_enum!(d, AgentResponsePayload, "kind", false, {
        Catalog => "catalog" {
            entries: Vec<CatalogEntry>,
        },
        Status => "status" {
            locked: bool,
            active_leases: usize,
            reverse_proxy_addr: Option<String>,
            forward_proxy_addr: Option<String>,
            ssh_agent_socket: Option<String>,
            ca_cert_pem: Option<String>,
            last_sync_unix: Option<i64>,
        },
        ApprovalPending => "approval_pending" {
            request_id: String,
            expires_at: i64,
        },
        LeaseGranted => "lease_granted" {
            lease: LeaseSummary,
            lease_token: Option<String>,
        },
        Leases => "leases" {
            leases: Vec<LeaseSummary>,
        },
        ReauthStarted => "reauth_started" {
            cap_id: CapId,
            expires_at: Option<i64>,
        },
        OriginLogins => "origin_logins" {
            origin: String,
            items: Vec<OriginItemSummary>,
        },
        Captures => "captures" {
            captures: Vec<CaptureSummary>,
        },
        CaptureDropped => "capture_dropped" {
            capture_id: String,
            dropped: bool,
        },
        CaptureSaved => "capture_saved" {
            item: VaultItemSummary,
            field_name: String,
            backend: String,
            dropped: bool,
        },
        LoginGenerated => "login_generated" {
            item: VaultItemSummary,
            origin: String,
            username: String,
            email: Option<String>,
            fill_fields: Vec<String>,
            backend: String,
            browser_fill_enabled: bool,
            password_mode: String,
            password_bits: u32,
            generation_id: String,
            capture: Option<CaptureSummary>,
            resumed: bool [default],
        },
        SecretGenerated => "secret_generated" {
            capture: CaptureSummary,
            mode: String,
            entropy_bits: u32,
        },
        AliasGenerated => "alias_generated" {
            address: String,
            provider: String,
            external: bool,
        },
        GenerateProviders => "generate_providers" {
            providers: Vec<AliasProviderSummary>,
            min_password_bits: u32,
            min_password_length: u16,
            min_passphrase_words: u8,
            min_secret_bytes: u16,
            presets: Vec<String>,
        },
        VaultItems => "vault_items" {
            items: Vec<VaultItemListEntry>,
        },
        SessionRevoked => "session_revoked" {
            revoked: usize,
        },
        RunActive => "run_active" {
            run_id: String,
            tainted_pid: u32,
        },
        RunClosed => "run_closed" {
            run_id: String,
        },
        BrowserFillStatus => "browser_fill_status" {
            request_id: String,
            state: BrowserFillState,
            reason: Option<String>,
        }
    }, {
        RunOpened(RunOpenedPayload) => "run_opened",
        InjectResolved(RedactedInjectValues) => "inject_resolved",
        CredentialResolved(RedactedCredential) => "credential_resolved"
    });
    record!(d, AgentResponse, false, {
        v: u32 = json!({"const":1}),
        id: String,
        code: DecisionCode = reference("DecisionCodeWire"),
        request_id: Option<String>,
        message: Option<String>,
        payload: Option<AgentResponsePayload>,
    });
    flattened!(d, AgentEnvelope, request: AgentRequest, {v: u32 = json!({"const":1}), id: String, session_id: String});
    d
}

fn browser() -> Family {
    let mut d = Family::default();
    origin_items(&mut d);
    record!(d, ListForOriginRequest, false, {
        v: u32 = json!({"const":1}),
        id: String,
        origin: String,
        frame_origin: String,
        session_id: String,
        fields: Vec<String> [default],
        rp_id: Option<String>,
    });
    record!(d, ListForOriginResponse, false, {
        v: u32 = json!({"const":1}),
        id: String,
        ok: bool = json!({"const":true}),
        items: Vec<OriginItemSummary>,
    });
    record!(d, ResolveFillRequest, false, {
        v: u32 = json!({"const":1}),
        id: String,
        origin: String,
        frame_origin: String,
        form_action_origin: String,
        item_id: String,
        fields: Vec<String>,
        purpose: String,
        session_id: String,
        tab_id: String,
        nonce: String,
        wait_timeout_secs: Option<u64>,
        vault_id: Option<String>,
    });
    record!(d, ResolvedFillValues, false, {
        username: Option<String>,
        password: Option<String>,
        totp: Option<String>,
        custom: BTreeMap<String, String> [default],
    });
    record!(d, ResolveFillSuccess, false, {
        v: u32 = json!({"const":1}),
        id: String,
        ok: bool = json!({"const":true}),
        item_id: String,
        origin: String,
        values: ResolvedFillValues,
        scrub_values: Vec<String>,
    });
    string_enum!(
        d,
        FillFailureCode,
        OriginMismatch,
        NotFound,
        Locked,
        NeedsApproval,
        Denied,
        Forbidden,
        NoTotp,
        BrokerError
    );
    record!(d, ItemCandidate, false, {
        item_id: String,
        name: String,
    });
    record!(d, FillFailureResponse, false, {
        v: u32 = json!({"const":1}),
        id: String,
        ok: bool = json!({"const":false}),
        code: FillFailureCode,
        request_id: Option<String>,
        message: String,
        candidates: Vec<ItemCandidate> [default],
    });
    record!(d, SignPasskeyRequest, false, {
        v: u32 = json!({"const":1}),
        id: String,
        origin: String,
        frame_origin: String,
        rp_id: String,
        item_id: String,
        allow_credential_ids_b64url: Vec<String> [default],
        challenge_b64url: String,
        user_verification: String [default],
        purpose: String,
        session_id: String,
        nonce: String,
        wait_timeout_secs: Option<u64>,
        vault_id: Option<String>,
    });
    record!(d, SignPasskeySuccess, false, {
        v: u32 = json!({"const":1}),
        id: String,
        ok: bool = json!({"const":true}),
        credential_id_b64url: String,
        rp_id: String,
        client_data_json_b64url: String,
        authenticator_data_b64url: String,
        signature_der_b64url: String,
        user_handle_b64url: String,
        sign_count: u32,
    });
    record!(d, CookieReadRequest, false, {
        v: u32 = json!({"const":1}),
        id: String,
        domain: String,
        allowed_cookie_names: Vec<String>,
    });
    record!(d, DomainCookie, false, {
        name: String,
        value: String,
        domain: String,
        path: String,
        secure: bool,
        http_only: bool,
        expires_at: Option<i64>,
    });
    record!(d, CookieReadSuccess, false, {
        v: u32 = json!({"const":1}),
        id: String,
        ok: bool = json!({"const":true}),
        domain: String,
        cookies: Vec<DomainCookie>,
        earliest_expires_at: Option<i64>,
    });
    record!(d, CaptureCheckRequest, false, {
        v: u32 = json!({"const":1}),
        id: String,
        origin: String,
        frame_origin: String,
        session_id: String,
    });
    record!(d, CaptureCheckSuccess, false, {
        v: u32 = json!({"const":1}),
        id: String,
        ok: bool = json!({"const":true}),
        max_bytes: usize,
        min_bytes: usize,
        ttl_secs: u64,
        available_slots: usize,
    });
    record!(d, CaptureSecretRequest, false, {
        v: u32 = json!({"const":1}),
        id: String,
        origin: String,
        frame_origin: String,
        session_id: String,
        tab_id: String,
        label: Option<String>,
        value: String,
    });
    record!(d, CaptureSecretSuccess, false, {
        v: u32 = json!({"const":1}),
        id: String,
        ok: bool = json!({"const":true}),
        capture_id: String,
        origin: String,
        byte_len: usize,
        expires_at: i64,
    });
    record!(d, BrowserHostHelloRequest, false, {
        v: u32 = json!({"const":1}),
        id: String,
        host_name: String,
        capabilities: Vec<String> [default],
    });
    record!(d, BrowserHostHelloSuccess, false, {
        v: u32 = json!({"const":1}),
        id: String,
        ok: bool = json!({"const":true}),
        host_id: String,
    });
    record!(d, BrowserTabCandidate, false, {
        tab_id: String,
        status: String,
        origin: String,
    });
    record!(d, BrowserLoginReportRequest, false, {
        v: u32 = json!({"const":1}),
        id: String,
        request_id: String,
        state: BrowserFillState,
        reason: Option<String>,
        candidates: Vec<BrowserTabCandidate> [default],
    });
    record!(d, BrowserAckSuccess, false, {
        v: u32 = json!({"const":1}),
        id: String,
        ok: bool = json!({"const":true}),
    });
    tagged_enum!(d, BrowserRequest, "op", false, {

    }, {
        ListForOrigin(ListForOriginRequest) => "origin.list",
        ResolveFill(ResolveFillRequest) => "fill.resolve",
        SignPasskey(SignPasskeyRequest) => "passkey.sign",
        ReadDomainCookies(CookieReadRequest) => "session.read_cookies",
        CaptureCheck(CaptureCheckRequest) => "capture.check",
        CaptureSecret(CaptureSecretRequest) => "capture.submit",
        HostHello(BrowserHostHelloRequest) => "host.hello",
        LoginReport(BrowserLoginReportRequest) => "login.report"
    });
    tagged_enum!(d, BrowserServerMessage, "op", false, {
        Preflight => "browser.preflight" {
            v: u32 = json!({"const":1}),
            id: String,
            request_id: String,
            origin: String,
        },
        Go => "browser.go" {
            v: u32 = json!({"const":1}),
            id: String,
            request_id: String,
            origin: String,
            tab_id: String,
            item_id: String,
            values: ResolvedFillValues,
            scrub_values: Vec<String>,
        },
        Cancel => "browser.cancel" {
            v: u32 = json!({"const":1}),
            id: String,
            request_id: String,
            reason: String,
        }
    }, {
        ReadDomainCookies(CookieReadRequest) => "session.read_cookies"
    });
    response!(d, ResolveFillResponse, ResolveFillSuccess);
    response!(d, SignPasskeyResponse, SignPasskeySuccess);
    response!(d, CookieReadResponse, CookieReadSuccess);
    response!(d, CaptureCheckResponse, CaptureCheckSuccess);
    response!(d, CaptureSecretResponse, CaptureSecretSuccess);
    response!(d, BrowserHostHelloResponse, BrowserHostHelloSuccess);
    response!(d, BrowserAckResponse, BrowserAckSuccess);
    d
}

fn approval() -> Family {
    let mut d = Family::default();
    capability(&mut d);
    d.defs.insert(
        "KeyId",
        json!({"type":"string","pattern":"^[A-Za-z0-9_-]{22}$"}),
    );
    d.defs.insert(
        "Digest",
        json!({"type":"string","pattern":"^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$"}),
    );
    record!(d, AttestationSummary, false, {
        package_name: String => "packageName",
        signing_cert_digest: String => "signingCertDigest",
        dev_attestation: bool => "devAttestation",
        test_attestation: bool => "testAttestation" [default],
    });
    record!(d, WebauthnBinding, true, {
        rp_id: String => "rpId",
        origin: String,
        credential_id: String => "credentialId",
    });
    record!(d, KeyFile, false, {
        version: u32 = json!({"const":1}),
        key_id: String => "keyId" = reference("KeyId"),
        alg: String = json!({"enum":["es256","webauthn-es256"]}),
        public_key: String => "publicKey",
        label: String,
        security_level: String => "securityLevel",
        enrolled_at: String => "enrolledAt",
        attestation_summary: Option<AttestationSummary> => "attestationSummary",
        webauthn: Option<WebauthnBinding>,
        synced: bool [default],
        aaguid: Option<String>,
    });
    record!(d, WebauthnAssertion, false, {
        authenticator_data: String => "authenticatorData",
        client_data_json: String => "clientDataJSON",
    });
    record!(d, ApprovalResponse, false, {
        key_id: String => "keyId" = reference("KeyId"),
        alg: String = json!({"enum":["es256-der","webauthn-es256"]}),
        signature: String,
        webauthn: Option<WebauthnAssertion>,
    });
    record!(d, ApproverTransportRequest, false, {
        r#type: String => "type" = json!({"const":ApproverTransportRequest::TYPE}),
        payload: String,
    });
    tagged_enum!(d, ApproverTransportMessage, "type", false, {
        Response => "response" {
            decision: String = json!({"enum":["deny","approve"]}),
            key_id: Option<String> => "keyId",
            alg: Option<String>,
            signature: Option<String>,
            webauthn: Option<WebauthnAssertion>,
        },
        Cancel => "cancel" {
            reason: Option<String>,
        }
    }, {});
    record!(d, ApproverTransportResult, false, {
        r#type: String => "type" = json!({"const":ApproverTransportResult::TYPE}),
        outcome: String = json!({"enum":["approved","denied","expired","bad_signature","too_large","invalid_encoding"]}),
    });
    record!(d, HostInfo, true, {
        name: String = nonempty(),
        machine_id: String => "machineId" = reference("Digest"),
    });
    record!(d, CapabilityApprovalSpec, true, {
        id: CapId,
        verb: String = json!({"oneOf":[reference("CapVerb"),{"const":"admin"}]}),
        target: String = nonempty(),
        methods: Vec<String> = json!({"type":"array","items":nonempty()}),
        lease_ttl_secs: u64 => "leaseTtlSecs" = bounded(1,u64::MAX),
        max_uses: u32 => "maxUses" = bounded(1,u32::MAX),
    });
    record!(d, CapabilityApprovalPayload, true, {
        v: u32 = json!({"const":1}),
        kind: String = json!({"const":"capability"}),
        nonce: String = reference("Digest"),
        issued_at: i64 => "issuedAt" = bounded(0,i64::MAX),
        expires_at: i64 => "expiresAt" = bounded(1,i64::MAX),
        host: HostInfo,
        broker_key_id: String => "brokerKeyId" = reference("KeyId"),
        user: String = nonempty(),
        caller_uid: u32 => "callerUid",
        session_id: String => "sessionId",
        capability: CapabilityApprovalSpec,
        key_ids: Vec<String> => "keyIds" = json!({"type":"array","minItems":1,"uniqueItems":true,"items":reference("KeyId")}),
    });
    d
}

fn vault_exec() -> Family {
    let mut d = Family::default();
    vault_kind(&mut d);
    tagged_enum!(d, VaultExecOp, "op", false, {
        List => "list" {},
        Resolve => "resolve" {
            item: String,
            field: String,
        }
    }, {});
    string_enum!(d, VaultExecValueKind, Secret, TotpSeed, TotpCode);
    record!(d, VaultExecResponse, false, {
        value: Option<String>,
        value_kind: Option<VaultExecValueKind>,
        item_id: Option<String>,
        name: Option<String>,
        items: Option<Vec<VaultExecListItem>>,
        error: Option<VaultExecError>,
    });
    record!(d, VaultExecListItem, false, {
        id: String,
        name: String,
        kind: VaultItemKind [default] = json!({"$ref":"#/$defs/VaultItemKind","default":"secret"}),
        revision_date: Option<String>,
        browser_fillable: bool [default],
        fields: Vec<String> [default],
        uris: Vec<String> [default],
    });
    record!(d, VaultExecError, false, {
        code: String,
        message: String [default],
    });
    flattened!(d, VaultExecRequest, op: VaultExecOp, {v: u32 = json!({"const":1})});
    // The Rust response is a field bag. On the wire exactly one result must be present.
    d.defs.insert(
        "VaultExecAnswer",
        json!({
            "$ref":"#/$defs/VaultExecResponse",
            "oneOf":[
                {"required":["value"],"properties":{"value":{"type":"string"}}},
                {"required":["items"],"properties":{"items":{"type":"array"}}},
                {"required":["error"],"properties":{"error":{"type":"object"}}}
            ]
        }),
    );
    d
}

fn audit() -> Family {
    let mut d = Family::default();
    d.defs.insert("DecisionCodeEmitted", decision_codes());
    d.defs
        .insert("Hash", json!({"type":"string","pattern":"^[0-9a-f]{64}$"}));
    record!(d, AuditEvent, false, {
        seq: u64,
        timestamp_unix: i64,
        thread_id: String,
        caller_uid: u32,
        session_id: String,
        cap_id: String,
        dest_host: Option<String>,
        method: Option<String>,
        path_template: Option<String>,
        header_slot: Option<String>,
        decision: DecisionCode = reference("DecisionCodeEmitted"),
        lease_id: Option<String>,
        approving_key_id: Option<String>,
    });
    flattened!(d, AuditRecord, event: AuditEvent, {
        prev_hash: String = reference("Hash"), entry_hash: String = reference("Hash")
    });
    d
}

#[cfg(test)]
#[path = "reflection.rs"]
mod reflection;

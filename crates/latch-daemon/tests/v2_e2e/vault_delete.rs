use super::*;
use axum::extract::Path as ApiPath;
use axum::routing::{delete, put};
use latch_platform::current_uid;
use latch_protocol::{VaultDeleteOutcome, VaultDeletePlan, VaultDeleteResult};
use serde_json::json;
use std::time::Duration;

const ITEM: &str = "0b09efa4-14bd-4d73-906c-7b37711e1667";
const FOLDER: &str = "personal";
const OVERLAY: &str = "_latch_oauth_overlay";
const ORIGIN: &str = "https://example.com";

#[derive(Default)]
struct Writes {
    calls: Vec<(bool, String)>,
    truncate_after_write: bool,
    fail: Option<(StatusCode, bool)>,
    pause: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
}

#[derive(Clone)]
struct Api {
    remote: Arc<Mutex<WriteApiState>>,
    writes: Arc<Mutex<Writes>>,
}

impl Api {
    async fn mutate(&self, headers: HeaderMap, id: String, permanent: bool) -> StatusCode {
        if headers.get("authorization").is_none_or(|h| h != BEARER) {
            return StatusCode::UNAUTHORIZED;
        }
        let (failure, pause) = {
            let mut writes = self.writes.lock().await;
            writes.calls.push((permanent, id.clone()));
            (writes.fail.take(), writes.pause.take())
        };
        if let Some((started, resume)) = pause {
            let _ = started.send(());
            let _ = resume.await;
        }
        if let Some((status, false)) = failure {
            return status;
        }
        let mut state = self.remote.lock().await;
        let ciphers = &mut state.sync_response.ciphers;
        let Some(index) = ciphers.iter().position(|c| c.id == id) else {
            return StatusCode::NOT_FOUND;
        };
        if permanent {
            ciphers.remove(index);
        } else {
            ciphers[index].deleted_date = Some("2026-12-17T17:03:00Z".into());
        }
        failure.map_or(StatusCode::NO_CONTENT, |(status, _)| status)
    }
}

async fn truncate_sync(
    State(api): State<Api>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    if request.uri().path() == "/api/sync" {
        let truncate = {
            let writes = api.writes.lock().await;
            writes.truncate_after_write && !writes.calls.is_empty()
        };
        if truncate {
            let remote = api.remote.lock().await;
            return Json(json!({"profile": remote.sync_response.profile,"ciphers":null}))
                .into_response();
        }
    }
    next.run(request).await
}

struct Fixture {
    tmp: tempfile::TempDir,
    daemon: DaemonHandle,
    api: Api,
    key: SymmetricKey,
    sk: SigningKey,
    kid: String,
}

impl Fixture {
    async fn new() -> TestResult<Self> {
        let tmp = tempfile::tempdir()?;
        let (sk, kid) = setup_enrolled_key(&tmp.path().join("keys"))?;
        let email = "test@example.com";
        let master = "synthetic-master";
        let (key, remote) = personal_write_fixture(email, master, FOLDER)?;
        for id in [ITEM, "other"] {
            let mut item = personal_sync_cipher(&key, id, 1, Some((ORIGIN, None)), None)?;
            item.folder_id = Some(FOLDER.into());
            item.notes = Some(key.encrypt(b"private notes")?);
            remote.lock().await.sync_response.ciphers.push(item);
        }
        let api = Api {
            remote: remote.clone(),
            writes: Arc::default(),
        };
        let routes = Router::new()
            .route(
                "/api/ciphers/{id}/delete",
                put(|State(api): State<Api>, headers, ApiPath(id)| async move {
                    api.mutate(headers, id, false).await
                }),
            )
            .route(
                "/api/ciphers/{id}",
                delete(|State(api): State<Api>, headers, ApiPath(id)| async move {
                    api.mutate(headers, id, true).await
                }),
            )
            .with_state(api.clone());
        let app = mock_write_api(remote)
            .merge(routes)
            .layer(axum::middleware::from_fn_with_state(
                api.clone(),
                truncate_sync,
            ));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let daemon = browser_daemon(tmp.path(), vec![]).await?;
        {
            let mut cfg = daemon.state().config.write().map_err(|_| "config")?;
            cfg.vault = Some(VaultConfig {
                backend: VaultBackend::Bitwarden,
            });
            cfg.bitwarden = Some(BitwardenConfig {
                base_url: format!("http://{addr}"),
                device_identifier: "delete-test".into(),
                allowed_collection_ids: vec![],
                allowed_folder_ids: vec![FOLDER.into(), "second".into()],
                capture_folder_id: None,
                login_folder_id: None,
                include_personal_logins: true,
                email: Some(email.into()),
                api_client_id: None,
                test_kdf_policy: true,
            });
            cfg.approvers.clear();
        }
        daemon
            .state()
            .sync_bitwarden(
                Some(BitwardenSyncCredentials {
                    master_password: Some(master.into()),
                    api_client_id: Some(API_ID.into()),
                    api_client_secret: Some(API_SECRET.into()),
                }),
                true,
            )
            .await?;
        Ok(Self {
            tmp,
            daemon,
            api,
            key,
            sk,
            kid,
        })
    }

    async fn admin(&self, request: AdminRequest) -> TestResult<AdminResponse> {
        rpc_admin(self.daemon.admin_socket_path(), request).await
    }

    fn store(&self) -> TestResult<latch_vault::SharedVaultStore> {
        Ok(self
            .daemon
            .state()
            .vault_store
            .lock()
            .map_err(|_| "vault")?
            .clone()
            .ok_or("locked")?)
    }

    fn present(&self, vault: &str, id: &str) -> TestResult<bool> {
        Ok(self
            .store()?
            .lock()
            .map_err(|_| "store")?
            .get_neutral_item(vault, id)?
            .is_some())
    }

    fn has_intent(&self) -> TestResult<bool> {
        Ok(self
            .store()?
            .lock()
            .map_err(|_| "store")?
            .get_sealed_meta("vault_delete_intent:v1")?
            .is_some())
    }

    fn install_overlay(&self) -> TestResult {
        let db = self.store()?;
        let store = db.lock().map_err(|_| "store")?;
        let mut item = cached_neutral(&store, ITEM)?;
        item.item_id = format!("default:{ITEM}");
        latch_vault::write_local_row(&store, OVERLAY, &item)?;
        Ok(())
    }

    async fn pending(&self, request: AdminRequest) -> TestResult<String> {
        let response = self.admin(request).await?;
        assert_eq!(
            response.code,
            DecisionCode::NeedsApproval,
            "{:?}",
            response.message
        );
        let Some(AdminResponsePayload::AdminApprovalPending { request_id, .. }) = response.payload
        else {
            return Err("missing approval".into());
        };
        Ok(request_id)
    }

    async fn sign(&self, id: &str) -> TestResult<CapabilityApprovalPayload> {
        let bytes = self
            .daemon
            .state()
            .pending_payload_bytes(id)
            .ok_or("missing challenge")?;
        let sig: DerSignature = self
            .sk
            .sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &bytes));
        let result = self
            .admin(AdminRequest::DeliverApproval {
                request_id: id.into(),
                payload_b64url: b64::encode(&bytes),
                response: ApprovalResponse {
                    key_id: self.kid.clone(),
                    alg: "es256-der".into(),
                    signature: b64::encode(sig.as_bytes()),
                    webauthn: None,
                },
            })
            .await?;
        assert_eq!(result.code, DecisionCode::Ok, "{:?}", result.message);
        Ok(CapabilityApprovalPayload::from_canonical_bytes(&bytes)?)
    }

    async fn wait(&self, id: String) -> TestResult<String> {
        let response = self
            .admin(AdminRequest::WaitAdminApproval {
                request_id: id,
                timeout_secs: 2,
            })
            .await?;
        let Some(AdminResponsePayload::AdminApprovalGranted {
            approval_token,
            approving_key_id,
        }) = response.payload
        else {
            return Err(format!("missing token: {:?}", response.message).into());
        };
        assert_eq!(approving_key_id, self.kid);
        Ok(approval_token)
    }

    async fn token(&self, permanent: bool) -> TestResult<String> {
        let id = self.pending(request(permanent, None)).await?;
        let payload = self.sign(&id).await?;
        assert_eq!(payload.capability.verb, "admin");
        assert_eq!(payload.capability.max_uses, 1);
        assert_eq!(payload.capability.lease_ttl_secs, 120);
        assert_eq!(
            payload.capability.methods,
            [if permanent {
                "permanent_delete"
            } else {
                "trash"
            }]
        );
        self.wait(id).await
    }

    async fn commit(&self, permanent: bool) -> TestResult<AdminResponse> {
        self.admin(request(permanent, Some(self.token(permanent).await?)))
            .await
    }

    async fn relay(
        &self,
        observed: Arc<Mutex<Vec<CapabilityApprovalPayload>>>,
    ) -> TestResult<oneshot::Sender<()>> {
        let socket = self.tmp.path().join("relay.sock");
        let stop = spawn_mock_relay(&socket, self.sk.clone(), self.kid.clone(), observed).await?;
        self.daemon
            .state()
            .config
            .write()
            .map_err(|_| "config")?
            .approvers
            .push(latch_daemon::ApproverConfig::RelaySocket {
                name: "relay".into(),
                socket,
            });
        Ok(stop)
    }
}

fn request(permanent: bool, approval_token: Option<String>) -> AdminRequest {
    AdminRequest::VaultDelete {
        vault_id: None,
        item_id: ITEM.into(),
        permanent,
        dry_run: false,
        retire_denied: false,
        approval_token,
        wait_timeout_secs: None,
    }
}

fn preview(permanent: bool) -> AdminRequest {
    AdminRequest::VaultDelete {
        vault_id: Some("bitwarden".into()),
        item_id: ITEM.into(),
        permanent,
        dry_run: true,
        retire_denied: false,
        approval_token: None,
        wait_timeout_secs: None,
    }
}

fn plan(response: AdminResponse) -> TestResult<VaultDeletePlan> {
    let Some(AdminResponsePayload::VaultDeletePlan(plan)) = response.payload else {
        return Err(format!("no plan: {:?}", response.message).into());
    };
    Ok(plan)
}

fn deleted(response: AdminResponse) -> TestResult<VaultDeleteResult> {
    assert_eq!(response.code, DecisionCode::Ok, "{:?}", response.message);
    let Some(AdminResponsePayload::VaultDeleted(deleted)) = response.payload else {
        return Err("missing receipt".into());
    };
    Ok(deleted)
}

#[tokio::test]
async fn dry_run_is_value_free_and_bounds_display_for_v1_and_v2() -> TestResult {
    let f = Fixture::new().await?;
    f.install_overlay()?;
    {
        let mut remote = f.api.remote.lock().await;
        let cipher = &mut remote.sync_response.ciphers[0];
        cipher.name = Some(
            f.key
                .encrypt(format!("line\n\"'é\u{202e}{}", "x".repeat(180)).as_bytes())?,
        );
        cipher.attachments.push(latch_bitwarden::SyncAttachment {
            id: "attachment".into(),
        });
    }
    f.daemon
        .state()
        .config
        .write()
        .map_err(|_| "config")?
        .backup = Some(serde_json::from_value(
        json!({"recipient":"fixture","min_items":4}),
    )?);
    let p = plan(f.admin(preview(true)).await?)?;
    assert_eq!(p.projected_item_count, 1);
    assert_eq!(p.backup_min_items, 4);
    assert!(p.has_oauth_overlay);
    assert_eq!(p.attachment_count, 1);
    let (prefix, suffix) = p.approval_target.split_once(" folder=").ok_or("folder")?;
    assert!(prefix.len() <= 93 && prefix.bytes().all(|c| (32..=126).contains(&c)));
    assert_eq!(prefix.matches('"').count(), 2);
    assert!(!prefix.contains('\''));
    assert!(prefix.starts_with(&format!("PURGE {ITEM} \"line")) && prefix.ends_with("\" login"));
    assert_eq!(
        suffix,
        "Notes(personal) rev=2026-12-11T09:00:00Z vault=default attachments=1"
    );
    for term in [
        "backup.min_items",
        "OAuth",
        "attachment",
        "upstream",
        "immutable",
    ] {
        assert!(p.warnings.iter().any(|w| w.contains(term)), "{term}");
    }
    let wire = serde_json::to_string(&p)?;
    for value in [
        format!("{ITEM}-pw"),
        format!("{ITEM}-user"),
        "private notes".into(),
        API_SECRET.into(),
    ] {
        assert!(!wire.contains(&value));
    }
    {
        let mut remote = f.api.remote.lock().await;
        let cipher = &mut remote.sync_response.ciphers[0];
        let (key, data) = latch_crypto::bitwarden::encrypt_v2_data_envelope(
            &f.key,
            ITEM.as_bytes(),
            br#"{"name":"Encrypted Note","notes":"private notes"}"#,
        )?;
        cipher.cipher_type = 2;
        cipher.name = None;
        cipher.login = None;
        cipher.key = Some(key);
        cipher.data = Some(data);
        cipher.deleted_date = Some("yesterday".into());
    }
    let note = plan(f.admin(preview(false)).await?)?;
    assert_eq!(note.kind, VaultItemKind::SecureNote);
    assert!(note.approval_target.contains("\"Encrypted Note\" note"));
    assert!(note.approval_target.contains("state=trashed"));
    assert!(f.present("default", ITEM)?);
    assert!(
        f.daemon
            .state()
            .pending_approvals
            .lock()
            .map_err(|_| "pending")?
            .is_empty()
    );
    assert!(f.api.writes.lock().await.calls.is_empty());
    f.daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn trash_retry_and_purge_are_signed_once_and_survive_sync() -> TestResult {
    let f = Fixture::new().await?;
    f.install_overlay()?;
    let token = f.token(false).await?;
    assert_eq!(
        f.admin(request(true, Some(token.clone()))).await?.code,
        DecisionCode::Denied
    );
    let trash = deleted(f.admin(request(false, Some(token))).await?)?;
    assert_eq!(trash.outcome, VaultDeleteOutcome::Trashed);
    assert!(trash.mutated && trash.local_mirror_evicted && !trash.oauth_overlay_evicted);
    assert_eq!(trash.approving_key_id.as_deref(), Some(f.kid.as_str()));
    assert!(!f.present("default", ITEM)?);
    f.daemon.state().sync_bitwarden(None, false).await?;
    assert!(!f.present("default", ITEM)?);
    assert!(f.present(OVERLAY, &format!("default:{ITEM}"))?);
    let retry = deleted(f.admin(request(false, None)).await?)?;
    assert_eq!(retry.outcome, VaultDeleteOutcome::AlreadyTrashed);
    assert!(!retry.mutated && !retry.local_mirror_evicted);
    let observed = Arc::default();
    let _stop = f.relay(Arc::clone(&observed)).await?;
    let mut purge = request(true, None);
    if let AdminRequest::VaultDelete {
        wait_timeout_secs, ..
    } = &mut purge
    {
        *wait_timeout_secs = Some(5);
    }
    let result = deleted(f.admin(purge).await?)?;
    assert_eq!(result.outcome, VaultDeleteOutcome::PermanentlyDeleted);
    assert!(result.oauth_overlay_evicted && result.mutated);
    assert_eq!(
        observed.lock().await[0].capability.methods,
        ["permanent_delete"]
    );
    assert!(
        observed.lock().await[0]
            .capability
            .target
            .contains("state=trashed")
    );
    assert!(!f.present(OVERLAY, &format!("default:{ITEM}"))?);
    f.daemon.state().sync_bitwarden(None, false).await?;
    assert!(f.present("default", "other")? && !f.present("default", ITEM)? && !f.has_intent()?);
    assert_eq!(
        f.admin(request(true, None)).await?.code,
        DecisionCode::NoCapability
    );
    assert_eq!(
        f.api.writes.lock().await.calls,
        [(false, ITEM.into()), (true, ITEM.into())]
    );
    f.daemon.state().audit_verify()?;
    let audit = std::fs::read_to_string(f.tmp.path().join("audit.jsonl"))?;
    assert_eq!(audit.matches("vault_delete_intent").count(), 2);
    assert_eq!(audit.matches("vault_delete_complete").count(), 3);
    assert!(!audit.contains("private notes") && !audit.contains(&format!("{ITEM}-pw")));
    f.daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn deletion_scope_is_narrower_than_sync_and_refuses_unsafe_metadata() -> TestResult {
    let f = Fixture::new().await?;
    let original = f.api.remote.lock().await.sync_response.ciphers[0].clone();
    let changes: &[fn(&mut SyncCipher)] = &[
        |c| c.organization_id = Some("org".into()),
        |c| c.collection_ids.push("shared".into()),
        |c| c.folder_id = Some("outside".into()),
        |c| c.folder_id = None,
        |c| c.cipher_type = 3,
        |c| c.cipher_type = 5,
        |c| c.reprompt = 1,
        |c| c.name = Some("invalid".into()),
        |c| c.revision_date.clear(),
    ];
    for change in changes {
        let mut cipher = original.clone();
        change(&mut cipher);
        f.api.remote.lock().await.sync_response.ciphers[0] = cipher;
        assert_eq!(
            f.admin(request(false, None)).await?.code,
            DecisionCode::Denied
        );
    }
    {
        let mut remote = f.api.remote.lock().await;
        remote.sync_response.ciphers[0] = original;
        remote.sync_response.folders[0].name = "invalid".into();
    }
    assert_eq!(
        f.admin(request(true, None)).await?.code,
        DecisionCode::Denied
    );
    let mut invalid = request(false, None);
    if let AdminRequest::VaultDelete { item_id, .. } = &mut invalid {
        *item_id = "../bad".into();
    }
    assert_eq!(f.admin(invalid).await?.code, DecisionCode::Denied);
    let mut other = request(false, None);
    if let AdminRequest::VaultDelete { vault_id, .. } = &mut other {
        *vault_id = Some("local".into());
    }
    assert_eq!(f.admin(other).await?.code, DecisionCode::Denied);
    assert!(
        f.admin(AdminRequest::SecretDelete {
            id_or_name: ITEM.into()
        })
        .await?
        .message
        .is_some_and(|s| s.contains("latch vault delete <ITEM_ID>"))
    );
    f.daemon.state().config.write().map_err(|_| "config")?.vault = Some(VaultConfig {
        backend: VaultBackend::Local,
    });
    assert_eq!(
        f.admin(request(false, None)).await?.code,
        DecisionCode::Denied
    );
    assert!(f.api.writes.lock().await.calls.is_empty());
    assert!(
        f.daemon
            .state()
            .pending_approvals
            .lock()
            .map_err(|_| "pending")?
            .is_empty()
    );
    f.daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn canonical_bindings_block_delete_except_explicitly_retired_denials() -> TestResult {
    let f = Fixture::new().await?;
    let cfg = &f.daemon.state().config;
    {
        let mut cfg = cfg.write().map_err(|_| "config")?;
        cfg.vaults
            .push(latch_daemon::config::VaultProviderConfig::Bitwarden {
                id: "work".into(),
                default: true,
            });
        let mut first = static_browser_cap("zeta", ITEM, None, ApprovalTier::Deny);
        first.vault_id = Some("work".into());
        cfg.capabilities = vec![
            first,
            static_browser_cap("alpha", ITEM, None, ApprovalTier::Auto),
        ];
    }
    let retire = |dry_run, token| AdminRequest::VaultDelete {
        vault_id: Some("work".into()),
        item_id: ITEM.into(),
        permanent: false,
        dry_run,
        retire_denied: true,
        approval_token: token,
        wait_timeout_secs: None,
    };
    assert_eq!(
        f.admin(retire(true, None)).await?.code,
        DecisionCode::Denied
    );
    {
        let mut cfg = cfg.write().map_err(|_| "config")?;
        cfg.capabilities[1].approval_tier = ApprovalTier::Deny;
        cfg.capabilities[1].state = PendingState::PendingOnboarding;
    }
    assert_eq!(
        f.admin(retire(true, None)).await?.code,
        DecisionCode::Denied
    );
    {
        let mut cfg = cfg.write().map_err(|_| "config")?;
        cfg.capabilities[1].state = PendingState::Active;
        cfg.alias_providers.push(serde_json::from_value(
            json!({"id":"aliases","kind":"simplelogin","vault_id":"work","vault_item_id":ITEM}),
        )?);
    }
    assert_eq!(
        f.admin(retire(true, None)).await?.code,
        DecisionCode::Denied
    );
    cfg.write().map_err(|_| "config")?.alias_providers.clear();
    let denied = f.admin(request(false, None)).await?;
    assert_eq!(denied.code, DecisionCode::Denied);
    let message = denied.message.ok_or("reason")?;
    for text in ["alpha", "zeta", "--retire-denied"] {
        assert!(message.contains(text));
    }
    let p = plan(f.admin(retire(true, None)).await?)?;
    assert_eq!(p.denied_bindings, ["alpha", "zeta"]);
    assert_eq!(p.backup_min_items, 0);
    assert!(
        p.approval_target
            .ends_with("vault=work retire_denied=alpha,zeta")
    );
    let id = f.pending(retire(false, None)).await?;
    assert_eq!(f.sign(&id).await?.capability.target, p.approval_target);
    let token = f.wait(id).await?;
    let result = deleted(f.admin(retire(false, Some(token))).await?)?;
    assert_eq!(result.denied_bindings, p.denied_bindings);
    f.daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn admin_tokens_check_origin_uid_and_action_before_consumption() -> TestResult {
    let f = Fixture::new().await?;
    let state = f.daemon.state();
    let other = current_uid().wrapping_add(1);
    let id = f.pending(request(true, None)).await?;
    let signed = f.sign(&id).await?.capability;
    let wait = AgentRequest::WaitApproval {
        request_id: id.clone(),
        timeout_secs: 1,
    };
    assert_eq!(
        rpc_agent(f.daemon.agent_socket_path(), wait).await?.code,
        DecisionCode::Denied
    );
    assert!(matches!(
        state.wait_for_admin_approval(other, &id, 1).await,
        Err((DecisionCode::Denied, _))
    ));
    let token = f.wait(id).await?;
    for action in [
        DestructiveAction::TrashVaultItem,
        DestructiveAction::PurgeVaultItem,
    ] {
        let generic = f
            .admin(AdminRequest::RequestAdminApproval {
                action,
                target: signed.target.clone(),
            })
            .await?;
        assert_eq!(generic.code, DecisionCode::Denied);
        assert!(generic.message.is_some_and(|m| m.contains("VaultDelete")));
        let consume = f
            .admin(AdminRequest::ConsumeAdminApproval {
                approval_token: token.clone(),
                expected_action: action,
                expected_target: signed.target.clone(),
            })
            .await?;
        assert_eq!(consume.code, DecisionCode::Denied);
    }
    assert_eq!(
        f.admin(request(false, Some(token.clone()))).await?.code,
        DecisionCode::Denied
    );
    assert_eq!(
        deleted(f.admin(request(true, Some(token.clone()))).await?)?.outcome,
        VaultDeleteOutcome::PermanentlyDeleted
    );
    assert_eq!(
        f.admin(request(true, Some(token))).await?.code,
        DecisionCode::Denied
    );
    assert_eq!(f.api.writes.lock().await.calls.len(), 1);
    let action = DestructiveAction::DestroyProfile;
    let id = f
        .pending(AdminRequest::RequestAdminApproval {
            action,
            target: "test".into(),
        })
        .await?;
    f.sign(&id).await?;
    let token = f.wait(id).await?;
    assert!(matches!(
        state.consume_admin_approval(other, &token, action, "test"),
        Err((DecisionCode::Denied, _))
    ));
    assert_eq!(
        state
            .consume_admin_approval(current_uid(), &token, action, "test")
            .map_err(|e| e.1)?,
        f.kid
    );
    f.daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn commit_refuses_disappeared_or_changed_items_policy_and_unlock_generation() -> TestResult {
    let f = Fixture::new().await?;
    let state = f.daemon.state();
    let original = f.api.remote.lock().await.sync_response.ciphers[0].clone();
    let changes: &[fn(&mut SyncCipher)] = &[
        |c| c.revision_date.push('1'),
        |c| c.folder_id = Some("second".into()),
        |c| c.deleted_date = Some("now".into()),
        |c| c.reprompt = 1,
        |c| c.cipher_type = 2,
        |c| c.organization_id = Some("org".into()),
        |c| c.collection_ids.push("new".into()),
        |c| c.id = "different".into(),
    ];
    for change in changes {
        let id = f.pending(request(true, None)).await?;
        change(&mut f.api.remote.lock().await.sync_response.ciphers[0]);
        f.sign(&id).await?;
        let token = f.wait(id).await?;
        let response = f.admin(request(true, Some(token))).await?;
        assert_eq!(
            response.code,
            DecisionCode::Denied,
            "{:?}",
            response.message
        );
        f.api.remote.lock().await.sync_response.ciphers[0] = original.clone();
    }
    // A changed deletedDate has the same display text but a different snapshot.
    f.api.remote.lock().await.sync_response.ciphers[0].deleted_date = Some("first".into());
    let token = f.token(true).await?;
    f.api.remote.lock().await.sync_response.ciphers[0].deleted_date = Some("second".into());
    assert_eq!(
        f.admin(request(true, Some(token))).await?.code,
        DecisionCode::Denied
    );
    let token = f.token(true).await?;
    state
        .config
        .write()
        .map_err(|_| "config")?
        .capabilities
        .push(static_browser_cap("new", ITEM, None, ApprovalTier::Auto));
    assert_eq!(
        f.admin(request(true, Some(token))).await?.code,
        DecisionCode::Denied
    );
    state
        .config
        .write()
        .map_err(|_| "config")?
        .capabilities
        .clear();
    let token = f.token(true).await?;
    state.lock_vault();
    state.unlock_with_master_key(state.unsealer.as_ref().ok_or("test key")?.unseal()?)?;
    assert_eq!(
        f.admin(request(true, Some(token))).await?.code,
        DecisionCode::Denied
    );
    assert!(f.api.writes.lock().await.calls.is_empty());
    assert!(f.present("default", ITEM)?);
    f.daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn failed_audit_write_prevents_any_remote_delete() -> TestResult {
    let f = Fixture::new().await?;
    let token = f.token(false).await?;
    let path = f.tmp.path().join("audit.jsonl");
    std::fs::rename(&path, f.tmp.path().join("saved-audit"))?;
    std::fs::create_dir(&path)?;
    assert_eq!(
        f.admin(request(false, Some(token))).await?.code,
        DecisionCode::BrokerDown
    );
    assert!(f.api.writes.lock().await.calls.is_empty());
    assert!(f.present("default", ITEM)? && !f.has_intent()?);
    f.daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn ambiguous_reply_retains_intent_until_authoritative_sync_without_replay() -> TestResult {
    let f = Fixture::new().await?;
    f.install_overlay()?;
    f.api.writes.lock().await.fail = Some((StatusCode::NOT_FOUND, false));
    assert_eq!(f.commit(true).await?.code, DecisionCode::BrokerDown);
    assert!(f.present("default", ITEM)? && f.has_intent()?);
    f.api.remote.lock().await.sync_response.ciphers[0].deleted_date = Some("now".into());
    f.daemon.state().sync_bitwarden(None, false).await?;
    assert!(f.has_intent()? && f.present(OVERLAY, &format!("default:{ITEM}"))?);
    let state = f.daemon.state();
    state.lock_vault();
    state.unlock_with_master_key(state.unsealer.as_ref().ok_or("test key")?.unseal()?)?;
    assert!(f.has_intent()?);
    f.api.remote.lock().await.sync_response.ciphers.remove(0);
    f.daemon.state().sync_bitwarden(None, false).await?;
    assert!(!f.has_intent()? && !f.present(OVERLAY, &format!("default:{ITEM}"))?);
    assert_eq!(f.api.writes.lock().await.calls.len(), 1);
    f.daemon.state().audit_verify()?;
    f.daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn absent_retry_reconciles_matching_intent_only_and_checks_mirror_ownership() -> TestResult {
    let f = Fixture::new().await?;
    f.api.writes.lock().await.fail = Some((StatusCode::BAD_GATEWAY, false));
    assert_eq!(f.commit(true).await?.code, DecisionCode::BrokerDown);
    f.api.remote.lock().await.sync_response.ciphers.remove(0);
    assert_eq!(
        f.admin(preview(false)).await?.code,
        DecisionCode::NoCapability
    );
    assert!(f.present("default", ITEM)? && f.has_intent()?);
    assert_eq!(
        f.admin(request(false, None)).await?.code,
        DecisionCode::NoCapability
    );
    assert!(!f.present("default", ITEM)? && f.has_intent()?);
    let result = deleted(f.admin(request(true, None)).await?)?;
    assert_eq!(result.outcome, VaultDeleteOutcome::Reconciled);
    assert!(!result.mutated && !f.has_intent()?);
    assert_eq!(f.api.writes.lock().await.calls.len(), 1);
    {
        let db = f.store()?;
        let store = db.lock().map_err(|_| "store")?;
        let mut local = cached_neutral(&store, "other")?;
        local.item_id = ITEM.into();
        latch_vault::write_local_row(&store, "default", &local)?;
    }
    assert_eq!(
        f.admin(request(false, None)).await?.code,
        DecisionCode::NoCapability
    );
    assert!(f.present("default", ITEM)?);
    f.daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn confirmation_distinguishes_lost_responses_and_racing_deletes() -> TestResult {
    let f = Fixture::new().await?;
    f.api.writes.lock().await.fail = Some((StatusCode::BAD_GATEWAY, true));
    let lost = deleted(f.commit(false).await?)?;
    assert_eq!(lost.outcome, VaultDeleteOutcome::Reconciled);
    assert!(lost.local_mirror_evicted && !f.has_intent()?);
    f.api.writes.lock().await.fail = Some((StatusCode::NOT_FOUND, true));
    let missing = deleted(f.commit(true).await?)?;
    assert_eq!(missing.outcome, VaultDeleteOutcome::AlreadyDeletedRemotely);
    assert!(!missing.mutated && !f.has_intent()?);
    f.daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn disconnected_commit_holds_writer_through_confirmation_before_auto_sync() -> TestResult {
    let f = Fixture::new().await?;
    let token = f.token(false).await?;
    let (start_tx, start_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = oneshot::channel();
    f.api.writes.lock().await.pause = Some((start_tx, resume_rx));
    let mut stream = UnixStream::connect(f.daemon.admin_socket_path()).await?;
    let line = encode_ndjson_line(&AdminEnvelope {
        v: 1,
        id: "eof".into(),
        request: request(false, Some(token)),
    })?;
    stream.write_all(line.as_bytes()).await?;
    tokio::time::timeout(Duration::from_secs(5), start_rx).await??;
    drop(stream);
    assert!(f.has_intent()?);
    let state = Arc::clone(f.daemon.state());
    let mut sync = std::pin::pin!(state.try_auto_sync_if_configured(Duration::ZERO));
    assert_pending(sync.as_mut());
    resume_tx.send(()).map_err(|_| "resume")?;
    assert!(tokio::time::timeout(Duration::from_secs(5), sync).await??);
    assert!(!f.present("default", ITEM)? && !f.has_intent()?);
    assert_eq!(f.api.writes.lock().await.calls.len(), 1);
    f.daemon.state().audit_verify()?;
    f.daemon.shutdown().await;
    Ok(())
}

fn inject(id: &str) -> AgentRequest {
    AgentRequest::InjectPrepare {
        refs: vec![format!("latch://{id}/password")],
        output_path: latch_protocol::InjectTarget::Stdout,
        lease_token: None,
        wait_timeout_secs: None,
    }
}

fn credential(id: &str) -> AgentRequest {
    AgentRequest::CredentialHelper {
        protocol: "https".into(),
        host: "example.com".into(),
        username: Some(format!("{id}-user")),
        path: None,
        lease_token: None,
        wait_timeout_secs: None,
    }
}

#[tokio::test]
async fn removal_cancels_pending_disclosures_and_revokes_only_affected_leases() -> TestResult {
    let f = Fixture::new().await?;
    let state = f.daemon.state();
    let socket = f.daemon.agent_socket_path();
    let mut pending = vec![];
    for signed in [false, true] {
        let session = if signed { "active" } else { "pending" };
        for req in [
            inject(ITEM),
            credential(ITEM),
            release_request(None, Some(ITEM), Some("password"), Some("VALUE"), false),
        ] {
            let response = rpc_agent_as(socket, session, req).await?;
            assert_eq!(
                response.code,
                DecisionCode::NeedsApproval,
                "{:?}",
                response.message
            );
            let id = response.request_id.ok_or("no pending request")?;
            if signed {
                f.sign(&id).await?;
            } else {
                pending.push(id);
            }
        }
        let mut fill = browser_fill(ORIGIN, ITEM, &["password"]);
        fill.session_id = session.into();
        let id = expect_needs_approval(
            state.browser_resolve_fill(current_uid(), &fill).await,
            "fill",
        )?;
        if signed {
            f.sign(&id).await?;
        } else {
            pending.push(id);
        }
    }
    let unrelated = rpc_agent(socket, credential("other"))
        .await?
        .request_id
        .ok_or("other")?;
    let unrelated_cap = f.sign(&unrelated).await?.capability.id;
    assert_eq!(state.active_leases().len(), 5);
    assert_eq!(
        deleted(f.commit(false).await?)?.outcome,
        VaultDeleteOutcome::Trashed
    );
    for id in pending {
        assert!(
            matches!(
                state
                    .wait_for_approval(ApprovalPlane::Agent, current_uid(), &id, 1)
                    .await,
                latch_daemon::state::PendingResolution::Expired
            ),
            "{id}"
        );
    }
    let remaining = state.active_leases();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].cap_id, unrelated_cap);
    assert_eq!(
        rpc_agent(socket, credential("other")).await?.code,
        DecisionCode::Ok
    );
    f.daemon.shutdown().await;
    Ok(())
}

async fn route(
    f: &Fixture,
    id: &str,
    origin: &str,
) -> TestResult<(BufReader<UnixStream>, url::Url)> {
    let mut wire = BufReader::new(UnixStream::connect(f.daemon.agent_socket_path()).await?);
    let req = json!({"op":"run_open","v":1,"id":"o","session_id":"shared","cap_ids":[],"wait_timeout_secs":5,
        "adhoc_routes":[{"alias":"data","upstream_url":origin,"auth_scheme":"bearer",
            "secret_ref":format!("latch://{id}/password"),"base_url_env":"API_URL","methods":["GET"]}]});
    let response = super::standard::exchange(&mut wire, req).await?;
    assert_eq!(response["code"], "ok", "{:?}", response["message"]);
    Ok((
        wire,
        url::Url::parse(
            response["payload"]["env"]["API_URL"]
                .as_str()
                .ok_or("route URL")?,
        )?,
    ))
}

#[tokio::test]
async fn deletion_closes_only_runs_using_the_deleted_item() -> TestResult {
    let f = Fixture::new().await?;
    let state = f.daemon.state();
    state
        .config
        .write()
        .map_err(|_| "config")?
        .daemon
        .allow_loopback_http = true;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let _stop = f.relay(Arc::default()).await?;
    let (_first, removed) = route(&f, ITEM, &origin).await?;
    let (_second, kept) = route(&f, "other", &origin).await?;
    assert!(state.run_registry.lookup_reverse(removed.path()).is_some());
    assert!(state.run_registry.lookup_reverse(kept.path()).is_some());
    let mut delete = request(true, None);
    if let AdminRequest::VaultDelete {
        wait_timeout_secs, ..
    } = &mut delete
    {
        *wait_timeout_secs = Some(5);
    }
    assert!(deleted(f.admin(delete).await?)?.mutated);
    assert!(state.run_registry.lookup_reverse(removed.path()).is_none());
    assert!(state.run_registry.lookup_reverse(kept.path()).is_some());
    let app = Router::new().route(
        "/check",
        get(|headers: HeaderMap| async move {
            if headers
                .get("Authorization")
                .is_some_and(|h| h == "Bearer other-pw")
            {
                StatusCode::OK
            } else {
                StatusCode::UNAUTHORIZED
            }
        }),
    );
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = reqwest::Client::builder().no_proxy().build()?;
    assert_eq!(
        client.get(format!("{kept}/check")).send().await?.status(),
        StatusCode::OK
    );
    server.abort();
    f.daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn deletion_cancels_outstanding_push_fill_and_competing_approval() -> TestResult {
    use super::standard::{exchange, read, send};
    let f = Fixture::new().await?;
    let competing = f.pending(request(true, None)).await?;
    let token = f.token(false).await?;
    f.daemon
        .state()
        .config
        .write()
        .map_err(|_| "config")?
        .daemon
        .default_browser_fill_tier = ApprovalTier::Auto;
    let mut host = BufReader::new(
        UnixStream::connect(f.daemon.browser_socket_path().ok_or("browser")?).await?,
    );
    let hello = exchange(
        &mut host,
        json!({"op":"host.hello","v":1,"id":"h","host_name":"test","capabilities":["push_fill"]}),
    )
    .await?;
    assert!(hello["host_id"].is_string());
    let mut agent = BufReader::new(UnixStream::connect(f.daemon.agent_socket_path()).await?);
    send(&mut agent,json!({"v":1,"op":"browser_fill","id":"a","session_id":"s","item":ITEM,"origin":ORIGIN,"purpose":"test","wait_timeout_secs":30})).await?;
    let pre = read(&mut host).await?;
    assert_eq!(pre["op"], "browser.preflight");
    send(&mut host,json!({"v":1,"id":pre["id"],"ok":true,"candidates":[{"tab_id":"t","origin":ORIGIN,"status":"ready"}]})).await?;
    let go = read(&mut host).await?;
    assert_eq!(go["op"], "browser.go");
    assert!(deleted(f.admin(request(false, Some(token))).await?)?.mutated);
    assert_eq!(read(&mut host).await?["op"], "browser.cancel");
    assert_eq!(read(&mut agent).await?["payload"]["state"], "refused");
    assert!(matches!(
        f.daemon
            .state()
            .wait_for_admin_approval(current_uid(), &competing, 1)
            .await,
        Err((DecisionCode::Expired, _))
    ));
    f.daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn deleting_during_totp_rollover_prevents_delayed_delivery() -> TestResult {
    let f = Fixture::new().await?;
    let state = Arc::clone(f.daemon.state());
    let token = f.token(false).await?;
    state
        .config
        .write()
        .map_err(|_| "config")?
        .daemon
        .default_browser_fill_tier = ApprovalTier::Auto;
    // Put the next boundary three seconds away, independent of the wall clock phase.
    let period = chrono::Utc::now().timestamp() + 3;
    {
        let db = f.store()?;
        let store = db.lock().map_err(|_| "store")?;
        let mut item = load_cached_item(&store, ITEM)?.ok_or("missing login")?;
        item.login.as_mut().ok_or("login")?.totp = Some(format!(
            "otpauth://totp/test?secret=JBSWY3DPEHPK3PXP&period={period}"
        ));
        latch_bitwarden::write_mirror_item(&store, "default", &item)?;
    }
    let req = browser_fill(ORIGIN, ITEM, &["password", "totp"]);
    let mut fill = std::pin::pin!(state.browser_resolve_fill(current_uid(), &req));
    assert_pending(fill.as_mut());
    assert!(deleted(f.admin(request(false, Some(token))).await?)?.mutated);
    assert!(
        matches!(tokio::time::timeout(Duration::from_secs(1),fill).await?,
        ResolveFillResponse::Err(e) if e.code == FillFailureCode::Denied)
    );
    f.daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn inline_wait_rechecks_revision_without_holding_the_writer() -> TestResult {
    let f = Fixture::new().await?;
    let path = f.tmp.path().join("hold.sock");
    let listener = UnixListener::bind(&path)?;
    f.daemon
        .state()
        .config
        .write()
        .map_err(|_| "config")?
        .approvers
        .push(latch_daemon::ApproverConfig::RelaySocket {
            name: "hold".into(),
            socket: path,
        });
    let mut req = request(false, None);
    if let AdminRequest::VaultDelete {
        wait_timeout_secs, ..
    } = &mut req
    {
        *wait_timeout_secs = Some(10);
    }
    let approve = async {
        let (stream, _) = listener.accept().await?;
        let mut relay = BufReader::new(stream);
        let frame = super::standard::read(&mut relay).await?;
        let bytes = b64::decode(frame["payload"].as_str().ok_or("challenge")?).ok_or("encoding")?;
        f.api.remote.lock().await.sync_response.ciphers[0].revision_date = "revised".into();
        tokio::time::timeout(
            Duration::from_secs(3),
            f.daemon.state().sync_bitwarden(None, false),
        )
        .await??;
        let sig: DerSignature = f.sk.sign(&signed_message(LATCH_CAPABILITY_CONTEXT, &bytes));
        super::standard::send(
            &mut relay,
            json!({"type":"response","decision":"approve","keyId":f.kid,
            "alg":"es256-der","signature":b64::encode(sig.as_bytes())}),
        )
        .await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(6), async {
        tokio::try_join!(f.admin(req), approve)
    })
    .await??;
    assert_eq!(result.code, DecisionCode::Denied);
    assert!(f.api.writes.lock().await.calls.is_empty());
    assert!(f.present("default", ITEM)?);
    f.daemon.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn null_cipher_list_cannot_confirm_a_purge_or_prune_the_mirror() -> TestResult {
    let f = Fixture::new().await?;
    f.api.writes.lock().await.truncate_after_write = true;
    assert_eq!(f.commit(true).await?.code, DecisionCode::BrokerDown);
    assert_eq!(f.admin(preview(true)).await?.code, DecisionCode::BrokerDown);
    assert!(f.daemon.state().sync_bitwarden(None, false).await.is_err());
    assert!(f.present("default", ITEM)? && f.present("default", "other")? && f.has_intent()?);
    f.api.writes.lock().await.truncate_after_write = false;
    f.daemon.state().sync_bitwarden(None, false).await?;
    assert!(!f.present("default", ITEM)? && f.present("default", "other")? && !f.has_intent()?);
    assert_eq!(f.api.writes.lock().await.calls.len(), 1);
    f.daemon.state().audit_verify()?;
    f.daemon.shutdown().await;
    Ok(())
}

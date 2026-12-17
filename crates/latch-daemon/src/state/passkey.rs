//! Only a challenge-bound, single-use lease can reach the assertion signer.
use super::*;
use latch_crypto::webauthn::{
    PasskeyAssertionInput, build_client_data_json, normalize_credential_id_bytes,
    sign_webauthn_assertion,
};

struct Prompt {
    id: CapId,
    binding: PasskeySignBinding,
    display: String,
}

impl DaemonState {
    pub async fn browser_sign_passkey(
        self: &Arc<Self>,
        uid: u32,
        req: &SignPasskeyRequest,
    ) -> SignPasskeyResponse {
        match self.sign_passkey(uid, req).await {
            Ok(assertion) => SignPasskeyResponse::Ok(assertion),
            Err(error) => SignPasskeyResponse::Err(error),
        }
    }

    async fn sign_passkey(
        self: &Arc<Self>,
        uid: u32,
        req: &SignPasskeyRequest,
    ) -> Result<SignPasskeySuccess, FillFailureResponse> {
        let fail = |code, msg: &str| fill_err(&req.id, code, None, msg);
        let mut prompted = false;
        loop {
            let live = self
                .live_inventory(req.vault_id.as_deref(), Some(&req.item_id))
                .await
                .map_err(|(_, msg)| fail(FillFailureCode::BrokerError, &msg))?;
            let prompt = match self.passkey_step(uid, req, &live)? {
                Ok(assertion) => return Ok(assertion),
                Err(prompt) => prompt,
            };
            if prompted {
                return Err(fail(
                    FillFailureCode::Denied,
                    "approval revoked or consumed",
                ));
            }
            prompted = true;
            let outcome = self
                .request_capability_with_target_display(
                    uid,
                    &req.session_id,
                    prompt.id,
                    CapVerb::BrowserPasskey,
                    None,
                    None,
                    None,
                    Some(1),
                    Some(Binding::Passkey(prompt.binding)),
                    Some(prompt.display),
                )
                .map_err(|_| fail(FillFailureCode::Denied, "passkey approval unavailable"))?;
            match outcome {
                RequestOutcome::Granted { .. } => {}
                RequestOutcome::Cooldown { .. } => {
                    return Err(fail(FillFailureCode::Forbidden, "approval cooldown"));
                }
                RequestOutcome::Pending { request_id, .. } => {
                    let result = match req.wait_timeout_secs {
                        Some(wait) => {
                            self.wait_for_approval(ApprovalPlane::Agent, uid, &request_id, wait)
                                .await
                        }
                        None => PendingResolution::Pending,
                    };
                    match result {
                        PendingResolution::Approved { .. } => {}
                        PendingResolution::Pending => {
                            return Err(fill_err(
                                &req.id,
                                FillFailureCode::NeedsApproval,
                                Some(request_id.clone()),
                                &self.approval_message(&request_id, "signed approval required"),
                            ));
                        }
                        PendingResolution::Denied(_)
                        | PendingResolution::Expired
                        | PendingResolution::AdminApproved { .. } => {
                            return Err(fail(
                                FillFailureCode::Denied,
                                "passkey approval denied or expired",
                            ));
                        }
                    }
                }
            }
        }
    }

    // Re-read policy, enrolled RPs, item and challenge after any asynchronous wait.
    // No private key or decrypted item survives across an approval prompt.
    fn passkey_step(
        &self,
        uid: u32,
        req: &SignPasskeyRequest,
        live: &LiveInventory,
    ) -> Result<Result<SignPasskeySuccess, Prompt>, FillFailureResponse> {
        let fail = |code, msg: &str| fill_err(&req.id, code, None, msg);
        let forbidden = || fail(FillFailureCode::Forbidden, "passkey is not authorized");
        let mismatch = || {
            fail(
                FillFailureCode::OriginMismatch,
                "invalid page, frame, or RP ID",
            )
        };
        let cfg = self.config.read().map_err(|_| forbidden())?;
        if req.origin != req.frame_origin
            || canonical_origin(&cfg, Some(&req.origin)).map_err(|_| mismatch())? != req.origin
            || webauthn_site(&req.rp_id, &req.origin).is_none()
        {
            return Err(mismatch());
        }
        if req.v != 1
            || req.nonce.is_empty()
            || req.session_id.trim().is_empty()
            || !matches!(
                req.user_verification.as_str(),
                "required" | "preferred" | "discouraged"
            )
            || build_client_data_json(&req.origin, &req.challenge_b64url).is_err()
        {
            return Err(forbidden());
        }
        let keys = load_verified_enrolled_keys(&cfg).map_err(|_| forbidden())?;
        if keys.iter().any(|k| {
            k.file
                .webauthn
                .as_ref()
                .is_some_and(|w| w.rp_id == req.rp_id)
        }) {
            return Err(forbidden());
        }
        let slot = self.vault_store.lock().map_err(|_| forbidden())?;
        let store = slot
            .as_ref()
            .ok_or_else(|| vault_locked(&req.id))?
            .lock()
            .map_err(|_| forbidden())?;
        let missing = || fail(FillFailureCode::NotFound, "no matching passkey");
        let Selected {
            item,
            vault,
            synced,
            ..
        } = live
            .check(self)
            .and_then(|()| live.select(&cfg, &store, req.vault_id.as_deref(), &req.item_id))
            .map_err(|(_, message)| fail(FillFailureCode::Denied, &message))?
            .ok_or_else(missing)?;
        if !item.browser_fillable {
            return Err(forbidden());
        }
        let matched =
            item_matching_origin(&item, &req.origin, &origin_matcher(&cfg)).ok_or_else(mismatch)?;
        let policy = item_browser_binding(&cfg, &vault, &item.id, BrowserFillKind::Passkey);
        if let Some(cap) = policy.static_cap() {
            if !cap.browser_fillable {
                return Err(forbidden());
            }
            if !static_target_allows_origin(cap.target.as_deref(), &req.origin) {
                return Err(mismatch());
            }
        }
        let capability = self
            .browser_capability(&cfg, policy, &vault, &item, BrowserFillKind::Passkey)
            .map_err(|code| fail(code, "passkey denied"))?;
        let mut tier = capability.tier;
        if req.user_verification == "required" {
            tier = ApprovalTier::SignedApproval;
        }
        let allowed = req
            .allow_credential_ids_b64url
            .iter()
            .map(|s| {
                b64::decode(s)
                    .filter(|v| !v.is_empty())
                    .ok_or_else(forbidden)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut selected = None;
        for (pk, synced) in item
            .login
            .iter()
            .flat_map(|l| &l.passkeys)
            .zip(synced)
            .filter(|(pk, _)| pk.rp_id.eq_ignore_ascii_case(&req.rp_id))
        {
            let credential =
                normalize_credential_id_bytes(&pk.credential_id).map_err(|_| forbidden())?;
            if !allowed.is_empty() && !allowed.contains(&credential) {
                continue;
            }
            if selected.replace((pk, credential, synced)).is_some() {
                return Err(forbidden());
            }
        }
        let (pk, credential, synced) = selected.ok_or_else(missing)?;
        if pk.sign_count != 0
            || pk
                .key_algorithm
                .as_deref()
                .is_some_and(|a| !matches!(a, "ECDSA" | "ES256" | "-7"))
            || pk.key_curve.as_deref().is_some_and(|c| c != "P-256")
        {
            return Err(forbidden());
        }
        let binding = PasskeySignBinding {
            origin: req.origin.clone(),
            rp_id: req.rp_id.clone(),
            item_id: bound_item_id(&vault, &item.id),
            credential_id: b64::encode(&credential),
            challenge_hash: b64::encode(&Sha256::digest(
                b64::decode(&req.challenge_b64url).ok_or_else(forbidden)?,
            )),
            nonce: req.nonce.clone(),
        };
        let display = approval_target(
            &cfg,
            &vault,
            format_browser_fill_target(&matched, &item.name, BrowserFillKind::Passkey),
        );
        let mut table = self.cap_table.lock().map_err(|_| forbidden())?;
        if matches!(
            table.check_approval_prompt(uid, &capability.id),
            ApprovalPromptCheck::SilentCooldown { .. }
        ) {
            return Err(forbidden());
        }
        let id = if tier == capability.tier
            && policy
                .static_cap()
                .is_some_and(|c| c.verb == CapVerb::BrowserPasskey)
        {
            capability.id
        } else {
            // Derive a distinct one-use rule for legacy fill policies or a UV
            // escalation. Never mutate the configured policy for other callers.
            let prefix = if tier == ApprovalTier::SignedApproval {
                "latch.browser_fill.passkey.signed."
            } else {
                "latch.browser_fill.passkey.auto."
            };
            let id = dynamic_vault_cap_id(prefix, &binding.item_id).map_err(|_| forbidden())?;
            table
                .register_dynamic_rule(CatalogRule {
                    id: id.clone(),
                    verb: CapVerb::BrowserPasskey,
                    auth_scheme: None,
                    description: "WebAuthn assertion".into(),
                    target: None,
                    methods: vec![],
                    approval_tier: tier,
                    state: PendingState::Active,
                    default_ttl_secs: policy.static_cap().map_or(300, |c| c.default_ttl_secs),
                    default_max_uses: Some(1),
                })
                .map_err(|_| forbidden())?;
            id
        };
        let Ok(auth) = table.authorize_passkey_sign(&req.session_id, &id, &binding, None) else {
            return Ok(Err(Prompt {
                id,
                binding,
                display,
            }));
        };
        let user_verified = auth.summary.approved_by_key_id.is_some();
        if auth.caller_uid != uid || (tier == ApprovalTier::SignedApproval && !user_verified) {
            return Err(forbidden());
        }
        let result = sign_webauthn_assertion(&PasskeyAssertionInput {
            origin: &req.origin,
            rp_id: &req.rp_id,
            challenge_b64url: &req.challenge_b64url,
            credential_id_raw: &pk.credential_id,
            user_handle_raw: Some(&pk.user_handle),
            private_key_pkcs8_b64: &pk.private_key_pkcs8,
            sign_count: 0,
            user_verified,
            synced,
        })
        .map_err(|_| forbidden())?;
        drop(table);
        self.append_audit(AuditEvent {
            seq: 0,
            timestamp_unix: Utc::now().timestamp(),
            thread_id: req.session_id.clone(),
            session_id: req.session_id.clone(),
            caller_uid: uid,
            cap_id: id.to_string(),
            dest_host: Some(req.origin.clone()),
            method: Some("passkey.sign".into()),
            path_template: None,
            header_slot: None,
            decision: DecisionCode::Ok,
            lease_id: Some(auth.summary.lease_id),
            approving_key_id: auth.summary.approved_by_key_id,
        });
        Ok(Ok(SignPasskeySuccess {
            v: 1,
            id: req.id.clone(),
            ok: true,
            credential_id_b64url: result.credential_id_b64url,
            rp_id: result.rp_id,
            client_data_json_b64url: result.client_data_json_b64url,
            authenticator_data_b64url: result.authenticator_data_b64url,
            signature_der_b64url: result.signature_der_b64url,
            user_handle_b64url: result.user_handle_b64url,
            sign_count: result.sign_count,
        }))
    }
}

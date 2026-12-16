use super::Helper;
use crate::Result;
use latch_protocol::{VaultExecRequest, VaultExecValueKind};
use latch_vault::FieldSelector;

pub async fn probe(
    helper: Helper<'_>,
    item: Option<&str>,
    field: &str,
    missing: Option<&str>,
) -> Result {
    let field = FieldSelector::parse(field)?.spec();
    let (ok, list) = helper.exchange(&VaultExecRequest::list()).await?;
    if !ok
        || list.value.is_some()
        || list.error.is_some()
        || !list.items.as_ref().is_some_and(|items| {
            items
                .iter()
                .all(|i| !i.id.trim().is_empty() && !i.name.trim().is_empty())
        })
    {
        return Err("invalid vault list response".into());
    }
    // Never choose an item from the user's vault implicitly.
    if let Some(item) = item {
        let (ok, reply) = helper
            .exchange(&VaultExecRequest::resolve(item, &field))
            .await?;
        if !ok || reply.items.is_some() || reply.error.is_some() {
            return Err("vault resolve failed".into());
        }
        let value = reply.value.as_deref().ok_or("missing resolved value")?;
        if reply.value_kind == Some(VaultExecValueKind::TotpCode)
            && (!(6..=10).contains(&value.len()) || !value.bytes().all(|c| c.is_ascii_digit()))
        {
            return Err("invalid TOTP code".into());
        }
    }
    if let Some(item) = missing {
        let (_, reply) = helper
            .exchange(&VaultExecRequest::resolve(item, &field))
            .await?;
        if reply.value.is_some()
            || reply.items.is_some()
            || !reply.error.as_ref().is_some_and(|e| e.code == "not_found")
        {
            return Err("expected not_found for missing vault item".into());
        }
    }
    Ok(())
}

use super::socket;
use crate::Result;
use latch_protocol::{
    AgentEnvelope, AgentRequest, AgentResponse, AgentResponsePayload, CapId, DecisionCode,
    MAX_RPC_RESPONSE_BYTES,
};
use std::path::Path;

pub async fn probe(path: &Path, session: &str, cap: Option<&CapId>) -> Result {
    for (id, v, request) in [
        ("status", 1, AgentRequest::Status),
        ("catalog", 1, AgentRequest::Catalog),
        ("leases", 1, AgentRequest::LeaseStatus { lease_id: None }),
        ("unsupported", 2, AgentRequest::Status),
    ] {
        let request = AgentEnvelope {
            v,
            id: id.into(),
            session_id: session.into(),
            request,
        };
        let reply: AgentResponse = socket(path, &request, MAX_RPC_RESPONSE_BYTES).await?;
        if reply.id != id || reply.v != 1 {
            return Err(format!("agent {id}: reply id or version mismatch").into());
        }
        match (id, reply.code, reply.payload) {
            ("status", DecisionCode::Ok, Some(AgentResponsePayload::Status { .. }))
            | ("leases", DecisionCode::Ok, Some(AgentResponsePayload::Leases { .. }))
            | ("unsupported", DecisionCode::Forbidden, None) => (),
            ("catalog", DecisionCode::Ok, Some(AgentResponsePayload::Catalog { entries })) => {
                if cap.is_some_and(|id| !entries.iter().any(|e| &e.id == id)) {
                    return Err("test capability missing from catalog".into());
                }
            }
            _ => return Err(format!("agent {id}: unexpected decision or payload").into()),
        }
    }
    Ok(())
}

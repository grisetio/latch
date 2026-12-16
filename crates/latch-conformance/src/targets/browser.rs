use super::socket;
use crate::Result;
use latch_protocol::{
    BrowserRequest, CaptureCheckRequest, CaptureCheckResponse, FillFailureCode,
    FillFailureResponse, ListForOriginRequest, MAX_NDJSON_LINE_BYTES,
};
use std::path::Path;

pub async fn probe(path: &Path) -> Result {
    // A mismatched frame must fail before any vault lookup or refresh.
    let origin = "https://workstation.example";
    let request = BrowserRequest::ListForOrigin(ListForOriginRequest {
        v: 1,
        id: "mismatch".into(),
        origin: origin.into(),
        frame_origin: "https://other.example".into(),
        session_id: "conformance".into(),
        fields: vec![],
        rp_id: None,
    });
    let err: FillFailureResponse = socket(path, &request, MAX_NDJSON_LINE_BYTES).await?;
    if err.ok || err.v != 1 || err.id != "mismatch" || err.code != FillFailureCode::OriginMismatch {
        return Err("origin.list did not reject a mismatched frame".into());
    }
    let check = BrowserRequest::CaptureCheck(CaptureCheckRequest {
        v: 1,
        id: "check".into(),
        origin: origin.into(),
        frame_origin: origin.into(),
        session_id: "conformance".into(),
    });
    let response: CaptureCheckResponse = socket(path, &check, MAX_NDJSON_LINE_BYTES).await?;
    let (version, id) = match response {
        CaptureCheckResponse::Ok(ok) if ok.max_bytes >= ok.min_bytes => (ok.v, ok.id),
        CaptureCheckResponse::Err(err)
            if matches!(
                err.code,
                FillFailureCode::Locked | FillFailureCode::Denied | FillFailureCode::NeedsApproval
            ) =>
        {
            (err.v, err.id)
        }
        CaptureCheckResponse::Err(_) | CaptureCheckResponse::Ok(_) => {
            return Err("invalid capture.check reply".into());
        }
    };
    if version != 1 || id != "check" {
        return Err("capture.check reply id or version mismatch".into());
    }
    Ok(())
}

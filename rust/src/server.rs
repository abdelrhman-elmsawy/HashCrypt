use axum::{
    extract::Json,
    http::StatusCode,
    routing::{get, post},
    Router,
};
use serde::{Deserialize, Serialize};

use crate::{digest_hex, identify_hash, FORMATS};

#[derive(Debug, Deserialize)]
struct HashRequest {
    algorithm: String,
    value: String,
}

#[derive(Debug, Serialize)]
struct HashResponse {
    algorithm: String,
    digest: String,
}

#[derive(Debug, Serialize)]
struct FormatEntry {
    name: &'static str,
    label: String,
    family: &'static str,
    mode: &'static str,
    candidate_search: bool,
    supports_hashlist: bool,
    candidate_limit: Option<usize>,
}

#[derive(Debug, Serialize)]
struct FormatResponse {
    backend: &'static str,
    formats: Vec<FormatEntry>,
}

#[derive(Debug, Deserialize)]
struct IdentifyRequest {
    value: String,
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({"status": "ok", "backend": "rust"}))
}

async fn formats() -> Json<FormatResponse> {
    Json(FormatResponse {
        backend: "rust",
        formats: FORMATS.iter().copied().map(|name| FormatEntry {
            name,
            label: name.to_ascii_uppercase(),
            family: "digest",
            mode: "digest",
            candidate_search: true,
            supports_hashlist: true,
            candidate_limit: None,
        }).collect(),
    })
}

async fn hash(
    Json(request): Json<HashRequest>,
) -> Result<Json<HashResponse>, (StatusCode, String)> {
    let digest = digest_hex(&request.algorithm, request.value.as_bytes())
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    Ok(Json(HashResponse {
        algorithm: request.algorithm.to_ascii_lowercase(),
        digest,
    }))
}

async fn identify(
    Json(request): Json<IdentifyRequest>,
) -> Json<hashcrypt_rs::Identification> {
    Json(identify_hash(&request.value))
}

pub fn router() -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/api/formats", get(formats))
        .route("/api/hash", post(hash))
        .route("/api/identify", post(identify))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::{to_bytes, Body}, http::Request};
    use tower::ServiceExt;

    #[tokio::test]
    async fn health_and_catalog_endpoints_are_available() {
        let response = router().oneshot(
            Request::builder().uri("/healthz").body(Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["backend"], "rust");
        assert_eq!(value["status"], "ok");

        let response = router().oneshot(
            Request::builder().uri("/api/formats").body(Body::empty()).unwrap()
        ).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["backend"], "rust");
        let formats = value["formats"].as_array().unwrap();
        let md5 = formats.iter().find(|item| item["name"] == "md5").unwrap();
        assert_eq!(md5["family"], "digest");
        assert_eq!(md5["candidate_search"], true);
        assert_eq!(md5["supports_hashlist"], true);
    }
}

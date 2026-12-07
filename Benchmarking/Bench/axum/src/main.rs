//! axum-bench — axum + tokio HTTP baseline for the consolidated battletest.
//!
//! The shared parity route set (/, /json, /payload, /hello/<name>, POST /echo, /health) on axum's
//! router, over the multi-threaded tokio runtime, so every server runs an identical workload under
//! the same load generator. Port from argv[1] (default 8091).

use std::sync::LazyLock;

use axum::body::Bytes;
use axum::extract::{Path, Query};
use axum::http::header::CONTENT_TYPE;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::Router;
use serde::Deserialize;

const TEXT: &str = "text/plain; charset=utf-8";
const JSON: &str = "application/json";

/// 32 × 32 B = 1024 B of compressible text, built once.
static PAYLOAD: LazyLock<String> = LazyLock::new(|| "from-scratch swift http server. ".repeat(32));

#[derive(Deserialize)]
struct Greeting {
    greeting: Option<String>,
}

async fn hello(Path(name): Path<String>, Query(query): Query<Greeting>) -> impl IntoResponse {
    let greeting = query.greeting.unwrap_or_else(|| "Hello".to_owned());
    ([(CONTENT_TYPE, TEXT)], format!("{greeting}, {name}!\n"))
}

#[tokio::main]
async fn main() {
    let port = std::env::args().nth(1).unwrap_or_else(|| "8091".to_owned());
    let app = Router::new()
        .route("/", get(|| async { ([(CONTENT_TYPE, TEXT)], "Hello from the axum baseline.\n") }))
        .route("/health", get(|| async { ([(CONTENT_TYPE, TEXT)], "OK\n") }))
        // The framework-floor parity route: byte-identical on every server in the field.
        .route("/plaintext", get(|| async { ([(CONTENT_TYPE, TEXT)], "Hello, World!") }))
        .route("/json", get(|| async { ([(CONTENT_TYPE, JSON)], r#"{"message":"Hello, World!"}"#) }))
        .route("/payload", get(|| async { ([(CONTENT_TYPE, TEXT)], PAYLOAD.as_str()) }))
        .route("/hello/{name}", get(hello))
        .route("/echo", post(|body: Bytes| async move { ([(CONTENT_TYPE, JSON)], body) }));
    let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{port}")).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

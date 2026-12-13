//! Detached-signature fetch and staging: bounded body, HTTPS/redirect
//! policy, HTML-404 absence vs advertised-URL failures, private temp
//! staging with cleanup on drop.

use axum::Router;
use axum::http::StatusCode;
use axum::response::Redirect;
use axum::routing::get;
use sha2::{Digest, Sha256};
use std::time::Duration;
use updatium::provider::SignatureSource;
use updatium::signature::{MAX_SIGNATURE_BYTES, SignatureFetch, fetch_signature};

async fn spawn(router: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (base, server)
}

fn router() -> Router {
    Router::new()
        .route("/ok", get(|| async { "signature-bytes" }))
        .route(
            "/big",
            get(|| async { vec![b'x'; MAX_SIGNATURE_BYTES + 1] }),
        )
        .route(
            "/error",
            get(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
        )
        .route("/redir", get(|| async { Redirect::temporary("/ok") }))
        .route(
            "/to-ftp",
            get(|| async { Redirect::temporary("ftp://127.0.0.1/sig") }),
        )
        .route("/loop", get(|| async { Redirect::temporary("/loop") }))
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(2)).await;
                "late"
            }),
        )
}

#[tokio::test]
async fn fetches_stages_and_cleans_up() {
    let (base, server) = spawn(router()).await;
    let url = url::Url::parse(&format!("{base}/ok")).unwrap();
    let fetched = fetch_signature(
        &url,
        SignatureSource::GithubSibling,
        None,
        true,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    let SignatureFetch::Staged(staged) = fetched else {
        panic!("expected staged signature");
    };
    assert_eq!(staged.source, SignatureSource::GithubSibling);
    assert_eq!(staged.size, b"signature-bytes".len() as u64);
    assert_eq!(
        staged.sha256,
        hex::encode(Sha256::digest(b"signature-bytes"))
    );
    let path = staged.path().to_path_buf();
    assert!(path.exists(), "staged file retained while held");
    assert_eq!(std::fs::read(&path).unwrap(), b"signature-bytes");
    drop(staged);
    assert!(!path.exists(), "staged file deleted on drop");
    server.abort();
}

#[tokio::test]
async fn html_404_is_missing_but_advertised_404_fails() {
    let (base, server) = spawn(router()).await;
    let url = url::Url::parse(&format!("{base}/missing")).unwrap();
    let fetched = fetch_signature(
        &url,
        SignatureSource::HtmlSuffix,
        None,
        true,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    assert!(matches!(fetched, SignatureFetch::Missing));

    let err = fetch_signature(
        &url,
        SignatureSource::GithubSibling,
        None,
        true,
        Duration::from_secs(10),
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("404"), "{err:#}");
    server.abort();
}

#[tokio::test]
async fn server_error_and_oversize_fail_closed() {
    let (base, server) = spawn(router()).await;
    let err = fetch_signature(
        &url::Url::parse(&format!("{base}/error")).unwrap(),
        SignatureSource::ExternalPlugin,
        None,
        true,
        Duration::from_secs(10),
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("500"), "{err:#}");

    let err = fetch_signature(
        &url::Url::parse(&format!("{base}/big")).unwrap(),
        SignatureSource::GithubSibling,
        None,
        true,
        Duration::from_secs(10),
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("exceeds"), "{err:#}");
    server.abort();
}

#[tokio::test]
async fn plain_http_refused_without_opt_in() {
    let (base, server) = spawn(router()).await;
    let err = fetch_signature(
        &url::Url::parse(&format!("{base}/ok")).unwrap(),
        SignatureSource::GithubSibling,
        None,
        false,
        Duration::from_secs(10),
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("non-HTTPS"), "{err:#}");
    server.abort();
}

#[tokio::test]
async fn redirects_followed_within_policy_and_rejected_beyond() {
    let (base, server) = spawn(router()).await;
    let fetched = fetch_signature(
        &url::Url::parse(&format!("{base}/redir")).unwrap(),
        SignatureSource::GithubSibling,
        None,
        true,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    assert!(matches!(fetched, SignatureFetch::Staged(_)));

    let err = fetch_signature(
        &url::Url::parse(&format!("{base}/to-ftp")).unwrap(),
        SignatureSource::GithubSibling,
        None,
        true,
        Duration::from_secs(10),
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("redirect"), "{err:#}");

    let err = fetch_signature(
        &url::Url::parse(&format!("{base}/loop")).unwrap(),
        SignatureSource::GithubSibling,
        None,
        true,
        Duration::from_secs(10),
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("redirect"), "{err:#}");
    server.abort();
}

#[tokio::test]
async fn timeout_fails_closed() {
    let (base, server) = spawn(router()).await;
    let err = fetch_signature(
        &url::Url::parse(&format!("{base}/slow")).unwrap(),
        SignatureSource::GithubSibling,
        None,
        true,
        Duration::from_millis(100),
    )
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("timed out"), "{err:#}");
    server.abort();
}

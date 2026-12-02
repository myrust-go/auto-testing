use crate::client::ZeroRetryS3Client;
use http::StatusCode;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RejoinAdmission {
    ClusterUnavailable,
    ClusterOnly,
    NodeAndClusterReady,
}

/// Observe write quorum and the returning node's S3 admission on the same backend.
/// Cluster health can be green while that node is still finalizing startup.
pub(crate) async fn admission(client: &ZeroRetryS3Client, endpoint_idx: usize) -> RejoinAdmission {
    let (cluster, node) = tokio::join!(
        client.send_unsigned_get(endpoint_idx, "/minio/health/cluster"),
        client.send_unsigned_get(endpoint_idx, "/health/ready"),
    );
    if !cluster.is_ok_and(|response| response.status == StatusCode::OK) {
        RejoinAdmission::ClusterUnavailable
    } else if node.is_ok_and(|response| response.status == StatusCode::OK) {
        RejoinAdmission::NodeAndClusterReady
    } else {
        RejoinAdmission::ClusterOnly
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::HttpProtocolMode, signer::SigV4Signer};
    use axum::{Router, routing::get};
    use std::time::Duration;
    use tokio::{net::TcpListener, task::JoinSet};

    #[tokio::test]
    async fn admission_requires_both_successes_on_the_pinned_backend() {
        let mut servers = JoinSet::new();
        let mut endpoints = Vec::new();
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        for (cluster, node) in [
            (StatusCode::OK, unavailable),
            (unavailable, StatusCode::OK),
            (StatusCode::OK, StatusCode::OK),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            endpoints.push(format!("http://{}", listener.local_addr().unwrap()));
            let app = Router::new()
                .route("/minio/health/cluster", get(move || async move { cluster }))
                .route("/health/ready", get(move || async move { node }));
            servers.spawn(async move { axum::serve(listener, app).await.unwrap() });
        }
        let client = ZeroRetryS3Client::new(
            &endpoints,
            SigV4Signer::new("test", "test", "us-east-1"),
            HttpProtocolMode::Http1,
            false,
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(
            admission(&client, 1).await,
            RejoinAdmission::ClusterUnavailable
        );
        assert_eq!(admission(&client, 0).await, RejoinAdmission::ClusterOnly);
        assert_eq!(
            admission(&client, 2).await,
            RejoinAdmission::NodeAndClusterReady
        );
    }
}

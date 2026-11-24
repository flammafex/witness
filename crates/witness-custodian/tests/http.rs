use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};
use witness_custodian::OperatorFetch;
use witness_evidence::{EvidenceError, Fetch};

async fn serve_once(request_line: &'static str, response: Vec<u8>) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/configured", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            assert!(request.len() < 8192, "HTTP request headers are too long");
            request.push(socket.read_u8().await.unwrap());
        }
        let headers = String::from_utf8(request).unwrap().to_ascii_lowercase();
        assert!(headers.starts_with(request_line), "{headers}");
        if request_line.starts_with("post ") {
            assert!(headers.contains("\r\ncontent-type: application/timestamp-query\r\n"));
            let mut body = [0; 3];
            socket.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"DER");
        }
        // The client can close the socket as soon as it sees a limit.
        let _ = socket.write_all(&response).await;
    });
    (url, server)
}

fn fetch_error(error: EvidenceError) -> String {
    match error {
        EvidenceError::Fetch(reason) => reason,
        other => panic!("expected a fetch error, got {other}"),
    }
}

#[tokio::test]
async fn fetches_only_configured_http_endpoints_and_does_not_follow_redirects() {
    let (crl, server) = serve_once(
        "get /configured http/1.1\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ncrl".to_vec(),
    )
    .await;
    let (tsa, redirect) = serve_once(
        "post /configured http/1.1\r\n",
        b"HTTP/1.1 303 See Other\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n".to_vec(),
    )
    .await;
    assert!(OperatorFetch::new("file:///etc/passwd", &[]).is_err());
    let fetch = OperatorFetch::new(&tsa, std::slice::from_ref(&crl)).unwrap();
    assert!(fetch_error(fetch.get(&tsa).await.unwrap_err()).contains("not configured"));
    assert!(
        fetch_error(fetch.post_timestamp_query(&crl, b"DER").await.unwrap_err())
            .contains("not configured")
    );
    assert_eq!(fetch.get(&crl).await.unwrap(), b"crl");
    assert!(
        fetch_error(fetch.post_timestamp_query(&tsa, b"DER").await.unwrap_err())
            .contains("HTTP status 303")
    );
    server.await.unwrap();
    redirect.await.unwrap();
}

#[tokio::test]
async fn rejects_oversized_content_length_and_streamed_body() {
    let limit = 1024 * 1024;
    let crl_headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        10 * limit + 1
    );
    let (crl, crl_server) =
        serve_once("get /configured http/1.1\r\n", crl_headers.into_bytes()).await;
    let mut chunked_body = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
        limit + 1
    )
    .into_bytes();
    chunked_body.extend(vec![b'X'; limit + 1]);
    chunked_body.extend_from_slice(b"\r\n0\r\n\r\n");
    let (tsa, tsa_server) = serve_once("post /configured http/1.1\r\n", chunked_body).await;
    let fetch = OperatorFetch::new(&tsa, std::slice::from_ref(&crl)).unwrap();
    assert!(fetch_error(fetch.get(&crl).await.unwrap_err()).contains("10485760-byte limit"));
    assert!(
        fetch_error(fetch.post_timestamp_query(&tsa, b"DER").await.unwrap_err())
            .contains("1048576-byte limit")
    );
    crl_server.await.unwrap();
    tsa_server.await.unwrap();
}

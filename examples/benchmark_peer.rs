//! Local origin and HTTP CONNECT node for scripts/rust_bench.py.
//! No request can leave loopback; even CONNECT always reaches our own origin.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{bail, Context};
use hyper::body::Bytes;
use hyper::service::{make_service_fn, service_fn};
use hyper::{Body, Method, Request, Response, Server, StatusCode};
use rand::RngCore;
use tokio::net::TcpStream;

fn response(status: StatusCode, body: impl Into<Body>) -> Response<Body> {
    Response::builder().status(status).body(body.into()).unwrap()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let size: u64 = args.next().context("missing payload size in MiB")?.parse()?;
    let ready = PathBuf::from(args.next().context("missing ready file")?);
    if size == 0 || args.next().is_some() {
        bail!("usage: benchmark_peer <size-MiB> <ready-file>");
    }
    let length = size.checked_mul(1024 * 1024).context("payload too large")?;
    // Reuse an incompressible block in memory, keeping disk and Python out of
    // the measured data path. Neither this origin nor the node compresses it.
    let mut block = vec![0u8; 256 * 1024];
    rand::thread_rng().fill_bytes(&mut block);
    let block = Bytes::from(block);
    let node_connections = Arc::new(AtomicU64::new(0));

    let origin = Server::try_bind(&"127.0.0.1:0".parse()?)?;
    let origin_addr = origin.local_addr();
    let origin_count = node_connections.clone();
    let origin = origin.tcp_nodelay(true).serve(make_service_fn(move |_| {
        let block = block.clone();
        let count = origin_count.clone();
        async move {
            Ok::<_, Infallible>(service_fn(move |req: Request<Body>| {
                let block = block.clone();
                let count = count.clone();
                async move {
                    let reply = match (req.method(), req.uri().path()) {
                        (&Method::GET, "/health") => response(StatusCode::OK, "ready"),
                        (&Method::GET, "/stats") => response(
                            StatusCode::OK,
                            serde_json::json!({
                                "node_connections": count.load(Ordering::Relaxed),
                            })
                            .to_string(),
                        ),
                        (&Method::GET, "/payload.bin") => {
                            let (mut sender, body) = Body::channel();
                            tokio::spawn(async move {
                                let mut remaining = length;
                                while remaining > 0 {
                                    let n = remaining.min(block.len() as u64) as usize;
                                    if sender.send_data(block.slice(..n)).await.is_err() {
                                        break;
                                    }
                                    remaining -= n as u64;
                                }
                            });
                            Response::builder()
                                .header("content-length", length.to_string())
                                .header("content-type", "application/octet-stream")
                                .body(body)
                                .unwrap()
                        }
                        _ => response(StatusCode::NOT_FOUND, "not found"),
                    };
                    Ok::<_, Infallible>(reply)
                }
            }))
        }
    }));

    let node = Server::try_bind(&"127.0.0.1:0".parse()?)?;
    let node_addr = node.local_addr();
    let node = node.tcp_nodelay(true).serve(make_service_fn(move |_| {
        let count = node_connections.clone();
        async move {
            Ok::<_, Infallible>(service_fn(move |req| {
                connect(req, origin_addr, count.clone())
            }))
        }
    }));
    std::fs::write(
        ready,
        serde_json::json!({
            "origin_port": origin_addr.port(),
            "node_port": node_addr.port(),
        })
        .to_string(),
    )?;
    tokio::try_join!(origin, node)?;
    Ok(())
}

async fn connect(
    req: Request<Body>,
    origin: SocketAddr,
    count: Arc<AtomicU64>,
) -> Result<Response<Body>, Infallible> {
    let expected = format!("bench.invalid:{}", origin.port());
    if req.method() != Method::CONNECT
        || req.uri().authority().map(|a| a.as_str()) != Some(expected.as_str())
    {
        return Ok(response(StatusCode::BAD_REQUEST, "unexpected CONNECT target"));
    }
    let mut upstream = match TcpStream::connect(origin).await {
        Ok(stream) => stream,
        Err(error) => return Ok(response(StatusCode::BAD_GATEWAY, error.to_string())),
    };
    let _ = upstream.set_nodelay(true);
    count.fetch_add(1, Ordering::Relaxed);
    tokio::spawn(async move {
        if let Ok(mut downstream) = hyper::upgrade::on(req).await {
            if let Err(error) = tokio::io::copy_bidirectional_with_sizes(
                &mut downstream,
                &mut upstream,
                256 * 1024,
                256 * 1024,
            )
            .await
            {
                eprintln!("benchmark node relay: {error}");
            }
        }
    });
    Ok(response(StatusCode::OK, Body::empty()))
}

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::windows::named_pipe::ClientOptions;
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinSet;

const MAX_FRAME_SIZE: usize = 64 * 1024 * 1024;
const EVENT_CAPACITY: usize = 256;
static EVENTS: Mutex<Option<Arc<EventSink>>> = Mutex::new(None);

#[derive(Default)]
struct EventQueues {
    state: VecDeque<Vec<u8>>,
    priority: VecDeque<Vec<u8>>,
    bulk: VecDeque<Vec<u8>>,
    priority_streak: usize,
}

#[derive(Default)]
struct EventSink {
    queues: Mutex<EventQueues>,
    ready: Notify,
}

pub(crate) fn emit_event(event: &str) {
    let sink = EVENTS.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let Some(sink) = sink else { return };
    let Ok(event) = serde_json::from_str::<Value>(event) else { return };
    let kind = event.get("type").and_then(Value::as_str).unwrap_or("").to_owned();
    let is_state = matches!(kind.as_str(), "loaded" | "geoUpdate" | "routeChanged");
    let bytes = serde_json::to_vec(&json!({"method": "message", "arguments": [event]}));
    let Ok(bytes) = bytes else { return };
    let mut queues = sink.queues.lock().unwrap_or_else(|e| e.into_inner());
    let queue = if is_state {
        &mut queues.state
    } else if matches!(kind.as_str(), "log" | "request" | "requestTraffic" | "dns") {
        &mut queues.bulk
    } else {
        &mut queues.priority
    };
    if queue.len() == EVENT_CAPACITY {
        if is_state || kind == "dns" { return; }
        queue.pop_front();
    }
    queue.push_back(bytes);
    drop(queues);
    sink.ready.notify_one();
}

impl EventSink {
    async fn next(&self) -> Vec<u8> {
        loop {
            let notified = self.ready.notified();
            {
                let mut queues = self.queues.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(event) = queues.state.pop_front() {
                    return event;
                }
                if queues.priority_streak >= 8 || queues.priority.is_empty() {
                    if let Some(event) = queues.bulk.pop_front() {
                        queues.priority_streak = 0;
                        return event;
                    }
                }
                if let Some(event) = queues.priority.pop_front() {
                    queues.priority_streak += 1;
                    return event;
                }
            }
            notified.await;
        }
    }
}

async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0; 4];
    if reader.read(&mut header[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut header[1..]).await?;
    let length = u32::from_le_bytes(header) as usize;
    if length > MAX_FRAME_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "IPC frame exceeds 64 MiB"));
    }
    let mut payload = vec![0; length];
    reader.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

async fn write_frame(writer: &mut (impl AsyncWrite + Unpin), payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "IPC frame exceeds 64 MiB"));
    }
    writer.write_all(&(payload.len() as u32).to_le_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await
}

async fn read_calls(
    mut reader: impl AsyncRead + Unpin,
    responses: mpsc::Sender<Vec<u8>>,
) -> anyhow::Result<()> {
    let mut pending = JoinSet::new();
    while let Some(payload) = read_frame(&mut reader).await? {
        while pending.len() >= 64 {
            pending.join_next().await;
        }
        while pending.try_join_next().is_some() {}
        let responses = responses.clone();
        pending.spawn(async move {
            let response = tokio::task::spawn_blocking(move || crate::mobile::invoke(&payload)).await?;
            responses.send(response).await?;
            Ok::<_, anyhow::Error>(())
        });
    }
    Ok(())
}

pub async fn run(address: &str) -> anyhow::Result<()> {
    let pipe = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match ClientOptions::new().open(address) {
                Ok(pipe) => break Ok(pipe),
                Err(error) if error.raw_os_error() == Some(231) || error.kind() == io::ErrorKind::NotFound => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) => break Err(error),
            }
        }
    }).await.context("timed out connecting to Skyward")??;
    let sink = Arc::new(EventSink::default());
    *EVENTS.lock().unwrap_or_else(|e| e.into_inner()) = Some(sink.clone());
    let (reader, mut writer) = tokio::io::split(pipe);
    let (responses, mut received) = mpsc::channel::<Vec<u8>>(64);
    let write = async {
        loop {
            let payload = tokio::select! {
                response = received.recv() => match response {
                    Some(response) => response,
                    None => return Ok::<_, io::Error>(()),
                },
                event = sink.next() => event,
            };
            write_frame(&mut writer, &payload).await?;
        }
    };
    let result = tokio::select! {
        result = read_calls(reader, responses) => result,
        result = write => result.map_err(Into::into),
        result = tokio::signal::ctrl_c() => result.map_err(Into::into),
    };
    *EVENTS.lock().unwrap_or_else(|e| e.into_inner()) = None;
    tokio::task::spawn_blocking(crate::mobile::shutdown_runtime).await?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn framing_preserves_fragmented_payload_and_clean_eof() {
        let (mut writer, mut reader) = tokio::io::duplex(2);
        let send = tokio::spawn(async move {
            write_frame(&mut writer, br#"{"id":"42","result":true}"#).await.unwrap();
        });
        assert_eq!(read_frame(&mut reader).await.unwrap().unwrap(), br#"{"id":"42","result":true}"#);
        send.await.unwrap();
        assert!(read_frame(&mut reader).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn framing_rejects_oversized_and_truncated_frames() {
        let header = (MAX_FRAME_SIZE as u32 + 1).to_le_bytes();
        assert_eq!(read_frame(&mut &header[..]).await.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(read_frame(&mut &[3u8, 0, 0, 0, 1][..]).await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }
}

//! The WebSocket commands of the peer (RFC 6455; RFC 8441 over `h2c`).
//!
//! The server accepts a WebSocket handshake on any path and sends
//! [`BODY`] as a text message first. On [`GREETING_PATH`] it then closes
//! normally, which is what a client that cannot send (curl) checks; on any
//! other path it sends every text and binary message back until the
//! client closes. Other requests get the answer of the HTTP server.
//!
//! The server chooses [`SUBPROTOCOL`] when the client offers it, and no
//! subprotocol otherwise, and declines every extension, such as
//! `permessage-deflate` (RFC 7692 §5), by naming none.
//!
//! The client parses its `ws://` URL as a WebSocket URI (RFC 6455 §3; the
//! harness gives it a well-known URI, RFC 8307), offers
//! [`UNKNOWN_SUBPROTOCOL`] and then [`SUBPROTOCOL`], and fails unless the
//! server chose the latter. It sends [`MESSAGE`], expects the greeting and
//! then the echo, closes normally, waits for the server's close frame and
//! prints the greeting. It sends first
//! because Apache httpd's RFC 8441 proxy (`H2WebSockets`, 2.4.72) may
//! hold the server's first message until the client sends one.

use std::process::ExitCode;

use whitetext::client::Client;
use whitetext::websocket::{Accept, CloseCode, Event, Message, Options, WebSocket};
use whitetext::ws::uri::WebSocketUri;
use whitetext::{Body, Request, Response, ResponseHead, StatusCode};

use crate::{BODY, CLIENT_TIMEOUT};

/// The message the client sends, unlike the greeting so that the echo
/// shows which way each went.
const MESSAGE: &str = "whitetext-e2e client\n";

/// The path on which the server closes right after its greeting.
pub(crate) const GREETING_PATH: &str = "/greeting";

/// The subprotocol both sides know.
const SUBPROTOCOL: &str = "whitetext-e2e";

/// A subprotocol the client prefers but the server does not know.
const UNKNOWN_SUBPROTOCOL: &str = "whitetext-e2e-unknown";

/// Runs the client against `url` (`ws://`), over `h2c` with RFC 8441 when
/// `h2c` is set, and prints the greeting, a newline and the HTTP version of
/// the handshake's response.
pub(crate) async fn client(h2c: bool, url: &str) -> ExitCode {
    let client = Client::builder().http2_prior_knowledge(h2c).build();
    match tokio::time::timeout(CLIENT_TIMEOUT, exchange(&client, url)).await {
        Err(_) => {
            eprintln!("no closed WebSocket within {CLIENT_TIMEOUT:?}");
            ExitCode::FAILURE
        }
        Ok(Err(error)) => {
            eprintln!("WebSocket failed: {error}");
            ExitCode::FAILURE
        }
        Ok(Ok((greeting, version))) => {
            let version = version.trim_start_matches("HTTP/");
            print!("{greeting}\n{version}");
            ExitCode::SUCCESS
        }
    }
}

/// The greeting, echo and closing handshake of the client.
async fn exchange(client: &Client, url: &str) -> Result<(String, String), String> {
    let uri = WebSocketUri::parse(url.as_bytes())
        .map_err(|error| format!("invalid WebSocket URL `{url}`: {error}"))?;
    let options = Options::default().protocols([UNKNOWN_SUBPROTOCOL, SUBPROTOCOL]);
    let (mut socket, response) = client
        .websocket_with(uri.request_head(), options)
        .await
        .map_err(|error| format!("handshake: {error}"))?;
    let version = response.version.as_str().to_owned();
    if socket.protocol() != Some(SUBPROTOCOL) {
        return Err(format!(
            "subprotocol {:?}, expected {SUBPROTOCOL:?}",
            socket.protocol()
        ));
    }
    socket
        .send_text(MESSAGE)
        .await
        .map_err(|error| format!("send: {error}"))?;
    let greeting = text(&mut socket).await?;
    let echo = text(&mut socket).await?;
    if echo != MESSAGE {
        return Err(format!("echo {echo:?}, expected {MESSAGE:?}"));
    }
    socket
        .close(Some((CloseCode::NORMAL, "")))
        .await
        .map_err(|error| format!("close: {error}"))?;
    loop {
        match socket.recv().await {
            Some(Ok(Event::Close { code, .. })) if code == CloseCode::NORMAL => {}
            Some(Ok(Event::Close { code, reason })) => {
                return Err(format!("closed with {code:?} {reason:?}"));
            }
            Some(Ok(_)) => {}
            Some(Err(error)) => return Err(format!("closing: {error}")),
            None => return Ok((greeting, version)),
        }
    }
}

/// The next text message, skipping pings and pongs.
async fn text(socket: &mut WebSocket) -> Result<String, String> {
    loop {
        match socket.recv().await {
            Some(Ok(Event::Message(Message::Text(text)))) => return Ok(text),
            Some(Ok(Event::Message(Message::Binary(_)))) => {
                return Err("binary message, expected text".to_owned());
            }
            Some(Ok(Event::Close { code, reason })) => {
                return Err(format!("closed with {code:?} {reason:?}"));
            }
            Some(Err(error)) => return Err(format!("receive: {error}")),
            None => return Err("closed".to_owned()),
            // Pings and pongs.
            Some(Ok(_)) => {}
        }
    }
}

/// Accepts a WebSocket handshake, or answers like the HTTP server.
pub(crate) async fn answer(request: Request<Body>) -> Response<Body> {
    if !Accept::is_websocket(&request.head) {
        return crate::answer(request).await;
    }
    let path = request
        .head
        .path
        .as_ref()
        .map(|path| path.path().to_owned());
    eprintln!(
        "WebSocket {} {} {}",
        request.method(),
        path.as_deref().unwrap_or(""),
        request.head.version,
    );
    let offered = request
        .head
        .headers
        .get("sec-websocket-extensions")
        .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned());
    if let Some(offered) = offered {
        eprintln!("declining WebSocket extensions: {offered}");
    }
    let accept = match Accept::read(request) {
        Ok(accept) => accept,
        Err(refusal) => return refusal,
    };
    let protocol = accept.protocols().any(|p| p == SUBPROTOCOL);
    let (response, upgrade) = match accept.accept(protocol.then_some(SUBPROTOCOL)) {
        Ok(accepted) => accepted,
        Err(error) => {
            eprintln!("cannot accept: {error}");
            let head = ResponseHead::new(StatusCode::INTERNAL_SERVER_ERROR);
            return Response::new(head, Body::empty());
        }
    };
    let greeting_only = path.as_deref() == Some(GREETING_PATH);
    tokio::spawn(async move {
        match upgrade.await {
            Ok(socket) => {
                if let Err(error) = serve(socket, greeting_only).await {
                    eprintln!("WebSocket failed: {error}");
                }
            }
            Err(error) => eprintln!("WebSocket not established: {error}"),
        }
    });
    response
}

/// Greets, then closes or echoes until the client closes.
async fn serve(mut socket: WebSocket, greeting_only: bool) -> Result<(), whitetext::Error> {
    socket.send_text(BODY).await?;
    if greeting_only {
        socket.close(None).await?;
    }
    while let Some(event) = socket.recv().await {
        let event = match event {
            // curl leaves without answering the close frame.
            Err(error) if greeting_only => {
                eprintln!("closed after the greeting: {error}");
                return Ok(());
            }
            event => event?,
        };
        match event {
            Event::Message(message) => socket.send(message).await?,
            Event::Close { code, reason } => eprintln!("closed: {code:?} {reason:?}"),
            // Pings and pongs.
            _ => {}
        }
    }
    Ok(())
}

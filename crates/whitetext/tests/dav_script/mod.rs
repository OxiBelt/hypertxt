//! A scripted HTTP server for the WebDAV client tests: it answers with
//! canned responses, in order, and records the requests it sees.

// Each test crate that includes this module uses a part of it.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use whitetext::client::Client;
use whitetext::server::Server;
use whitetext::webdav::DavClient;
use whitetext::{
    Body, HeaderName, HeaderValue, Method, Request, Response, ResponseHead, StatusCode,
};

/// A request as the server saw it.
#[derive(Debug)]
pub(crate) struct Seen {
    pub(crate) method: Method,
    pub(crate) path: String,
    pub(crate) fields: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl Seen {
    pub(crate) fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A canned answer: status, fields and body.
pub(crate) type Answer = (u16, Vec<(&'static str, String)>, String);

/// Canned answers, given in order, and the requests seen.
#[derive(Default)]
pub(crate) struct Script {
    answers: Mutex<VecDeque<Answer>>,
    seen: Mutex<Vec<Seen>>,
}

impl Script {
    pub(crate) fn answer(&self, status: u16, fields: &[(&'static str, &str)], body: &str) {
        let fields = fields.iter().map(|(n, v)| (*n, (*v).to_owned())).collect();
        self.answers
            .lock()
            .unwrap()
            .push_back((status, fields, body.to_owned()));
    }

    /// The number of requests seen.
    pub(crate) fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    pub(crate) fn last(&self) -> Seen {
        self.seen.lock().unwrap().pop().unwrap()
    }
}

pub(crate) async fn start() -> (DavClient, Arc<Script>, String) {
    let script = Arc::new(Script::default());
    let shared = script.clone();
    let server = Server::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", server.local_addr().unwrap());
    tokio::spawn(server.serve(move |request: Request<Body>| {
        let script = shared.clone();
        async move {
            let (head, body) = request.into_parts();
            let body = body.collect().await.unwrap();
            script.seen.lock().unwrap().push(Seen {
                method: head.method.clone(),
                path: head.path.unwrap().as_str().to_owned(),
                fields: head
                    .headers
                    .iter()
                    .map(|(n, v)| (n.as_str().to_owned(), v.to_str().unwrap().to_owned()))
                    .collect(),
                body,
            });
            let (status, fields, body) = script.answers.lock().unwrap().pop_front().unwrap();
            let mut head = ResponseHead::new(StatusCode::from_u16(status).unwrap());
            for (name, value) in fields {
                head.headers.append(
                    HeaderName::from_static(name),
                    HeaderValue::from_vec(value.into_bytes()).unwrap(),
                );
            }
            Response::new(head, Body::full(body))
        }
    }));
    (DavClient::new(Client::new()), script, base)
}

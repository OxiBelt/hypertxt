//! Processing of received frames.

use super::fields;
use super::stream::{Half, Stream};
use super::{Connection, ConnectionError, Event, PartialBlock, Role, State};
use crate::frame::{
    self, Continuation, Data, ErrorCode, Frame, FrameError, FrameType, GoAway, Headers,
    MAX_WINDOW_SIZE, PREFACE, Ping, RstStream, SettingId, SettingsFrame, StreamId, WindowUpdate,
};
use crate::hpack::DecodeError;
use whitetext_core::Method;

/// What a received frame's stream identifier refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lookup {
    /// A stream in the table.
    Known,
    /// A stream that was never opened (RFC 9113 §5.1 "idle").
    Idle,
    /// A stream that is closed; `recent` if this endpoint reset it lately,
    /// so that frames in flight are expected.
    Closed { recent: bool },
}

impl Connection {
    /// Processes bytes received from the peer.
    ///
    /// Events are queued for [`poll_event`](Self::poll_event), and answers
    /// (acknowledgements, window updates, resets) for
    /// [`pending_transmit`](Self::pending_transmit). On a connection error,
    /// `GOAWAY` is queued, the error is returned, and every later call
    /// returns it again: send what is pending, then close the transport.
    pub fn recv(&mut self, data: &[u8]) -> Result<(), ConnectionError> {
        if let Some(err) = &self.error {
            return Err(err.clone());
        }
        self.recv_buf.extend_from_slice(data);
        let buf = core::mem::take(&mut self.recv_buf);
        let mut pos = 0;
        let result = self.process(&buf, &mut pos);
        if self.state != State::Closed {
            self.recv_buf = buf;
            self.recv_buf.drain(..pos);
        }
        result
    }

    fn process(&mut self, buf: &[u8], pos: &mut usize) -> Result<(), ConnectionError> {
        if self.state == State::AwaitingPreface {
            let n = buf.len().min(PREFACE.len());
            if buf[..n] != PREFACE[..n] {
                return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "invalid connection preface"));
            }
            if n < PREFACE.len() {
                return Ok(());
            }
            *pos = n;
            self.state = State::AwaitingSettings;
        }
        while let Some((len, frame)) = frame::decode_frame(&buf[*pos..], self.config.max_frame_size)
        {
            let frame_type = FrameType(buf[*pos + 3]);
            *pos += len;
            match frame {
                Ok(frame) => self.on_frame(frame)?,
                Err(FrameError::Connection { code, reason }) => {
                    return Err(self.fail(code, reason));
                }
                Err(FrameError::Stream {
                    stream_id, code, ..
                }) => self.on_frame_stream_error(stream_id, frame_type, code)?,
            }
            if self.state == State::Closed {
                break;
            }
        }
        Ok(())
    }

    fn lookup(&self, id: StreamId) -> Lookup {
        if self.streams.contains_key(&id) {
            return Lookup::Known;
        }
        let opened = if self.is_local(id) {
            id.value() < self.next_local_id
        } else {
            id <= self.last_peer_id
        };
        // Streams the peer opened after our GOAWAY are ignored, with
        // everything sent on them (RFC 9113 §6.8).
        let ignored = !self.is_local(id) && self.goaway_sent.is_some_and(|last| id > last);
        if opened {
            Lookup::Closed {
                recent: ignored
                    || self.recently_closed_set.get(&id) == Some(&super::Closure::Local),
            }
        } else {
            Lookup::Idle
        }
    }

    /// A frame that is invalid on its own for a stream (a `PRIORITY` frame
    /// of the wrong size or depending on its stream, a `WINDOW_UPDATE` of
    /// 0): reset the stream if it is open or idle. An idle stream can only
    /// get `PRIORITY` (RFC 9113 §5.1).
    fn on_frame_stream_error(
        &mut self,
        id: StreamId,
        frame_type: FrameType,
        code: ErrorCode,
    ) -> Result<(), ConnectionError> {
        if self.state == State::AwaitingSettings || self.partial.is_some() {
            return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "unexpected frame"));
        }
        match self.lookup(id) {
            Lookup::Known => self.stream_error(id, code),
            Lookup::Idle if frame_type == FrameType::PRIORITY => self.stream_error(id, code),
            Lookup::Idle => Err(self.fail(ErrorCode::PROTOCOL_ERROR, "frame on an idle stream")),
            // A closed stream is gone.
            Lookup::Closed { .. } => Ok(()),
        }
    }

    fn on_frame(&mut self, frame: Frame<'_>) -> Result<(), ConnectionError> {
        if self.state == State::AwaitingSettings
            && !matches!(frame, Frame::Settings(s) if !s.is_ack())
        {
            return Err(self.fail(
                ErrorCode::PROTOCOL_ERROR,
                "first frame of the peer is not SETTINGS",
            ));
        }
        if let Some(partial) = &self.partial {
            // RFC 9113 §6.10: a field block is a contiguous sequence of
            // frames on one stream.
            let expected = partial.stream_id;
            return match frame {
                Frame::Continuation(c) if c.stream_id == expected => self.on_continuation(c),
                _ => Err(self.fail(ErrorCode::PROTOCOL_ERROR, "field block interrupted")),
            };
        }
        match frame {
            Frame::Data(d) => self.on_data(d),
            Frame::Headers(h) => self.on_headers(h),
            // Priority signals are ignored (RFC 9113 §5.3.2).
            Frame::Priority(_) => Ok(()),
            #[cfg(any(feature = "priority", feature = "alt-svc", feature = "origin-frame"))]
            Frame::Unknown(u) => self.on_extension_frame(u),
            #[cfg(not(any(feature = "priority", feature = "alt-svc", feature = "origin-frame")))]
            Frame::Unknown(_) => Ok(()),
            Frame::RstStream(r) => self.on_rst_stream(r),
            Frame::Settings(s) => self.on_settings(s),
            Frame::PushPromise(_) => Err(self.fail(
                ErrorCode::PROTOCOL_ERROR,
                "PUSH_PROMISE received with push disabled",
            )),
            Frame::Ping(p) => self.on_ping(p),
            Frame::GoAway(g) => self.on_goaway(g),
            Frame::WindowUpdate(w) => self.on_window_update(w),
            Frame::Continuation(_) => Err(self.fail(
                ErrorCode::PROTOCOL_ERROR,
                "CONTINUATION without a field block",
            )),
        }
    }

    fn count_empty(&mut self, empty: bool) -> Result<(), ConnectionError> {
        if !empty {
            self.empty_frames = 0;
            return Ok(());
        }
        self.empty_frames = self.empty_frames.saturating_add(1);
        if self.empty_frames > self.config.max_empty_frames {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "too many empty frames"));
        }
        Ok(())
    }

    fn on_data(&mut self, d: Data<'_>) -> Result<(), ConnectionError> {
        let id = d.stream_id;
        let flow = i64::from(d.flow_controlled_len);
        if flow > self.conn_recv_window {
            return Err(self.fail(
                ErrorCode::FLOW_CONTROL_ERROR,
                "DATA beyond the connection window",
            ));
        }
        self.conn_recv_window -= flow;
        self.count_empty(d.data.is_empty() && !d.end_stream)?;
        let padding = u64::from(d.flow_controlled_len) - d.data.len() as u64;

        match self.lookup(id) {
            Lookup::Idle => {
                return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "DATA on an idle stream"));
            }
            Lookup::Closed { recent } => {
                self.release_connection(u64::from(d.flow_controlled_len));
                return if recent {
                    Ok(())
                } else {
                    self.stream_error(id, ErrorCode::STREAM_CLOSED)
                };
            }
            Lookup::Known => {}
        }
        let Some(s) = self.streams.get_mut(&id) else {
            return Ok(());
        };
        if s.reset || s.recv != Half::Open {
            let code = match (s.reset, s.recv) {
                (true, _) => None,
                (false, Half::Idle) => Some(ErrorCode::PROTOCOL_ERROR),
                (false, _) => Some(ErrorCode::STREAM_CLOSED),
            };
            self.release_connection(u64::from(d.flow_controlled_len));
            return match code {
                Some(code) => self.stream_error(id, code),
                None => Ok(()),
            };
        }
        if flow > s.recv_window {
            self.release_connection(u64::from(d.flow_controlled_len));
            return self.stream_error(id, ErrorCode::FLOW_CONTROL_ERROR);
        }
        s.recv_window -= flow;
        // Padding is released at once.
        s.unannounced = s
            .unannounced
            .saturating_add(u32::try_from(padding).unwrap_or(u32::MAX));
        // A response that cannot have content must not get any (RFC 9110
        // §9.3.2, §15.3.5, §15.4.5).
        // Its content-length describes the content it would have had.
        s.received_len = s.received_len.saturating_add(d.data.len() as u64);
        let length_ok = if s.no_content {
            d.data.is_empty()
        } else {
            match s.expected_len {
                Some(expected) if d.end_stream => s.received_len == expected,
                Some(expected) => s.received_len <= expected,
                None => true,
            }
        };
        s.unreleased += d.data.len() as u64;
        if d.end_stream {
            s.recv = Half::Closed;
        }
        self.release_connection(padding);
        self.announce_stream(id);
        if !length_ok {
            // RFC 9113 §8.1.1: content-length must match the data.
            return self.stream_error(id, ErrorCode::PROTOCOL_ERROR);
        }
        if !d.data.is_empty() || d.end_stream {
            self.push_event(Event::Data {
                stream_id: id,
                data: d.data.to_vec(),
                end_stream: d.end_stream,
            });
        }
        if d.end_stream {
            self.on_stream_progress(id);
        }
        Ok(())
    }

    /// Counts a stream that completed normally and forgets it when done.
    pub(super) fn on_stream_progress(&mut self, id: StreamId) {
        if let Some(s) = self.streams.get(&id)
            && !s.reset
            && !s.refused
            && s.is_closed()
        {
            self.completed_streams = self.completed_streams.saturating_add(1);
        }
        self.collect(id);
    }

    fn on_headers(&mut self, h: Headers<'_>) -> Result<(), ConnectionError> {
        let partial = PartialBlock {
            stream_id: h.stream_id,
            end_stream: h.end_stream,
            self_dependent: h.priority.is_some_and(|p| p.dependency == h.stream_id),
            block: h.fragment.to_vec(),
            empty_continuations: 0,
        };
        if partial.block.len() > self.config.max_field_block_size {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "field block too large"));
        }
        if h.end_headers {
            self.on_field_block(partial)
        } else {
            self.partial = Some(partial);
            Ok(())
        }
    }

    fn on_continuation(&mut self, c: Continuation<'_>) -> Result<(), ConnectionError> {
        let Some(mut partial) = self.partial.take() else {
            return Ok(());
        };
        if c.fragment.is_empty() && !c.end_headers {
            partial.empty_continuations = partial.empty_continuations.saturating_add(1);
            if partial.empty_continuations > self.config.max_empty_frames {
                return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "too many empty frames"));
            }
        }
        if partial.block.len() + c.fragment.len() > self.config.max_field_block_size {
            return Err(self.fail(ErrorCode::ENHANCE_YOUR_CALM, "field block too large"));
        }
        partial.block.extend_from_slice(c.fragment);
        if c.end_headers {
            self.on_field_block(partial)
        } else {
            self.partial = Some(partial);
            Ok(())
        }
    }

    /// Decodes a whole field block, then applies it to its stream.
    fn on_field_block(&mut self, p: PartialBlock) -> Result<(), ConnectionError> {
        let id = p.stream_id;
        let limit = self.config.max_header_list_size as usize;
        let decoded = match self.decoder.decode(&p.block, limit) {
            Ok(fields) => Ok(fields),
            Err(DecodeError::HeaderListTooLarge) => Err(()),
            Err(e) => return Err(self.fail(ErrorCode::COMPRESSION_ERROR, &e.to_string())),
        };
        let opens = !self.is_local(id) && self.lookup(id) == Lookup::Idle;
        if opens {
            return self.on_new_stream(id, p, decoded);
        }
        match self.lookup(id) {
            Lookup::Idle => {
                return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "HEADERS on an idle stream"));
            }
            Lookup::Closed { recent: true } => return Ok(()),
            // A peer stream id below one it used that is not among the
            // recently closed streams, most likely never used: an
            // unexpected stream identifier (RFC 9113 §5.1.1).
            Lookup::Closed { recent: false }
                if !self.is_local(id) && !self.recently_closed_set.contains_key(&id) =>
            {
                return Err(self.fail(
                    ErrorCode::PROTOCOL_ERROR,
                    "HEADERS on a stream that is not recently closed",
                ));
            }
            Lookup::Closed { recent: false } => {
                return Err(self.fail(ErrorCode::STREAM_CLOSED, "HEADERS on a closed stream"));
            }
            Lookup::Known => {}
        }
        let Some(s) = self.streams.get(&id) else {
            return Ok(());
        };
        if s.reset {
            return Ok(());
        }
        if p.self_dependent {
            return self.stream_error(id, ErrorCode::PROTOCOL_ERROR);
        }
        if s.recv == Half::Closed {
            return self.stream_error(id, ErrorCode::STREAM_CLOSED);
        }
        let Ok(fields) = decoded else {
            return self.stream_error(id, ErrorCode::PROTOCOL_ERROR);
        };
        if self.role == Role::Client && !s.final_response {
            self.on_response(id, fields, p.end_stream)
        } else {
            self.on_trailers(id, fields, p.end_stream)
        }
    }

    fn on_new_stream(
        &mut self,
        id: StreamId,
        p: PartialBlock,
        decoded: Result<Vec<crate::hpack::HeaderField>, ()>,
    ) -> Result<(), ConnectionError> {
        if self.role == Role::Client {
            return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "server opened a stream"));
        }
        self.last_peer_id = id;
        #[cfg(feature = "priority")]
        let update = self.take_idle_priority(id);
        // After GOAWAY, newer streams are ignored (RFC 9113 §6.8).
        if self.goaway_sent.is_some() {
            return Ok(());
        }
        if p.self_dependent {
            return self.stream_error(id, ErrorCode::PROTOCOL_ERROR);
        }
        if self.open_streams(Role::Client) >= self.config.max_concurrent_streams {
            // A refusal, not an error of the peer: it may not have seen
            // our settings yet (RFC 9113 §5.1.2).
            let _ = frame::encode_rst_stream(&mut self.send_buf, id, ErrorCode::REFUSED_STREAM);
            self.remember_closed(id, super::Closure::Local);
            return self.note_control(13);
        }
        let mut stream = Stream::new(self.peer.initial_window_size, self.recv_initial_window);
        stream.recv = if p.end_stream {
            Half::Closed
        } else {
            Half::Open
        };
        let Ok(fields) = decoded else {
            // RFC 9113 §10.5.1: answer with 431.
            self.streams.insert(id, stream);
            return self.refuse_too_large(id);
        };
        let extended = self.config.accepts_extended_connect(self.role);
        let parsed = fields::request_head(fields, extended)
            .and_then(|head| Ok((fields::content_length(&head.headers)?, head)));
        let Ok((expected, head)) = parsed else {
            return self.stream_error(id, ErrorCode::PROTOCOL_ERROR);
        };
        // The data of a CONNECT stream is the tunnel's (RFC 9113 §8.5), not
        // content that content-length could describe.
        // content-length in a CONNECT request would describe content it
        // cannot have (RFC 9110 §9.3.6), and a gateway might forward it.
        let tunnel = head.method == Method::CONNECT;
        if expected.is_some_and(|n| n > 0) && (p.end_stream || tunnel) {
            return self.stream_error(id, ErrorCode::PROTOCOL_ERROR);
        }
        stream.expected_len = if tunnel { None } else { expected };
        stream.connect = tunnel;
        stream.head_request = head.method == Method::HEAD;
        self.streams.insert(id, stream);
        #[cfg(feature = "priority")]
        let field = whitetext_core::priority::Priority::of_request(&head.headers);
        self.push_event(Event::Request {
            stream_id: id,
            head,
            end_stream: p.end_stream,
        });
        #[cfg(feature = "priority")]
        self.init_priority(id, field, update);
        Ok(())
    }

    /// Answers a request whose field section is too large with 431 and
    /// resets it if the peer may still send on it. The stream never
    /// reaches the application.
    fn refuse_too_large(&mut self, id: StreamId) -> Result<(), ConnectionError> {
        let status = whitetext_core::StatusCode::from_u16(431).unwrap_or_default();
        let head = whitetext_core::ResponseHead::new(status);
        let before = self.send_buf.len();
        let open = match self.streams.get_mut(&id) {
            Some(s) => {
                s.refused = true;
                s.recv == Half::Open
            }
            None => return Ok(()),
        };
        let _ = self.send_response(id, &head, true);
        if open {
            let _ = frame::encode_rst_stream(&mut self.send_buf, id, ErrorCode::NO_ERROR);
            self.close_reset(id);
        }
        let n = self.send_buf.len() - before;
        self.note_control(n)
    }

    fn on_response(
        &mut self,
        id: StreamId,
        fields: Vec<crate::hpack::HeaderField>,
        end_stream: bool,
    ) -> Result<(), ConnectionError> {
        let head = match fields::response_head(fields) {
            Ok(head) => head,
            Err(_) => return self.stream_error(id, ErrorCode::PROTOCOL_ERROR),
        };
        let Some(s) = self.streams.get_mut(&id) else {
            return Ok(());
        };
        if head.status.is_informational() {
            if end_stream {
                return self.stream_error(id, ErrorCode::PROTOCOL_ERROR);
            }
            self.push_event(Event::Informational {
                stream_id: id,
                head,
            });
            return Ok(());
        }
        let expected = match fields::content_length(&head.headers) {
            Ok(n) => n,
            Err(_) => return self.stream_error(id, ErrorCode::PROTOCOL_ERROR),
        };
        let no_content = s.no_content || matches!(head.status.as_u16(), 204 | 304);
        // A client ignores content-length in a 2xx response to CONNECT: the
        // data that follows is the tunnel's (RFC 9110 §9.3.6).
        let expected = if s.connect && head.status.is_success() {
            None
        } else {
            expected
        };
        if end_stream && !no_content && expected.is_some_and(|n| n > 0) {
            return self.stream_error(id, ErrorCode::PROTOCOL_ERROR);
        }
        s.final_response = true;
        s.tunnel = s.connect && head.status.is_success();
        s.expected_len = expected;
        s.no_content |= no_content;
        s.recv = if end_stream { Half::Closed } else { Half::Open };
        self.push_event(Event::Response {
            stream_id: id,
            head,
            end_stream,
        });
        if end_stream {
            self.on_stream_progress(id);
        }
        Ok(())
    }

    fn on_trailers(
        &mut self,
        id: StreamId,
        fields: Vec<crate::hpack::HeaderField>,
        end_stream: bool,
    ) -> Result<(), ConnectionError> {
        let Some(s) = self.streams.get_mut(&id) else {
            return Ok(());
        };
        let length_ok = s.no_content || s.expected_len.is_none_or(|n| n == s.received_len);
        // A tunnel carries DATA only (RFC 9113 §8.5); a CONNECT request
        // never has trailers.
        let tunnel = s.tunnel || (self.role == Role::Server && s.connect);
        if !end_stream || !length_ok || tunnel {
            return self.stream_error(id, ErrorCode::PROTOCOL_ERROR);
        }
        let Ok(trailers) = fields::trailers(fields) else {
            return self.stream_error(id, ErrorCode::PROTOCOL_ERROR);
        };
        s.recv = Half::Closed;
        self.push_event(Event::Trailers {
            stream_id: id,
            trailers,
        });
        self.on_stream_progress(id);
        Ok(())
    }

    fn on_rst_stream(&mut self, r: RstStream) -> Result<(), ConnectionError> {
        let id = r.stream_id;
        match self.lookup(id) {
            Lookup::Idle => {
                return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "RST_STREAM on an idle stream"));
            }
            Lookup::Closed { .. } => return Ok(()),
            Lookup::Known => {}
        }
        // A peer that opens streams and cancels them before they complete
        // costs this endpoint work for nothing (CVE-2023-44487).
        self.note_cancelled(id)?;
        let Some(s) = self.streams.get(&id) else {
            return Ok(());
        };
        if s.reset {
            return Ok(());
        }
        // A client keeps a complete response that the server follows with
        // a reset, to stop the request body (RFC 9113 §8.1). A server drops
        // a request the application has not taken, and says nothing.
        let (complete, taken) = (s.recv == Half::Closed, s.request_taken);
        let client = self.role == Role::Client;
        if let Some(s) = self.streams.get_mut(&id) {
            s.reset_by_peer = true;
        }
        self.close_reset_keeping(id, client && complete);
        if client || taken {
            self.push_event(Event::Reset {
                stream_id: id,
                error_code: r.error_code,
                remote: true,
            });
        }
        Ok(())
    }

    fn on_settings(&mut self, s: SettingsFrame<'_>) -> Result<(), ConnectionError> {
        if s.is_ack() {
            if !self.settings_acked {
                self.settings_acked = true;
                self.apply_acked_settings();
            }
            return Ok(());
        }
        self.apply_peer_settings(s)?;
        #[cfg(feature = "priority")]
        self.settle_no_rfc7540_priorities();
        self.peer_settings_seen = true;
        frame::encode_settings_ack(&mut self.send_buf);
        if self.state == State::AwaitingSettings {
            self.state = State::Open;
        }
        self.push_event(Event::SettingsChanged);
        self.note_control(frame::FRAME_HEADER_LEN)
    }

    /// Applies the peer's settings to what this endpoint sends.
    pub(super) fn apply_peer_settings(
        &mut self,
        s: SettingsFrame<'_>,
    ) -> Result<(), ConnectionError> {
        for setting in s.iter() {
            match setting.id {
                SettingId::HEADER_TABLE_SIZE => {
                    self.encoder.set_peer_max_table_size(setting.value as usize);
                }
                SettingId::ENABLE_PUSH if self.role == Role::Client && setting.value != 0 => {
                    return Err(self.fail(ErrorCode::PROTOCOL_ERROR, "server enabled push"));
                }
                SettingId::MAX_CONCURRENT_STREAMS => {
                    self.peer.max_concurrent_streams = setting.value;
                }
                SettingId::INITIAL_WINDOW_SIZE => {
                    let delta = i64::from(setting.value) - i64::from(self.peer.initial_window_size);
                    self.peer.initial_window_size = setting.value;
                    let overflow = self.streams.values_mut().any(|st| {
                        st.send_window += delta;
                        st.send_window > i64::from(MAX_WINDOW_SIZE)
                    });
                    if overflow {
                        return Err(self.fail(
                            ErrorCode::FLOW_CONTROL_ERROR,
                            "SETTINGS_INITIAL_WINDOW_SIZE overflows a window",
                        ));
                    }
                }
                SettingId::MAX_FRAME_SIZE => self.peer.max_frame_size = setting.value,
                #[cfg(feature = "priority")]
                SettingId::NO_RFC7540_PRIORITIES => self.on_no_rfc7540_priorities(setting.value)?,
                #[cfg(feature = "extended-connect")]
                SettingId::ENABLE_CONNECT_PROTOCOL => {
                    // RFC 8441 §3: once 1, the setting must stay 1.
                    if self.peer.enable_connect_protocol && setting.value == 0 {
                        return Err(self.fail(
                            ErrorCode::PROTOCOL_ERROR,
                            "SETTINGS_ENABLE_CONNECT_PROTOCOL turned off",
                        ));
                    }
                    self.peer.enable_connect_protocol = setting.value == 1;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Our settings take effect for the peer once it acknowledges them.
    fn apply_acked_settings(&mut self) {
        let new = self.config.initial_window_size;
        let delta = i64::from(new) - i64::from(self.recv_initial_window);
        self.recv_initial_window = new;
        for s in self.streams.values_mut() {
            s.recv_window += delta;
        }
        self.decoder
            .set_max_table_size(self.config.header_table_size as usize);
    }

    fn on_ping(&mut self, p: Ping) -> Result<(), ConnectionError> {
        if p.ack {
            self.push_event(Event::PingAck { payload: p.payload });
            return Ok(());
        }
        frame::encode_ping(&mut self.send_buf, p.payload, true);
        self.note_control(frame::FRAME_HEADER_LEN + 8)
    }

    fn on_goaway(&mut self, g: GoAway<'_>) -> Result<(), ConnectionError> {
        let last = g.last_stream_id;
        // A later GOAWAY may only lower the last stream (RFC 9113 §6.8).
        let last = self.goaway_received.map_or(last, |prev| prev.min(last));
        self.goaway_received = Some(last);
        let refused: Vec<StreamId> = self
            .streams
            .keys()
            .copied()
            .filter(|&id| self.is_local(id) && id > last)
            .collect();
        self.push_event(Event::GoAway {
            last_stream_id: last,
            error_code: g.error_code,
            debug_data: g.debug_data.to_vec(),
        });
        for id in refused {
            if self.streams.get(&id).is_some_and(|s| !s.reset) {
                self.close_reset(id);
                self.push_event(Event::Reset {
                    stream_id: id,
                    error_code: ErrorCode::REFUSED_STREAM,
                    remote: true,
                });
            }
        }
        Ok(())
    }

    fn on_window_update(&mut self, w: WindowUpdate) -> Result<(), ConnectionError> {
        let inc = i64::from(w.increment);
        if w.stream_id.is_zero() {
            self.conn_send_window += inc;
            if self.conn_send_window > i64::from(MAX_WINDOW_SIZE) {
                return Err(self.fail(
                    ErrorCode::FLOW_CONTROL_ERROR,
                    "connection window above 2^31 - 1",
                ));
            }
            return Ok(());
        }
        match self.lookup(w.stream_id) {
            Lookup::Idle => {
                Err(self.fail(ErrorCode::PROTOCOL_ERROR, "WINDOW_UPDATE on an idle stream"))
            }
            Lookup::Closed { .. } => Ok(()),
            Lookup::Known => {
                let Some(s) = self.streams.get_mut(&w.stream_id) else {
                    return Ok(());
                };
                if s.reset {
                    return Ok(());
                }
                s.send_window += inc;
                if s.send_window > i64::from(MAX_WINDOW_SIZE) {
                    return self.stream_error(w.stream_id, ErrorCode::FLOW_CONTROL_ERROR);
                }
                Ok(())
            }
        }
    }
}

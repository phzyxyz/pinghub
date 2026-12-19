// Copyright 2026 Cloudflare, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Modified for Pinghub. Use borrowed bounded task pipes and one response batch.
use crate::task_pipe::{self, Batch};
use futures::future::OptionFuture;
#[cfg(test)]
use futures::FutureExt;
use futures::StreamExt;

use super::*;
use crate::proxy_cache::{range_filter::RangeBodyFilter, ServeFromCache};
use crate::proxy_common::*;
use pingora_cache::CachePhase;
use pingora_core::protocols::http::{
    authority::{raw_target_authority, validate_request_authority},
    custom::CUSTOM_MESSAGE_QUEUE_SIZE,
    v1::common::is_upgrade_req as is_h1_upgrade_req,
};

// Modified for Pinghub. Tokio counts I/O operations, so a hot socket
// moving large bodies may otherwise monopolize its reactor for megabytes.
// Give other ready sockets a turn after one body window. No timer, extra
// task or yielding on the final chunk, small messages or upgraded data.
#[derive(Default)]
struct BulkTurn(usize);

impl BulkTurn {
    #[inline]
    fn due(&mut self, total: usize) -> bool {
        let progress = total.saturating_sub(self.0);
        if progress < 32 * 1024
            || progress < pingora_core::protocols::http::v1::common::bulk_window()
        {
            return false;
        }
        self.0 = total;
        true
    }
}

// Check both sides of the request filters. A method rewrite or removal of
// framing headers must never turn an upload or a tunnel into a serial exchange.
fn simple_request(req: &RequestHeader) -> bool {
    if !matches!(req.method, Method::GET | Method::HEAD) {
        return false;
    }
    // Check normalized keys on both sides of the filters. One bounded
    // walk avoids four negative hash probes on typical bodyless requests.
    if req.headers.keys_len() <= 16 {
        return !req.headers.keys().any(|key| {
            matches!(
                key.as_str(),
                "expect" | "upgrade" | "transfer-encoding" | "content-length"
            )
        });
    }
    !req.headers.contains_key(header::EXPECT)
        && !req.headers.contains_key(header::UPGRADE)
        && !req.headers.contains_key(header::TRANSFER_ENCODING)
        && !req.headers.contains_key(header::CONTENT_LENGTH)
}

fn can_relay_serially(session: &mut Session, req: &RequestHeader) -> bool {
    matches!(
        session.cache.phase(),
        CachePhase::Disabled(NoCacheReason::NeverEnabled)
    ) && !session.upstream_headers_mutated_for_cache()
        && (session.downstream_session.as_http1().is_some()
            || session.downstream_session.is_http2())
        && simple_request(session.req_header())
        && simple_request(req)
        && !session.downstream_session.is_upgrade_req()
        && !is_h1_upgrade_req(req)
        && session.as_mut().is_body_empty()
        && session.as_mut().is_body_done()
        && session.as_ref().get_retry_buffer().is_none()
}

// Only borrow an unambiguous origin-form request. No field that either
// filter might remove or replace may be present. A missing length on a
// body-bearing request must still enter the ordinary framing code.
fn appendable(req: &RequestHeader, has_body: bool) -> bool {
    req.version == Version::HTTP_11
        && req.method != Method::CONNECT
        && req.uri.authority().is_none()
        && req.raw_path().starts_with(b"/")
        && req.headers.contains_key(header::HOST)
        && (!has_body || req.headers.contains_key(header::CONTENT_LENGTH))
        && req.headers.len() <= 32
        && req.headers.len() == req.headers.keys_len()
        && !req.headers.keys().any(|key| {
            h1_needs_sanitizing(key)
                || pingora_http::H1Forwarding::replaces(key)
                || matches!(
                    key.as_str(),
                    "expect" | "x-client-cert-sha256" | "x-client-cert-subject"
                )
        })
}

impl<SV, C> HttpProxy<SV, C>
where
    C: custom::Connector,
{
    pub(crate) async fn proxy_1to1(
        &self,
        session: &mut Session,
        client_session: &mut HttpSessionV1,
        peer: &HttpPeer,
        ctx: &mut SV::CTX,
    ) -> (bool, bool, Option<Box<Error>>)
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        client_session.read_timeout = peer.options.read_timeout;
        client_session.write_timeout = peer.options.write_timeout;

        // phase 2 send to upstream

        // A filter may opt in to adding fixed, validated fields to the
        // immutable request. No borrowed header crosses the socket write.
        let allow_serial = self.inner.allow_serial_h1();
        let appended = if allow_serial
            && session.downstream_session.as_http1().is_some()
            && matches!(
                session.cache.phase(),
                CachePhase::Disabled(NoCacheReason::NeverEnabled)
            )
            && !session.upstream_headers_mutated_for_cache()
            && !session.upstream_compression.is_enabled()
            && !log::log_enabled!(log::Level::Debug)
        {
            let has_body = !session.is_body_empty();
            if appendable(session.req_header(), has_body) {
                match self.inner.append_only_h1(session, ctx) {
                    Ok(Some(fields)) => {
                        let req = session.req_header();
                        if let Err(e) = validate_request_authority(req) {
                            return (false, true, Some(e.into_in()));
                        }
                        Some(client_session.prepare_forwarded(req, &fields))
                    }
                    Ok(None) => None,
                    Err(e) => return (false, true, Some(e.into_up())),
                }
            } else {
                None
            }
        } else {
            None
        };

        let (serial, prepared) = if let Some(prepared) = appended {
            // Neither the method nor any upgrade or framing field changed.
            session.set_upstream_h1_upgrade_request_status(false);
            let serial = simple_request(session.req_header())
                && !session.downstream_session.is_upgrade_req()
                && session.as_mut().is_body_empty()
                && session.as_mut().is_body_done()
                && session.as_ref().get_retry_buffer().is_none();
            (serial, prepared)
        } else {
            // Pinghub's serial-capable proxy adds seven forwarding fields.
            // Reserve on the copy only, never on the client session.
            let mut req = if allow_serial {
                session.req_header().clone_for_forwarding(7)
            } else {
                session.req_header().clone()
            };
            let authority_policy = AuthorityPolicy::from(session.downstream_session.is_custom());
            let downstream_had_host = req.headers.contains_key(http::header::HOST);
            req.set_version(Version::HTTP_11);

            // H2 requires :authority but not Host; most H1 servers expect Host, so synthesize it when
            // sending an H2 downstream request to an H1 upstream.
            if session.req_header().version == Version::HTTP_2 {
                let result = match authority_policy {
                    AuthorityPolicy::Standard => set_h1_host_from_authority(&mut req),
                    AuthorityPolicy::Custom => set_h1_host_from_authority_if_absent(&mut req),
                };
                if let Err(e) = result {
                    return (false, true, Some(e.into_down()));
                }
            }

            if let Err(e) = sanitize_h1_upstream_request(
                &mut req,
                peer.options.http_upstream_request_policy,
                session.req_header().version == Version::HTTP_11,
            ) {
                return (false, true, Some(e.into_down()));
            }

            if session.cache.enabled() {
                pingora_cache::filters::upstream::request_filter(
                    &mut req,
                    session.cache.maybe_cache_meta(),
                );
                session.mark_upstream_headers_mutated_for_cache();
            }

            match self
                .inner
                .upstream_request_filter(session, &mut req, ctx)
                .await
            {
                Ok(_) => { /* continue */ }
                Err(e) => {
                    return (false, true, Some(e));
                }
            }

            // Reconcile and revalidate after request filters, which can mutate Host, URI, or target.
            if authority_policy.is_standard() {
                if let Err(e) = reconcile_upstream_authority(&mut req) {
                    return (false, true, Some(e.into_in()));
                }
                // A filter may delete Host. Restore it for requests that originally carried one or
                // whose URI or absolute-form target has an authority, without adding a new empty Host
                // to Host-less HTTP/1.0 origin-form.
                let target_has_authority =
                    raw_target_authority(req.raw_path()).authority().is_some();
                if downstream_had_host || req.uri.authority().is_some() || target_has_authority {
                    if let Err(e) = set_h1_host_from_authority(&mut req) {
                        return (false, true, Some(e.into_in()));
                    }
                }
                if let Err(e) = validate_request_authority(&req) {
                    // The final filter-produced request is invalid, so classify this as internal.
                    return (false, true, Some(e.into_in()));
                }
            }

            if let Err(e) = finalize_h1_upstream_request_framing(&mut req, !session.is_body_empty())
            {
                return (false, true, Some(e));
            }

            session.set_upstream_h1_upgrade_request_status(is_h1_upgrade_req(&req));

            session.upstream_compression.request_filter(&req);

            debug!("Sending header to upstream {:?}", req);

            let serial = allow_serial && can_relay_serially(session, &req);
            (serial, client_session.prepare_owned(Box::new(req)))
        };
        let mut prepared = match prepared {
            Ok(header) => header,
            Err(e) => return (false, false, Some(e.into_up())),
        };
        // The header parser has already initialized the body reader in
        // is_body_empty. Never wait for the next read or consume a retry.
        // Expect, upgrades and transfer coding are excluded by appendable.
        let buffered = !serial
            && self.inner.allow_buffered_h1()
            && matches!(session.req_header().method, Method::POST | Method::PUT | Method::PATCH)
            && session.downstream_session.as_http1()
                .and_then(|s| s.complete_preread())
                .is_some_and(|n| prepared.can_include(n));
        if buffered {
            session.as_mut().enable_retry_buffering();
            let mut body = match session.downstream_session.read_request_body().await {
                Ok(body) => body,
                Err(e) => return (false, false, Some(e.into_down())),
            };
            if let Err(e) = self.filter_request_chunk(session, &mut body, true, ctx).await {
                return (false, false, Some(e));
            }
            if let Err(e) = client_session.include_body(&mut prepared, body.as_deref().unwrap_or_default()) {
                return (false, false, Some(e.into_in()));
            }
        }
        match client_session.write_prepared(prepared).await {
            Ok(_) => { /* Continue */ }
            Err(e) => {
                return (false, false, Some(e.into_up()));
            }
        }

        if serial || buffered {
            session.as_mut().enable_retry_buffering();
            return match self.relay_response(session, client_session, ctx, buffered).await {
                Ok((down, up)) => (down, up, None),
                Err(e) => (false, false, Some(e)),
            };
        }

        // Keep both bounded queues and both halves of the duplex state
        // machine out of the ordinary response-only request future.
        Box::pin(self.relay_duplex(session, client_session, ctx)).await
    }

    async fn relay_response(
        &self,
        session: &mut Session,
        client: &mut HttpSessionV1,
        ctx: &mut SV::CTX,
        buffered: bool,
    ) -> Result<(bool, bool)>
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        let mut data = None;
        if !buffered {
            self.filter_request_chunk(session, &mut data, true, ctx).await?;
        }
        send_body_to1(client, Some(HttpTask::Body(data, true))).await?;

        let mut cache = ServeFromCache::new();
        let mut range = RangeBodyFilter::new();
        let mut state = ResponseStateMachine::new();
        let mut download = BulkTurn::default();
        loop {
            // Keep the normal close/reset and pipelining checks while the
            // upstream is pending. Neither branch reads through a raw socket.
            let result = tokio::select! {
                task = client.read_serial_response_task() => task,
                idle = session.downstream_session.read_body_or_idle(true) => {
                    idle.map_err(|e| e.into_down())?;
                    return Err(Error::explain(InvalidHTTPHeader, "unexpected request body").into_down());
                }
            };
            let first = result.unwrap_or_else(|e| HttpTask::Failed(e.into_up()));
            // Coalesce the first ready, fixed-length payload with its header.
            // Never wait for a body to flush headers or read past a boundary.
            let pair = matches!(&first, HttpTask::Header(h, false)
                if !h.status.is_informational() && h.headers.contains_key(header::CONTENT_LENGTH));
            let second = if pair {
                client.ready_serial_body()
            } else {
                None
            };
            let mut tasks = match second {
                Some(task) => Batch::Pair([
                    first,
                    task.unwrap_or_else(|e| HttpTask::Failed(e.into_up())),
                ]),
                None => Batch::One(first),
            };
            let last = tasks.tasks().last().expect("batch has at least one task");
            let end = last.is_end();
            let reusable = end && !matches!(last, HttpTask::Failed(_)) && !client.was_upgraded();
            let done = self
                .filter_h1_batch(session, ctx, tasks, &mut cache, &mut range, &mut state)
                .await?;
            // A downstream filter may terminate the response early. Never
            // recycle a connection unless its own parser reached a clean end.
            if done == Some(true) || end {
                return Ok((session.as_mut().finish_body().await.is_ok(), reusable));
            }
            if download.due(client.body_bytes_received()) {
                tokio::task::yield_now().await;
            }
        }
    }

    async fn relay_duplex(
        &self,
        session: &mut Session,
        client_session: &mut HttpSessionV1,
        ctx: &mut SV::CTX,
    ) -> (bool, bool, Option<Box<Error>>)
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        let mut downstream_custom_message_writer = session
            .downstream_session
            .as_custom_mut()
            .and_then(|c| c.take_custom_message_writer());
        // Keep the reader in this caller so it is restored even if retryable
        // upstream errors make try_join! cancel the downstream future.
        let mut downstream_custom_message_reader = match session
            .take_downstream_custom_message_reader(&mut downstream_custom_message_writer)
        {
            Ok(reader) => reader,
            Err(e) => return (false, false, Some(e)),
        };

        let handoff = task_pipe::Handoff::default();
        let (mut queue_upstream, mut queue_downstream) = handoff.pipes();
        let (tx_upstream, rx_upstream) = queue_upstream.split();
        let (tx_downstream, rx_downstream) = queue_downstream.split();

        session.as_mut().enable_retry_buffering();

        // Shared signal so the upstream half can distinguish an expected task-pipe
        // closure (the downstream half finished and dropped rx) from an unexpected one.
        let pipe_state = AtomicU8::new(PipeState::Active as u8);

        // start bi-directional streaming
        let ret = handoff
            .join(
                self.proxy_handle_downstream(
                    session,
                    tx_downstream,
                    rx_upstream,
                    ctx,
                    &mut downstream_custom_message_writer,
                    &mut downstream_custom_message_reader,
                    &pipe_state,
                ),
                self.proxy_handle_upstream(client_session, tx_upstream, rx_downstream, &pipe_state),
            )
            .await;

        if let Some(custom_session) = session.downstream_session.as_custom_mut() {
            if let Some(downstream_custom_message_writer) = downstream_custom_message_writer {
                match custom_session.restore_custom_message_writer(downstream_custom_message_writer)
                {
                    Ok(_) => { /* continue */ }
                    Err(e) => {
                        return (false, false, Some(e));
                    }
                }
            }
            if let Some(downstream_custom_message_reader) = downstream_custom_message_reader {
                match custom_session.restore_custom_message_reader(downstream_custom_message_reader)
                {
                    Ok(_) => { /* continue */ }
                    Err(e) => {
                        return (false, false, Some(e));
                    }
                }
            }
        }

        match ret {
            Ok((downstream_can_reuse, upstream_can_reuse)) => {
                (downstream_can_reuse, upstream_can_reuse, None)
            }
            Err(e) => (false, false, Some(e)),
        }
    }

    pub(crate) async fn proxy_to_h1_upstream(
        &self,
        session: &mut Session,
        client_session: &mut HttpSessionV1,
        reused: bool,
        peer: &HttpPeer,
        ctx: &mut SV::CTX,
    ) -> (bool, bool, Option<Box<Error>>)
    // (reuse_server, reuse_client, error)
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        #[cfg(windows)]
        let raw = client_session.id() as std::os::windows::io::RawSocket;
        #[cfg(unix)]
        let raw = client_session.id();

        let initial_write_pending = client_session.stream().get_write_pending_time();

        if let Err(e) = self
            .inner
            .connected_to_upstream(
                session,
                reused,
                peer,
                raw,
                Some(client_session.digest()),
                ctx,
            )
            .await
        {
            return (false, false, Some(e));
        }

        let (server_session_reuse, client_session_reuse, error) =
            self.proxy_1to1(session, client_session, peer, ctx).await;

        // Record upstream response body bytes received (payload only) for logging consumers.
        let upstream_bytes_total = client_session.body_bytes_received();
        session.set_upstream_body_bytes_received(upstream_bytes_total);

        // Record request body bytes written to the upstream (payload only) for logging consumers.
        // Only HTTP/1.x tracks this; see `Session::upstream_body_bytes_sent`.
        session.set_upstream_body_bytes_sent(client_session.body_bytes_sent());

        // Record upstream write pending time for this session only (delta from baseline).
        let current_write_pending = client_session.stream().get_write_pending_time();
        let upstream_write_pending = current_write_pending.saturating_sub(initial_write_pending);
        session.set_upstream_write_pending_time(upstream_write_pending);

        (server_session_reuse, client_session_reuse, error)
    }

    async fn proxy_handle_upstream(
        &self,
        client_session: &mut HttpSessionV1,
        tx: task_pipe::Sender<'_>,
        mut rx: task_pipe::Receiver<'_>,
        pipe_state: &AtomicU8,
    ) -> Result<bool>
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        let mut request_done = false;
        let mut response_done = false;
        let mut upstream_can_reuse = true;
        let mut send_error = None;
        let mut upgraded = false;

        let mut upload = BulkTurn::default();
        /* duplex mode, wait for either to complete */
        while !request_done || !response_done {
            tokio::select! {
                res = client_session.read_response_task(), if !response_done => {
                    match res {
                        Ok(task) => {
                            response_done = task.is_end();
                            if !upgraded && client_session.was_upgraded() {
                                // upgrade can only happen once
                                upgraded = true;
                                if send_error.is_none() {
                                    // continue receiving from downstream after body mode change
                                    request_done = false;
                                }
                            }
                            let type_str = task.type_str();
                            let result = tx.send(task)
                                .await.or_err_with(
                                    InternalError,
                                    || format!("Failed to send upstream task {type_str}{} to pipe",
                                        if response_done { " (end)" } else {""})
                                );
                            // If the request is upgraded, the downstream pipe can early exit
                            // when the downstream connection is closed.
                            // In that case, this function should ignore that the pipe is closed.
                            // So that this function could read the rest events from rx including
                            // the closure, then exit.
                            if result.is_err() && !client_session.was_upgraded() {
                                if PipeState::is_downstream_complete(
                                    pipe_state.load(Ordering::Acquire),
                                ) {
                                    // The downstream half finished the response by its own framing
                                    // and dropped the task pipe, so this send failure is benign.
                                    if response_done {
                                        // The whole upstream response was already read off the
                                        // socket. Keep looping so the request side can finish; the
                                        // natural loop exit then decides reuse from both directions
                                        // (the connection is reusable only if the request was also
                                        // fully sent, which a premature response can leave undone).
                                        continue;
                                    }
                                    // We stopped mid-response, so the upstream connection has
                                    // unread bytes and is unsafe to reuse.
                                    return Ok(false);
                                }
                                // The pipe closed but the downstream half did not signal completion:
                                // this is an unexpected closure, so surface the original send error.
                                return Err(result.expect_err("send failure already checked via is_err() above"));
                            }
                        },
                        Err(e) => {
                            // Push the error to downstream and then quit
                            // Don't care if send fails: downstream already gone
                            let _ = tx.send(HttpTask::Failed(send_error.unwrap_or(e).into_up())).await;
                            // A response read error means the HTTP/1 message boundary was not
                            // established successfully, so the connection cannot be reused.
                            return Ok(false)
                        }
                    }
                },

                body = rx.recv(), if !request_done => {
                    // A fast 101 can win the select before we consume the
                    // HTTP end marker. Finish and validate the HTTP writer,
                    // but only upgraded EOF or a dropped sender ends the tunnel.
                    let before_upgrade = upgraded && matches!(&body, Some(HttpTask::Body(_, _)));
                    match send_body_to1(client_session, body).await {
                        Ok(send_done) => {
                            request_done = send_done && !before_upgrade;
                            if !request_done && !client_session.was_upgraded()
                                && upload.due(client_session.body_bytes_sent())
                            {
                                tokio::task::yield_now().await;
                            }
                            // An upgraded request is terminated when either side is done
                            if request_done && client_session.was_upgraded() {
                                response_done = true;
                            }
                        },
                        Err(e) => {
                           warn!("send error, draining read buf: {e}");
                           request_done = true;

                           // Built-in HTTP downstream sessions are expected to reject
                           // incomplete bodies before reaching this state. A downstream
                           // session that does not report such an error or an upstream request
                           // mutation that creates inconsistent framing can still reach it.
                           // A complete response can be forwarded, but the partially written
                           // HTTP/1 request makes this connection unsafe to reuse.
                           upstream_can_reuse = false;
                           send_error = Some(e);
                           continue
                        }
                    }
                },

                else => {
                    // this shouldn't be reached as the while loop would already exit
                    break;
                }
            }
        }

        Ok(upstream_can_reuse)
    }

    #[allow(clippy::too_many_arguments)]
    async fn process_upstream_tasks(
        &self,
        session: &mut Session,
        ctx: &mut SV::CTX,
        initial_task: HttpTask,
        rx: &mut task_pipe::Receiver<'_>,
        serve_from_cache: &mut ServeFromCache,
        range_body_filter: &mut proxy_cache::range_filter::RangeBodyFilter,
        response_state: &mut ResponseStateMachine,
    ) -> Result<Option<bool>>
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        if serve_from_cache.should_discard_upstream() {
            // Serving the cached response and discarding the upstream one; nothing
            // is written downstream this round, so return None and let the caller
            // continue.
            return Ok(None);
        }

        self.filter_h1_batch(
            session,
            ctx,
            rx.batch_or_one(initial_task),
            serve_from_cache,
            range_body_filter,
            response_state,
        )
        .await
    }

    async fn filter_h1_batch(
        &self,
        session: &mut Session,
        ctx: &mut SV::CTX,
        mut tasks: Batch,
        serve_from_cache: &mut ServeFromCache,
        range_body_filter: &mut RangeBodyFilter,
        response_state: &mut ResponseStateMachine,
    ) -> Result<Option<bool>>
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        let mut filtered = 0;
        for slot in tasks.tasks() {
            let mut t = std::mem::replace(slot, HttpTask::Done);
            if session.cache.enabled() && self.revalidate_or_stale(session, &mut t, ctx).await {
                serve_from_cache.enable();
                response_state.enable_cached_response();
                // skip downstream filtering entirely as the 304 will not be sent
                break;
            }
            #[cfg(feature = "upstream_modules")]
            if let HttpTask::Header(header, end_of_stream) = &t {
                self.inner
                    .adjust_upstream_modules(session, header, *end_of_stream, ctx)
                    .await?;
            }
            #[cfg(feature = "upstream_modules")]
            session.upstream_modules_filter_task(&mut t).await?;
            session.upstream_compression.response_filter(&mut t);
            let task = self
                .h1_response_filter(session, t, ctx, serve_from_cache, range_body_filter, false)
                .await?;
            if serve_from_cache.is_miss_header() {
                response_state.enable_cached_response();
            }
            // check error and abort
            // otherwise the error is surfaced via write_response_tasks()
            if !serve_from_cache.should_send_to_downstream() {
                if let HttpTask::Failed(e) = task {
                    return Err(e);
                }
            }
            *slot = task;
            filtered += 1;
        }

        if !serve_from_cache.should_send_to_downstream() {
            // TODO: need to derive response_done from filtered tasks in case downstream failed already
            return Ok(None);
        }

        match &mut tasks {
            Batch::One(_) if filtered == 0 => tasks = Batch::Many(Vec::new()),
            Batch::Pair(_) if filtered < 2 => {
                let mut list = tasks.into_vec();
                list.truncate(filtered);
                tasks = Batch::Many(list);
            }
            Batch::Many(list) => list.truncate(filtered),
            _ => {}
        }
        let response_done = session.write_response_batch(tasks).await?;

        Ok(Some(response_done))
    }

    // todo use this function to replace bidirection_1to2()
    // returns whether this server (downstream) session can be reused
    #[allow(clippy::too_many_arguments)]
    async fn proxy_handle_downstream(
        &self,
        session: &mut Session,
        tx: task_pipe::Sender<'_>,
        mut rx: task_pipe::Receiver<'_>,
        ctx: &mut SV::CTX,
        downstream_custom_message_writer: &mut Option<Box<dyn CustomMessageWrite>>,
        downstream_custom_message_reader: &mut Option<
            Box<dyn futures::Stream<Item = Result<Bytes>> + Unpin + Send + Sync + 'static>,
        >,
        pipe_state: &AtomicU8,
    ) -> Result<bool>
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        // setup custom message forwarding, if downstream supports it
        let (
            mut downstream_custom_read,
            mut downstream_custom_write,
            downstream_custom_message_custom_forwarding,
            mut downstream_custom_message_inject_rx,
        ) = if downstream_custom_message_writer.is_some() {
            let (inject_tx, inject_rx) = mpsc::channel::<Bytes>(CUSTOM_MESSAGE_QUEUE_SIZE);
            (true, true, Some(inject_tx), Some(inject_rx))
        } else {
            (false, false, None, None)
        };

        if let Some(custom_forwarding) = downstream_custom_message_custom_forwarding {
            // Custom handles are owned by the caller so an early error here still
            // lets the caller restore them before retrying another upstream.
            self.inner
                .custom_forwarding(session, ctx, None, custom_forwarding)
                .await?;
        }

        let mut downstream_state = DownstreamStateMachine::new(session.as_mut().is_body_done());

        let buffer = session.as_ref().get_retry_buffer();

        // retry, send buffer if it exists or body empty
        if buffer.is_some() || session.as_mut().is_body_empty() {
            let send_permit = tx
                .reserve()
                .await
                .or_err(InternalError, "reserving body pipe")?;
            self.send_body_to_pipe(
                session,
                buffer,
                downstream_state.is_done(),
                send_permit,
                ctx,
            )
            .await?;
        }

        let mut response_state = ResponseStateMachine::new();

        // these two below can be wrapped into an internal ctx
        // use cache when upstream revalidates (or TODO: error)
        let mut serve_from_cache = proxy_cache::ServeFromCache::new();
        let mut range_body_filter = proxy_cache::range_filter::RangeBodyFilter::new();

        let mut next_upstream_task: Option<HttpTask> = None;

        /* duplex mode without caching
         * Read body from downstream while reading response from upstream
         * If response is done, only read body from downstream
         * If request is done, read response from upstream while idling downstream (to close quickly)
         * If both are done, quit the loop
         *
         * With caching + but without partial read support
         * Similar to above, cache admission write happen when the data is write to downstream
         *
         * With caching + partial read support
         * A. Read upstream response and write to cache
         * B. Read data from cache and send to downstream
         * If B fails (usually downstream close), continue A.
         * If A fails, exit with error.
         * If both are done, quit the loop
         * Usually there is no request body to read for cacheable request
         */
        while !downstream_state.is_done()
            || !response_state.is_done()
            || downstream_custom_read && !downstream_state.is_errored()
            || downstream_custom_write
        {
            // reserve tx capacity ahead to avoid deadlock, see below

            let send_permit = tx.try_reserve();

            // Use optional futures to allow using optional channels in select branches
            let custom_inject_rx_recv: OptionFuture<_> = downstream_custom_message_inject_rx
                .as_mut()
                .map(|rx| rx.recv())
                .into();
            let custom_reader_next: OptionFuture<_> = downstream_custom_message_reader
                .as_mut()
                .map(|reader| reader.next())
                .into();

            // partial read support, this check will also be false if cache is disabled.
            let support_cache_partial_read =
                session.cache.support_streaming_partial_write() == Some(true);
            let upgraded = session.was_upgraded();

            tokio::select! {
                // only try to send to pipe if there is capacity to avoid deadlock
                // Otherwise deadlock could happen if both upstream and downstream are blocked
                // on sending to their corresponding pipes which are both full.
                body = session.downstream_session.read_body_or_idle(downstream_state.is_done()),
                    if downstream_state.can_poll() && send_permit.is_ok() => {

                    debug!("downstream event");
                    let body = match body {
                        Ok(b) => b,
                        Err(e) => {
                            let wait_for_cache_fill = (!serve_from_cache.is_on() && support_cache_partial_read)
                                || serve_from_cache.is_miss();
                            if wait_for_cache_fill {
                                // ignore downstream error so that upstream can continue to write cache
                                downstream_state.to_errored();
                                if !self.inner.suppress_proxy_warn_log(
                                    session,
                                    ctx,
                                    &e,
                                    ProxyWarnLogContext::DownstreamCache,
                                ) {
                                    warn!(
                                        "Downstream Error ignored during caching: {}, {}",
                                        e,
                                        self.inner.request_summary(session, ctx)
                                    );
                                }
                                // This will not be treated as a final error, but we should signal to
                                // downstream session regardless
                                session.downstream_session.on_proxy_failure(e);
                                continue;
                           } else {
                                return Err(e.into_down());
                           }
                        }
                    };
                    // If the request is websocket, `None` body means the request is closed.
                    // Set the response to be done as well so that the request completes normally.
                    if body.is_none() && session.was_upgraded() {
                        response_state.maybe_set_upstream_done(true);
                    }
                    // TODO: consider just drain this if serve_from_cache is set
                    let is_body_done = session.is_body_done();
                    let request_done = self.send_body_to_pipe(
                        session,
                        body,
                        is_body_done,
                        send_permit.unwrap(), // safe because we checked is_ok()
                        ctx,
                    )
                    .await?;
                    downstream_state.maybe_finished(request_done);
                },

                _ = tx.reserve(), if downstream_state.is_reading() && send_permit.is_err() => {
                    // If tx is closed, the upstream has already finished its job.
                    downstream_state.maybe_finished(tx.is_closed());
                    debug!("waiting for a body permit, upstream closed {}", tx.is_closed());
                     /* No permit, wait on more capacity to avoid starving.
                     * Otherwise this select only blocks on rx, which might send no data
                     * before the entire body is uploaded.
                     * once more capacity arrives we just loop back
                     */
                },

                // Handle buffered upstream task from previous iteration
                task = async { next_upstream_task.take() }, if next_upstream_task.is_some() => {
                    debug!("buffered upstream event: {:?}", task);
                    if let Some(t) = task {
                        let Some(response_done) = self.process_upstream_tasks(
                            session,
                            ctx,
                            t,
                            &mut rx,
                            &mut serve_from_cache,
                            &mut range_body_filter,
                            &mut response_state,
                        ).await? else {
                            // nothing sent downstream e.g. serve_from_cache
                            continue;
                        };
                        response_state.maybe_set_upstream_done(response_done);
                        // unsuccessful upgrade response may force the request done
                        downstream_state.maybe_finished(session.is_body_done());
                    } else {
                        debug!("empty upstream event");
                        response_state.maybe_set_upstream_done(true);
                    }
                },

                task = rx.recv(), if !response_state.upstream_done() && next_upstream_task.is_none() => {
                    debug!("upstream event: {:?}", task);
                    if let Some(t) = task {
                        let upgraded = session.was_upgraded();
                        let Some(response_done) = self.process_upstream_tasks(
                            session,
                            ctx,
                            t,
                            &mut rx,
                            &mut serve_from_cache,
                            &mut range_body_filter,
                            &mut response_state,
                        ).await? else {
                            // nothing sent downstream e.g. serve_from_cache
                            continue;
                        };
                        if !upgraded && session.was_upgraded() && downstream_state.can_poll() {
                            // TODO: write can happen async now
                            // just upgraded, the downstream state should be reset to continue to
                            // poll body
                            trace!("reset downstream state on upgrade");
                            downstream_state.reset();
                        }
                        response_state.maybe_set_upstream_done(response_done);
                        // unsuccessful upgrade response (or end of upstream upgraded conn,
                        // which forces the body reader to complete) may force the request done
                        downstream_state.maybe_finished(session.is_body_done());
                    } else {
                        debug!("empty upstream event");
                        response_state.maybe_set_upstream_done(true);
                    }
                },

                task = serve_from_cache.next_http_task(&mut session.cache, &mut range_body_filter, upgraded),
                    if !response_state.cached_done()
                        && !downstream_state.is_errored()
                        && serve_from_cache.is_on()
                        && !session.has_pending_downstream_tasks() => { // backpressure: don't queue if pending writes

                    let task = self.h1_response_filter(session, task?, ctx,
                        &mut serve_from_cache,
                        &mut range_body_filter, true).await?;
                    debug!("serve_from_cache task {task:?}");

                    if session.downstream_session.supports_proxy_task_api() {
                        session.send_downstream_proxy_task(task).await?;
                    } else {
                        match session.write_response_tasks(vec![task]).await {
                            Ok(b) => response_state.maybe_set_cache_done(b),
                            Err(e) => if serve_from_cache.is_miss() {
                                // give up writing to downstream but wait for upstream cache write to finish
                                downstream_state.to_errored();
                                response_state.maybe_set_cache_done(true);
                                if !self.inner.suppress_proxy_warn_log(
                                    session,
                                    ctx,
                                    &e,
                                    ProxyWarnLogContext::DownstreamCache,
                                ) {
                                    warn!(
                                        "Downstream Error ignored during caching: {}, {}",
                                        e,
                                        self.inner.request_summary(session, ctx)
                                    );
                                }
                                // This will not be treated as a final error, but we should signal to
                                // downstream session regardless
                                session.downstream_session.on_proxy_failure(e);
                                continue;
                            } else {
                                return Err(e);
                            }
                        }
                        // A storage error can disable cache between cached_done
                        // being set and here; disable() drops the enabled_ctx so
                        // finish_hit_handler would panic without this guard.
                        if response_state.cached_done() && session.cache.enabled() {
                            if let Err(e) = session.cache.finish_hit_handler().await {
                                warn!("Error during finish_hit_handler: {}", e);
                            }
                        }
                    }
                }

                // Write queued downstream proxy tasks while also polling for upstream tasks.
                // This allows cache writes to continue even when downstream is stalled.
                //
                // "Gate" branch: ready(()) resolves immediately, so the guard controls
                // whether we enter. This is not a busy-loop because every path through
                // the inner select either (a) drains all pending tasks via
                // write_downstream_proxy_tasks (making the guard false), (b) observes a
                // downstream write error (making downstream_state errored and the guard false),
                // (c) stores an upstream task in next_upstream_task (making the guard false), or
                // (d) blocks on real I/O inside the nested select.
                _ = std::future::ready(()),
                    if !downstream_state.is_errored()
                        && session.has_pending_downstream_tasks()
                        && next_upstream_task.is_none() => {
                    tokio::select! {
                        // Try to write downstream proxy tasks (cancel-safe)
                        write_result = session.write_downstream_proxy_tasks() => {
                            match write_result {
                                Ok(end) => {
                                    response_state.maybe_set_cache_done(end);
                                    // See enabled() guard comment above.
                                    if response_state.cached_done() && session.cache.enabled() {
                                        if let Err(e) = session.cache.finish_hit_handler().await {
                                            warn!("Error during finish_hit_handler: {}", e);
                                        }
                                    }
                                }
                                Err(e) => if serve_from_cache.is_miss() {
                                    // give up writing to downstream but wait for upstream cache write to finish
                                    downstream_state.to_errored();
                                    response_state.maybe_set_cache_done(true);
                                    if !self.inner.suppress_proxy_warn_log(
                                        session,
                                        ctx,
                                        &e,
                                        ProxyWarnLogContext::DownstreamCache,
                                    ) {
                                        warn!(
                                            "Downstream write error ignored during caching: {}, {}",
                                            e,
                                            self.inner.request_summary(session, ctx)
                                        );
                                    }
                                    // This will not be treated as a final error, but we should signal to
                                    // downstream session regardless
                                    session.downstream_session.on_proxy_failure(e);
                                } else {
                                    return Err(e);
                                }
                            }
                        }

                        // Also poll for upstream tasks - if we get one, cancel the write and handle it.
                        // Only poll if there is no buffered task already waiting to be processed.
                        upstream_task = rx.recv(), if !response_state.upstream_done() && serve_from_cache.is_on() && next_upstream_task.is_none() => {
                            if let Some(t) = upstream_task {
                                // Store this upstream task to be processed next iteration
                                next_upstream_task = Some(t);
                                continue;
                            } else {
                                response_state.maybe_set_upstream_done(true);
                            }
                        }
                    }
                }

                data = custom_reader_next, if downstream_custom_read && !downstream_state.is_errored()  => {
                    let Some(data) = data.flatten() else {
                        downstream_custom_read = false;
                        continue;
                    };

                    let data = match data {
                        Ok(data) => data,
                        Err(err) =>  {
                            warn!("downstream_custom_message_reader got error: {err}");
                            downstream_custom_read = false;
                            continue;
                        },
                    };

                    self.inner
                        .downstream_custom_message_proxy_filter(session, data, ctx, true) // true, because it's the last hop for downstream proxying
                        .await?;
                },

                data = custom_inject_rx_recv, if downstream_custom_write => {
                    match data.flatten() {
                        Some(data) => {
                            if let Some(ref mut custom_writer) = downstream_custom_message_writer {
                                custom_writer.write_custom_message(data).await?
                            }
                        },
                        None => {
                            downstream_custom_write = false;
                            if let Some(ref mut custom_writer) = downstream_custom_message_writer {
                                custom_writer.finish_custom().await?;
                            }
                        },
                    }
                },

                else => {
                    break;
                }
            }
        }

        let mut reuse_downstream = !downstream_state.is_errored();
        if reuse_downstream {
            match session.as_mut().finish_body().await {
                Ok(_) => {
                    debug!("finished sending body to downstream");
                }
                Err(e) => {
                    error!("Error finish sending body to downstream: {}", e);
                    reuse_downstream = false;
                }
            }
        }
        // Signal the upstream half that the downstream half completed cleanly before
        // dropping rx, so a resulting task-pipe closure is treated as benign.
        pipe_state.store(PipeState::DownstreamComplete as u8, Ordering::Release);
        Ok(reuse_downstream)
    }

    async fn h1_response_filter(
        &self,
        session: &mut Session,
        mut task: HttpTask,
        ctx: &mut SV::CTX,
        serve_from_cache: &mut ServeFromCache,
        range_body_filter: &mut RangeBodyFilter,
        from_cache: bool, // are the task from cache already
    ) -> Result<HttpTask>
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        // skip caching if already served from cache
        if !from_cache {
            if let Some(duration) = self.upstream_filter(session, &mut task, ctx).await? {
                trace!("delaying upstream response for {duration:?}");
                time::sleep(duration).await;
            }

            if let HttpTask::Header(header, _) = &task {
                reject_mismatched_h1_upgrade_101(session, header, "h1_upstream_filter")
                    .map_err(|e| e.into_up())?;
            }

            // cache the original response before any downstream transformation
            // requests that bypassed cache still need to run filters to see if the response has become cacheable
            if session.cache.enabled() || session.cache.bypassing() {
                if let Err(e) = self
                    .cache_http_task(session, &task, ctx, serve_from_cache)
                    .await
                {
                    session.cache.disable(NoCacheReason::StorageError);
                    if serve_from_cache.is_miss_body() {
                        // if the response stream cache body during miss but write fails, it has to
                        // give up the entire request
                        return Err(e);
                    } else {
                        // otherwise, continue processing the response
                        warn!(
                            "Fail to cache response: {}, {}",
                            e,
                            self.inner.request_summary(session, ctx)
                        );
                    }
                }
            }

            if !serve_from_cache.should_send_to_downstream() {
                return Ok(task);
            }
        } // else: cached/local response, no need to trigger upstream filters and caching

        // normally max file size is tracked in cache_http_task filters (when cache enabled),
        // we will track it in these filters before sending to downstream on specific conditions
        // when cache is disabled
        let track_max_cache_size = matches!(
            session.cache.phase(),
            CachePhase::Disabled(NoCacheReason::PredictedResponseTooLarge)
        );

        let res = match task {
            HttpTask::Header(mut header, end) => {
                /* Downstream revalidation/range, only needed when cache modified headers because otherwise origin
                 * will handle it */
                if session.upstream_headers_mutated_for_cache() {
                    self.downstream_response_conditional_filter(
                        serve_from_cache,
                        session,
                        &mut header,
                        ctx,
                    );
                    if !session.ignore_downstream_range {
                        let range_type = self.inner.range_header_filter(session, &mut header, ctx);
                        range_body_filter.set(range_type);
                    }
                }

                // TODO: just set version to Version::HTTP_11 unconditionally here,
                // (with another todo being an option to faithfully proxy the <1.1 responses)
                // as we are already trying to mutate this for HTTP/1.1 downstream reuse

                /* Convert HTTP 1.0 style response to chunked encoding so that we don't
                 * have to close the downstream connection */
                // these status codes / method cannot have body, so no need to add chunked encoding
                let no_body = session.req_header().method == http::method::Method::HEAD
                    || matches!(header.status.as_u16(), 204 | 304);
                if !no_body
                    && !header.status.is_informational()
                    && header
                        .headers
                        .get(http::header::TRANSFER_ENCODING)
                        .is_none()
                    && header.headers.get(http::header::CONTENT_LENGTH).is_none()
                    && !end
                {
                    // Upgrade the http version to 1.1 because 1.0/0.9 doesn't support chunked
                    header.set_version(Version::HTTP_11);
                    header.insert_header(http::header::TRANSFER_ENCODING, "chunked")?;
                }

                self.inner
                    .response_filter(session, &mut header, ctx)
                    .await?;
                if !from_cache {
                    // Re-check after response_filter in case it changed the final status to 101.
                    reject_mismatched_h1_upgrade_101(session, &header, "h1_response_filter")
                        .map_err(|e| e.into_in())?;
                }
                Ok(HttpTask::Header(header, end))
            }
            HttpTask::Body(data, end) => {
                if track_max_cache_size {
                    session
                        .cache
                        .track_body_bytes_for_max_file_size(data.as_ref().map_or(0, |d| d.len()));
                }

                // before it can mark it as cacheable again.
                let mut data = range_body_filter.filter_body(data);
                if let Some(duration) = self
                    .inner
                    .response_body_filter(session, &mut data, end, ctx)?
                {
                    trace!("delaying downstream response for {:?}", duration);
                    time::sleep(duration).await;
                }

                Ok(HttpTask::Body(data, end))
            }
            HttpTask::UpgradedBody(mut data, end) => {
                if track_max_cache_size {
                    session
                        .cache
                        .track_body_bytes_for_max_file_size(data.as_ref().map_or(0, |d| d.len()));
                }

                // range doesn't apply to upgraded body
                if let Some(duration) = self
                    .inner
                    .response_body_filter(session, &mut data, end, ctx)?
                {
                    trace!("delaying downstream upgraded response for {:?}", duration);
                    time::sleep(duration).await;
                }

                Ok(HttpTask::UpgradedBody(data, end))
            }
            HttpTask::Trailer(h) => Ok(HttpTask::Trailer(h)), // TODO: support trailers for h1
            HttpTask::Done => Ok(task),
            HttpTask::Failed(_) => Ok(task), // Do nothing just pass the error down
        };
        // On end, check if the response (based on file size) can be considered cacheable again
        if let Ok(task) = res.as_ref() {
            if track_max_cache_size
                && task.is_end()
                && !matches!(task, HttpTask::Failed(_))
                && !session.cache.exceeded_max_file_size()
            {
                session.cache.response_became_cacheable();
            }
        }
        res
    }

    async fn filter_request_chunk(
        &self,
        session: &mut Session,
        data: &mut Option<Bytes>,
        end_of_body: bool,
        ctx: &mut SV::CTX,
    ) -> Result<()>
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        session
            .downstream_modules_ctx
            .request_body_filter(data, end_of_body)
            .await?;

        // TODO: request body filter to have info about upgraded status?
        // (can also check session.was_upgraded())
        self.inner
            .request_body_filter(session, data, end_of_body, ctx)
            .await
    }

    // TODO:: use this function to replace send_body_to2
    async fn send_body_to_pipe(
        &self,
        session: &mut Session,
        mut data: Option<Bytes>,
        end_of_body: bool,
        tx: task_pipe::Permit<'_>,
        ctx: &mut SV::CTX,
    ) -> Result<bool>
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        // None: end of body
        // this var is to signal if downstream finish sending the body, which shouldn't be
        // affected by the request_body_filter
        let end_of_body = end_of_body || data.is_none();

        self.filter_request_chunk(session, &mut data, end_of_body, ctx)
            .await?;

        // the flag to signal to upstream
        let upstream_end_of_body = end_of_body || data.is_none();

        /* It is normal to get 0 bytes because of multi-chunk or request_body_filter decides not to
         * output anything yet.
         * Don't write 0 bytes to the network since it will be
         * treated as the terminating chunk */
        if !upstream_end_of_body && data.as_ref().is_some_and(|d| d.is_empty()) {
            return Ok(false);
        }

        debug!(
            "Read {} bytes body from downstream",
            data.as_ref().map_or(-1, |d| d.len() as isize)
        );

        // upgraded body needs to be marked
        if session.was_upgraded() {
            tx.send(HttpTask::UpgradedBody(data, upstream_end_of_body));
        } else {
            tx.send(HttpTask::Body(data, upstream_end_of_body));
        }

        Ok(end_of_body)
    }
}

pub(crate) async fn send_body_to1(
    client_session: &mut HttpSessionV1,
    recv_task: Option<HttpTask>,
) -> Result<bool> {
    let body_done;

    if let Some(task) = recv_task {
        match task {
            HttpTask::Body(data, end) => {
                body_done = end;
                // A final empty DATA frame is an end marker, not a second
                // body write. finish_body below still validates short writes
                // and emits the sole chunk terminator for chunked upstreams.
                if let Some(d) = data.filter(|bytes| !bytes.is_empty()) {
                    let m = client_session.write_body(&d).await;
                    match m {
                        Ok(m) => match m {
                            Some(n) => {
                                debug!("Write {} bytes body to upstream", n);
                            }
                            None => {
                                warn!("Upstream body is already finished. Nothing to write");
                            }
                        },
                        Err(e) => {
                            return e.into_up().into_err();
                        }
                    }
                }
            }
            HttpTask::UpgradedBody(data, end) => {
                client_session.maybe_upgrade_body_writer();

                body_done = end;
                if let Some(d) = data {
                    let m = client_session.write_body(&d).await;
                    match m {
                        Ok(m) => {
                            match m {
                                Some(n) => {
                                    debug!("Write {} bytes upgraded body to upstream", n);
                                }
                                None => {
                                    warn!("Upstream upgraded body is already finished. Nothing to write");
                                }
                            }
                        }
                        Err(e) => {
                            return e.into_up().into_err();
                        }
                    }
                }
            }
            _ => {
                // should never happen, sender only sends body
                warn!("Unexpected task sent to upstream");
                body_done = true;
                // error here,
                // for client sessions that received upgrade but didn't
                // receive any UpgradedBody,
                // no more data is arriving so we should consider this
                // as downstream finalizing its upgrade payload
                client_session.maybe_upgrade_body_writer();
            }
        }
    } else {
        // sender dropped
        body_done = true;
        // for client sessions that received upgrade but didn't
        // receive any UpgradedBody,
        // no more data is arriving so we should consider this
        // as downstream finalizing its upgrade payload
        client_session.maybe_upgrade_body_writer();
    }

    if body_done {
        match client_session.finish_body().await {
            Ok(_) => {
                debug!("finish sending body to upstream");
                Ok(true)
            }
            Err(e) => e.into_up().into_err(),
        }
    } else {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;

    async fn request(line: &str) -> (Session, tokio::io::DuplexStream) {
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(line.as_bytes()).await.unwrap();
        let mut session = Session::new_h1(Box::new(server) as pingora_core::protocols::Stream);
        assert!(session.read_request().await.unwrap());
        (session, client)
    }

    #[test]
    fn bulk_turns_count_only_fresh_progress() {
        let mut turn = BulkTurn::default();
        assert!(!turn.due(0));
        assert!(!turn.due(65535));
        assert!(turn.due(65537));
        assert!(!turn.due(65537));
        assert!(!turn.due(131072));
        assert!(turn.due(131073));
        assert!(turn.due(usize::MAX));
        assert!(!turn.due(usize::MAX));
    }

    #[tokio::test]
    async fn ready_body_obeys_boundaries_without_waiting_for_fragments() {
        const SIZE: usize = 11220;
        let header = format!("HTTP/1.1 200 OK\r\nContent-Length: {SIZE}\r\n\r\n");
        let body = (0..SIZE).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        for available in [4096 - header.len(), 5000, SIZE, SIZE + 1] {
            let (io, mut sender) = tokio::io::duplex(SIZE * 2);
            let mut upstream = HttpSessionV1::new(Box::new(io));
            sender.write_all(header.as_bytes()).await.unwrap();
            sender
                .write_all(&body[..available.min(SIZE)])
                .await
                .unwrap();
            if available > SIZE {
                sender.write_all(b"!").await.unwrap();
            }
            upstream.read_serial_response_task().await.unwrap();
            let HttpTask::Body(Some(data), end) = upstream.ready_serial_body().unwrap().unwrap()
            else {
                panic!("missing fixed prefix")
            };
            assert_eq!(data.as_ref(), &body[..available.min(SIZE)]);
            assert_eq!(end, available >= SIZE);
            assert_eq!(upstream.body_bytes_received(), data.len());
            if !end {
                assert!(upstream.read_body_bytes().now_or_never().is_none());
                sender.write_all(&body[available..]).await.unwrap();
                let tail = upstream.read_body_bytes().await.unwrap().unwrap();
                assert_eq!(tail.as_ref(), &body[available..]);
            }
            assert!(upstream.is_body_done());
            assert_eq!(upstream.body_bytes_received(), SIZE);
            upstream.respect_keepalive();
            assert_eq!(upstream.reuse().await.is_some(), available <= SIZE);
        }
    }

    #[tokio::test]
    async fn ready_body_keeps_large_and_truncated_responses_streaming() {
        for size in [11220, 65536] {
            let (io, mut sender) = tokio::io::duplex(8192);
            let mut upstream = HttpSessionV1::new(Box::new(io));
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n");
            sender.write_all(head.as_bytes()).await.unwrap();
            sender.write_all(&[1; 5000]).await.unwrap();
            sender.shutdown().await.unwrap();
            upstream.read_serial_response_task().await.unwrap();
            let HttpTask::Body(Some(data), false) = upstream.ready_serial_body().unwrap().unwrap()
            else {
                panic!("missing prefix")
            };
            if size > 16384 {
                assert_eq!(data.len(), 4096 - head.len());
                assert_eq!(
                    upstream.read_body_bytes().await.unwrap().unwrap().len(),
                    5000 - data.len()
                );
            } else {
                assert_eq!(data.len(), 5000);
            }
            assert!(upstream.read_body_bytes().await.is_err());
            assert_eq!(upstream.body_bytes_received(), 5000);
            assert!(upstream.reuse().await.is_none());
        }
    }

    #[tokio::test]
    async fn request_scratch_does_not_leak_into_fragmented_responses() {
        use tokio::io::AsyncReadExt;
        for n in [8, 512, 4096, 8192] {
            let (io, mut origin) = tokio::io::duplex(16384);
            let mut upstream = HttpSessionV1::new(Box::new(io));
            let mut req = RequestHeader::build("GET", b"/orders", None).unwrap();
            let credential = "q".repeat(n);
            req.insert_header("Authorization", credential.as_str())
                .unwrap();
            let size = upstream.write_request_header(Box::new(req)).await.unwrap();
            let mut got = vec![0; size];
            origin.read_exact(&mut got).await.unwrap();
            assert!(got.ends_with(b"\r\n\r\n"));
            assert!(std::str::from_utf8(&got).unwrap().contains(&credential));
            origin
                .write_all(b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200")
                .await
                .unwrap();
            assert!(matches!(
                upstream.read_response_task().await.unwrap(),
                HttpTask::Header(_, false)
            ));
            assert!(upstream.read_response_task().now_or_never().is_none());
            origin
                .write_all(b" OK\r\nContent-Length: 3\r\n\r\nabc")
                .await
                .unwrap();
            let HttpTask::Header(header, false) = upstream.read_response_task().await.unwrap()
            else {
                panic!("expected final header");
            };
            assert_eq!(header.status, 200);
            assert_eq!(
                upstream.get_headers_raw_bytes(),
                b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n".as_slice()
            );
            assert_eq!(
                upstream.read_body_bytes().await.unwrap().unwrap(),
                b"abc".as_slice()
            );
            assert!(upstream.is_body_done());
        }
    }

    #[tokio::test]
    async fn bulk_reads_preserve_excess_and_long_request_headers() {
        let (io, mut sender) = tokio::io::duplex(256 * 1024);
        let mut upstream = HttpSessionV1::new(Box::new(io));
        sender
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 131072\r\n\r\n")
            .await
            .unwrap();
        sender.write_all(&vec![7u8; 131072]).await.unwrap();
        sender.write_all(b"unexpected").await.unwrap();
        sender.shutdown().await.unwrap();
        upstream.read_serial_response_task().await.unwrap();
        let mut total = 0;
        while let Some(bytes) = upstream.read_body_bytes().await.unwrap() {
            assert!(bytes.iter().all(|b| *b == 7));
            total += bytes.len();
        }
        assert_eq!(total, 131072);
        upstream.respect_keepalive();
        assert!(upstream.reuse().await.is_none());

        for size in [1023, 1024, 1025, 4097, 8192] {
            let (mut client, io) = tokio::io::duplex(16384);
            let mut downstream =
                pingora_core::protocols::http::v1::server::HttpSession::new(Box::new(io));
            let input = format!(
                "GET / HTTP/1.1\r\nHost: example.org\r\nX-Long: {}\r\n\r\n",
                "a".repeat(size)
            );
            client.write_all(input.as_bytes()).await.unwrap();
            assert_eq!(downstream.read_request().await.unwrap(), Some(input.len()));
            assert_eq!(
                downstream.req_header().headers["x-long"].as_bytes(),
                vec![b'a'; size]
            );
        }
    }

    #[tokio::test]
    async fn length_reconciliation_survives_inline_and_spilled_headers() {
        for count in [0, 15, 16, 31] {
            let fields = (0..count)
                .map(|i| format!("X-{i}: test\r\n"))
                .collect::<String>();
            for (length, accepted) in [
                ("3", true),
                ("3, 3", true),
                ("3\r\ncontent-length: 3", true),
                ("3, 4", false),
                ("3\r\nCONTENT-LENGTH: 4", false),
                ("+3", false),
                ("18446744073709551616", false),
            ] {
                let (io, mut server) = tokio::io::duplex(4096);
                let mut client = HttpSessionV1::new(Box::new(io));
                let response =
                    format!("HTTP/1.1 200 OK\r\n{fields}Content-Length: {length}\r\n\r\nabc");
                server.write_all(response.as_bytes()).await.unwrap();
                assert_eq!(
                    client.read_response().await.is_ok(),
                    accepted,
                    "{count}, {length}"
                );
                if accepted {
                    assert_eq!(client.read_body_ref().await.unwrap().unwrap(), b"abc");
                    assert!(client.is_body_done());
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn upgraded_activity_shortens_bulk_turns_without_hiding_overrun() {
        let (io, mut server) = tokio::io::duplex(128 * 1024);
        let mut client = HttpSessionV1::new(Box::new(io));
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n")
            .await
            .unwrap();
        client.read_response().await.unwrap();
        client.respect_keepalive();
        assert!(client.will_keepalive());
        server.write_all(&vec![7; 65537]).await.unwrap();
        let (io, mut origin) = tokio::io::duplex(4096);
        let mut upstream = HttpSessionV1::new(Box::new(io));
        let mut req = RequestHeader::build("GET", b"/socket", None).unwrap();
        req.insert_header("Upgrade", "websocket").unwrap();
        req.insert_header("Connection", "Upgrade").unwrap();
        upstream.write_request_header(Box::new(req)).await.unwrap();
        origin.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nhello").await.unwrap();
        upstream.read_response().await.unwrap();
        assert!(!BulkTurn::default().due(32768));
        assert_eq!(upstream.read_body_ref().await.unwrap().unwrap(), b"hello");
        assert!(BulkTurn::default().due(32768));
        assert_eq!(client.read_body_ref().await.unwrap().unwrap().len(), 32768);
        assert_eq!(client.read_body_ref().await.unwrap().unwrap().len(), 32768);
        assert!(client.is_body_done());
        assert!(client.reuse().await.is_none());
        tokio::time::sleep(Duration::from_millis(12)).await;
        assert!(!BulkTurn::default().due(32768));
    }

    #[tokio::test]
    async fn upgraded_reads_start_small_and_grow_without_losing_bytes() {
        let (io, mut origin) = tokio::io::duplex(256 * 1024);
        let mut upstream = HttpSessionV1::new(Box::new(io));
        let mut req = RequestHeader::build("GET", b"/socket", None).unwrap();
        req.insert_header("Upgrade", "websocket").unwrap();
        req.insert_header("Connection", "Upgrade").unwrap();
        upstream.write_request_header(Box::new(req)).await.unwrap();
        origin.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").await.unwrap();
        upstream.read_response().await.unwrap();
        assert!(upstream.was_upgraded());
        let expected: Vec<_> = (0..200_000).map(|i| (i % 251) as u8).collect();
        origin.write_all(&expected).await.unwrap();
        origin.shutdown().await.unwrap();
        let mut received = Vec::new();
        let mut lengths = Vec::new();
        while let Some(bytes) = upstream.read_body_bytes().await.unwrap() {
            lengths.push(bytes.len());
            received.extend_from_slice(&bytes);
        }
        assert_eq!(received, expected);
        assert_eq!(&lengths[..6], &[4096, 8192, 16384, 32768, 65536, 65536]);
        assert_eq!(upstream.body_bytes_received(), expected.len());
        assert!(upstream.reuse().await.is_none());
    }

    #[tokio::test]
    async fn early_101_keeps_the_pipe_open_past_the_http_end_marker() {
        let proxy = HttpProxy::new(Serial, Arc::new(ServerConf::default()));
        let (io, mut origin) = tokio::io::duplex(4096);
        let mut upstream = HttpSessionV1::new(Box::new(io));
        let mut req = RequestHeader::build("GET", b"/socket", None).unwrap();
        req.insert_header("Upgrade", "websocket").unwrap();
        req.insert_header("Connection", "Upgrade").unwrap();
        upstream.write_request_header(Box::new(req)).await.unwrap();
        let handoff = task_pipe::Handoff::default();
        let (mut replies, mut requests) = handoff.pipes();
        let (tx, mut response) = replies.split();
        let (body, rx) = requests.split();
        let state = AtomicU8::new(PipeState::Active as u8);
        let relay = proxy.proxy_handle_upstream(&mut upstream, tx, rx, &state);
        tokio::pin!(relay);

        // Force the ordering that a fast origin can produce. The client has
        // finished its HTTP GET, but hasn't sent any upgraded bytes yet.
        origin.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").await.unwrap();
        assert!(futures::poll!(&mut relay).is_pending());
        assert!(matches!(
            response.recv().now_or_never(),
            Some(Some(HttpTask::Header(_, false)))
        ));
        body.send(HttpTask::Body(None, true)).await.unwrap();
        assert!(futures::poll!(&mut relay).is_pending());
        origin.write_all(b"first").await.unwrap();
        assert!(futures::poll!(&mut relay).is_pending());
        assert!(matches!(
            response.recv().now_or_never(),
            Some(Some(HttpTask::UpgradedBody(Some(data), false))) if data == "first"
        ));
        body.send(HttpTask::UpgradedBody(None, true)).await.unwrap();
        assert!(matches!(
            futures::poll!(&mut relay),
            std::task::Poll::Ready(Ok(_))
        ));
    }

    #[tokio::test]
    async fn upgraded_reads_cancel_rearm_and_never_replay() {
        use pingora_error::ErrorType::ReadTimedout;
        let (mut downstream, mut peer) = request(
            "GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        ).await;
        downstream.enable_retry_buffering();
        let (io, mut origin) = tokio::io::duplex(4096);
        let mut upstream = HttpSessionV1::new(Box::new(io));
        upstream
            .write_request_header(Box::new(downstream.req_header().clone()))
            .await
            .unwrap();
        origin.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").await.unwrap();
        upstream.read_response().await.unwrap();
        downstream
            .write_response_header(Box::new(upstream.resp_header().unwrap().clone()), false)
            .await
            .unwrap();
        assert!(downstream.was_upgraded() && upstream.was_upgraded());

        upstream.read_timeout = Some(Duration::from_secs(3600));
        assert!(futures::poll!(Box::pin(upstream.read_body_bytes())).is_pending());
        upstream.read_timeout = Some(Duration::from_millis(20));
        let err = time::timeout(Duration::from_secs(2), upstream.read_body_bytes())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err.etype(), &ReadTimedout);

        // An earlier cancelled timer cannot expire a new, longer read.
        downstream.set_read_timeout(Some(Duration::from_millis(5)));
        assert!(futures::poll!(Box::pin(downstream.read_request_body())).is_pending());
        downstream.set_read_timeout(Some(Duration::from_secs(2)));
        let (body, ()) = tokio::join!(downstream.read_request_body(), async {
            time::sleep(Duration::from_millis(30)).await;
            peer.write_all(b"after").await.unwrap();
        });
        assert_eq!(&body.unwrap().unwrap()[..], b"after");
        assert!(downstream.retry_buffer_truncated());
        assert!(downstream.get_retry_buffer().is_none());
        downstream.set_read_timeout(Some(Duration::from_millis(15)));
        let err = time::timeout(Duration::from_secs(2), downstream.read_request_body())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err.etype(), &ReadTimedout);
    }

    #[tokio::test]
    async fn h1_header_limits_apply_to_both_sides_of_the_proxy() {
        for count in [256, 257] {
            let fields = "X: v\r\n".repeat(count - 1);
            let (io, mut peer) = tokio::io::duplex(4096);
            let mut downstream = Session::new_h1(Box::new(io));
            peer.write_all(
                format!("GET / HTTP/1.1\r\nHost: example.test\r\n{fields}\r\n").as_bytes(),
            )
            .await
            .unwrap();
            let request = downstream.read_request().await;
            let (io, mut peer) = tokio::io::duplex(4096);
            let mut upstream = HttpSessionV1::new(Box::new(io));
            peer.write_all(
                format!("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n{fields}\r\n").as_bytes(),
            )
            .await
            .unwrap();
            let response = upstream.read_response().await;
            if count == 256 {
                assert!(request.unwrap());
                response.unwrap();
                assert_eq!(downstream.req_header().headers.len(), count);
                assert_eq!(upstream.resp_header().unwrap().headers.len(), count);
            } else {
                assert!(request.is_err());
                assert!(response.is_err());
            }
        }
    }

    #[tokio::test]
    async fn fixed_preread_advances_once_and_keeps_overread_nonreusable() {
        for (raw, valid) in [
            ("Content-Length: 3\r\n\r\nabc", true),
            ("Content-Length: 3\r\nContent-Length: 3\r\n\r\nabc", true),
            ("Content-Length: 3\r\n\r\nabcX", false),
            (
                "Content-Length: 3\r\n\r\nabcHTTP/1.1 204 No Content\r\n\r\n",
                false,
            ),
        ] {
            for borrowed in [true, false] {
                let (io, mut peer) = tokio::io::duplex(4096);
                let mut client = HttpSessionV1::new(Box::new(io));
                peer.write_all(format!("HTTP/1.1 200 OK\r\n{raw}").as_bytes())
                    .await
                    .unwrap();
                client.read_response().await.unwrap();
                assert!(!client.is_body_done());
                assert_eq!(client.body_bytes_received(), 0);
                if borrowed {
                    assert_eq!(client.read_body_ref().await.unwrap().unwrap(), b"abc");
                } else {
                    assert_eq!(
                        &client.read_body_bytes().await.unwrap().unwrap()[..],
                        b"abc"
                    );
                }
                assert!(client.is_body_done());
                assert!(client.read_body_bytes().await.unwrap().is_none());
                assert_eq!(client.body_bytes_received(), 3);
                client.respect_keepalive();
                assert_eq!(client.reuse().await.is_some(), valid);
            }
        }
    }

    #[tokio::test]
    async fn delayed_fixed_body_and_informational_headers_preserve_boundaries() {
        let (io, mut peer) = tokio::io::duplex(4096);
        let mut client = HttpSessionV1::new(Box::new(io));
        peer.write_all(
            b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\na",
        )
        .await
        .unwrap();
        client.read_response().await.unwrap();
        assert_eq!(client.get_status().unwrap().as_u16(), 103);
        client.read_response().await.unwrap();
        assert_eq!(client.get_status().unwrap().as_u16(), 200);
        assert_eq!(client.read_body_ref().await.unwrap().unwrap(), b"a");
        assert!(!client.is_body_done());
        peer.write_all(b"bc").await.unwrap();
        assert_eq!(&client.read_body_bytes().await.unwrap().unwrap()[..], b"bc");
        assert_eq!(client.body_bytes_received(), 3);
        assert!(client.is_body_done());

        let (io, mut peer) = tokio::io::duplex(4096);
        let mut client = HttpSessionV1::new(Box::new(io));
        peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc")
            .await
            .unwrap();
        assert!(client.read_response().await.is_err());
    }

    fn identities() -> pingora_http::H1Forwarding {
        pingora_http::H1Forwarding {
            id: "test-id".parse().unwrap(),
            client: "192.0.2.1".parse().unwrap(),
            real_ip: "192.0.2.1".parse().unwrap(),
            proto: "https".parse().unwrap(),
            host: "example.org".parse().unwrap(),
            via: "1.1 pinghub".parse().unwrap(),
            forwarded: "for=192.0.2.1;proto=https;host=example.org"
                .parse()
                .unwrap(),
        }
    }

    #[tokio::test]
    async fn appended_fields_equal_filtered_bytes_and_preserve_response_semantics() {
        use tokio::io::AsyncReadExt;
        for method in ["GET", "HEAD", "POST"] {
            let len = if method == "POST" {
                "Content-Length: 3\r\n"
            } else {
                ""
            };
            let line = format!(
                "{method} /item%2F42?a=b HTTP/1.1\r\nhOSt: example.org\r\nX-Keep: A\r\n{len}\r\n"
            );
            let (session, _client) = request(&line).await;
            let req = session.req_header();
            assert!(appendable(req, method == "POST"));
            let mut copy = req.clone_for_forwarding(7);
            identities().apply(&mut copy).unwrap();
            let expected =
                pingora_core::protocols::http::v1::client::http_req_header_to_wire(&copy).unwrap();
            let (io, mut peer) = tokio::io::duplex(4096);
            let mut upstream = HttpSessionV1::new(Box::new(io));
            let prepared = upstream.prepare_forwarded(req, &identities()).unwrap();
            assert_eq!(
                upstream.write_prepared(prepared).await.unwrap(),
                expected.len()
            );
            assert!(!upstream.is_upgrade_req());
            let mut wire = vec![0; expected.len()];
            peer.read_exact(&mut wire).await.unwrap();
            assert_eq!(wire.as_slice(), expected.as_ref());
            assert!(!req.headers.contains_key("x-request-id"));
            if method == "POST" {
                upstream.write_body(b"abc").await.unwrap();
                let mut received = [0; 3];
                peer.read_exact(&mut received).await.unwrap();
                assert_eq!(received, *b"abc");
            }
            peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
                .await
                .unwrap();
            upstream.read_response().await.unwrap();
            assert_eq!(upstream.is_body_done(), method == "HEAD");
        }
    }

    #[tokio::test]
    async fn forwarding_falls_back_for_mutations_ambiguity_and_framing() {
        let (session, _client) = request("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n").await;
        let req = session.req_header();
        assert!(appendable(req, false));
        assert!(!appendable(req, true));
        for name in [
            "cOnNeCtIoN",
            "upGrade",
            "http2-settings",
            "Keep-Alive",
            "Proxy-Connection",
            "Proxy-Authenticate",
            "Proxy-Authorization",
            "TE",
            "TRAILER",
            "Transfer-Encoding",
            "Expect",
            "X-Client-Cert-Sha256",
            "X-Client-Cert-Subject",
            "x-request-id",
            "X-Forwarded-For",
            "X-Forwarded-Host",
            "X-Forwarded-Proto",
            "X-Real-Ip",
            "Via",
            "Forwarded",
            "host",
        ] {
            let mut copy = req.clone();
            copy.append_header(name, "spoof").unwrap();
            assert!(!appendable(&copy, false), "{name}");
        }
        let mut copy = req.clone();
        copy.remove_header(&header::HOST);
        assert!(!appendable(&copy, false));
        let mut copy = req.clone();
        copy.set_version(Version::HTTP_10);
        assert!(!appendable(&copy, false));
        for target in [b"http://example.org/".as_slice(), b"*", b"example.org:443"] {
            let mut copy = req.clone();
            copy.set_raw_path(target).unwrap();
            assert!(!appendable(&copy, false));
        }
    }

    #[tokio::test]
    async fn serial_gate_checks_both_sides_of_filters() {
        let (mut session, _client) = request("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
        let req = session.req_header().clone();
        assert!(can_relay_serially(&mut session, &req));
        for (key, value) in [
            ("Expect", "100-continue"),
            ("Transfer-Encoding", "chunked"),
            ("Content-Length", "1"),
            ("Upgrade", "websocket"),
        ] {
            let mut changed = req.clone();
            changed.insert_header(key, value).unwrap();
            assert!(!can_relay_serially(&mut session, &changed));
        }
        session.mark_upstream_headers_mutated_for_cache();
        assert!(!can_relay_serially(&mut session, &req));
        for line in [
            "POST / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\n\r\nabc",
            "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
        ] {
            let (mut session, _stream) = request(line).await;
            assert!(!can_relay_serially(&mut session, &req));
        }
    }

    #[tokio::test]
    async fn shop_fragmented_fixed_replies_count_bytes_and_poison_overread() {
        for (suffix, valid) in [(b"".as_slice(), true), (b"extra".as_slice(), false)] {
            let (io, mut sender) = tokio::io::duplex(32768);
            let mut client = HttpSessionV1::new(Box::new(io));
            sender
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8195\r\n\r\nabc")
                .await
                .unwrap();
            let HttpTask::Header(mut h, false) = client.read_serial_response_task().await.unwrap()
            else {
                panic!("missing response header");
            };
            assert!(client.resp_header().is_none());
            h.insert_header("Connection", "close").unwrap();
            let first = client.read_body_bytes().await.unwrap().unwrap();
            assert_eq!(&first[..], b"abc");
            assert_eq!(client.body_bytes_received(), 3);
            assert!(!client.is_body_done());
            assert!(client.read_body_bytes().now_or_never().is_none());
            let mut data = vec![43u8; 8192];
            data.extend_from_slice(suffix);
            sender.write_all(&data).await.unwrap();
            let last = client.read_body_bytes().await.unwrap().unwrap();
            assert_eq!(&last[..], &data[..8192]);
            assert!(client.read_body_bytes().await.unwrap().is_none());
            assert_eq!(client.body_bytes_received(), 8195);
            client.respect_keepalive();
            assert_eq!(client.reuse().await.is_some(), valid);
            assert_eq!(&first[..], b"abc");
        }
    }

    #[tokio::test]
    async fn shop_fixed_prefix_survives_cancel_and_truncated_followup() {
        for prefix in ["", "short"] {
            let (io, mut sender) = tokio::io::duplex(4096);
            let mut client = HttpSessionV1::new(Box::new(io));
            sender
                .write_all(
                    format!("HTTP/1.1 200 OK\r\nContent-Length: 4097\r\n\r\n{prefix}").as_bytes(),
                )
                .await
                .unwrap();
            client.read_serial_response_task().await.unwrap();
            if !prefix.is_empty() {
                assert_eq!(
                    client.read_body_ref().await.unwrap().unwrap(),
                    prefix.as_bytes()
                );
            }
            assert!(client.read_body_bytes().now_or_never().is_none());
            sender.shutdown().await.unwrap();
            assert!(client.read_body_bytes().await.is_err());
            assert_eq!(client.body_bytes_received(), prefix.len());
            client.respect_keepalive();
            assert!(client.reuse().await.is_none());
        }
    }

    #[tokio::test]
    async fn shop_empty_end_is_one_terminator_and_never_completes_short_data() {
        use tokio::io::AsyncReadExt;
        for (field, value, valid) in [
            ("Transfer-Encoding", "chunked", true),
            ("Content-Length", "3", true),
            ("Content-Length", "4", false),
        ] {
            let (io, mut server) = tokio::io::duplex(4096);
            let mut client = HttpSessionV1::new(Box::new(io));
            let mut req = RequestHeader::build("POST", b"/api/v2/cart/items", None).unwrap();
            req.insert_header("Host", "example.org").unwrap();
            req.insert_header(field, value).unwrap();
            client.write_request_header(Box::new(req)).await.unwrap();
            send_body_to1(
                &mut client,
                Some(HttpTask::Body(Some(Bytes::from_static(b"abc")), false)),
            )
            .await
            .unwrap();
            let end =
                send_body_to1(&mut client, Some(HttpTask::Body(Some(Bytes::new()), true))).await;
            assert_eq!(end.is_ok(), valid);
            assert_eq!(client.body_bytes_sent(), 3);
            drop(client);
            let mut wire = String::new();
            server.read_to_string(&mut wire).await.unwrap();
            assert_eq!(
                wire.split_once("\r\n\r\n").unwrap().1,
                if value == "chunked" {
                    "3\r\nabc\r\n0\r\n\r\n"
                } else {
                    "abc"
                }
            );
        }
    }

    #[tokio::test]
    async fn shop_upload_keeps_retry_bytes_after_taking_the_last_buffer() {
        use pingora_core::protocols::http::v1::server::HttpSession as Server;
        let (io, mut source) = tokio::io::duplex(32768);
        let mut server = Server::new(Box::new(io));
        source.write_all(b"PUT /api/v2/account/drafts/1 HTTP/1.1\r\nHost: example.org\r\nContent-Length: 8192\r\n\r\n").await.unwrap();
        server.read_request().await.unwrap();
        server.enable_retry_buffering();
        let data = vec![51; 8192];
        source.write_all(&data).await.unwrap();
        let payload = server.read_body_bytes().await.unwrap().unwrap();
        assert_eq!(payload.as_ref(), data);
        assert_eq!(server.body_bytes_read(), data.len());
        assert_eq!(server.get_retry_buffer().unwrap(), payload);
        assert!(server.read_body_bytes().await.unwrap().is_none());
    }

    struct Buffered;
    impl ProxyHttp for Buffered {
        type CTX = usize;
        fn new_ctx(&self) -> usize { 0 }
        fn allow_serial_h1(&self) -> bool { true }
        fn allow_buffered_h1(&self) -> bool { true }
        fn append_only_h1(&self, _: &Session, _: &usize) -> Result<Option<pingora_http::H1Forwarding>> {
            Ok(Some(identities()))
        }
        async fn upstream_peer(&self, _: &mut Session, _: &mut usize) -> Result<Box<HttpPeer>> {
            unreachable!("test supplies an upstream session")
        }
        async fn request_body_filter(
            &self, _: &mut Session, body: &mut Option<Bytes>, end: bool, seen: &mut usize,
        ) -> Result<()> {
            assert!(end);
            *seen += 1;
            match body.as_deref().unwrap() {
                b"bad" => return Error::e_explain(pingora_error::ErrorType::HTTPStatus(413), "limit"),
                b"len" => *body = Some(Bytes::from_static(b"toolong")),
                b"abc" => *body = Some(Bytes::from_static(b"xyz")),
                _ => unreachable!(),
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn buffered_upload_filters_once_retains_retry_and_rejects_reframing_before_send() {
        use tokio::io::AsyncReadExt;
        let proxy = HttpProxy::new(Buffered, Arc::new(ServerConf::default()));
        for data in ["abc", "bad", "len"] {
            let line = format!("POST / HTTP/1.1\r\nHost: example.org\r\nContent-Length: 3\r\n\r\n{data}");
            let (mut session, _down) = request(&line).await;
            let (io, mut origin) = tokio::io::duplex(4096);
            let mut upstream = HttpSessionV1::new(Box::new(io));
            origin.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
            let mut seen = 0;
            let peer = HttpPeer::new("127.0.0.1:80", false, String::new());
            let (down, up, err) = time::timeout(Duration::from_secs(2),
                proxy.proxy_1to1(&mut session, &mut upstream, &peer, &mut seen)).await.unwrap();
            assert_eq!(seen, 1);
            let valid = data == "abc";
            assert_eq!(err.is_none(), valid, "{data}: {err:?}");
            assert_eq!((down, up), (valid, valid));
            assert_eq!(session.as_ref().get_retry_buffer().unwrap().as_ref(), data.as_bytes());
            assert_eq!(upstream.body_bytes_sent(), if valid { 3 } else { 0 });
            drop(upstream);
            let mut wire = vec![];
            origin.read_to_end(&mut wire).await.unwrap();
            if valid {
                assert!(wire.ends_with(b"\r\n\r\nxyz"));
            } else {
                assert!(wire.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn no_coalescing_for_fragmented_pipelined_or_chunked_bodies() {
        for tail in ["Content-Length: 3\r\n\r\nab", "Content-Length: 3\r\n\r\nabcGET /",
                     "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"] {
            let (mut session, _down) = request(&format!("POST / HTTP/1.1\r\nHost: example.org\r\n{tail}")).await;
            assert!(!session.is_body_empty());
            assert_eq!(session.downstream_session.as_http1().unwrap().complete_preread(), None);
        }
    }

    struct Serial;
    impl ProxyHttp for Serial {
        type CTX = Vec<&'static str>;
        fn new_ctx(&self) -> Self::CTX {
            Vec::new()
        }
        fn allow_serial_h1(&self) -> bool {
            true
        }
        async fn upstream_peer(&self, _: &mut Session, _: &mut Self::CTX) -> Result<Box<HttpPeer>> {
            unreachable!("test supplies a duplex stream")
        }
        async fn request_body_filter(
            &self,
            _: &mut Session,
            data: &mut Option<Bytes>,
            end: bool,
            ctx: &mut Self::CTX,
        ) -> Result<()> {
            assert!(end && data.is_none());
            ctx.push("request end");
            Ok(())
        }
        async fn response_filter(
            &self,
            _: &mut Session,
            _: &mut ResponseHeader,
            ctx: &mut Self::CTX,
        ) -> Result<()> {
            ctx.push("headers");
            Ok(())
        }
        fn response_body_filter(
            &self,
            _: &mut Session,
            data: &mut Option<Bytes>,
            end: bool,
            ctx: &mut Self::CTX,
        ) -> Result<Option<Duration>> {
            if end {
                ctx.push("response end");
                if data.as_deref() == Some(b"abc") {
                    *data = Some(Bytes::from_static(b"xyz"));
                }
            }
            Ok(None)
        }
    }

    #[tokio::test]
    async fn response_prefix_preserves_framing_and_accounting() {
        use tokio::io::AsyncReadExt;
        for (method, status, declared, expected) in [
            ("GET", 200, "3", "abc"),
            ("GET", 200, "2", "ab"),
            ("GET", 200, "0", ""),
            ("HEAD", 200, "3", ""),
            ("GET", 204, "3", ""),
            ("GET", 304, "3", ""),
            ("GET", 200, "chunked", "3\r\nabc\r\n0\r\n\r\n"),
        ] {
            let line = format!("{method} / HTTP/1.1\r\nHost: example.com\r\n\r\n");
            let (mut session, mut reader) = request(&line).await;
            let mut h = ResponseHeader::build(status, None).unwrap();
            let key = if declared == "chunked" {
                "Transfer-Encoding"
            } else {
                "Content-Length"
            };
            h.insert_header(key, declared).unwrap();
            let pair = Batch::Pair([
                HttpTask::Header(Box::new(h), false),
                HttpTask::Body(Some(Bytes::from_static(b"abc")), true),
            ]);
            assert!(session.write_response_batch(pair).await.unwrap());
            assert_eq!(
                session.as_downstream().body_bytes_sent(),
                expected.len().min(3)
            );
            drop(session);
            let mut wire = String::new();
            reader.read_to_string(&mut wire).await.unwrap();
            assert_eq!(wire.split_once("\r\n\r\n").unwrap().1, expected);
        }
    }

    #[tokio::test]
    async fn response_prefix_timeout_never_restarts_a_partial_reply() {
        let (mut session, _blocked) = request("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
        session
            .as_downstream_mut()
            .set_write_timeout(Some(Duration::from_millis(50)));
        let mut h = ResponseHeader::build(200, None).unwrap();
        h.insert_header("Content-Length", "16384").unwrap();
        let pair = Batch::Pair([
            HttpTask::Header(Box::new(h), false),
            HttpTask::Body(Some(Bytes::from(vec![b'x'; 16384])), true),
        ]);
        let e = time::timeout(Duration::from_secs(3), session.write_response_batch(pair))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(e.etype(), &pingora_error::ErrorType::WriteTimedout);
        assert!(session.as_downstream().response_written().is_some());
        assert_eq!(session.as_downstream().body_bytes_sent(), 0);
    }

    #[tokio::test]
    async fn response_prefix_short_writes_and_truncation() {
        use tokio::io::AsyncReadExt;
        for truncate in [true, false] {
            let (mut session, mut reader) =
                request("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
            let mut h = ResponseHeader::build(200, None).unwrap();
            h.insert_header("Content-Length", "16385").unwrap();
            let pair = Batch::Pair([
                HttpTask::Header(Box::new(h), false),
                HttpTask::Body(Some(Bytes::from(vec![b'x'; 16384])), false),
            ]);
            let receiver = async {
                let mut wire = Vec::new();
                reader.read_to_end(&mut wire).await.unwrap();
                wire
            };
            let sender = async move {
                assert!(!session.write_response_batch(pair).await.unwrap());
                assert_eq!(session.as_downstream().body_bytes_sent(), 16384);
                let tail = (!truncate).then(|| Bytes::from_static(b"!"));
                let result = session
                    .write_response_batch(Batch::One(HttpTask::Body(tail, true)))
                    .await;
                assert_eq!(result.is_err(), truncate);
            };
            let (wire, ()) = tokio::join!(receiver, sender);
            let mut expected = vec![b'x'; 16384];
            if !truncate {
                expected.push(b'!');
            }
            let split = wire.windows(4).position(|b| b == b"\r\n\r\n").unwrap() + 4;
            assert_eq!(&wire[split..], expected.as_slice());
        }
    }

    #[tokio::test]
    async fn serial_relay_filters_and_requires_clean_framing() {
        use tokio::io::AsyncReadExt;
        let proxy = HttpProxy::new(Serial, Arc::new(ServerConf::default()));
        for (reply, valid) in [
            ("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", true),
            ("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc", false),
            ("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", false),
        ] {
            let (mut session, mut downstream) = request("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
            let (io, mut origin) = tokio::io::duplex(4096);
            let mut upstream = HttpSessionV1::new(Box::new(io));
            origin.write_all(reply.as_bytes()).await.unwrap();
            origin.shutdown().await.unwrap();
            let mut ctx = vec![];
            let peer = HttpPeer::new("127.0.0.1:80", false, String::new());
            let (down, up, error) = time::timeout(Duration::from_secs(2),
                proxy.proxy_1to1(&mut session, &mut upstream, &peer, &mut ctx)).await.unwrap();
            assert_eq!(error.is_none(), valid, "{reply:?}: {error:?}");
            assert_eq!(up, valid);
            assert_eq!(down, valid);
            if valid {
                assert_eq!(ctx, ["request end", "headers", "response end"]);
                drop(session);
                let mut wire = Vec::new();
                downstream.read_to_end(&mut wire).await.unwrap();
                assert!(wire.ends_with(b"xyz"));
            }
        }
    }

    struct ResponseFilter101;

    impl ProxyHttp for ResponseFilter101 {
        type CTX = ();

        fn new_ctx(&self) -> Self::CTX {}

        async fn upstream_peer(
            &self,
            _session: &mut Session,
            _ctx: &mut Self::CTX,
        ) -> Result<Box<HttpPeer>> {
            unreachable!("test calls h1_response_filter directly")
        }

        async fn response_filter(
            &self,
            _session: &mut Session,
            response: &mut ResponseHeader,
            _ctx: &mut Self::CTX,
        ) -> Result<()> {
            response.set_status(http::StatusCode::SWITCHING_PROTOCOLS)?;
            response.set_version(Version::HTTP_11);
            Ok(())
        }
    }

    async fn upgrade_request_session() -> Session {
        let (mut client, server) = tokio::io::duplex(1024);
        client
            .write_all(
                b"GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            )
            .await
            .expect("test request should be written");

        let mut session = Session::new_h1(Box::new(server) as pingora_core::protocols::Stream);
        session
            .read_request()
            .await
            .expect("test request should parse");
        session
    }

    #[tokio::test]
    async fn h1_response_filter_rejects_filter_created_101_with_upgrade_mismatch() {
        let proxy = HttpProxy::new(ResponseFilter101, Arc::new(ServerConf::default()));
        let mut session = upgrade_request_session().await;
        session.h1_upgrade_request_status = H1UpgradeRequestStatus {
            upstream: Some(false),
        };

        let mut ctx = ();
        let mut serve_from_cache = ServeFromCache::new();
        let mut range_body_filter = RangeBodyFilter::new();
        let task = HttpTask::Header(Box::new(ResponseHeader::build(200, Some(0)).unwrap()), true);

        let err = proxy
            .h1_response_filter(
                &mut session,
                task,
                &mut ctx,
                &mut serve_from_cache,
                &mut range_body_filter,
                false,
            )
            .await
            .unwrap_err();

        assert_eq!(err.etype(), &InvalidHTTPHeader);
        assert_eq!(err.esource(), &ErrorSource::Internal);
    }

    #[tokio::test]
    async fn h1_response_filter_rejects_upstream_101_upgrade_mismatch_as_upstream() {
        let proxy = HttpProxy::new(ResponseFilter101, Arc::new(ServerConf::default()));
        let mut session = upgrade_request_session().await;
        session.h1_upgrade_request_status = H1UpgradeRequestStatus {
            upstream: Some(false),
        };

        let mut ctx = ();
        let mut serve_from_cache = ServeFromCache::new();
        let mut range_body_filter = RangeBodyFilter::new();
        let mut response =
            ResponseHeader::build(http::StatusCode::SWITCHING_PROTOCOLS, Some(0)).unwrap();
        response.set_version(Version::HTTP_11);
        let task = HttpTask::Header(Box::new(response), true);

        let err = proxy
            .h1_response_filter(
                &mut session,
                task,
                &mut ctx,
                &mut serve_from_cache,
                &mut range_body_filter,
                false,
            )
            .await
            .unwrap_err();

        assert_eq!(err.etype(), &InvalidHTTPHeader);
        assert_eq!(err.esource(), &ErrorSource::Upstream);
    }

    #[tokio::test]
    async fn serial_transfer_uses_original_connection_policy_and_requires_complete_body() {
        for (version, connection, keep) in [
            ("1.1", "", true),
            ("1.1", "Connection: close\r\n", false),
            ("1.0", "", false),
            ("1.0", "Connection: keep-alive\r\n", true),
        ] {
            let (io, mut origin) = tokio::io::duplex(4096);
            let mut client = HttpSessionV1::new(Box::new(io));
            let reply =
                format!("HTTP/{version} 200 OK\r\n{connection}Content-Length: 3\r\n\r\nabc");
            origin.write_all(reply.as_bytes()).await.unwrap();
            let HttpTask::Header(mut header, false) =
                client.read_serial_response_task().await.unwrap()
            else {
                panic!("expected header");
            };
            assert!(client.resp_header().is_none());
            header
                .insert_header("Connection", if keep { "close" } else { "keep-alive" })
                .unwrap();
            assert!(!client.is_body_done());
            let HttpTask::Body(Some(data), true) = client.read_response_task().await.unwrap()
            else {
                panic!("expected final body");
            };
            assert_eq!(&data[..], b"abc");
            assert_eq!(client.body_bytes_received(), 3);
            client.respect_keepalive();
            assert_eq!(client.reuse().await.is_some(), keep);
        }
        let (io, mut origin) = tokio::io::duplex(4096);
        let mut client = HttpSessionV1::new(Box::new(io));
        origin
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")
            .await
            .unwrap();
        client.read_serial_response_task().await.unwrap();
        assert!(client.reuse().await.is_none());
    }

    #[tokio::test]
    async fn serial_transfer_leaves_informational_partial_and_excess_on_normal_path() {
        for body in ["a", "abcEXCESS"] {
            let (io, mut origin) = tokio::io::duplex(4096);
            let mut client = HttpSessionV1::new(Box::new(io));
            let reply = format!("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{body}");
            origin.write_all(reply.as_bytes()).await.unwrap();
            client.read_serial_response_task().await.unwrap();
            assert_eq!(client.get_status().unwrap().as_u16(), 103);
            client.read_serial_response_task().await.unwrap();
            assert_eq!(client.get_status().unwrap().as_u16(), 200);
            if body.len() > 3 {
                assert_eq!(
                    client.read_body_bytes().await.unwrap().unwrap().as_ref(),
                    b"abc"
                );
            }
            client.respect_keepalive();
            assert!(client.reuse().await.is_none());
        }
    }
}

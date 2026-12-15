//! One bounded in-kernel exchange. Use the same HTTP framing as a normal
//! client, but never retain a stream, retry the request, or perform network I/O.

use core::sync::atomic::Ordering;

use super::{LocalAuthority, MAX_LOCAL_BODY_BYTES, http_runtime_in, router};
use crate::net::runtime::NetRuntimeHandle;
use crate::net::services::http::client::HttpClientError;
use crate::net::services::http::parser::{HttpParseError, HttpParser, ResponseInput};
use crate::net::services::http::types::{
    ConnectionDirective, HttpInboundResponse, HttpRequest, HttpVersion,
};

const MAX_LOCAL_HEAD_BYTES: usize = 8 * 1024;

fn check_limits(request: &HttpRequest) -> Result<(), HttpClientError> {
    if request
        .body
        .as_ref()
        .is_some_and(|body| body.total_len() > MAX_LOCAL_BODY_BYTES)
    {
        return Err(HttpClientError::LocalRequestTooLarge);
    }
    // Request line including its CRLF, followed by headers and a final CRLF.
    let mut size = request
        .method
        .as_str()
        .len()
        .saturating_add(request.uri.as_request_target().as_str().len())
        .saturating_add(b"  HTTP/1.1\r\n\r\n".len());
    for field in &request.headers {
        size = size
            .saturating_add(field.name.as_str().len())
            .saturating_add(field.value.as_str().len())
            .saturating_add(b": \r\n".len());
    }
    if size > MAX_LOCAL_HEAD_BYTES {
        return Err(HttpClientError::LocalRequestTooLarge);
    }
    Ok(())
}

pub(super) fn exchange(
    runtime: NetRuntimeHandle,
    request: HttpRequest,
    authority: LocalAuthority,
) -> Result<HttpInboundResponse, HttpClientError> {
    check_limits(&request)?;
    let payload = request.into_payload().ok_or(HttpClientError::WriteError)?;
    let len = payload.total_len();
    let mut parser = HttpParser::new();
    parser
        .push_payload(payload)
        .map_err(HttpClientError::ParseError)?;
    let request = parser
        .try_parse_request()
        .map_err(HttpClientError::ParseError)?
        .ok_or(HttpClientError::ParseError(
            HttpParseError::IncompleteMessage,
        ))?;
    // ExoShell generates one HTTP/1.1 message. Do not silently accept a
    // persistent session or a pipeline on this single-exchange endpoint.
    if request.payload.total_len() != len
        || request.version != HttpVersion::Http1_1
        || request.connection_directive() == Some(ConnectionDirective::KeepAlive)
    {
        return Err(HttpClientError::ParseError(HttpParseError::InvalidFormat));
    }
    let state = http_runtime_in(runtime);
    let method = request.method;
    let response = router::respond(runtime, request, authority)?;
    state.bytes_rx.fetch_add(len as u64, Ordering::Relaxed);
    state
        .bytes_tx
        .fetch_add(response.total_len() as u64, Ordering::Relaxed);

    let mut parser = HttpParser::new();
    parser
        .push_payload(response)
        .map_err(HttpClientError::ParseError)?;
    parser
        .next_final_response(method, ResponseInput::Complete)
        .map_err(HttpClientError::ParseError)?
        .ok_or(HttpClientError::ParseError(
            HttpParseError::IncompleteMessage,
        ))
}

#[cfg(all(test, any(feature = "std", target_os = "linux")))]
mod tests {
    use super::*;
    use crate::net::l4::test_support::packet_fixture_with_data;
    use kernel_api::resource::net::PacketPayload;

    #[test]
    fn reject_oversized_body_or_headers_before_packet_generation() {
        let make = |size| {
            let packet = packet_fixture_with_data(&alloc::vec![0; size]);
            HttpRequest::post("http://127.0.0.1/echo")
                .unwrap()
                .body_payload(PacketPayload::try_single(packet).unwrap())
                .unwrap()
        };
        assert!(check_limits(&make(MAX_LOCAL_BODY_BYTES)).is_ok());
        assert!(matches!(
            check_limits(&make(MAX_LOCAL_BODY_BYTES + 1)),
            Err(HttpClientError::LocalRequestTooLarge)
        ));
        let huge = make(1)
            .header("Content-Type", &"a".repeat(MAX_LOCAL_HEAD_BYTES))
            .unwrap();
        assert!(matches!(
            check_limits(&huge),
            Err(HttpClientError::LocalRequestTooLarge)
        ));
    }
}

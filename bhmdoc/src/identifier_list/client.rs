// Copyright (C) 2020-2026  The Blockhouse Technology Limited (TBTL).
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or (at your
// option) any later version.
//
// This program is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Affero General Public
// License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

use std::{
    collections::HashSet,
    future::Future,
    io::Read as _,
    time::{Duration, Instant},
};

use bh_status_list::UriBuf;
use bherror::traits::ForeignError as _;
use flate2::read::MultiGzDecoder;
use reqwest::{
    header::{self, HeaderMap, HeaderName},
    redirect, Client, StatusCode, Url,
};

use super::IDENTIFIER_LIST_MEDIA_TYPE;
use crate::{MdocError, Result};

/// Retrieves identifier-list tokens for the mdoc verifier.
pub trait IdentifierListClient: Sync {
    /// Fetches the raw, decompressed token using HTTP GET with an
    /// [identifier-list media type][super::IDENTIFIER_LIST_MEDIA_TYPE] Accept header.
    ///
    /// The client must check the HTTP status, response media type, and network policy
    /// for the initial URI and any redirects before returning the token.
    fn get(&self, uri: &UriBuf) -> impl Future<Output = Result<Vec<u8>>> + Send;
}

const MAX_REDIRECTS: usize = 5;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// HTTPS client for identifier lists with a caller-provided URL policy.
///
/// The client limits a fetch to five redirects, ten seconds of network time, and
/// 16 MiB each of encoded and decoded response data.
pub struct HttpsIdentifierListClient {
    client: Client,
    allow_url: Box<dyn Fn(&Url) -> bool + Send + Sync>,
}

impl HttpsIdentifierListClient {
    /// Creates a client with a policy that approves each destination before a request is sent.
    ///
    /// For server-side verification, use a policy appropriate for your network, such as a
    /// list of trusted issuer hosts. The policy is called for both the original URI and redirects.
    pub fn new(allow_url: impl Fn(&Url) -> bool + Send + Sync + 'static) -> Result<Self> {
        let client = Client::builder()
            .https_only(true)
            .redirect(redirect::Policy::none())
            .referer(false)
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .build()
            .foreign_err(|| MdocError::IdentifierListFetch)?;
        Ok(Self {
            client,
            allow_url: Box::new(allow_url),
        })
    }
}

impl IdentifierListClient for HttpsIdentifierListClient {
    async fn get(&self, uri: &UriBuf) -> Result<Vec<u8>> {
        let mut url = Url::parse(uri.as_str()).foreign_err(|| MdocError::IdentifierListFetch)?;
        let start = Instant::now();
        let mut visited = HashSet::new();
        for _ in 0..=MAX_REDIRECTS {
            if url.scheme() != "https"
                || !url.username().is_empty()
                || url.password().is_some()
                || url.fragment().is_some()
                || !(self.allow_url)(&url)
            {
                return Err(fetch_error("Identifier-list URL rejected by client policy"));
            }
            if !visited.insert(url.clone()) {
                return Err(fetch_error("Identifier-list redirect loop"));
            }
            let remaining = REQUEST_TIMEOUT
                .checked_sub(start.elapsed())
                .ok_or_else(|| fetch_error("Identifier-list request timed out"))?;
            let response = self
                .client
                .get(url.clone())
                .timeout(remaining)
                .header(header::ACCEPT, IDENTIFIER_LIST_MEDIA_TYPE)
                .header(header::ACCEPT_ENCODING, "gzip")
                .send()
                .await
                .map_err(reqwest::Error::without_url)
                .foreign_err(|| MdocError::IdentifierListFetch)?;

            match response.status() {
                StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT => {
                    let location = response_header(response.headers(), header::LOCATION)?
                        .ok_or_else(|| {
                            fetch_error("Identifier-list redirect is missing Location")
                        })?;
                    url = url
                        .join(location)
                        .foreign_err(|| MdocError::IdentifierListFetch)?;
                }
                status => {
                    let gzip = check_response(status, response.headers())?;
                    return read_body(response, gzip).await;
                }
            }
        }
        Err(fetch_error("Too many identifier-list redirects"))
    }
}

fn check_response(status: StatusCode, headers: &HeaderMap) -> Result<bool> {
    if !status.is_success() {
        return Err(fetch_error(format!("Unexpected HTTP status {status}")));
    }
    let content_type = response_header(headers, header::CONTENT_TYPE)?
        .ok_or_else(|| fetch_error("Identifier-list response is missing Content-Type"))?;
    let content_type: mime::Mime = content_type
        .parse()
        .foreign_err(|| MdocError::IdentifierListFetch)?;
    if content_type.essence_str() != IDENTIFIER_LIST_MEDIA_TYPE {
        return Err(fetch_error("Unexpected identifier-list media type"));
    }

    match response_header(headers, header::CONTENT_ENCODING)? {
        None => Ok(false),
        Some(value) if value.eq_ignore_ascii_case("gzip") => Ok(true),
        Some(value) if value.eq_ignore_ascii_case("identity") => Ok(false),
        _ => Err(fetch_error("Unsupported identifier-list content encoding")),
    }
}

fn response_header(headers: &HeaderMap, name: HeaderName) -> Result<Option<&str>> {
    let values = headers.get_all(&name);
    let mut values = values.iter();
    let value = values.next();
    if values.next().is_some() {
        return Err(fetch_error(format!("Repeated HTTP header {name}")));
    }
    value
        .map(|value| {
            value
                .to_str()
                .foreign_err(|| MdocError::IdentifierListFetch)
        })
        .transpose()
}

async fn read_body(mut response: reqwest::Response, gzip: bool) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|len| len > MAX_BODY_BYTES as u64)
    {
        return Err(fetch_error(
            "Identifier-list response exceeds the size limit",
        ));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)
        .foreign_err(|| MdocError::IdentifierListFetch)?
    {
        if chunk.len() > MAX_BODY_BYTES - bytes.len() {
            return Err(fetch_error(
                "Identifier-list response exceeds the size limit",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    if gzip {
        return decode_gzip(&bytes);
    }
    Ok(bytes)
}

fn decode_gzip(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut decoded = Vec::new();
    MultiGzDecoder::new(bytes)
        .take(MAX_BODY_BYTES as u64 + 1)
        .read_to_end(&mut decoded)
        .foreign_err(|| MdocError::IdentifierListFetch)?;
    if decoded.len() > MAX_BODY_BYTES {
        return Err(fetch_error(
            "Decoded identifier-list response exceeds the size limit",
        ));
    }
    Ok(decoded)
}

fn fetch_error(message: impl Into<String>) -> bherror::Error<MdocError> {
    bherror::Error::root(MdocError::IdentifierListFetch).ctx(message.into())
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use flate2::{write::GzEncoder, Compression};
    use reqwest::header::HeaderValue;

    use super::*;

    #[test]
    fn checks_http_status_content_type_and_encoding() {
        let mut headers = HeaderMap::new();
        assert!(check_response(StatusCode::OK, &headers).is_err());
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/cwt"),
        );
        assert!(check_response(StatusCode::OK, &headers).is_err());
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(IDENTIFIER_LIST_MEDIA_TYPE),
        );
        assert!(check_response(StatusCode::NOT_FOUND, &headers).is_err());
        assert!(!check_response(StatusCode::OK, &headers).unwrap());
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        assert!(check_response(StatusCode::OK, &headers).unwrap());
        headers.append(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
        assert!(check_response(StatusCode::OK, &headers).is_err());
    }

    #[test]
    fn decodes_gzip_and_limits_decoded_size() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(b"list token").unwrap();
        assert_eq!(
            decode_gzip(&encoder.finish().unwrap()).unwrap(),
            b"list token"
        );

        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        for _ in 0..=MAX_BODY_BYTES / 1024 {
            encoder.write_all(&[0; 1024]).unwrap();
        }
        assert!(decode_gzip(&encoder.finish().unwrap()).is_err());
    }
}

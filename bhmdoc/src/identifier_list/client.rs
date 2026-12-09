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

use std::future::Future;

use bh_status_list::UriBuf;

use crate::Result;

/// Retrieves identifier-list tokens for the mdoc verifier.
pub trait IdentifierListClient: Sync {
    /// Fetches the raw, decompressed token at the given URI.
    ///
    /// ISO/IEC DIS 18013-5:2025 §12.3.6.4 specifies the media type and refers to
    /// the [Token Status List HTTP response rules].
    ///
    /// An HTTP client should send a GET request with [`super::IDENTIFIER_LIST_MEDIA_TYPE`]
    /// as the `Accept` header value. Check the HTTP status, response media type, and network policy
    /// for the initial URI and any redirects before returning the token.
    ///
    /// [Token Status List HTTP response rules]:
    ///     https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-12.html#section-8.2
    fn get(&self, uri: &UriBuf) -> impl Future<Output = Result<Vec<u8>>> + Send;
}

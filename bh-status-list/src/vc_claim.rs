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

use bherror::{traits::PropagateError as _, BhError};
use serde::{Deserialize, Serialize};

use crate::{Error, Result, StatusListClient, StatusListResponse, UriBuf};

/// The contents of the `status` claim contained in the Verifiable Credential.
///
/// The `status_list` member of the `status` claim contains a URI (`uri`) for
/// fetching the Status List Token and the credential's index (`idx`) in the
/// list.
///
/// More can be read [here][1].
///
/// [1]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-6.2
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusClaim {
    /// Contents of the `status` claim.
    ///
    /// This is wrapped with [`StatusListPointer`] to wrap the contents within
    /// the `status_list` claim in order to comply with the specification.
    status_list: StatusListPointer,
}

/// Contents of the `status` claim, containing an URI to fetch a Status List and
/// an index of a specific status on that list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct StatusListPointer {
    /// The index of the status of a current Verifiable Credential in the Status
    /// List pointed to by the `uri` parameter.
    idx: u64,

    /// The URI for fetching the Status List Token. It must exactly match the
    /// token's `sub` claim.
    uri: UriBuf,
}

impl StatusClaim {
    /// Creates a new `status` claim value.
    pub fn new(uri: UriBuf, idx: u64) -> Self {
        Self {
            status_list: StatusListPointer { idx, uri },
        }
    }

    /// Gets the index of the status in the given Status List.
    pub fn idx(&self) -> u64 {
        self.status_list.idx
    }

    /// Gets the URI for fetching the Status List Token.
    pub fn uri(&self) -> &UriBuf {
        &self.status_list.uri
    }

    /// Fetches the referenced Status List Token for subsequent verification.
    ///
    /// Verify the credential carrying this reference before fetching the token.
    pub async fn fetch<C, E>(&self, client: &C) -> Result<StatusListResponse>
    where
        E: BhError,
        C: StatusListClient<Err = bherror::Error<E>>,
    {
        client
            .get_status(self.uri())
            .await
            .with_err(|| Error::UnsuccessfulStatusFetch(self.uri().clone()))
    }
}

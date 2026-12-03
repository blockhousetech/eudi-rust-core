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

use iref::Uri;

use crate::{Error, Result, UriBuf};

pub(crate) fn validate_subject(sub: &UriBuf, expected: &Uri) -> Result<()> {
    if sub.as_str() != expected.as_str() {
        return Err(bherror::Error::root(Error::InvalidTokenSub(
            expected.to_owned(),
            sub.clone(),
        )));
    }
    Ok(())
}

pub(crate) fn validate_optional_claims(
    iss: Option<&str>,
    ttl: Option<u64>,
    audience_present: bool,
) -> Result<()> {
    if iss.is_some_and(|iss| iss.contains(':') && Uri::new(iss.as_bytes()).is_err()) {
        return Err(bherror::Error::root(Error::InvalidTokenClaims).ctx("invalid issuer"));
    }
    if ttl == Some(0) {
        return Err(bherror::Error::root(Error::InvalidTokenClaims).ctx("ttl must be positive"));
    }
    if audience_present {
        return Err(bherror::Error::root(Error::InvalidTokenClaims)
            .ctx("this verifier has no configured audience for Status List Tokens"));
    }
    Ok(())
}

pub(crate) fn validate_numeric_dates(
    current_time: u64,
    iat: f64,
    exp: Option<f64>,
    nbf: Option<f64>,
) -> Result<()> {
    if [Some(iat), exp, nbf]
        .into_iter()
        .flatten()
        .any(|time| !time.is_finite())
    {
        return Err(bherror::Error::root(Error::InvalidTokenClaims).ctx("invalid NumericDate"));
    }
    if let Some(exp) = exp.filter(|&exp| exp <= current_time as f64) {
        return Err(
            bherror::Error::root(Error::TokenExpired(current_time, exp as u64))
                .ctx(format!("NumericDate exp={exp}")),
        );
    }
    if nbf.is_some_and(|nbf| nbf > current_time as f64) {
        return Err(bherror::Error::root(Error::TokenNotYetValid));
    }
    Ok(())
}

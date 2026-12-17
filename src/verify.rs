//! Compare original file or application manifest bytes with declared digests.
//!
//! A match establishes consistency with the supplied metadata. This module
//! does not authenticate the manifest, its signature, or its publisher.

use std::cell::LazyCell;
use std::fmt;

use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::{DigestAlgorithm, Hash, HashTransform};

/// A payload differs from the manifest or its digest cannot be evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The byte count differs from the declared size.
    SizeMismatch,
    /// The manifest supplies no digest for this payload.
    MissingDigest,
    /// A transform other than the identity transform was requested.
    UnsupportedTransform,
    /// The digest algorithm is unknown.
    UnsupportedAlgorithm,
    /// The calculated digest differs from a declared value.
    DigestMismatch,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SizeMismatch => "size mismatch",
            Self::MissingDigest => "no digest declared",
            Self::UnsupportedTransform => "unsupported digest transform",
            Self::UnsupportedAlgorithm => "unsupported digest algorithm",
            Self::DigestMismatch => "digest mismatch",
        })
    }
}

impl std::error::Error for Error {}

/// Compare a payload with its declared size, if present, and every digest.
///
/// Supply the original bytes before text decoding or XML parsing. For example,
/// [`Manifest::xml`](crate::Manifest::xml) can contain transcoded text.
/// Supported digests are SHA-1 for legacy manifests, SHA-256, SHA-384 and SHA-512.
/// Transforms must be absent or [`HashTransform::Identity`].
///
/// # Errors
/// Returns an error if the size differs, there are no digests, any algorithm
/// or transform is unsupported, or any digest differs.
pub fn verify_bytes(bytes: &[u8], size: Option<u64>, hashes: &[Hash]) -> Result<(), Error> {
    if size.is_some_and(|size| size != bytes.len() as u64) {
        return Err(Error::SizeMismatch);
    }
    if hashes.is_empty() {
        return Err(Error::MissingDigest);
    }

    // Even if a manifest repeats an algorithm, read the payload only once per algorithm.
    let sha1 = LazyCell::new(|| Sha1::digest(bytes));
    let sha256 = LazyCell::new(|| Sha256::digest(bytes));
    let sha384 = LazyCell::new(|| Sha384::digest(bytes));
    let sha512 = LazyCell::new(|| Sha512::digest(bytes));
    for hash in hashes {
        if hash
            .transforms
            .iter()
            .any(|t| *t != HashTransform::Identity)
        {
            return Err(Error::UnsupportedTransform);
        }
        let digest = match hash.digest_method {
            DigestAlgorithm::Sha1 => sha1.as_slice(),
            DigestAlgorithm::Sha256 => sha256.as_slice(),
            DigestAlgorithm::Sha384 => sha384.as_slice(),
            DigestAlgorithm::Sha512 => sha512.as_slice(),
            DigestAlgorithm::Other(_) => return Err(Error::UnsupportedAlgorithm),
        };
        if digest != hash.digest_value.as_bytes() {
            return Err(Error::DigestMismatch);
        }
    }
    Ok(())
}

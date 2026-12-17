//! Errors encountered while discovering deployment resources.

use std::fmt;

use crate::ManifestKind;

/// A manifest, resource location, or discovery request could not be resolved.
#[derive(Debug)]
pub enum Error {
    /// ClickOnce input could not be read or parsed.
    Manifest(crate::Error),
    /// A URL could not be parsed or resolved.
    Url(url::ParseError),
    /// A location does not use HTTP or HTTPS, or contains a fragment.
    UnsupportedUrl(String),
    /// A path contains control characters, a codebase is blank, or a file name
    /// is absolute or contains empty or dot segments.
    InvalidPath(String),
    /// A manifest has the wrong role in the deployment.
    UnexpectedManifest {
        /// The role required at this stage.
        expected: ManifestKind,
        /// The role indicated by the parsed manifest.
        actual: ManifestKind,
    },
    /// A deployment must reference exactly one downloadable application manifest.
    ApplicationReferenceCount(usize),
    /// The application identity differs from the deployment's assembly reference.
    ApplicationIdentityMismatch,
    /// Multiple resources declare the same path, ignoring case and separators.
    DuplicateResource(String),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Manifest(error) => write!(formatter, "invalid ClickOnce manifest: {error}"),
            Self::Url(error) => write!(formatter, "invalid resource URL: {error}"),
            Self::UnsupportedUrl(url) => write!(
                formatter,
                "expected an HTTP(S) URL without a fragment: {url}"
            ),
            Self::InvalidPath(path) => write!(formatter, "invalid resource path: {path:?}"),
            Self::UnexpectedManifest { expected, actual } => write!(
                formatter,
                "expected a {expected:?} manifest, found {actual:?}"
            ),
            Self::ApplicationReferenceCount(count) => write!(
                formatter,
                "expected one application manifest reference, found {count}"
            ),
            Self::ApplicationIdentityMismatch => {
                formatter.write_str("application identity does not match the deployment reference")
            }
            Self::DuplicateResource(path) => write!(formatter, "duplicate resource path: {path}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Manifest(error) => Some(error),
            Self::Url(error) => Some(error),
            _ => None,
        }
    }
}

impl From<crate::Error> for Error {
    fn from(error: crate::Error) -> Self {
        Self::Manifest(error)
    }
}

impl From<url::ParseError> for Error {
    fn from(error: url::ParseError) -> Self {
        Self::Url(error)
    }
}

//! URL resolution independent of the host operating system's path rules.

use super::{Error, Url};

/// Require a network location without a fragment. Hosts can differ from the
/// source host. Apply your own access policy before sending any requests.
///
/// # Errors
/// Returns [`Error::UnsupportedUrl`] unless the URL has an HTTP or HTTPS scheme,
/// a host, and no fragment.
pub fn check_url(url: &Url) -> Result<(), Error> {
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || url.fragment().is_some()
    {
        return Err(Error::UnsupportedUrl(url.to_string()));
    }
    Ok(())
}

/// Resolve a URI codebase while honoring Windows directory separators.
pub(super) fn codebase_url(base: &Url, reference: &str, mapped: bool) -> Result<Url, Error> {
    if reference.trim().is_empty() || reference.bytes().any(|b| b.is_ascii_control()) {
        return Err(Error::InvalidPath(reference.to_owned()));
    }
    let mut url = base.join(&reference.replace('\\', "/"))?;
    check_url(&url)?;
    if mapped {
        append_deploy(&mut url);
    }
    Ok(url)
}

/// Resolve literal file names, percent-encoding URL metacharacters in each segment.
pub(super) fn file_url(base: &Url, path: &str, mapped: bool) -> Result<Url, Error> {
    if path
        .split('/')
        .any(|part| part.is_empty() || matches!(part, "." | ".."))
        || path.contains(':')
        || path.bytes().any(|b| b.is_ascii_control())
    {
        return Err(Error::InvalidPath(path.to_owned()));
    }
    let mut url = base.join(".")?;
    {
        // Encode each filename segment literally, then release the path borrow
        // before applying ClickOnce's extension mapping.
        let mut segments = url
            .path_segments_mut()
            .map_err(|()| Error::InvalidPath(path.to_owned()))?;
        segments.pop_if_empty();
        for segment in path.split('/') {
            segments.push(segment);
        }
    }
    if mapped {
        append_deploy(&mut url);
    }
    Ok(url)
}

/// Add ClickOnce's extension to the path, preserving an existing query string.
fn append_deploy(url: &mut Url) {
    url.set_path(&format!("{}.deploy", url.path()));
}

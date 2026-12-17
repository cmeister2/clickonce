//! Raw payload integrity tests using independent OpenSSL digests of the bytes `abc`.

#![cfg(feature = "verify")]

use clickonce::verify::{Error, verify_bytes};
use clickonce::{DigestAlgorithm, Hash, HashTransform, Manifest};

/// Build a digest declaration with no transformations.
fn hash(digest_method: DigestAlgorithm, value: &str) -> Hash {
    Hash {
        transforms: Vec::new(),
        digest_method,
        digest_value: value.parse().unwrap(),
    }
}

/// The short SHA-1 example also exercises legacy manifests.
fn legacy_hash() -> Hash {
    hash(DigestAlgorithm::Sha1, "qZk+NkcGgWq6PiVxeFDCbJzQ2J0=")
}

/// Every algorithm must accept its own known digest and reject modified bytes.
#[test]
fn supported_algorithms_match_original_bytes_only() {
    let hashes = [
        legacy_hash(),
        hash(
            DigestAlgorithm::Sha256,
            "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=",
        ),
        hash(
            DigestAlgorithm::Sha384,
            "ywB1P0WjXou1oD1pmsZQBycsMqsO3tFjGotgWkP/W+2AhgcroefMI1i67KE0yCWn",
        ),
        hash(
            DigestAlgorithm::Sha512,
            "3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw==",
        ),
    ];
    verify_bytes(b"abc", Some(3), &hashes).unwrap();
    for hash in &hashes {
        assert_eq!(
            verify_bytes(b"abd", None, std::slice::from_ref(hash)),
            Err(Error::DigestMismatch)
        );
    }
}

/// The verifier consumes a parsed file declaration without rewriting its metadata.
#[test]
fn parsed_file_accepts_identity_transform_and_omitted_size() {
    let manifest = Manifest::parse(
        r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"
          xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
          <assemblyIdentity name="Demo.exe" />
          <application />
          <file name="data.txt"><hash>
            <ds:Transforms>
              <ds:Transform Algorithm="urn:schemas-microsoft-com:HashTransforms.Identity" />
            </ds:Transforms>
            <ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha256" />
            <ds:DigestValue>ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=</ds:DigestValue>
          </hash></file>
        </assembly>"#,
    )
    .unwrap();
    let file = &manifest.files[0];
    assert_eq!(file.hashes[0].transforms, [HashTransform::Identity]);
    verify_bytes(b"abc", file.size, &file.hashes).unwrap();
}

/// A size alone is insufficient, and a matching digest cannot override a wrong size.
#[test]
fn size_and_digest_requirements_are_independent() {
    assert_eq!(
        verify_bytes(b"abc", Some(3), &[]),
        Err(Error::MissingDigest)
    );
    assert_eq!(
        verify_bytes(b"abc", Some(4), &[legacy_hash()]),
        Err(Error::SizeMismatch)
    );
}

/// A valid first digest cannot mask unsupported metadata or a conflicting duplicate.
#[test]
fn every_digest_must_be_supported_and_match() {
    let mut second = legacy_hash();
    second.transforms = vec![
        HashTransform::Identity,
        HashTransform::Other("urn:x".into()),
    ];
    assert_eq!(
        verify_bytes(b"abc", None, &[legacy_hash(), second]),
        Err(Error::UnsupportedTransform)
    );
    let unknown = hash(DigestAlgorithm::Other("urn:x".into()), "AA==");
    assert_eq!(
        verify_bytes(b"abc", None, &[legacy_hash(), unknown]),
        Err(Error::UnsupportedAlgorithm)
    );
    let truncated = hash(DigestAlgorithm::Sha1, "qZk+");
    assert_eq!(
        verify_bytes(b"abc", None, &[legacy_hash(), truncated]),
        Err(Error::DigestMismatch)
    );
}

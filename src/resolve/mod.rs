//! Resolve HTTP(S) locations from a pair of ClickOnce manifests.
//!
//! Use the final response URL after redirects. Codebases can point to a different
//! host. Decide which URLs you allow before fetching them. Resolution matches
//! identities but does not verify signatures, sizes or hashes.
//!
//! ```
//! use clickonce::resolve::Deployment;
//!
//! let bytes = include_bytes!("../../fixtures/MTGO.application");
//! let deployment = Deployment::from_bytes("https://example.org/MTGO.application", bytes)?;
//! let url = deployment.application_manifest_url();
//! assert!(url.path().ends_with(".manifest"));
//! # Ok::<(), clickonce::resolve::Error>(())
//! ```

mod error;
mod location;

pub use error::Error;
pub use location::check_url;
pub use url::Url;

use std::collections::HashSet;

use crate::{
    AssemblyDependency, AssemblyVersion, Dependency, DependencyType, Manifest, ManifestKind,
};

/// A deployment and its discovered application-manifest location.
#[derive(Debug, Clone)]
pub struct Deployment {
    /// The location against which the deployment's codebase is resolved.
    url: Url,
    /// The complete parsed deployment metadata.
    manifest: Manifest,
    /// The resolved application-manifest URL, without payload extension mapping.
    application_manifest_url: Url,
    /// The unique downloadable assembly reference selecting this application.
    application_reference: AssemblyDependency,
}

impl Deployment {
    /// Parse a deployment from bytes fetched from the given URL.
    ///
    /// Use the final response URL when the request followed redirects.
    ///
    /// # Errors
    /// Returns URL or parsing errors, a wrong manifest kind, or an error if there
    /// is not exactly one downloadable application-manifest reference.
    pub fn from_bytes(url: &str, bytes: &[u8]) -> Result<Self, Error> {
        Self::from_manifest(Url::parse(url)?, Manifest::from_bytes(bytes)?)
    }

    /// Resolve an already parsed deployment's application-manifest reference.
    ///
    /// # Errors
    /// Returns errors for unsupported URLs, a wrong manifest kind, invalid
    /// codebases, or a missing or ambiguous application-manifest reference.
    pub fn from_manifest(url: Url, manifest: Manifest) -> Result<Self, Error> {
        location::check_url(&url)?;
        require_kind(&manifest, ManifestKind::Deployment)?;
        let (application_reference, application_manifest_url) = {
            let mut references = downloadable_assemblies(&manifest);
            let Some((reference, codebase)) = references.next() else {
                return Err(Error::ApplicationReferenceCount(0));
            };
            let others = references.count();
            if others != 0 {
                return Err(Error::ApplicationReferenceCount(1 + others));
            }
            (
                reference.clone(),
                location::codebase_url(&url, codebase, false)?,
            )
        };
        Ok(Self {
            url,
            manifest,
            application_manifest_url,
            application_reference,
        })
    }

    /// The deployment's source URL.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// The complete deployment metadata, including declared signatures and hashes.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// The application manifest to fetch next.
    pub fn application_manifest_url(&self) -> &Url {
        &self.application_manifest_url
    }

    /// The unique application reference selected from the deployment manifest.
    ///
    /// This retains its declared identity, codebase, byte size, and hashes for
    /// callers that capture or verify the application-manifest response.
    pub fn application_reference(&self) -> &AssemblyDependency {
        &self.application_reference
    }

    /// Whether payload URLs must end in `.deploy`; omission defaults to false.
    pub fn map_file_extensions(&self) -> bool {
        self.manifest
            .deployment
            .as_ref()
            .and_then(|deployment| deployment.map_file_extensions)
            .unwrap_or(false)
    }

    /// Parse the referenced application manifest and discover its resources.
    ///
    /// This assumes the application manifest was fetched from
    /// [`Self::application_manifest_url`] without a redirect. For a redirected
    /// response, use [`Self::with_application`] with the final URL instead.
    ///
    /// # Errors
    /// Returns parsing errors or the errors described by [`Self::with_application`].
    pub fn with_application_bytes(self, bytes: &[u8]) -> Result<Application, Error> {
        let url = self.application_manifest_url.clone();
        self.with_application(url, Manifest::from_bytes(bytes)?)
    }

    /// Build a resource catalog using the application manifest's final source URL.
    ///
    /// # Errors
    /// Returns errors for unsupported URLs, a wrong manifest kind, an identity
    /// that differs from the deployment reference, invalid resource locations,
    /// or duplicate resource paths.
    pub fn with_application(self, url: Url, manifest: Manifest) -> Result<Application, Error> {
        location::check_url(&url)?;
        require_kind(&manifest, ManifestKind::Application)?;
        if manifest.identity != self.application_reference.identity {
            return Err(Error::ApplicationIdentityMismatch);
        }
        let mapped = self.map_file_extensions();
        let mut resources = Vec::new();
        for file in &manifest.files {
            let path = file.name.replace('\\', "/");
            resources.push(Resource {
                url: location::file_url(&url, &path, mapped)?,
                path,
                kind: ResourceKind::File,
                size: file.size,
                hashes: file.hashes.clone(),
                group: file.group.clone(),
                optional: file.optional,
            });
        }
        for (assembly, codebase) in downloadable_assemblies(&manifest) {
            resources.push(Resource {
                path: codebase.replace('\\', "/"),
                url: location::codebase_url(&url, codebase, mapped)?,
                kind: ResourceKind::Assembly,
                size: assembly.size,
                hashes: assembly.hashes.clone(),
                group: assembly.group.clone(),
                optional: assembly.optional,
            });
        }
        let mut paths = HashSet::new();
        for resource in &resources {
            if !paths.insert(resource.path.to_ascii_lowercase()) {
                return Err(Error::DuplicateResource(resource.path.clone()));
            }
        }
        Ok(Application {
            deployment: self,
            url,
            manifest,
            resources,
        })
    }
}

/// A versioned application and all of its declared downloadable resources.
#[derive(Debug, Clone)]
pub struct Application {
    /// The deployment that selected this application version.
    deployment: Deployment,
    /// The application manifest's final source URL.
    url: Url,
    /// The complete parsed application metadata.
    manifest: Manifest,
    /// Nonassembly files followed by downloadable assemblies, in their original order.
    resources: Vec<Resource>,
}

impl Application {
    /// Move the selected deployment, final URL, manifest and resource list
    /// into a consumer that needs its own application type without cloning.
    pub fn into_parts(self) -> (Deployment, Url, Manifest, Vec<Resource>) {
        (self.deployment, self.url, self.manifest, self.resources)
    }

    /// The deployment that selected this application.
    pub fn deployment(&self) -> &Deployment {
        &self.deployment
    }

    /// The source URL used to resolve payload locations.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// The complete application metadata.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// The application's declared four-part assembly version.
    pub fn version(&self) -> Option<AssemblyVersion> {
        self.manifest.identity.version
    }

    /// All files and downloadable assemblies, including optional resources.
    pub fn resources(&self) -> &[Resource] {
        &self.resources
    }

    /// Find a declared resource, ignoring ASCII case and directory separators.
    ///
    /// Use the logical path without the download URL's `.deploy` suffix.
    /// URL-escaped codebases retain their declared spelling.
    pub fn resource(&self, path: &str) -> Option<&Resource> {
        let path = path.replace('\\', "/");
        self.resources
            .iter()
            .find(|resource| resource.path.eq_ignore_ascii_case(&path))
    }

    /// Enumerate resources whose declared filenames end in `.xml`.
    pub fn xml_resources(&self) -> impl Iterator<Item = &Resource> {
        self.resources.iter().filter(|resource| resource.is_xml())
    }
}

/// Check the manifest's declared role before interpreting its metadata.
fn require_kind(manifest: &Manifest, expected: ManifestKind) -> Result<(), Error> {
    if manifest.kind != expected {
        return Err(Error::UnexpectedManifest {
            expected,
            actual: manifest.kind,
        });
    }
    Ok(())
}

/// Select install and legacy assembly references with codebases, excluding prerequisites.
fn downloadable_assemblies(
    manifest: &Manifest,
) -> impl Iterator<Item = (&AssemblyDependency, &str)> {
    manifest
        .dependencies
        .iter()
        .filter_map(|dependency| match dependency {
            Dependency::Assembly(assembly)
                if assembly.prerequisite != Some(true)
                    && matches!(
                        assembly.dependency_type,
                        None | Some(DependencyType::Install)
                    ) =>
            {
                Some((assembly, assembly.codebase.as_deref()?))
            }
            _ => None,
        })
}

/// The application-manifest entry that declares a resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKind {
    /// A nonassembly file, such as XML, an image, or audio.
    File,
    /// An assembly installed with the application.
    Assembly,
}

/// One downloadable file declared by the application manifest.
///
/// Resolution reports declared sizes and hashes without verifying them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    /// The declared file path or assembly codebase, with `/` separators.
    ///
    /// Assembly codebases can be absolute URLs. Do not use this as a local file path.
    pub path: String,
    /// The resolved download URL, including `.deploy` when requested.
    pub url: Url,
    /// Whether this entry came from a file or assembly dependency.
    pub kind: ResourceKind,
    /// The declared payload size in bytes.
    pub size: Option<u64>,
    /// The declared digest metadata, without verification.
    pub hashes: Vec<crate::Hash>,
    /// The optional download group.
    pub group: Option<String>,
    /// Whether the manifest marks this payload as optional.
    pub optional: Option<bool>,
}

impl Resource {
    /// Whether the declared filename ends in `.xml`, ignoring case.
    ///
    /// File names are literal paths; assembly codebases are URI references and
    /// may include a query string. ClickOnce's `.deploy` mapping has no effect.
    pub fn is_xml(&self) -> bool {
        self.kind.is_xml_path(&self.path)
    }
}

impl ResourceKind {
    /// Test a logical path for an XML extension under this kind's filename rules.
    pub fn is_xml_path(self, path: &str) -> bool {
        let path = match self {
            Self::File => path,
            Self::Assembly => path.split_once('?').map_or(path, |(name, _)| name),
        };
        path.to_ascii_lowercase().ends_with(".xml")
    }
}

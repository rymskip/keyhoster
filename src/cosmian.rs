use anyhow::{Context, Result, ensure};
use cosmian_kmip::{
    kmip_0::kmip_types::{RevocationReason, RevocationReasonCode, SecretDataType},
    kmip_2_1::{
        KmipOperation,
        kmip_attributes::Attributes,
        kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
        kmip_objects::{Object, ObjectType, SecretData},
        kmip_operations::{
            Destroy, DestroyResponse, Get, GetAttributes, GetAttributesResponse, GetResponse,
            Import, ImportResponse, Locate, LocateResponse, Revoke, RevokeResponse,
        },
        kmip_types::{KeyFormatType, UniqueIdentifier},
    },
    ttlv::{TTLV, from_ttlv, to_ttlv},
};
use cosmian_kms_access::access::{Access, SuccessResponse};
use reqwest::{Client, StatusCode};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::Duration,
};
use url::Url;
use zeroize::Zeroizing;

use keyhoster_sdk::http;

/// How many object IDs one `Locate` asks for.
const LOCATE_PAGE: i32 = 500;

/// What an object's owner lets another identity do with it. Only the owner can
/// replace an object, whatever it grants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grant {
    /// The server reads the operator's policy.
    Read,
    /// The operator reads the server's values, sees whether each exists, and
    /// destroys the ones it retires.
    Manage,
}

impl Grant {
    fn operations(self) -> Vec<KmipOperation> {
        match self {
            Self::Read => Vec::from([KmipOperation::Get]),
            Self::Manage => Vec::from([
                KmipOperation::Get,
                KmipOperation::GetAttributes,
                KmipOperation::Revoke,
                KmipOperation::Destroy,
            ]),
        }
    }
}

/// A Cosmian instance and the mTLS identity that reaches it.
#[derive(Clone, Debug)]
pub struct Endpoint {
    pub url: Url,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
    pub ca: PathBuf,
}

impl Endpoint {
    pub fn connect(&self) -> Result<Cosmian> {
        Cosmian::mtls(&self.url, &self.client_cert, &self.client_key, &self.ca)
    }
}

/// mTLS to Cosmian, trusting only its CA. Resumption is off: Cosmian issues session
/// tickets but answers every resumed handshake with an `internal_error` alert, so a
/// client that resumes fails on each new connection after its first.
fn tls_config(cert: &Path, key: &Path, ca: &Path) -> Result<rustls::ClientConfig> {
    let certificates = CertificateDer::pem_file_iter(cert)
        .context("read Cosmian client certificate")?
        .collect::<Result<Vec<_>, _>>()
        .context("parse Cosmian client certificate")?;
    let key = PrivateKeyDer::from_pem_file(key).context("read Cosmian client private key")?;
    let mut roots = rustls::RootCertStore::empty();
    for authority in CertificateDer::pem_file_iter(ca).context("read Cosmian CA certificate")? {
        roots
            .add(authority.context("parse Cosmian CA certificate")?)
            .context("trust Cosmian CA certificate")?;
    }
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("choose TLS protocol versions")?
        .with_root_certificates(roots)
        .with_client_auth_cert(certificates, key)
        .context("pair Cosmian client certificate and key")?;
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

enum Reply<Response> {
    Done(Response),
    Missing,
}

#[derive(Clone)]
pub struct Cosmian {
    client: Client,
    endpoint: Url,
    grant_endpoint: Url,
}

impl Cosmian {
    pub fn new(client: Client, base: &Url) -> Result<Self> {
        Ok(Self {
            client,
            endpoint: http::endpoint(base, "kmip/2_1").context("construct Cosmian endpoint")?,
            grant_endpoint: http::endpoint(base, "access/grant")
                .context("construct Cosmian grant endpoint")?,
        })
    }

    pub fn mtls(base: &Url, cert: &Path, key: &Path, ca: &Path) -> Result<Self> {
        ensure!(
            base.scheme() == "https"
                && base.username().is_empty()
                && base.password().is_none()
                && base.query().is_none()
                && base.fragment().is_none(),
            "Cosmian URL must use HTTPS without credentials, query, or fragment"
        );
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .tls_backend_preconfigured(tls_config(cert, key, ca)?)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .context("construct Cosmian mTLS client")?;
        Self::new(client, base).context("configure Cosmian transport")
    }

    /// Send one KMIP operation; a missing object is a normal outcome, not an error.
    async fn call<Request: Serialize, Response: DeserializeOwned>(
        &self,
        operation: &'static str,
        request: &Request,
    ) -> Result<Reply<Response>> {
        let response = self
            .client
            .post(self.endpoint.clone())
            .json(&to_ttlv(request).with_context(|| format!("encode KMIP {operation}"))?)
            .send()
            .await
            .with_context(|| format!("send Cosmian {operation}"))?;
        let status = response.status();
        if !status.is_success() {
            // Error bodies can echo key material, so only the reason prefix is inspected.
            let body = http::body(response)
                .await
                .with_context(|| format!("read Cosmian {operation} error"))?;
            if status == StatusCode::UNPROCESSABLE_ENTITY
                && (body.starts_with(b"Object_Not_Found") || body.starts_with(b"Item_Not_Found"))
            {
                return Ok(Reply::Missing);
            }
            anyhow::bail!("Cosmian {operation} returned HTTP {status}");
        }
        let ttlv: TTLV = http::json(response)
            .await
            .with_context(|| format!("read Cosmian {operation} response"))?;
        from_ttlv(ttlv)
            .map(Reply::Done)
            .with_context(|| format!("decode KMIP {operation} response"))
    }

    pub async fn get(&self, object_id: &str) -> Result<Zeroizing<String>> {
        self.find(object_id)
            .await?
            .with_context(|| format!("Cosmian object {object_id} does not exist"))
    }

    /// Fetch a SecretData value, or `None` when no object has this ID.
    pub async fn find(&self, object_id: &str) -> Result<Option<Zeroizing<String>>> {
        let response: GetResponse = match self.call("Get", &Get::from(object_id)).await? {
            Reply::Done(response) => response,
            Reply::Missing => return Ok(None),
        };
        ensure!(
            response.unique_identifier.to_string() == object_id,
            "Cosmian returned a different object ID"
        );
        let Object::SecretData(secret) = response.object else {
            anyhow::bail!("Cosmian object is not SecretData");
        };
        let bytes = secret
            .key_block
            .secret_data_bytes()
            .context("extract SecretData bytes")?;
        let text = std::str::from_utf8(&bytes).context("SecretData is not UTF-8")?;
        ensure!(!text.contains('\0'), "environment variable contains NUL");
        Ok(Some(Zeroizing::new(text.to_owned())))
    }

    /// Whether an object exists, without fetching its value.
    pub async fn exists(&self, object_id: &str) -> Result<bool> {
        let request = GetAttributes {
            unique_identifier: Some(UniqueIdentifier::TextString(object_id.to_owned())),
            attribute_reference: None,
        };
        match self
            .call::<_, GetAttributesResponse>("GetAttributes", &request)
            .await?
        {
            Reply::Done(response) => {
                ensure!(
                    response.unique_identifier.to_string() == object_id,
                    "Cosmian described a different object ID"
                );
                Ok(true)
            }
            Reply::Missing => Ok(false),
        }
    }

    /// The IDs of every SecretData object this identity owns or was granted.
    pub async fn secret_ids(&self) -> Result<BTreeSet<String>> {
        let page_size = usize::try_from(LOCATE_PAGE).context("Locate page size")?;
        let mut ids = BTreeSet::new();
        loop {
            let offset = i32::try_from(ids.len()).context("too many objects to page through")?;
            let request = Locate {
                maximum_items: Some(LOCATE_PAGE),
                offset_items: (offset > 0).then_some(offset),
                attributes: Attributes {
                    object_type: Some(ObjectType::SecretData),
                    ..Attributes::default()
                },
                ..Locate::default()
            };
            let Reply::Done(response) = self.call::<_, LocateResponse>("Locate", &request).await?
            else {
                anyhow::bail!("Cosmian Locate reported a missing object");
            };
            let page = response.unique_identifier.unwrap_or_default();
            let count = page.len();
            for id in page {
                ensure!(
                    ids.insert(id.to_string()),
                    "Cosmian returned an object twice while paging through Locate"
                );
            }
            if count < page_size {
                return Ok(ids);
            }
        }
    }

    /// Store a value under `object_id` and grant `grantee` `grant` on it.
    pub async fn import(
        &self,
        object_id: &str,
        value: &str,
        grantee: &str,
        grant: Grant,
    ) -> Result<()> {
        self.store(object_id, value).await?;
        self.grant(object_id, grantee, grant).await
    }

    /// Store a value under `object_id`, replacing any object already there.
    pub async fn store(&self, object_id: &str, value: &str) -> Result<()> {
        let request = Import {
            unique_identifier: UniqueIdentifier::TextString(object_id.to_owned()),
            object_type: ObjectType::SecretData,
            replace_existing: Some(true),
            key_wrap_type: None,
            attributes: Attributes {
                object_type: Some(ObjectType::SecretData),
                ..Attributes::default()
            },
            object: Object::SecretData(SecretData {
                secret_data_type: SecretDataType::Password,
                key_block: KeyBlock {
                    key_format_type: KeyFormatType::Raw,
                    key_value: Some(KeyValue::Structure {
                        key_material: KeyMaterial::ByteString(Zeroizing::new(
                            value.as_bytes().to_vec(),
                        )),
                        attributes: None,
                    }),
                    key_compression_type: None,
                    cryptographic_algorithm: None,
                    cryptographic_length: None,
                    key_wrapping_data: None,
                },
            }),
        };
        let Reply::Done(response) = self.call::<_, ImportResponse>("Import", &request).await?
        else {
            anyhow::bail!("Cosmian Import reported a missing object");
        };
        ensure!(
            response.unique_identifier.to_string() == object_id,
            "Cosmian imported a different object ID"
        );
        Ok(())
    }

    /// Grant `grantee` `grant` on `object_id`.
    pub async fn grant(&self, object_id: &str, grantee: &str, grant: Grant) -> Result<()> {
        let response = self
            .client
            .post(self.grant_endpoint.clone())
            .json(&Access {
                unique_identifier: Some(UniqueIdentifier::TextString(object_id.to_owned())),
                user_id: grantee.to_owned(),
                operation_types: grant.operations(),
            })
            .send()
            .await
            .context("grant Keyhoster object access")?;
        ensure!(
            response.status().is_success(),
            "Cosmian grant returned HTTP {}",
            response.status()
        );
        let response: SuccessResponse = http::json(response)
            .await
            .context("decode grant response")?;
        ensure!(
            !response.success.is_empty(),
            "Cosmian grant returned no success confirmation"
        );
        Ok(())
    }

    /// Revoke and permanently remove an object. An already missing object counts as destroyed.
    pub async fn destroy(&self, object_id: &str) -> Result<()> {
        let revoke = Revoke {
            unique_identifier: Some(UniqueIdentifier::TextString(object_id.to_owned())),
            revocation_reason: RevocationReason {
                revocation_reason_code: RevocationReasonCode::CessationOfOperation,
                revocation_message: None,
            },
            compromise_occurrence_date: None,
            cascade: false,
        };
        match self.call::<_, RevokeResponse>("Revoke", &revoke).await? {
            Reply::Done(response) => ensure!(
                response.unique_identifier.to_string() == object_id,
                "Cosmian revoked a different object ID"
            ),
            Reply::Missing => return Ok(()),
        }
        let destroy = Destroy {
            unique_identifier: Some(UniqueIdentifier::TextString(object_id.to_owned())),
            remove: true,
            cascade: false,
            expected_object_type: None,
        };
        match self.call::<_, DestroyResponse>("Destroy", &destroy).await? {
            Reply::Done(response) => ensure!(
                response.unique_identifier.to_string() == object_id,
                "Cosmian destroyed a different object ID"
            ),
            Reply::Missing => {}
        }
        Ok(())
    }
}

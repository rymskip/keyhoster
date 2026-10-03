use anyhow::{Context, Result, ensure};
use cosmian_kmip::{
    kmip_0::kmip_types::SecretDataType,
    kmip_2_1::{
        KmipOperation,
        kmip_attributes::Attributes,
        kmip_data_structures::{KeyBlock, KeyMaterial, KeyValue},
        kmip_objects::{Object, ObjectType, SecretData},
        kmip_operations::{Get, GetResponse, Import, ImportResponse},
        kmip_types::{KeyFormatType, UniqueIdentifier},
    },
    ttlv::{TTLV, from_ttlv, to_ttlv},
};
use cosmian_kms_access::access::{Access, SuccessResponse};
use reqwest::{Certificate, Client, Identity};
use std::{path::Path, time::Duration};
use url::Url;
use zeroize::Zeroizing;

use keyhoster_sdk::http;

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
        let mut identity =
            Zeroizing::new(std::fs::read(cert).context("read Cosmian client certificate")?);
        identity.extend_from_slice(&std::fs::read(key).context("read Cosmian client private key")?);
        let ca = std::fs::read(ca).context("read Cosmian CA certificate")?;
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .identity(Identity::from_pem(&identity).context("parse Cosmian mTLS identity")?)
            .add_root_certificate(Certificate::from_pem(&ca).context("parse Cosmian CA")?)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .context("construct Cosmian mTLS client")?;
        Self::new(client, base).context("configure Cosmian transport")
    }

    pub async fn get(&self, object_id: &str) -> Result<Zeroizing<String>> {
        let request = to_ttlv(&Get::from(object_id)).context("encode KMIP Get")?;
        let response = self
            .client
            .post(self.endpoint.clone())
            .json(&request)
            .send()
            .await
            .context("send Cosmian Get")?;
        let response = response
            .error_for_status()
            .context("Cosmian Get returned an error status")?;
        let ttlv: TTLV = http::json(response)
            .await
            .context("read Cosmian TTLV response")?;
        let response: GetResponse = from_ttlv(ttlv).context("decode KMIP GetResponse")?;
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
        Ok(Zeroizing::new(text.to_owned()))
    }

    pub async fn import(&self, object_id: &str, value: &str, reader: &str) -> Result<()> {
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
        let response = self
            .client
            .post(self.endpoint.clone())
            .json(&to_ttlv(&request).context("encode KMIP Import")?)
            .send()
            .await
            .context("send Cosmian Import")?;
        ensure!(
            response.status().is_success(),
            "Cosmian Import returned HTTP {}",
            response.status()
        );
        let ttlv: TTLV = http::json(response)
            .await
            .context("read Cosmian Import response")?;
        let response: ImportResponse = from_ttlv(ttlv).context("decode KMIP ImportResponse")?;
        ensure!(
            response.unique_identifier.to_string() == object_id,
            "Cosmian imported a different object ID"
        );
        let response = self
            .client
            .post(self.grant_endpoint.clone())
            .json(&Access {
                unique_identifier: Some(UniqueIdentifier::TextString(object_id.to_owned())),
                user_id: reader.to_owned(),
                operation_types: Vec::from([KmipOperation::Get]),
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
}

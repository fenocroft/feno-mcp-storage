use std::{fs, path::Path, sync::Arc};

use anyhow::{Context, Result, ensure};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};
use sha2::{Digest, Sha256};
use x509_parser::{parse_x509_certificate, time::ASN1Time};

#[allow(
    deprecated,
    reason = "ring supports portable static musl builds; TrueNAS does not require PQ TLS"
)]
pub(crate) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub(crate) fn config(ca_path: Option<&Path>, fingerprint: Option<&str>) -> Result<ClientConfig> {
    let provider = provider();
    let mut roots = RootCertStore::empty();
    if let Some(path) = ca_path {
        let pem = fs::read(path).context("cannot read TRUENAS_CA_CERT_PATH")?;
        for cert in CertificateDer::pem_slice_iter(&pem) {
            roots.add(cert.context("invalid TrueNAS CA PEM")?)?;
        }
        ensure!(
            !roots.is_empty(),
            "TRUENAS_CA_CERT_PATH has no certificates"
        );
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let Some(fingerprint) = fingerprint else {
        return Ok(builder.with_root_certificates(roots).with_no_client_auth());
    };
    let fingerprint = fingerprint.trim();
    ensure!(
        fingerprint.len() == 64
            || (fingerprint.len() == 95 && fingerprint.split(':').all(|octet| octet.len() == 2)),
        "invalid TRUENAS_TLS_SHA256_FINGERPRINT"
    );
    let mut digest = [0; 32];
    hex::decode_to_slice(fingerprint.replace(':', ""), &mut digest)
        .context("invalid TRUENAS_TLS_SHA256_FINGERPRINT")?;
    let chain = ca_path
        .map(|_| {
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()
        })
        .transpose()?;
    Ok(builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned {
            digest,
            chain,
            algorithms: provider.signature_verification_algorithms,
        }))
        .with_no_client_auth())
}

#[derive(Debug)]
struct Pinned {
    digest: [u8; 32],
    chain: Option<Arc<WebPkiServerVerifier>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let digest: [u8; 32] = Sha256::digest(leaf.as_ref()).into();
        if digest != self.digest {
            return Err(Error::General(
                "TrueNAS TLS leaf fingerprint mismatch".into(),
            ));
        }
        if let Some(verifier) = &self.chain {
            return verifier.verify_server_cert(leaf, chain, name, ocsp, now);
        }
        // In pin-only mode the exact leaf is the trust anchor. Still enforce SAN, dates and
        // the normal CertificateVerify signatures (proof of possession of the private key).
        let invalid = || Error::InvalidCertificate(rustls::CertificateError::BadEncoding);
        webpki::EndEntityCert::try_from(leaf)
            .map_err(|_| invalid())?
            .verify_is_valid_for_subject_name(name)
            .map_err(|_| Error::InvalidCertificate(rustls::CertificateError::NotValidForName))?;
        let (_, cert) = parse_x509_certificate(leaf.as_ref()).map_err(|_| invalid())?;
        let now = ASN1Time::from_timestamp(now.as_secs().try_into().map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
        if !cert.validity().is_valid_at(now) {
            return Err(Error::General(
                "TrueNAS TLS leaf is outside its validity period".into(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(msg, cert, sig, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(msg, cert, sig, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

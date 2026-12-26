use crate::ResultType;
use rustls_pki_types::{ServerName, UnixTime};
use std::sync::Arc;
use tokio_rustls::rustls::{
    self,
    client::{WantsClientCert, WebPkiServerVerifier},
    ClientConfig, ConfigBuilder,
};
use tokio_rustls::rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    DigitallySignedStruct, Error as TLSError, SignatureScheme,
};

// https://github.com/seanmonstar/reqwest/blob/fd61bc93e6f936454ce0b978c6f282f06eee9287/src/tls.rs#L608
#[derive(Debug)]
pub(crate) struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer,
        _intermediates: &[rustls_pki_types::CertificateDer],
        _server_name: &ServerName,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TLSError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TLSError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TLSError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA1,
            SignatureScheme::ECDSA_SHA1_Legacy,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::ED448,
        ]
    }
}

/// A certificate verifier that tries a primary verifier first,
/// and falls back to a platform verifier if the primary fails.
#[cfg(any(target_os = "android", target_os = "ios"))]
#[derive(Debug)]
struct FallbackPlatformVerifier {
    primary: Arc<dyn ServerCertVerifier>,
    fallback: Arc<dyn ServerCertVerifier>,
}

#[cfg(any(target_os = "android", target_os = "ios"))]
impl FallbackPlatformVerifier {
    fn with_platform_fallback(
        primary: Arc<dyn ServerCertVerifier>,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Result<Self, TLSError> {
        #[cfg(target_os = "android")]
        if !crate::config::ANDROID_RUSTLS_PLATFORM_VERIFIER_INITIALIZED
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Err(TLSError::General(
                "rustls-platform-verifier not initialized".to_string(),
            ));
        }
        let fallback = Arc::new(rustls_platform_verifier::Verifier::new(provider)?);
        Ok(Self { primary, fallback })
    }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
impl ServerCertVerifier for FallbackPlatformVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer<'_>,
        intermediates: &[rustls_pki_types::CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TLSError> {
        match self.primary.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(verified) => Ok(verified),
            Err(primary_err) => {
                match self.fallback.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                ) {
                    Ok(verified) => Ok(verified),
                    Err(fallback_err) => {
                        log::error!(
                            "Both primary and fallback verifiers failed to verify server certificate, primary error: {:?}, fallback error: {:?}",
                            primary_err,
                            fallback_err
                        );
                        Err(primary_err)
                    }
                }
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TLSError> {
        // Both WebPkiServerVerifier and rustls_platform_verifier use the same signature verification implementation.
        // https://github.com/rustls/rustls/blob/1ee126adb3352a2dcd72420dcd6040351a6ddc1e/rustls/src/webpki/server_verifier.rs#L278
        // https://github.com/rustls/rustls/blob/1ee126adb3352a2dcd72420dcd6040351a6ddc1e/rustls/src/crypto/mod.rs#L17
        // https://github.com/rustls/rustls-platform-verifier/blob/1099f161bfc5e3ac7f90aad88b1bf788e72906cb/rustls-platform-verifier/src/verification/android.rs#L9
        // https://github.com/rustls/rustls-platform-verifier/blob/1099f161bfc5e3ac7f90aad88b1bf788e72906cb/rustls-platform-verifier/src/verification/apple.rs#L6
        self.primary.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TLSError> {
        // Same implementation as verify_tls12_signature.
        self.primary.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // Both WebPkiServerVerifier and rustls_platform_verifier use the same crypto provider,
        // so their supported signature schemes are identical.
        // https://github.com/rustls/rustls/blob/1ee126adb3352a2dcd72420dcd6040351a6ddc1e/rustls/src/webpki/server_verifier.rs#L172C52-L172C85
        // https://github.com/rustls/rustls-platform-verifier/blob/1099f161bfc5e3ac7f90aad88b1bf788e72906cb/rustls-platform-verifier/src/verification/android.rs#L327
        // https://github.com/rustls/rustls-platform-verifier/blob/1099f161bfc5e3ac7f90aad88b1bf788e72906cb/rustls-platform-verifier/src/verification/apple.rs#L304
        self.primary.supported_verify_schemes()
    }
}

fn webpki_server_verifier(
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> ResultType<Arc<WebPkiServerVerifier>> {
    // Load root certificates from both bundled webpki_roots and system-native certificate stores.
    // This approach is consistent with how reqwest and tokio-tungstenite handle root certificates.
    // https://github.com/snapview/tokio-tungstenite/blob/35d110c24c9d030d1608ec964d70c789dfb27452/src/tls.rs#L95
    // https://github.com/seanmonstar/reqwest/blob/b126ca49da7897e5d676639cdbf67a0f6838b586/src/async_impl/client.rs#L643
    let mut root_cert_store = rustls::RootCertStore::empty();
    root_cert_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let rustls_native_certs::CertificateResult { certs, errors, .. } =
        rustls_native_certs::load_native_certs();
    if !errors.is_empty() {
        log::warn!("native root CA certificate loading errors: {errors:?}");
    }
    root_cert_store.add_parsable_certificates(certs);

    // Build verifier using with_root_certificates behavior (WebPkiServerVerifier without CRLs).
    // Both reqwest and tokio-tungstenite use this approach.
    // https://github.com/seanmonstar/reqwest/blob/b126ca49da7897e5d676639cdbf67a0f6838b586/src/async_impl/client.rs#L749
    // https://github.com/snapview/tokio-tungstenite/blob/35d110c24c9d030d1608ec964d70c789dfb27452/src/tls.rs#L127
    // https://github.com/rustls/rustls/blob/1ee126adb3352a2dcd72420dcd6040351a6ddc1e/rustls/src/client/builder.rs#L47
    // with_root_certificates creates a WebPkiServerVerifier without revocation checking:
    // https://github.com/rustls/rustls/blob/1ee126adb3352a2dcd72420dcd6040351a6ddc1e/rustls/src/webpki/server_verifier.rs#L177
    // https://github.com/rustls/rustls/blob/1ee126adb3352a2dcd72420dcd6040351a6ddc1e/rustls/src/webpki/server_verifier.rs#L168
    // Since no CRL is provided (as is the case here), we must explicitly set allow_unknown_revocation_status()
    // to match the behavior of with_root_certificates, which allows unknown revocation status by default.
    // https://github.com/rustls/rustls/blob/1ee126adb3352a2dcd72420dcd6040351a6ddc1e/rustls/src/webpki/server_verifier.rs#L37
    // Note: build() only returns an error if the root certificate store is empty, which won't happen here.
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(root_cert_store),
        provider.clone(),
    )
    .allow_unknown_revocation_status()
    .build()
    .map_err(|e| anyhow::anyhow!(e))?;
    Ok(verifier)
}

/// NEPTUNE: load the client certificate chain and private key from a PEM file for mutual TLS.
/// An unreadable or invalid file is an error, so the connection fails closed instead of
/// silently going out without a certificate.
fn load_pem_identity(
    path: &str,
) -> ResultType<(
    Vec<rustls_pki_types::CertificateDer<'static>>,
    rustls_pki_types::PrivateKeyDer<'static>,
)> {
    use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(|e| anyhow::anyhow!("mTLS: cannot read certificates from {path}: {e:?}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("mTLS: invalid certificate in {path}: {e:?}"))?;
    if certs.is_empty() {
        anyhow::bail!("mTLS: no certificate found in {path}");
    }
    let key = PrivateKeyDer::from_pem_file(path)
        .map_err(|e| anyhow::anyhow!("mTLS: no usable private key in {path}: {e:?}"))?;
    Ok((certs, key))
}

/// NEPTUNE: client certificate from the Windows certificate store, key kept in CNG (TPM).
#[cfg(windows)]
mod cng_client {
    use crate::ResultType;
    use rustls_cng::{
        signer::CngSigningKey,
        store::{CertStore, CertStoreType},
    };
    use rustls_pki_types::CertificateDer;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, OnceLock};
    use tokio_rustls::rustls::{
        client::ResolvesClientCert,
        sign::{CertifiedKey, Signer, SigningKey},
        SignatureAlgorithm, SignatureScheme,
    };

    #[derive(Debug)]
    pub(super) struct StoreCertResolver {
        key: Arc<CertifiedKey>,
        schemes: Vec<SignatureScheme>,
        /// false: RSA key whose RSA-PSS signatures TLS servers reject (see probe_rsa_pss).
        pss_ok: bool,
    }

    impl StoreCertResolver {
        /// The key can only sign PKCS#1 v1.5, which TLS 1.3 forbids for CertificateVerify.
        pub(super) fn tls12_only(&self) -> bool {
            !self.pss_ok
        }
    }

    const PKCS1_SCHEMES: &[SignatureScheme] = &[
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512,
    ];

    /// RSA key restricted to PKCS#1 v1.5 signatures: Go (Traefik) offers RSA-PSS first in
    /// TLS 1.2 too, so the PSS schemes must not even be chosen.
    #[derive(Debug)]
    struct Pkcs1Only(Arc<dyn SigningKey>);

    impl SigningKey for Pkcs1Only {
        fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
            let offered: Vec<SignatureScheme> = offered
                .iter()
                .copied()
                .filter(|s| PKCS1_SCHEMES.contains(s))
                .collect();
            self.0.choose_scheme(&offered)
        }

        fn algorithm(&self) -> SignatureAlgorithm {
            self.0.algorithm()
        }
    }

    /// Some TPMs (TPM 2.0 firmware of spec revision 1.16, e.g. Intel PTT 11.x) ignore the
    /// requested RSA-PSS salt length and always use the largest one. TLS requires a salt as long
    /// as the hash, so servers answer decrypt_error ("invalid signature by the client
    /// certificate"). Sign once with RSA-PSS and check the result against the certificate's
    /// public key, like the server will; cached per certificate (one TPM signature per process).
    fn rsa_pss_usable(context: &rustls_cng::cert::CertContext, key: &dyn SigningKey) -> bool {
        static CACHE: OnceLock<Mutex<HashMap<Vec<u8>, bool>>> = OnceLock::new();
        let cache = CACHE.get_or_init(Default::default);
        let der = context.as_der().to_vec();
        if let Some(ok) = cache.lock().ok().and_then(|c| c.get(&der).copied()) {
            return ok;
        }
        let ok = probe_rsa_pss(context, key);
        if let Ok(mut c) = cache.lock() {
            c.insert(der, ok);
        }
        ok
    }

    fn probe_rsa_pss(context: &rustls_cng::cert::CertContext, key: &dyn SigningKey) -> bool {
        const MSG: &[u8] = b"NEPTUNE mTLS RSA-PSS self-test";
        let Some(signer) = key.choose_scheme(&[SignatureScheme::RSA_PSS_SHA256]) else {
            return false;
        };
        let sig = match signer.sign(MSG) {
            Ok(sig) => sig,
            Err(e) => {
                log::warn!("mTLS: the key refused an RSA-PSS signature: {e:?}");
                return false;
            }
        };
        // subjectPublicKey of the certificate (RSAPublicKey DER), as webpki verifies it.
        let spk = unsafe {
            let blob = &(*context.inner().pCertInfo).SubjectPublicKeyInfo.PublicKey;
            std::slice::from_raw_parts(blob.pbData, blob.cbData as usize)
        };
        tokio_rustls::rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .mapping
            .iter()
            .find(|(scheme, _)| *scheme == SignatureScheme::RSA_PSS_SHA256)
            .map_or(false, |(_, algs)| {
                algs.iter()
                    .any(|alg| alg.verify_signature(spk, MSG, &sig).is_ok())
            })
    }

    impl ResolvesClientCert for StoreCertResolver {
        fn resolve(
            &self,
            _acceptable_issuers: &[&[u8]],
            sigschemes: &[SignatureScheme],
        ) -> Option<Arc<CertifiedKey>> {
            if self.schemes.iter().any(|s| sigschemes.contains(s)) {
                Some(self.key.clone())
            } else {
                log::error!(
                    "mTLS: the store key supports none of the server signature schemes {:?}",
                    sigschemes
                );
                None
            }
        }

        fn has_certs(&self) -> bool {
            true
        }
    }

    fn parse_thumbprint(hex: &str) -> ResultType<Vec<u8>> {
        let hex: String = hex.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if hex.len() != 40 {
            anyhow::bail!("mTLS: store thumbprint must be a 40-hex-digit SHA-1");
        }
        (0..40)
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|e| anyhow::anyhow!(e)))
            .collect()
    }

    /// Template OIDs accepted by the RustDesk ForwardAuth on SRV-PROXY (port 8789).
    const TEMPLATE_OIDS: &[&str] = &[
        // NEPTUNE-mTLS-Rustdesk
        "1.3.6.1.4.1.311.21.8.4444366.7743757.12209324.14774754.13375118.183.6829897.198284",
        // NEPTUNE-mTLS-VIP
        "1.3.6.1.4.1.311.21.8.4444366.7743757.12209324.14774754.13375118.183.14309294.16282763",
    ];

    /// DER encoding of an OID (tag, length, value).
    fn der_oid(oid: &str) -> Vec<u8> {
        let arcs: Vec<u64> = oid.split('.').filter_map(|x| x.parse().ok()).collect();
        let mut body = Vec::new();
        for mut n in std::iter::once(arcs[0] * 40 + arcs[1]).chain(arcs[2..].iter().copied()) {
            let mut tmp = vec![(n & 0x7f) as u8];
            n >>= 7;
            while n > 0 {
                tmp.insert(0, (n & 0x7f) as u8 | 0x80);
                n >>= 7;
            }
            body.extend(tmp);
        }
        let mut out = vec![0x06, body.len() as u8];
        out.extend(body);
        out
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    /// FILETIME (100 ns since 1601) to 100 ns since the Unix epoch.
    fn filetime(ft: &windows_sys::Win32::Foundation::FILETIME) -> i128 {
        (((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64) as i128
            - 116_444_736_000_000_000
    }

    fn now_100ns() -> i128 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| (d.as_nanos() / 100) as i128)
            .unwrap_or_default()
    }

    fn build(
        context: &rustls_cng::cert::CertContext,
        store_type: CertStoreType,
        label: &str,
    ) -> ResultType<Arc<StoreCertResolver>> {
        // silent: never pop up a CNG/TPM prompt, in particular from the service.
        let key = context.acquire_key(true).map_err(|e| {
            anyhow::anyhow!("mTLS: cannot open the private key ({store_type:?}): {e:?}")
        })?;
        let signing_key = CngSigningKey::new(key)
            .map_err(|e| anyhow::anyhow!("mTLS: unsupported private key: {e:?}"))?;
        let pss_ok = signing_key.algorithm() != SignatureAlgorithm::RSA
            || rsa_pss_usable(context, &signing_key);
        let (signing_key, schemes): (Arc<dyn SigningKey>, Vec<SignatureScheme>) = if pss_ok {
            let schemes = signing_key.supported_schemes().to_vec();
            (Arc::new(signing_key), schemes)
        } else {
            log::warn!(
                "mTLS: this TPM signs RSA-PSS with a salt length TLS rejects; \
                 using TLS 1.2 with PKCS#1 v1.5 signatures for this certificate"
            );
            (
                Arc::new(Pkcs1Only(Arc::new(signing_key))),
                PKCS1_SCHEMES.to_vec(),
            )
        };
        let chain: Vec<CertificateDer<'static>> = context
            .as_chain_der()
            .map_err(|e| anyhow::anyhow!("mTLS: cannot build the certificate chain: {e:?}"))?
            .into_iter()
            .map(CertificateDer::from)
            .collect();
        if chain.is_empty() {
            anyhow::bail!("mTLS: empty certificate chain");
        }
        log::info!("mTLS: client certificate {label} taken from {store_type:?}\\My");
        Ok(Arc::new(StoreCertResolver {
            key: Arc::new(CertifiedKey::new(chain, signing_key)),
            schemes,
            pss_ok,
        }))
    }

    /// `auto`: newest valid NEPTUNE-mTLS-Rustdesk / VIP certificate whose key is usable, looked
    /// up in CurrentUser\\My (UI process) then LocalMachine\\My (service running as SYSTEM).
    /// Otherwise a SHA-1 thumbprint.
    pub(super) fn resolver(selector: &str) -> ResultType<Arc<StoreCertResolver>> {
        let auto = selector.eq_ignore_ascii_case("auto");
        let hash = if auto {
            Vec::new()
        } else {
            parse_thumbprint(selector)?
        };
        let oids: Vec<Vec<u8>> = TEMPLATE_OIDS.iter().map(|o| der_oid(o)).collect();
        let now = now_100ns();
        let mut last_err = None;
        for store_type in [CertStoreType::CurrentUser, CertStoreType::LocalMachine] {
            let store = match CertStore::open(store_type, "my") {
                Ok(store) => store,
                Err(e) => {
                    last_err = Some(format!("{store_type:?}: {e:?}"));
                    continue;
                }
            };
            if !auto {
                if let Some(context) = store.find_by_sha1(&hash)?.into_iter().next() {
                    return build(&context, store_type, selector);
                }
                continue;
            }
            let mut candidates: Vec<(i128, rustls_cng::cert::CertContext)> = store
                .find_all()?
                .into_iter()
                .filter_map(|c| {
                    let info = unsafe { &*c.inner().pCertInfo };
                    let (from, to) = (filetime(&info.NotBefore), filetime(&info.NotAfter));
                    let ok =
                        from <= now && now < to && oids.iter().any(|oid| contains(c.as_der(), oid));
                    ok.then_some((from, c))
                })
                .collect();
            candidates.sort_by(|a, b| b.0.cmp(&a.0)); // newest first
            for (_, context) in candidates {
                match build(&context, store_type, "auto (VIP/RustDesk)") {
                    Ok(resolver) => return Ok(resolver),
                    Err(e) => last_err = Some(format!("{e}")), // e.g. no private key here
                }
            }
        }
        anyhow::bail!(
            "mTLS: no usable {} certificate in CurrentUser\\My nor LocalMachine\\My{}",
            if auto {
                "NEPTUNE-mTLS-VIP / NEPTUNE-mTLS-Rustdesk"
            } else {
                selector
            },
            last_err.map(|e| format!(" ({e})")).unwrap_or_default()
        )
    }
}

/// NEPTUNE: the configured client certificate, loaded once per client config.
enum ClientIdentity {
    None,
    Pem(
        Vec<rustls_pki_types::CertificateDer<'static>>,
        rustls_pki_types::PrivateKeyDer<'static>,
    ),
    #[cfg(windows)]
    Store(Arc<cng_client::StoreCertResolver>),
}

impl ClientIdentity {
    fn load() -> ResultType<Self> {
        let Some(setting) = crate::config::tls_client_cert_path() else {
            return Ok(Self::None);
        };
        if let Some(thumbprint) = setting.strip_prefix("store:") {
            #[cfg(windows)]
            {
                return Ok(Self::Store(cng_client::resolver(thumbprint.trim())?));
            }
            #[cfg(not(windows))]
            {
                let _ = thumbprint;
                anyhow::bail!("mTLS: store: client certificates are only supported on Windows");
            }
        }
        let (certs, key) = load_pem_identity(&setting)?;
        Ok(Self::Pem(certs, key))
    }

    /// TPM key that can only sign PKCS#1 v1.5: the connection must stay on TLS 1.2.
    fn tls12_only(&self) -> bool {
        match self {
            #[cfg(windows)]
            Self::Store(resolver) => resolver.tls12_only(),
            _ => false,
        }
    }
}

/// NEPTUNE: finish a rustls client config, with the client certificate when one is configured.
fn finish_client_auth(
    builder: ConfigBuilder<ClientConfig, WantsClientCert>,
    identity: ClientIdentity,
) -> ResultType<ClientConfig> {
    Ok(match identity {
        ClientIdentity::None => builder.with_no_client_auth(),
        ClientIdentity::Pem(certs, key) => builder.with_client_auth_cert(certs, key)?,
        #[cfg(windows)]
        ClientIdentity::Store(resolver) => builder.with_client_cert_resolver(resolver),
    })
}

pub fn client_config(danger_accept_invalid_cert: bool) -> ResultType<ClientConfig> {
    if danger_accept_invalid_cert {
        client_config_danger()
    } else {
        client_config_safe()
    }
}

pub fn client_config_safe() -> ResultType<ClientConfig> {
    // Use the default builder which uses the default protocol versions and crypto provider.
    // The with_protocol_versions API has been removed in rustls master branch:
    // https://github.com/rustls/rustls/pull/2599
    // This approach is consistent with tokio-tungstenite's usage:
    // https://github.com/snapview/tokio-tungstenite/blob/35d110c24c9d030d1608ec964d70c789dfb27452/src/tls.rs#L126
    let identity = ClientIdentity::load()?;
    // NEPTUNE: TLS 1.2 only for a TPM key limited to PKCS#1 v1.5 (rustls 0.23, pinned by
    // tokio-rustls 0.26, still has builder_with_protocol_versions).
    let config_builder = if identity.tls12_only() {
        rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])
    } else {
        rustls::ClientConfig::builder()
    };
    let provider = config_builder.crypto_provider().clone();
    let webpki_verifier = webpki_server_verifier(provider.clone())?;
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        match FallbackPlatformVerifier::with_platform_fallback(webpki_verifier.clone(), provider) {
            Ok(fallback_verifier) => finish_client_auth(
                config_builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(fallback_verifier)),
                identity,
            ),
            Err(e) => {
                log::error!(
                    "Failed to create fallback verifier: {:?}, use webpki verifier instead",
                    e
                );
                finish_client_auth(
                    config_builder.with_webpki_verifier(webpki_verifier),
                    identity,
                )
            }
        }
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        finish_client_auth(
            config_builder.with_webpki_verifier(webpki_verifier),
            identity,
        )
    }
}

pub fn client_config_danger() -> ResultType<ClientConfig> {
    // NEPTUNE: never reached with a client certificate (see allow_insecure_tls_fallback), but
    // the certificate is never offered to an unverified server in any case.
    if crate::config::tls_client_cert_path().is_some() {
        anyhow::bail!("mTLS: refusing an unverified TLS server while a client certificate is set");
    }
    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    Ok(config)
}

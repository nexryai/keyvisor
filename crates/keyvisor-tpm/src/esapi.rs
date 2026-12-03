use std::str::FromStr;

use keyvisor_core::{KeyAlgorithm, KeyId, KeySummary, KeyUsePolicy};
use tss_esapi::{
    Context, Error,
    abstraction::cipher::Cipher,
    attributes::{ObjectAttributesBuilder, SessionAttributesBuilder},
    constants::{
        AlgorithmIdentifier, CapabilityType, PropertyTag, SessionType, Tss2ResponseCodeKind,
        tss::{TPM2_ALG_SHA256, TPM2_ALG_SHA384, TPM2_RH_NULL, TPM2_ST_HASHCHECK},
    },
    handles::{KeyHandle, ObjectHandle, SessionHandle},
    interface_types::{
        algorithm::{EccSchemeAlgorithm, HashingAlgorithm, PublicAlgorithm},
        ecc::EccCurve,
        key_bits::RsaKeyBits,
        resource_handles::Hierarchy,
    },
    structures::{
        Auth, CapabilityData, Digest, EccPoint, EccScheme, HashScheme, HashcheckTicket, Private,
        Public, PublicBuilder, PublicEccParametersBuilder, RsaExponent, Signature, SignatureScheme,
        SymmetricDefinition,
    },
    tcti_ldr::TctiNameConf,
    traits::{Marshall, UnMarshall},
    tss2_esys::{TPM2B_DIGEST, TPMT_TK_HASHCHECK},
    utils,
};

use crate::{DictionaryAttackState, TpmAuthorization, TpmError, TpmObject, TpmSigner};

const DEFAULT_TCTI: &str = "device:/dev/tpmrm0";

/// TPM2-TSS ESAPI-backed signer.
///
/// The storage parent is a deterministic primary object recreated for each
/// process. Creating it does not take ownership or persist a TPM handle.
pub struct EsapiTpm {
    context: Context,
    parent: KeyHandle,
    parent_name: Vec<u8>,
}

impl EsapiTpm {
    /// Connects using an explicit TCTI string such as `device:/dev/tpmrm0` or
    /// `swtpm:host=127.0.0.1,port=2321`.
    ///
    /// # Errors
    ///
    /// Returns a [`TpmError`] if the TCTI is invalid, the TPM is unavailable,
    /// or the deterministic storage parent cannot be created.
    pub fn connect(tcti: &str) -> Result<Self, TpmError> {
        let tcti = TctiNameConf::from_str(tcti).map_err(|_| TpmError::Unavailable)?;
        let mut context = Context::new(tcti).map_err(map_tss_error)?;
        let parent_public = utils::create_restricted_decryption_rsa_public(
            Cipher::aes_128_cfb().try_into().map_err(map_tss_error)?,
            RsaKeyBits::Rsa2048,
            RsaExponent::default(),
        )
        .map_err(map_tss_error)?;

        // The owner hierarchy and the Keyvisor parent intentionally have empty
        // authorization values. No user PIN is present in this command.
        let parent = context
            .execute_with_nullauth_session(|context| {
                context.create_primary(Hierarchy::Owner, parent_public, None, None, None, None)
            })
            .map_err(map_tss_error)?
            .key_handle;
        let parent_name = context
            .tr_get_name(parent.into())
            .map_err(map_tss_error)?
            .value()
            .to_vec();

        Ok(Self {
            context,
            parent,
            parent_name,
        })
    }

    /// Connects using `TPM2TOOLS_TCTI`, `TCTI`, or `TEST_TCTI`; otherwise uses
    /// the kernel TPM resource manager at `/dev/tpmrm0`.
    ///
    /// # Errors
    ///
    /// Returns a [`TpmError`] if the TPM cannot be opened.
    pub fn connect_default() -> Result<Self, TpmError> {
        let tcti = std::env::var("TPM2TOOLS_TCTI")
            .or_else(|_| std::env::var("TCTI"))
            .or_else(|_| std::env::var("TEST_TCTI"))
            // An unqualified `device` lets TPM2-TSS fall back to the raw
            // `/dev/tpm0` node when resource-manager discovery fails. Using
            // the explicit path preserves concurrent-access isolation and
            // avoids requiring raw-device ownership.
            .unwrap_or_else(|_| String::from(DEFAULT_TCTI));
        Self::connect(&tcti)
    }

    /// Reports whether this TPM advertises both the curve and the ECDSA hash
    /// required by `algorithm`.
    ///
    /// This is a read-only capability query; it creates no objects and sends
    /// no authorization values.
    ///
    /// # Errors
    ///
    /// Returns a [`TpmError`] if the capability query itself fails.
    pub fn supports(&mut self, algorithm: KeyAlgorithm) -> Result<bool, TpmError> {
        // Request the selected curve and hash directly so capability-list
        // pagination cannot incorrectly report a supported value as missing.
        let curve = ecc_curve(algorithm);
        let (capabilities, _) = self
            .context
            .get_capability(CapabilityType::EccCurves, u32::from(u16::from(curve)), 1)
            .map_err(map_tss_error)?;
        let curve_supported = match capabilities {
            CapabilityData::EccCurves(curves) => curves.contains(&curve.into()),
            _ => return Err(TpmError::Transport),
        };
        if !curve_supported {
            return Ok(false);
        }

        let hash = AlgorithmIdentifier::from(hash_algorithm(algorithm));
        let (capabilities, _) = self
            .context
            .get_capability(
                CapabilityType::Algorithms,
                u32::from(hash_alg_id(algorithm)),
                1,
            )
            .map_err(map_tss_error)?;
        match capabilities {
            CapabilityData::Algorithms(algorithms) => Ok(algorithms.find(hash).is_some()),
            _ => Err(TpmError::Transport),
        }
    }

    /// Selects the strongest key algorithm this TPM supports.
    ///
    /// P-384 is preferred for its higher security margin; P-256 remains the
    /// fallback because it is mandatory for PC Client TPMs. A TPM that
    /// supports neither fails closed rather than selecting anything weaker.
    ///
    /// # Errors
    ///
    /// Returns a [`TpmError`] if capabilities cannot be read or no supported
    /// algorithm is available.
    pub fn preferred_algorithm(&mut self) -> Result<KeyAlgorithm, TpmError> {
        for algorithm in [KeyAlgorithm::EcdsaNistP384, KeyAlgorithm::EcdsaNistP256] {
            if self.supports(algorithm)? {
                return Ok(algorithm);
            }
        }
        Err(TpmError::UnsupportedAlgorithm)
    }

    fn create_public(
        algorithm: KeyAlgorithm,
        use_policy: KeyUsePolicy,
    ) -> Result<Public, TpmError> {
        // These attributes are the extraction boundary: the TPM creates the
        // sensitive value and binds it to this TPM and this parent. `noDA` is
        // deliberately policy-dependent so only PIN keys consume DA attempts.
        let attributes = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_no_da(use_policy == KeyUsePolicy::NoPin)
            .with_restricted(false)
            .with_decrypt(false)
            .with_sign_encrypt(true)
            .build()
            .map_err(map_tss_error)?;
        let scheme = EccScheme::create(
            EccSchemeAlgorithm::EcDsa,
            Some(hash_algorithm(algorithm)),
            None,
        )
        .map_err(map_tss_error)?;
        let parameters =
            PublicEccParametersBuilder::new_unrestricted_signing_key(scheme, ecc_curve(algorithm))
                .build()
                .map_err(map_tss_error)?;

        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attributes)
            .with_ecc_parameters(parameters)
            .with_ecc_unique_identifier(EccPoint::default())
            .build()
            .map_err(map_tss_error)
    }

    fn validate_public(
        public: &Public,
        algorithm: KeyAlgorithm,
        use_policy: KeyUsePolicy,
    ) -> Result<(), TpmError> {
        // Persisted TPM2B_PUBLIC bytes are host-controlled input. Re-check the
        // complete security-relevant template before loading the paired blob.
        let attributes = public.object_attributes();
        if !attributes.fixed_tpm()
            || !attributes.fixed_parent()
            || !attributes.sensitive_data_origin()
            || !attributes.user_with_auth()
            || !attributes.sign_encrypt()
            || attributes.decrypt()
            || attributes.restricted()
            || attributes.no_da() != (use_policy == KeyUsePolicy::NoPin)
        {
            return Err(TpmError::InvalidObject);
        }

        match public {
            Public::Ecc { parameters, .. }
                if parameters.ecc_curve() == ecc_curve(algorithm)
                    && parameters.ecc_scheme()
                        == EccScheme::create(
                            EccSchemeAlgorithm::EcDsa,
                            Some(hash_algorithm(algorithm)),
                            None,
                        )
                        .map_err(map_tss_error)? =>
            {
                Ok(())
            }
            _ => Err(TpmError::InvalidObject),
        }
    }

    fn load(&mut self, object: &TpmObject, algorithm: KeyAlgorithm) -> Result<KeyHandle, TpmError> {
        // Reject blobs created under another parent before asking the TPM to
        // process them; this also gives corrupted records a stable error path.
        if object.parent_name != self.parent_name {
            return Err(TpmError::InvalidObject);
        }
        let public = Public::unmarshall(&object.public).map_err(|_| TpmError::InvalidObject)?;
        Self::validate_public(&public, algorithm, object.use_policy)?;
        let private = Private::try_from(object.wrapped_private.clone())
            .map_err(|_| TpmError::InvalidObject)?;
        with_encrypted_session(&mut self.context, self.parent, None, |context| {
            context.load(self.parent, private, public)
        })
        .map_err(map_tss_error)
    }
}

impl TpmSigner for EsapiTpm {
    fn generate(
        &mut self,
        name: &str,
        algorithm: KeyAlgorithm,
        authorization: TpmAuthorization<'_>,
    ) -> Result<(KeySummary, TpmObject), TpmError> {
        if !self.supports(algorithm)? {
            return Err(TpmError::UnsupportedAlgorithm);
        }
        let (auth, use_policy) = authorization_value(authorization)?;
        let requested_public = Self::create_public(algorithm, use_policy)?;
        // TPM2_Create generates the private scalar internally. `out_private`
        // is a TPM-wrapped blob and never contains an exportable private key.
        let result = with_encrypted_session(&mut self.context, self.parent, None, |context| {
            context.create(self.parent, requested_public, Some(auth), None, None, None)
        })
        .map_err(map_tss_error)?;

        Self::validate_public(&result.out_public, algorithm, use_policy)?;
        let ssh_public_key = ssh_public_key(&result.out_public, algorithm)?;
        let child = with_encrypted_session(&mut self.context, self.parent, None, |context| {
            context.load(
                self.parent,
                result.out_private.clone(),
                result.out_public.clone(),
            )
        })
        .map_err(map_tss_error)?;
        let child_name = self
            .context
            .tr_get_name(child.into())
            .map_err(map_tss_error)?
            .value()
            .to_vec();
        self.context
            .flush_context(child.into())
            .map_err(map_tss_error)?;

        let object = TpmObject {
            public: result.out_public.marshall().map_err(map_tss_error)?,
            wrapped_private: result.out_private.value().to_vec(),
            parent_name: self.parent_name.clone(),
            use_policy,
        };
        let summary = KeySummary {
            id: KeyId::new(hex(&child_name)),
            name: name.to_owned(),
            algorithm,
            use_policy,
            public_key: ssh_public_key,
        };

        Ok((summary, object))
    }

    fn sign(
        &mut self,
        key: &TpmObject,
        algorithm: KeyAlgorithm,
        digest: &[u8],
        authorization: TpmAuthorization<'_>,
    ) -> Result<Vec<u8>, TpmError> {
        if digest.len() != algorithm.digest_size() {
            return Err(TpmError::InvalidObject);
        }
        let (auth, use_policy) = authorization_value(authorization)?;
        if use_policy != key.use_policy {
            return Err(TpmError::InvalidAuthorization);
        }

        let child = self.load(key, algorithm)?;
        self.context
            .tr_set_auth(child.into(), auth)
            .map_err(map_tss_error)?;
        let digest = Digest::try_from(digest).map_err(map_tss_error)?;
        let validation = HashcheckTicket::try_from(TPMT_TK_HASHCHECK {
            tag: TPM2_ST_HASHCHECK,
            hierarchy: TPM2_RH_NULL,
            digest: TPM2B_DIGEST::default(),
        })
        .map_err(map_tss_error)?;
        let signature = with_encrypted_session(
            &mut self.context,
            self.parent,
            Some(child.into()),
            |context| {
                context.sign(
                    child,
                    digest,
                    SignatureScheme::EcDsa {
                        hash_scheme: HashScheme::new(hash_algorithm(algorithm)),
                    },
                    validation,
                )
            },
        )
        .map_err(map_tss_error);

        // Always release the transient object, including after failed PIN
        // authorization. Preserve the command error when both operations fail.
        let flush = self
            .context
            .flush_context(child.into())
            .map_err(map_tss_error);
        let signature = match (signature, flush) {
            (Err(error), _) | (Ok(_), Err(error)) => return Err(error),
            (Ok(signature), Ok(())) => signature,
        };

        match signature {
            Signature::EcDsa(signature) => {
                let mut raw = Vec::with_capacity(2 * algorithm.ecdsa_component_size());
                append_padded(
                    &mut raw,
                    signature.signature_r().value(),
                    algorithm.ecdsa_component_size(),
                )?;
                append_padded(
                    &mut raw,
                    signature.signature_s().value(),
                    algorithm.ecdsa_component_size(),
                )?;
                Ok(raw)
            }
            _ => Err(TpmError::InvalidObject),
        }
    }

    fn dictionary_attack_state(&mut self) -> Result<DictionaryAttackState, TpmError> {
        Ok(DictionaryAttackState {
            failed_tries: required_property(&mut self.context, PropertyTag::LockoutCounter)?,
            max_tries: required_property(&mut self.context, PropertyTag::MaxAuthFail)?,
            recovery_time_seconds: required_property(
                &mut self.context,
                PropertyTag::LockoutInterval,
            )?,
            lockout_recovery_seconds: required_property(
                &mut self.context,
                PropertyTag::LockoutRecovery,
            )?,
        })
    }
}

const fn hash_alg_id(algorithm: KeyAlgorithm) -> u16 {
    match algorithm {
        KeyAlgorithm::EcdsaNistP256 => TPM2_ALG_SHA256,
        KeyAlgorithm::EcdsaNistP384 => TPM2_ALG_SHA384,
    }
}

const fn ecc_curve(algorithm: KeyAlgorithm) -> EccCurve {
    match algorithm {
        KeyAlgorithm::EcdsaNistP256 => EccCurve::NistP256,
        KeyAlgorithm::EcdsaNistP384 => EccCurve::NistP384,
    }
}

const fn hash_algorithm(algorithm: KeyAlgorithm) -> HashingAlgorithm {
    match algorithm {
        KeyAlgorithm::EcdsaNistP256 => HashingAlgorithm::Sha256,
        KeyAlgorithm::EcdsaNistP384 => HashingAlgorithm::Sha384,
    }
}

fn authorization_value(
    authorization: TpmAuthorization<'_>,
) -> Result<(Auth, KeyUsePolicy), TpmError> {
    // An empty PIN must not silently downgrade to the no-PIN object policy.
    // Policy is derived from the typed authorization rather than caller flags.
    match authorization {
        TpmAuthorization::None => Ok((Auth::default(), KeyUsePolicy::NoPin)),
        TpmAuthorization::Pin([]) => Err(TpmError::InvalidAuthorization),
        TpmAuthorization::Pin(pin) => Auth::try_from(pin)
            .map(|auth| (auth, KeyUsePolicy::TpmPin))
            .map_err(|_| TpmError::InvalidAuthorization),
    }
}

fn with_encrypted_session<T>(
    context: &mut Context,
    salt_key: KeyHandle,
    bind: Option<ObjectHandle>,
    operation: impl FnOnce(&mut Context) -> Result<T, Error>,
) -> Result<T, Error> {
    // Salt the HMAC session with the TPM parent and enable parameter
    // encryption. PIN-bearing command and response parameters must never use
    // an unencrypted password session.
    let session = context
        .start_auth_session(
            Some(salt_key),
            bind,
            None,
            SessionType::Hmac,
            SymmetricDefinition::AES_128_CFB,
            HashingAlgorithm::Sha256,
        )?
        .ok_or(tss_esapi::WrapperErrorKind::WrongValueFromTpm)
        .map_err(Error::WrapperError)?;
    let (attributes, mask) = SessionAttributesBuilder::new()
        .with_decrypt(true)
        .with_encrypt(true)
        .build();
    context.tr_sess_set_attributes(session, attributes, mask)?;
    let result = context.execute_with_session(Some(session), operation);
    let flush = context.flush_context(SessionHandle::from(session).into());
    match (result, flush) {
        (Err(error), _) | (Ok(_), Err(error)) => Err(error),
        (Ok(value), Ok(())) => Ok(value),
    }
}

fn required_property(context: &mut Context, property: PropertyTag) -> Result<u32, TpmError> {
    context
        .get_tpm_property(property)
        .map_err(map_tss_error)?
        .ok_or(TpmError::Transport)
}

fn ssh_public_key(public: &Public, algorithm: KeyAlgorithm) -> Result<Vec<u8>, TpmError> {
    let Public::Ecc { unique, .. } = public else {
        return Err(TpmError::InvalidObject);
    };
    let mut point = Vec::with_capacity(1 + 2 * algorithm.ecdsa_component_size());
    point.push(4);
    append_padded(
        &mut point,
        unique.x().value(),
        algorithm.ecdsa_component_size(),
    )?;
    append_padded(
        &mut point,
        unique.y().value(),
        algorithm.ecdsa_component_size(),
    )?;

    let mut blob = Vec::new();
    append_ssh_string(&mut blob, algorithm.ssh_key_type().as_bytes());
    append_ssh_string(&mut blob, algorithm.ssh_curve_name().as_bytes());
    append_ssh_string(&mut blob, &point);
    Ok(blob)
}

fn append_ssh_string(output: &mut Vec<u8>, value: &[u8]) {
    let length = u32::try_from(value.len()).expect("SSH field is bounded by TPM structure sizes");
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
}

fn append_padded(output: &mut Vec<u8>, value: &[u8], width: usize) -> Result<(), TpmError> {
    if value.len() > width {
        return Err(TpmError::InvalidObject);
    }
    output.resize(output.len() + (width - value.len()), 0);
    output.extend_from_slice(value);
    Ok(())
}

fn hex(value: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(value.len() * 2);
    for byte in value {
        output.push(char::from(DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    output
}

fn map_tss_error(error: Error) -> TpmError {
    // Keep low-level TPM response details inside this crate. Callers need
    // actionable authorization/lockout classes, not raw transport internals.
    match error {
        Error::Tss2Error(code) => match code.kind() {
            Some(Tss2ResponseCodeKind::AuthFail | Tss2ResponseCodeKind::BadAuth) => {
                TpmError::AuthorizationFailed
            }
            Some(Tss2ResponseCodeKind::Lockout) => TpmError::DictionaryAttackLockout,
            Some(Tss2ResponseCodeKind::Policy | Tss2ResponseCodeKind::PolicyFail) => {
                TpmError::PolicyFailed
            }
            _ => TpmError::Transport,
        },
        Error::WrapperError(_) => TpmError::Transport,
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use tss_esapi::tcti_ldr::TctiNameConf;

    use super::DEFAULT_TCTI;

    #[test]
    fn validates_algorithm_scheme_and_authorization_attributes() {
        use crate::TpmError;
        use keyvisor_core::{KeyAlgorithm, KeyUsePolicy};
        for algorithm in [KeyAlgorithm::EcdsaNistP256, KeyAlgorithm::EcdsaNistP384] {
            for policy in [KeyUsePolicy::NoPin, KeyUsePolicy::TpmPin] {
                let public =
                    super::EsapiTpm::create_public(algorithm, policy).expect("public template");
                assert_eq!(
                    super::EsapiTpm::validate_public(&public, algorithm, policy),
                    Ok(())
                );
                let other = match algorithm {
                    KeyAlgorithm::EcdsaNistP256 => KeyAlgorithm::EcdsaNistP384,
                    KeyAlgorithm::EcdsaNistP384 => KeyAlgorithm::EcdsaNistP256,
                };
                assert_eq!(
                    super::EsapiTpm::validate_public(&public, other, policy),
                    Err(TpmError::InvalidObject)
                );
                let wrong_policy = match policy {
                    KeyUsePolicy::NoPin => KeyUsePolicy::TpmPin,
                    KeyUsePolicy::TpmPin => KeyUsePolicy::NoPin,
                };
                assert_eq!(
                    super::EsapiTpm::validate_public(&public, algorithm, wrong_policy),
                    Err(TpmError::InvalidObject)
                );
            }
        }
    }

    #[test]
    fn rejects_an_incorrect_hash_on_the_selected_curve() {
        use keyvisor_core::{KeyAlgorithm, KeyUsePolicy};
        for algorithm in [KeyAlgorithm::EcdsaNistP256, KeyAlgorithm::EcdsaNistP384] {
            let mut public =
                super::EsapiTpm::create_public(algorithm, KeyUsePolicy::NoPin).expect("template");
            let wrong_hash = match algorithm {
                KeyAlgorithm::EcdsaNistP256 => super::HashingAlgorithm::Sha384,
                KeyAlgorithm::EcdsaNistP384 => super::HashingAlgorithm::Sha256,
            };
            let scheme =
                super::EccScheme::create(super::EccSchemeAlgorithm::EcDsa, Some(wrong_hash), None)
                    .expect("scheme");
            let super::Public::Ecc { parameters, .. } = &mut public else {
                panic!("expected ECC");
            };
            *parameters = super::PublicEccParametersBuilder::new_unrestricted_signing_key(
                scheme,
                super::ecc_curve(algorithm),
            )
            .build()
            .expect("parameters");
            assert_eq!(
                super::EsapiTpm::validate_public(&public, algorithm, KeyUsePolicy::NoPin),
                Err(crate::TpmError::InvalidObject)
            );
        }
    }

    #[test]
    fn default_tcti_is_the_explicit_kernel_resource_manager() {
        assert_eq!(DEFAULT_TCTI, "device:/dev/tpmrm0");
        assert!(TctiNameConf::from_str(DEFAULT_TCTI).is_ok());
    }
}

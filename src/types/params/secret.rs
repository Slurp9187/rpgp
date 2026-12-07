use std::io::{self, BufRead};

use zeroize::ZeroizeOnDrop;

use crate::{
    crypto::{aead::AeadAlgorithm, public_key::PublicKeyAlgorithm, sym::SymmetricKeyAlgorithm},
    errors::{InvalidInputSnafu, Result, bail},
    parsing_reader::BufReadParsing,
    sealed::SecretBytes,
    types::*,
};

/// Representation of the secret parameters in a key packet.
///
/// Can either contain a password-locked [`EncryptedSecretParams`] or unprotected
/// [`PlainSecretParams`], held as a [`PlainSecret`].
#[derive(Debug, Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub enum SecretParams {
    Plain(PlainSecret),
    Encrypted(EncryptedSecretParams),
}

/// Unlocked secret key material, as a key packet holds it.
///
/// The params are held serialized, in a buffer that wipes on drop, and parsed into a
/// [`PlainSecretParams`] only for the duration of [`PlainSecret::with`]. A parsed value on the
/// heap would carry stale stack bytes in its unused enum space, and moving one leaves its
/// source bytes behind; neither can be wiped.
///
/// With the `sealed-secrets` feature, the serialized params are also kept encrypted under a
/// per-process key while idle, and decrypted only inside [`PlainSecret::with`] (and while the
/// key is serialized).
#[derive(Clone, derive_more::Debug)]
pub struct PlainSecret {
    alg: PublicKeyAlgorithm,
    #[debug("..")]
    raw: SecretBytes,
}

impl PlainSecret {
    /// Holds `params`, the secret key material for a key of algorithm `alg`.
    pub fn new(alg: PublicKeyAlgorithm, params: &PlainSecretParams) -> Self {
        Self {
            alg,
            raw: SecretBytes::new(params.to_raw()),
        }
    }

    /// Parses the secret key material, runs `f` on it, and wipes it again.
    ///
    /// `public_params` are the public parameters of the key this secret belongs to.
    pub fn with<T>(
        &self,
        public_params: &PublicParams,
        f: impl FnOnce(&PlainSecretParams) -> T,
    ) -> Result<T> {
        let out = self
            .raw
            .with_open(|raw| PlainSecretParams::from_raw(raw, self.alg, public_params))
            .map(|p| f(&p));
        crate::util::burn_stack();
        out
    }

    fn string_to_key_id(&self) -> u8 {
        0
    }

    fn checksum_simple(&self) -> Vec<u8> {
        let mut hasher = crate::crypto::checksum::SimpleChecksum::default();
        self.raw
            .with_open(|raw| std::hash::Hasher::write(&mut hasher, raw));
        hasher.finalize().to_vec()
    }

    fn to_writer<W: io::Write>(&self, writer: &mut W, version: KeyVersion) -> Result<()> {
        self.raw.with_open(|raw| writer.write_all(raw))?;
        if version == KeyVersion::V3 || version == KeyVersion::V4 {
            // Only for a version 3 or 4 packet where the string-to-key usage octet is zero, a
            // two-octet checksum of the algorithm-specific portion (sum of all octets, mod 65536).
            //
            // https://www.rfc-editor.org/rfc/rfc9580.html#section-5.5.3-3.6.1
            writer.write_all(&self.checksum_simple())?;
        }
        Ok(())
    }

    fn write_len(&self, version: KeyVersion) -> usize {
        let mut sum = self.raw.len();
        if version == KeyVersion::V3 || version == KeyVersion::V4 {
            sum += 2;
        }
        sum
    }
}

/// Constant time in the secret bytes.
impl PartialEq for PlainSecret {
    fn eq(&self, other: &Self) -> bool {
        self.alg == other.alg && self.raw.ct_eq(&other.raw)
    }
}

impl Eq for PlainSecret {}

/// The serialized secret wipes itself on drop.
impl ZeroizeOnDrop for PlainSecret {}

impl SecretParams {
    /// `true`, if the secret key material is password-locked
    pub fn is_encrypted(&self) -> bool {
        match self {
            SecretParams::Plain(_) => false,
            SecretParams::Encrypted(_) => true,
        }
    }

    pub fn from_slice(
        data: &[u8],
        key_ver: KeyVersion,
        alg: PublicKeyAlgorithm,
        params: &PublicParams,
    ) -> Result<Self> {
        let params = parse_secret_fields(key_ver, alg, params, data);
        crate::util::burn_stack();
        let params = params?;

        // Version 6 secret keys may only use "S2K Usage" 0, 253 or 254
        //
        // See: https://www.rfc-editor.org/rfc/rfc9580.html#section-3.7.2.1-8
        if key_ver == KeyVersion::V6 && ![0, 253, 254].contains(&params.string_to_key_id()) {
            bail!(
                "Illegal S2K Usage setting {} for a V6 key",
                params.string_to_key_id()
            )
        }

        Ok(params)
    }

    /// Checks if we should expect a SHA1 checksum in the encrypted part.
    pub fn has_sha1_checksum(&self) -> bool {
        self.string_to_key_id() == 254
    }

    pub fn string_to_key_id(&self) -> u8 {
        match self {
            SecretParams::Plain(k) => k.string_to_key_id(),
            SecretParams::Encrypted(k) => k.string_to_key_id(),
        }
    }

    pub fn checksum(&self) -> Vec<u8> {
        match self {
            SecretParams::Plain(k) => k.checksum_simple(),
            SecretParams::Encrypted(k) => k.checksum(),
        }
    }

    pub fn to_writer<W: io::Write>(&self, writer: &mut W, version: KeyVersion) -> Result<()> {
        match self {
            SecretParams::Plain(k) => {
                writer.write_all(&[k.string_to_key_id()])?;
                k.to_writer(writer, version)
            }
            SecretParams::Encrypted(k) => k.to_writer(writer, version),
        }
    }

    pub fn write_len(&self, version: KeyVersion) -> usize {
        match self {
            SecretParams::Plain(k) => {
                let mut sum = 1; // s2k usage unprotected
                sum += k.write_len(version);
                sum
            }
            SecretParams::Encrypted(k) => k.write_len(version),
        }
    }
}

/// Parse possibly encrypted private fields of a key.
fn parse_secret_fields<B: BufRead>(
    key_ver: KeyVersion,
    alg: PublicKeyAlgorithm,
    public_params: &PublicParams,
    mut i: B,
) -> Result<SecretParams> {
    // We've already consumed the public fields, and have arrived at the private key-specific
    // part of this secret key packet
    // (see https://www.rfc-editor.org/rfc/rfc9580.html#name-secret-key-packet-formats)

    let s2k_usage = i.read_u8().map(S2kUsage::from)?;

    // TODO: use s2k_len
    let _s2k_len = if key_ver == KeyVersion::V6 && s2k_usage != S2kUsage::Unprotected {
        // Only for a version 6 packet where the secret key material is encrypted (that is,
        // where the previous octet is not zero), a 1-octet scalar octet count of the
        // cumulative length of all the following conditionally included S2K parameter fields.
        let len = i.read_u8()?;
        if len == 0 {
            return Err(InvalidInputSnafu.build());
        }
        Some(len)
    } else {
        None
    };

    let enc_params = match s2k_usage {
        // 0 is no encryption
        S2kUsage::Unprotected => S2kParams::Unprotected,
        // symmetric key algorithm
        S2kUsage::LegacyCfb(sym_alg) => {
            let iv = i.take_bytes(sym_alg.block_size())?.freeze();
            S2kParams::LegacyCfb { sym_alg, iv }
        }
        S2kUsage::Aead => {
            let sym_alg = i.read_u8().map(SymmetricKeyAlgorithm::from)?;
            let aead_mode = i.read_u8().map(AeadAlgorithm::from)?;

            let len = if key_ver == KeyVersion::V6 {
                // Only for a version 6 packet, and if the S2K usage octet was 253 or 254,
                // a 1-octet count of the size of the one field following this octet.
                i.read_u8().map(Some)?
            } else {
                None
            };

            let s2k = StringToKey::try_from_reader(&mut i)?;

            // if we got a length field (in v6), check that it contained a consistent value
            if let Some(len) = len
                && s2k.len()? != len
            {
                bail!(
                    "String2Key length {} doesn't match for s2k type {:?}",
                    len,
                    s2k
                );
            }

            let Some(nonce_size) = aead_mode.nonce_size() else {
                bail!("Unsupported AEAD mode {:?}", aead_mode);
            };

            let nonce = i.take_bytes(nonce_size)?.freeze();

            S2kParams::Aead {
                sym_alg,
                aead_mode,
                s2k,
                nonce,
            }
        }
        // symmetric key + string-to-key
        S2kUsage::Cfb => {
            let sym_alg = i.read_u8().map(SymmetricKeyAlgorithm::from)?;

            let len = if key_ver == KeyVersion::V6 {
                // Only for a version 6 packet, and if the S2K usage octet was 253 or 254,
                // a 1-octet count of the size of the one field following this octet.
                i.read_u8().map(Some)?
            } else {
                None
            };

            let s2k = StringToKey::try_from_reader(&mut i)?;

            // if we got a length field (in v6), check that it contained a consistent value
            if let Some(len) = len
                && s2k.len()? != len
            {
                bail!(
                    "String2Key length {} doesn't match for s2k type {:?}",
                    len,
                    s2k
                );
            }

            let iv = i.take_bytes(sym_alg.block_size())?.freeze();
            S2kParams::Cfb { sym_alg, s2k, iv }
        }
        S2kUsage::MalleableCfb => {
            let sym_alg = i.read_u8().map(SymmetricKeyAlgorithm::from)?;
            let s2k = StringToKey::try_from_reader(&mut i)?;
            let iv = i.take_bytes(sym_alg.block_size())?.freeze();

            S2kParams::MalleableCfb { sym_alg, s2k, iv }
        }
    };

    match s2k_usage {
        S2kUsage::Unprotected => {
            let params = PlainSecretParams::try_from_reader(i, key_ver, alg, public_params)?;
            Ok(SecretParams::Plain(PlainSecret::new(alg, &params)))
        }
        _ => {
            let params = EncryptedSecretParams::new(i.rest()?.freeze(), enc_params);
            Ok(SecretParams::Encrypted(params))
        }
    }
}

#[cfg(test)]
mod held_secret_tests {
    use chacha20::ChaCha8Rng;
    use rand::SeedableRng;

    use super::*;
    use crate::{
        composed::{
            DetachedSignature, EncryptionCaps, KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder,
        },
        crypto::{ecc_curve::ECCCurve, hash::HashAlgorithm},
        types::{KeyDetails, Password},
    };

    /// A held secret key's idle form: with `sealed-secrets`, ciphertext with no window of the
    /// secret in it; without, the serialized secret itself. Signing works either way.
    #[test]
    fn idle_key_form() {
        let mut rng = ChaCha8Rng::seed_from_u64(12);
        let key = SecretKeyParamsBuilder::default()
            .key_type(KeyType::Ed25519Legacy)
            .can_sign(true)
            .primary_user_id("held <held@example.com>".into())
            .subkey(
                SubkeyParamsBuilder::default()
                    .key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
                    .can_encrypt(EncryptionCaps::All)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap()
            .generate(&mut rng)
            .unwrap();

        let held = [
            (
                key.primary_key.secret_params(),
                key.primary_key.public_key().public_params(),
            ),
            (
                key.secret_subkeys[0].key.secret_params(),
                key.secret_subkeys[0].key.public_key().public_params(),
            ),
        ];
        for (params, public) in held {
            let SecretParams::Plain(plain) = params else {
                panic!("unprotected key expected");
            };
            let raw = plain.with(public, |p| p.to_raw()).unwrap();
            let idle = plain.raw.idle_bytes();
            // Skip the MPI length header: the window is secret bytes only.
            let secret = &raw[2..];
            let visible = idle.windows(8).any(|w| secret.windows(8).any(|s| s == w));
            if cfg!(feature = "sealed-secrets") {
                assert!(!visible, "secret visible in the idle form");
            } else {
                assert_eq!(idle, &raw[..]);
            }
        }

        let sig = DetachedSignature::sign_binary_data(
            &mut rng,
            &key.primary_key,
            &Password::empty(),
            HashAlgorithm::Sha256,
            &b"held"[..],
        )
        .unwrap();
        sig.verify(&key.primary_key.public_key(), &b"held"[..])
            .unwrap();
    }
}

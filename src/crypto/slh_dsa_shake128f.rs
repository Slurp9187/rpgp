use rand::{CryptoRng, Rng};
use slh_dsa::Shake128f;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    crypto::{hash::HashAlgorithm, Signer},
    errors::{ensure, ensure_eq, format_err, Result},
    ser::Serialize,
    types::{SignatureBytes, SlhDsaShake128fPublicParams},
};

/// Size in bytes of each of the three seeds (FIPS 205's n).
const N: usize = 16;

/// Size in bytes of the serialized secret key.
pub const KEY_LEN: usize = 64;

/// Secret key for SLH DSA Shake128f
///
/// Held as its serialized bytes, which wipe on drop. A `SigningKey` is rebuilt for each use;
/// it wipes itself too (slh-dsa's `zeroize` feature).
#[derive(Clone, PartialEq, derive_more::Debug)]
pub struct SecretKey {
    /// The serialized secret key.
    #[debug("..")]
    bytes: Zeroizing<[u8; KEY_LEN]>,
}

impl Eq for SecretKey {}

/// The bytes are `Zeroizing`.
impl ZeroizeOnDrop for SecretKey {}

impl From<&SecretKey> for SlhDsaShake128fPublicParams {
    fn from(value: &SecretKey) -> Self {
        Self {
            key: value.signing_key().as_ref().clone(),
        }
    }
}

impl SecretKey {
    /// Generate an Ed448 `SecretKey`.
    pub fn generate<R: Rng + CryptoRng>(mut rng: R) -> Self {
        // slh-dsa 0.2 takes a rand_core 0.10 generator and this one is rand 0.8, so draw the
        // three seeds in the order `SigningKey::new` does (sk_seed, sk_prf, pk_seed) and build
        // the key from them (FIPS 205 slh_keygen_internal): a seeded generator gives the same key.
        let mut seeds = Zeroizing::new([0u8; 3 * N]);
        rng.fill_bytes(&mut seeds[..]);
        let key = slh_dsa::SigningKey::<Shake128f>::slh_keygen_internal(
            &seeds[..N],
            &seeds[N..2 * N],
            &seeds[2 * N..],
        );

        SecretKey {
            bytes: Zeroizing::new(key.to_bytes().into()),
        }
    }

    /// Create a key from the raw byte values
    pub fn try_from_bytes(seed: [u8; KEY_LEN]) -> Result<Self> {
        slh_dsa::SigningKey::<Shake128f>::try_from(&seed[..])
            .map_err(|e| format_err!("invalid key {:?}", e))?;
        Ok(Self {
            bytes: Zeroizing::new(seed),
        })
    }

    /// Returns the secret key in their raw byte level representation.
    pub fn to_bytes(&self) -> [u8; KEY_LEN] {
        *self.bytes
    }

    /// The slh-dsa signing key, rebuilt from the bytes (checked when they were taken in).
    fn signing_key(&self) -> slh_dsa::SigningKey<Shake128f> {
        slh_dsa::SigningKey::<Shake128f>::try_from(&self.bytes[..])
            .expect("checked on construction")
    }
}

impl Signer for SecretKey {
    fn sign(&self, hash: HashAlgorithm, digest: &[u8]) -> Result<SignatureBytes> {
        ensure!(
            ![
                HashAlgorithm::Md5,
                HashAlgorithm::Ripemd160,
                HashAlgorithm::Sha1
            ]
            .contains(&hash),
            "invalid hash algorithm"
        );

        // Deterministic SLH-DSA (no added randomness, empty context), as with slh-dsa 0.0.3.
        let sig = self
            .signing_key()
            .try_sign_with_context(digest, &[], None)
            .map_err(|e| format_err!("SLH-DSA signing failed: {:?}", e))?;
        let bytes = sig.to_bytes();

        Ok(SignatureBytes::Native(bytes.to_vec().into()))
    }
}

impl Serialize for SecretKey {
    fn to_writer<W: std::io::Write>(&self, writer: &mut W) -> Result<()> {
        let key = self.to_bytes();
        writer.write_all(&key)?;
        Ok(())
    }

    fn write_len(&self) -> usize {
        KEY_LEN
    }
}

/// Verify an EdDSA signature.
pub fn verify(
    key: &slh_dsa::VerifyingKey<Shake128f>,
    hash: HashAlgorithm,
    hashed: &[u8],
    sig_bytes: &[u8],
) -> Result<()> {
    ensure!(
        ![
            HashAlgorithm::Md5,
            HashAlgorithm::Ripemd160,
            HashAlgorithm::Sha1
        ]
        .contains(&hash),
        "invalid hash algorithm"
    );
    ensure_eq!(sig_bytes.len(), 17088, "invalid signature length");

    let sig = slh_dsa::Signature::<Shake128f>::try_from(sig_bytes)
        .map_err(|_| format_err!("invalid SLH-DSA signature encoding"))?;
    key.try_verify_with_context(hashed, &[], &sig)
        .map_err(|_| format_err!("invalid SLH-DSA signature"))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha8Rng;

    use super::*;

    impl Arbitrary for SecretKey {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            any::<u64>()
                .prop_map(|seed| {
                    let mut rng = ChaCha8Rng::seed_from_u64(seed);
                    SecretKey::generate(&mut rng)
                })
                .boxed()
        }
    }

    /// A key from a seeded generator, and its signature, are the bytes slh-dsa 0.0.3 made
    /// (SHA-256 over secret key, public key and signature), so the move to slh-dsa 0.2 changed
    /// neither key generation nor signing.
    #[test]
    fn same_key_and_signature_as_slh_dsa_0_0_3() {
        use sha2::{Digest, Sha256};

        let key = SecretKey::generate(ChaCha8Rng::seed_from_u64(7));
        let public = SlhDsaShake128fPublicParams::from(&key);
        let SignatureBytes::Native(sig) = key
            .sign(HashAlgorithm::Sha256, b"rpgp golden message")
            .unwrap()
        else {
            panic!("expected native signature bytes");
        };
        verify(
            &public.key,
            HashAlgorithm::Sha256,
            b"rpgp golden message",
            &sig,
        )
        .unwrap();
        let mut h = Sha256::new();
        h.update(key.to_bytes());
        h.update(public.key.to_bytes());
        h.update(&sig[..]);
        assert_eq!(
            hex::encode(h.finalize()),
            "52f46271cdfaae0a0b7e4c541fe60f6a92419b577e99177ac40f5759c04a67ab"
        );
    }
}

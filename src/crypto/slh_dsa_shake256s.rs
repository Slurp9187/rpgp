use rand::CryptoRng;
use slh_dsa::Shake256s;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    crypto::{Signer, hash::HashAlgorithm},
    errors::{Result, ensure, ensure_eq, format_err},
    ser::Serialize,
    types::{SignatureBytes, SlhDsaShake256sPublicParams},
};

/// Size in bytes of the serialized secret key.
pub const KEY_LEN: usize = 128;

/// Secret key for SLH DSA Shake256s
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

impl From<&SecretKey> for SlhDsaShake256sPublicParams {
    fn from(value: &SecretKey) -> Self {
        Self {
            key: value.signing_key().as_ref().clone(),
        }
    }
}

impl SecretKey {
    /// Generate an Ed448 `SecretKey`.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let key = slh_dsa::SigningKey::<Shake256s>::new(rng);

        SecretKey {
            bytes: Zeroizing::new(key.to_bytes().into()),
        }
    }

    /// Create a key from the raw byte values
    pub fn try_from_bytes(seed: [u8; KEY_LEN]) -> Result<Self> {
        slh_dsa::SigningKey::<Shake256s>::try_from(&seed[..])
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
    fn signing_key(&self) -> slh_dsa::SigningKey<Shake256s> {
        slh_dsa::SigningKey::<Shake256s>::try_from(&self.bytes[..])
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
    key: &slh_dsa::VerifyingKey<Shake256s>,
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
    ensure_eq!(sig_bytes.len(), 29792, "invalid signature length");

    let sig = slh_dsa::Signature::<Shake256s>::try_from(sig_bytes)
        .map_err(|_| format_err!("invalid SLH-DSA signature encoding"))?;
    key.try_verify_with_context(hashed, &[], &sig)
        .map_err(|_| format_err!("invalid SLH-DSA signature"))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use chacha20::ChaCha8Rng;
    use proptest::prelude::*;
    use rand::SeedableRng;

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

        let key = SecretKey::generate(&mut ChaCha8Rng::seed_from_u64(7));
        let public = SlhDsaShake256sPublicParams::from(&key);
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
            "70549c6d617b9924c92b91dedae3932bc80974fdcf52e521a9db19fed0aa60a2"
        );
    }
}

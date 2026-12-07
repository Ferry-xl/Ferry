//! Signing keys and the secret loading abstraction.

use ed25519_dalek::{Signer as _, SigningKey};
use secrecy::{ExposeSecret, SecretString};
use stellar_xdr::{BytesM, DecoratedSignature, Signature, SignatureHint};
use zeroize::Zeroizing;

use crate::{address::encode_g, envelope::signature_hint};

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("secret {0} is not set")]
    Missing(String),
    #[error("secret {0} is not a valid S... seed")]
    InvalidSeed(String),
    #[error("signature encoding failed")]
    Encoding,
}

/// Source of secret material. Env vars today, a KMS later.
pub trait SecretSource: Send + Sync {
    fn secret(&self, name: &str) -> impl Future<Output = Result<SecretString, KeyError>> + Send;
}

/// Reads secrets from environment variables.
#[derive(Debug, Default, Clone)]
pub struct EnvSecretSource;

impl SecretSource for EnvSecretSource {
    async fn secret(&self, name: &str) -> Result<SecretString, KeyError> {
        std::env::var(name)
            .map(SecretString::from)
            .map_err(|_| KeyError::Missing(name.to_owned()))
    }
}

/// An ed25519 keypair. Debug output never shows the secret.
pub struct Keypair {
    signing: SigningKey,
    public: [u8; 32],
}

impl std::fmt::Debug for Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keypair")
            .field("public", &encode_g(&self.public))
            .finish_non_exhaustive()
    }
}

impl Keypair {
    /// Parses an `S...` seed. `name` is only used in errors.
    pub fn from_seed(name: &str, seed: &SecretString) -> Result<Self, KeyError> {
        let raw = stellar_strkey::ed25519::PrivateKey::from_string(seed.expose_secret())
            .map_err(|_| KeyError::InvalidSeed(name.to_owned()))?;
        let bytes = Zeroizing::new(raw.0);
        Ok(Self::from_raw(&bytes))
    }

    /// Loads a seed through a `SecretSource`.
    pub async fn load(source: &impl SecretSource, name: &str) -> Result<Self, KeyError> {
        let seed = source.secret(name).await?;
        Self::from_seed(name, &seed)
    }

    pub fn from_raw(seed: &[u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(seed);
        let public = signing.verifying_key().to_bytes();
        Self { signing, public }
    }

    /// Deterministic child key: `sha256(label || seed || index)`. Used for
    /// channel accounts, so they need no secrets of their own.
    pub fn derive(&self, label: &[u8], index: u32) -> Self {
        use sha2::{Digest, Sha256};
        let seed = Zeroizing::new(self.signing.to_bytes());
        let mut h = Sha256::new();
        h.update(label);
        h.update(seed.as_slice());
        h.update(index.to_be_bytes());
        let child = Zeroizing::new(<[u8; 32]>::from(h.finalize()));
        Self::from_raw(&child)
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    pub fn address(&self) -> String {
        encode_g(&self.public)
    }

    /// Signs a transaction hash and returns the decorated signature.
    pub fn sign_hash(&self, hash: &[u8; 32]) -> Result<DecoratedSignature, KeyError> {
        let sig = self.signing.sign(hash).to_bytes();
        Ok(DecoratedSignature {
            hint: SignatureHint(signature_hint(&self.public)),
            signature: Signature(BytesM::try_from(sig.to_vec()).map_err(|_| KeyError::Encoding)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_is_deterministic_and_distinct() {
        let parent = Keypair::from_raw(&[7u8; 32]);
        let a = parent.derive(b"relay/channel/v1", 0);
        assert_eq!(
            a.public_key(),
            parent.derive(b"relay/channel/v1", 0).public_key()
        );
        assert_ne!(
            a.public_key(),
            parent.derive(b"relay/channel/v1", 1).public_key()
        );
        assert_ne!(a.public_key(), parent.derive(b"other", 0).public_key());
        assert_ne!(a.public_key(), parent.public_key());
    }
}

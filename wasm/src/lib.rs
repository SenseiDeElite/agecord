/*
 * This source code is licensed under the MIT License.
 * See the full license text: https://github.com/SenseiDeElite/agecord/blob/main/wasm/LICENSE
 */

#[cfg(not(any(feature = "message", feature = "vault")))]
compile_error!(
    "no feature enabled: this build would export nothing; enable `message` or `vault` (see Cargo.toml)"
);

// ─── Passphrase vault primitives: Argon2id key derivation and XChaCha20-Poly1305.
#[cfg(feature = "vault")]
mod vault {
    use wasm_bindgen::prelude::*;

    // ─── XChaCha20Poly1305 ────────────────────────────────────────────────────────

    /// Encrypt with XChaCha20Poly1305.
    /// `key`: 32 bytes. Returns `nonce (24 bytes) || ciphertext+tag`.
    #[wasm_bindgen]
    pub fn xchacha20poly1305_encrypt(key: Vec<u8>, plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
        use chacha20poly1305::{
            XChaCha20Poly1305, XNonce,
            aead::{Aead, Generate as AeadGenerate, KeyInit},
        };
        use zeroize::Zeroizing;

        let key = Zeroizing::new(key);
        let cipher = XChaCha20Poly1305::new_from_slice(&key)
            .map_err(|_| JsError::new("xchacha20poly1305_encrypt: key must be exactly 32 bytes"))?;
        drop(key); // raw key bytes are fully expanded into `cipher` now — scrub them immediately
        let nonce = XNonce::generate();
        let ciphertext = cipher
            .encrypt(&nonce, plaintext)
            .map_err(|_| JsError::new("xchacha20poly1305_encrypt: encryption failed"))?;
        drop(cipher); // zero the expanded key/keystream state before touching non-secret output bytes
        let mut out = Vec::with_capacity(24 + ciphertext.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypt with XChaCha20Poly1305.
    /// `key`: 32 bytes. `data`: `nonce (24 bytes) || ciphertext+tag`.
    #[wasm_bindgen]
    pub fn xchacha20poly1305_decrypt(key: Vec<u8>, data: &[u8]) -> Result<Vec<u8>, JsError> {
        use chacha20poly1305::{
            XChaCha20Poly1305, XNonce,
            aead::{Aead, KeyInit},
        };
        use zeroize::Zeroizing;

        let key = Zeroizing::new(key);
        if data.len() < 24 {
            return Err(JsError::new(
                "xchacha20poly1305_decrypt: data too short to contain a nonce",
            ));
        }
        let cipher = XChaCha20Poly1305::new_from_slice(&key)
            .map_err(|_| JsError::new("xchacha20poly1305_decrypt: key must be exactly 32 bytes"))?;
        drop(key); // same as above — expanded into `cipher`, no longer needed
        let nonce = XNonce::try_from(&data[..24])
            .map_err(|_| JsError::new("xchacha20poly1305_decrypt: invalid nonce length"))?;
        let result = cipher.decrypt(&nonce, &data[24..]).map_err(|_| {
            JsError::new(
                "xchacha20poly1305_decrypt: decryption failed (wrong key or corrupted data)",
            )
        });
        drop(cipher); // scrub before returning plaintext to caller
        result
    }

    // ─── Argon2id ─────────────────────────────────────────────────────────────────

    /// Derive a key with Argon2id (raw KDF).
    /// - `m_cost`: memory in KiB (e.g. 65536 = 64 MiB)
    /// - `t_cost`: iterations (e.g. 3)
    /// - `p_cost`: parallelism (e.g. 4)
    /// - `output_len`: desired output length in bytes
    #[wasm_bindgen]
    pub fn argon2id(
        password: Vec<u8>,
        salt: Vec<u8>,
        m_cost: u32,
        t_cost: u32,
        p_cost: u32,
        output_len: usize,
    ) -> Result<Vec<u8>, JsError> {
        use argon2::{Algorithm, Argon2, Params, Version};
        use zeroize::{Zeroize, Zeroizing};

        let password = Zeroizing::new(password);
        let salt = Zeroizing::new(salt);
        let params = Params::new(m_cost, t_cost, p_cost, Some(output_len))
            .map_err(|e| JsError::new(&format!("argon2id: invalid params: {e}")))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = vec![0u8; output_len];
        let result = argon2.hash_password_into(&password, &salt, &mut out);
        drop(password);
        drop(salt); // hashing is done with these; zero them now via Zeroizing's Drop
        if let Err(e) = result {
            out.zeroize(); // never leave a partially written derived key behind
            return Err(JsError::new(&format!("argon2id: hashing failed: {e}")));
        }
        Ok(out)
    }
}

// ─── age (post-quantum) encryption and decryption.
#[cfg(feature = "message")]
mod age_pq {
    use wasm_bindgen::prelude::*;

    // ─── age (post-quantum recipients) ───────────────────────────────────────
    const ERR_NO_IDENTITY: &str = "no identity matched";

    fn parse_recipient(s: &str, who: &str) -> Result<age::pq::Recipient, JsError> {
        s.trim()
            .parse::<age::pq::Recipient>()
            .map_err(|e| JsError::new(&format!("{who}: invalid age1pq1 recipient: {e}")))
    }

    /// Parses an identity from its UTF-8 bytes. The input buffer is zeroed on return
    /// (on success and on every error path).
    fn parse_identity(identity: Vec<u8>, who: &str) -> Result<age::pq::Identity, JsError> {
        use zeroize::Zeroizing;

        let identity = Zeroizing::new(identity);
        let s = core::str::from_utf8(&identity)
            .map_err(|_| JsError::new(&format!("{who}: identity is not valid UTF-8")))?;
        s.trim()
            .parse::<age::pq::Identity>()
            .map_err(|e| JsError::new(&format!("{who}: invalid AGE-SECRET-KEY-PQ-1 identity: {e}")))
    }

    /// Generate a new post-quantum age identity.
    /// Returns the `AGE-SECRET-KEY-PQ-1...` string.
    #[wasm_bindgen]
    pub fn age_pq_generate_identity() -> String {
        use age::secrecy::ExposeSecret;

        age::pq::Identity::generate()
            .to_string()
            .expose_secret()
            .to_owned()
    }

    /// Derive the `age1pq1...` recipient (public key) from an identity.
    /// `identity`: the UTF-8 bytes of the `AGE-SECRET-KEY-PQ-1...` string. The buffer
    /// is zeroed on the WASM side once parsed.
    #[wasm_bindgen]
    pub fn age_pq_identity_to_recipient(identity: Vec<u8>) -> Result<String, JsError> {
        let identity = parse_identity(identity, "age_pq_identity_to_recipient")?;
        Ok(identity.to_public().to_string())
    }

    /// Check that `recipient` is a valid `age1pq1...` key (Bech32 checksum, length and
    /// key validity). Throws if it is not.
    #[wasm_bindgen]
    pub fn age_pq_validate_recipient(recipient: &str) -> Result<(), JsError> {
        parse_recipient(recipient, "age_pq_validate_recipient").map(|_| ())
    }

    /// Encrypt `plaintext` to one or more `age1pq1...` recipients.
    /// Returns the binary age file.
    #[wasm_bindgen]
    pub fn age_pq_encrypt(recipients: Vec<String>, plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
        use std::io::Write;

        let recipients = recipients
            .iter()
            .map(|r| parse_recipient(r, "age_pq_encrypt"))
            .collect::<Result<Vec<_>, _>>()?;
        let encryptor =
            age::Encryptor::with_recipients(recipients.iter().map(|r| r as &dyn age::Recipient))
                .map_err(|e| match e {
                    age::EncryptError::MissingRecipients => {
                        JsError::new("age_pq_encrypt: at least one recipient is required")
                    }
                    _ => JsError::new("age_pq_encrypt: recipients are not compatible"),
                })?;

        // Header + one stanza per recipient + 16-byte tag per 64 KiB chunk; reserve a
        // little above the plaintext so large files do not reallocate repeatedly.
        let mut out = Vec::with_capacity(
            plaintext.len() + plaintext.len() / 4096 + 2048 * recipients.len() + 1024,
        );
        let mut writer = encryptor
            .wrap_output(&mut out)
            .map_err(|_| JsError::new("age_pq_encrypt: encryption failed"))?;
        writer
            .write_all(plaintext)
            .map_err(|_| JsError::new("age_pq_encrypt: encryption failed"))?;
        writer
            .finish()
            .map_err(|_| JsError::new("age_pq_encrypt: encryption failed"))?;
        Ok(out)
    }

    /// A parsed post-quantum identity, kept inside WASM so the file worker does not
    /// re-parse the secret key for every message. Call `.free()` on lock to drop it;
    /// the key material is zeroed when it is dropped.
    #[wasm_bindgen]
    pub struct AgePqDecryptor {
        identity: age::pq::Identity,
    }

    #[wasm_bindgen]
    impl AgePqDecryptor {
        /// Parse an identity given as the UTF-8 bytes of an `AGE-SECRET-KEY-PQ-1...`
        /// string. The buffer is zeroed on the WASM side once parsed.
        #[wasm_bindgen(constructor)]
        pub fn new(identity: Vec<u8>) -> Result<AgePqDecryptor, JsError> {
            Ok(AgePqDecryptor {
                identity: parse_identity(identity, "AgePqDecryptor")?,
            })
        }

        /// Decrypt a binary age file.
        /// Throws "no identity matched" if the file is not addressed to this identity.
        pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, JsError> {
            use age::DecryptError;
            use std::io::Read;

            let decryptor = age::Decryptor::new_buffered(ciphertext).map_err(|e| match e {
                DecryptError::InvalidHeader
                | DecryptError::InvalidMac
                | DecryptError::UnknownFormat => {
                    JsError::new("age_pq_decrypt: not a valid age file")
                }
                _ => JsError::new("age_pq_decrypt: could not read age header"),
            })?;
            let mut reader = decryptor
                .decrypt(std::iter::once(&self.identity as &dyn age::Identity))
                .map_err(|e| match e {
                    DecryptError::NoMatchingKeys => JsError::new(ERR_NO_IDENTITY),
                    _ => JsError::new("age_pq_decrypt: decryption failed"),
                })?;
            // A later chunk can fail authentication after earlier chunks were already
            // decrypted into `out`; `Zeroizing` scrubs that partial plaintext on error.
            let mut out = zeroize::Zeroizing::new(Vec::with_capacity(ciphertext.len()));
            reader.read_to_end(&mut *out).map_err(|_| {
                JsError::new("age_pq_decrypt: decryption failed (wrong key or corrupted data)")
            })?;
            Ok(std::mem::take(&mut *out))
        }
    }
}

// ─── ML-DSA-87 message authentication.
#[cfg(feature = "message")]
mod dsa {
    use wasm_bindgen::prelude::*;

    // ─── ML-DSA-87 ────────────────────────────────────────────────────────────────
    // Key sizes (ml-dsa 0.1.1+ actual values):
    //   Seed (canonical private key): 32 bytes
    //   VerifyingKey:                 2592 bytes
    //   Signature:                    4627 bytes

    /// Generate an ML-DSA-87 keypair.
    /// Returns `seed (32 bytes) || verifying_key (2592 bytes)` — 2624 bytes total.
    #[wasm_bindgen]
    pub fn ml_dsa87_keygen() -> Vec<u8> {
        use ml_dsa::{Generate, KeyExport, Keypair, MlDsa87, SigningKey};
        use zeroize::Zeroize;

        let sk = SigningKey::<MlDsa87>::generate();
        let mut seed = sk.to_bytes();
        let vk = sk.verifying_key().to_bytes();
        drop(sk); // zero the expanded lattice private-key state now that both outputs are copied out
        let mut out = Vec::with_capacity(32 + vk.len());
        out.extend_from_slice(&seed);
        out.extend_from_slice(&vk);
        seed.as_mut_slice().zeroize(); // the only other copy of the seed
        out
    }

    /// Expands a 32-byte seed into a signing key. The seed buffer is zeroed on return.
    fn signing_key_from_seed(
        seed: Vec<u8>,
        who: &str,
    ) -> Result<ml_dsa::SigningKey<ml_dsa::MlDsa87>, JsError> {
        use ml_dsa::{MlDsa87, SigningKey};
        use zeroize::Zeroizing;

        let seed = Zeroizing::new(seed);
        let seed_arr: &[u8; 32] = seed
            .as_slice()
            .try_into()
            .map_err(|_| JsError::new(&format!("{who}: seed must be exactly 32 bytes")))?;
        Ok(SigningKey::<MlDsa87>::from_seed(seed_arr.into()))
    }

    /// Sign a message with ML-DSA-87.
    /// `seed`: 32 bytes. Returns the signature — 4627 bytes.
    #[wasm_bindgen]
    pub fn ml_dsa87_sign(seed: Vec<u8>, message: &[u8]) -> Result<Vec<u8>, JsError> {
        use ml_dsa::{SignatureEncoding, Signer};

        let sk = signing_key_from_seed(seed, "ml_dsa87_sign")?;
        let sig = sk.sign(message);
        drop(sk); // scrub expanded key state before allocating/returning the signature bytes
        Ok(sig.to_bytes().to_vec())
    }

    /// Verify an ML-DSA-87 signature.
    /// `verifying_key`: 2592 bytes. `signature`: 4627 bytes.
    /// Returns `true` if valid, `false` for any error or invalid signature.
    #[wasm_bindgen]
    pub fn ml_dsa87_verify(verifying_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        use ml_dsa::{MlDsa87, Signature, Verifier, VerifyingKey};

        let vk_arr: &[u8; 2592] = match verifying_key.try_into() {
            Ok(a) => a,
            Err(_) => return false,
        };
        let sig_arr: &[u8; 4627] = match signature.try_into() {
            Ok(a) => a,
            Err(_) => return false,
        };
        let vk = VerifyingKey::<MlDsa87>::decode(vk_arr.into());
        let sig = match Signature::<MlDsa87>::decode(sig_arr.into()) {
            Some(s) => s,
            None => return false,
        };
        vk.verify(message, &sig).is_ok()
    }

    /// Derive the verifying key from a 32-byte seed.
    /// `seed`: 32 bytes. Returns the verifying key — 2592 bytes.
    #[wasm_bindgen]
    pub fn ml_dsa87_verifying_key_from_seed(seed: Vec<u8>) -> Result<Vec<u8>, JsError> {
        use ml_dsa::{KeyExport, Keypair};

        let sk = signing_key_from_seed(seed, "ml_dsa87_verifying_key_from_seed")?;
        let vk = sk.verifying_key().to_bytes();
        drop(sk);
        Ok(vk.to_vec())
    }
}

// ─── SHAKE256.
#[cfg(feature = "message")]
mod hash {
    use wasm_bindgen::prelude::*;

    // ─── SHAKE256 ─────────────────────────────────────────────────────────────────

    /// Hash `input` with SHAKE256, returning `output_len` bytes.
    #[wasm_bindgen]
    pub fn shake256(input: &[u8], output_len: usize) -> Vec<u8> {
        use shake::{
            Shake256,
            digest::{ExtendableOutput, Update, XofReader},
        };

        let mut hasher = Shake256::default();
        hasher.update(input);
        let mut reader = hasher.finalize_xof(); // consumes `hasher`, no lingering copy
        let mut out = vec![0u8; output_len];
        reader.read(&mut out);
        out
    }
}

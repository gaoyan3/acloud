//! Named-console password credentials; the policy evaluator never sees them.
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};

const MEMORY_KIB: u32 = 19_456;
const ITERATIONS: u32 = 2;
const LANES: u32 = 1;

fn argon2() -> Argon2<'static> {
    Argon2::new(
        Algorithm::Argon2id, Version::V0x13,
        Params::new(MEMORY_KIB, ITERATIONS, LANES, Some(32)).expect("valid fixed Argon2id settings"),
    )
}

pub(crate) fn valid_hash(value: &str) -> bool {
    let Ok(h) = PasswordHash::new(value) else { return false; };
    h.algorithm.as_str() == "argon2id" && h.version == Some(19)
        && h.params.iter().count() == 3
        && h.params.get_decimal("m") == Some(MEMORY_KIB)
        && h.params.get_decimal("t") == Some(ITERATIONS)
        && h.params.get_decimal("p") == Some(LANES)
        && h.salt.is_some_and(|s| s.decode_b64(&mut [0; 32]).is_ok_and(|salt| salt.len() == 16))
        && h.hash.is_some_and(|h| h.len() == 32)
}

pub(crate) fn verify(encoded: &str, password: &str) -> bool {
    valid_hash(encoded) && PasswordHash::new(encoded).is_ok_and(|h| {
        argon2().verify_password(password.as_bytes(), &h).is_ok()
    })
}

fn encode(password: &str) -> Result<String, String> {
    if password.len()>1024 || password.trim().is_empty() {
        return Err("personal password must not be blank or exceed 1024 UTF-8 bytes".into());
    }
    let mut salt = [0; 16];
    getrandom::getrandom(&mut salt).map_err(|_| "failed to generate password salt")?;
    let salt = SaltString::encode_b64(&salt).map_err(|_| "failed to encode password salt")?;
    argon2().hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string()).map_err(|_| "failed to hash password".into())
}

pub(crate) fn stdin_hash() -> Result<(), String> {
    use std::io::Read;
    let mut input = String::new();
    std::io::stdin().take(1027).read_to_string(&mut input)
        .map_err(|_| "could not read password from stdin")?;
    let password = input.strip_suffix('\n').unwrap_or(&input);
    let password = password.strip_suffix('\r').unwrap_or(password);
    println!("{}", encode(password)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_use_unique_salts_and_bounded_argon2_parameters() {
        let first = encode("long enough test password").unwrap();
        let second = encode("long enough test password").unwrap();
        assert_ne!(first, second);
        assert!(verify(&first, "long enough test password"));
        assert!(!verify(&first, "not the same test password"));
        assert!(!valid_hash(&first.replace("m=19456", "m=9999999")));
        assert!(!valid_hash(&first.replace("argon2id", "argon2i")));
        let short = encode("云").unwrap();
        assert!(verify(&short, "云"));
        assert!(!verify(&short, "云 "));
        assert!(encode("").is_err());
        assert!(encode(" \t ").is_err());
        assert!(encode(&"a".repeat(1025)).is_err());
    }
}

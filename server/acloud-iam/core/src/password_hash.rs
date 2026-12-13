//! Account password hashing for identity creation and offline bootstrap.
use argon2::{password_hash::{PasswordHasher, SaltString}, Algorithm, Argon2, Params, Version};
use std::io::Read;

pub(crate) fn encode(password: &str) -> Result<String, String> {
    if password.len() > 1024 || password.trim().is_empty() {
        return Err("personal password must not be blank or exceed 1024 UTF-8 bytes".into());
    }
    let mut salt = [0; 16];
    getrandom::getrandom(&mut salt).map_err(|_| "failed to generate password salt")?;
    let salt = SaltString::encode_b64(&salt).map_err(|_| "failed to encode password salt")?;
    let params = Params::new(19_456, 2, 1, Some(32)).expect("valid Argon2id parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string()).map_err(|_| "failed to hash password".into())
}

pub(crate) fn stdin_hash() -> Result<(), String> {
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
    use argon2::password_hash::{PasswordHash, PasswordVerifier};

    #[test]
    fn hashes_match_account_seed_format_and_keep_password_bytes() {
        let password = "测试密码 ";
        let first = encode(password).unwrap();
        let second = encode(password).unwrap();
        assert_ne!(first, second);
        let parsed = PasswordHash::new(&first).unwrap();
        assert_eq!(parsed.algorithm.as_str(), "argon2id");
        assert_eq!(parsed.version, Some(19));
        assert_eq!(parsed.params.get_decimal("m"), Some(19_456));
        assert_eq!(parsed.params.get_decimal("t"), Some(2));
        assert_eq!(parsed.params.get_decimal("p"), Some(1));
        assert_eq!(parsed.salt.unwrap().decode_b64(&mut [0; 32]).unwrap().len(), 16);
        assert_eq!(parsed.hash.unwrap().len(), 32);
        assert!(Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok());
        assert!(Argon2::default().verify_password(password.trim_end().as_bytes(), &parsed).is_err());
        assert!(encode(" \t ").is_err());
        assert!(encode(&"x".repeat(1025)).is_err());
    }
}

//! Local credential and identifier generation with OS randomness.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::fmt;
use std::sync::LazyLock;
use thiserror::Error;
use zeroize::{Zeroize as _, Zeroizing};

pub const MIN_PASSWORD_ENTROPY_BITS: f64 = 80.0;
pub const MIN_PASSWORD_LENGTH: usize = 13;
pub const MAX_PASSWORD_LENGTH: usize = 128;
pub const DEFAULT_PASSWORD_LENGTH: usize = 24;
pub const MIN_ALPHABET_SIZE: usize = 10;
pub const MAX_CUSTOM_SYMBOL_LEN: usize = 64;
pub const MAX_CLASS_MIN: u8 = 4;
pub const MIN_PASSPHRASE_WORDS: usize = 7;
pub const MAX_PASSPHRASE_WORDS: usize = 16;
pub const DEFAULT_PASSPHRASE_WORDS: usize = 8;
pub const MIN_SECRET_BYTES: usize = 16;
pub const MAX_SECRET_BYTES: usize = 512;
pub const DEFAULT_SECRET_BYTES: usize = 32;
pub const MIN_ACCEPTANCE_PROB: f64 = 0.05;
pub const MAX_REJECTION_DRAWS: usize = 512;
pub const EFF_WORDLIST_LEN: usize = 7776;
pub const EFF_WORDLIST_SHA256: &str =
    "6d557f0693958fb5e650b68b5bee585eb82cf4da32965505c789e924743bc522";
pub const DEFAULT_SYMBOLS: &str = "!#$%&*+-=?@^_~";
pub const AMBIGUOUS_CHARS: &str = "0O1lI|";

const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const LOWER_ALNUM: &str = "abcdefghijklmnopqrstuvwxyz0123456789";
const EFF_WORDLIST: &str = include_str!("eff_large_wordlist.txt");
const MAX_WORD_LEN: usize = 9;
static WORDS: LazyLock<Vec<&str>> = LazyLock::new(|| EFF_WORDLIST.lines().collect());

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GenerateError {
    #[error("invalid generation options: {0}")]
    InvalidOptions(String),
    #[error(
        "{detail} has {}.{} bits of entropy (minimum {min_bits} bits). {}",
        .bits_tenths / 10, .bits_tenths % 10, length_hint(*.min_length)
    )]
    BelowEntropyFloor {
        bits_tenths: u32,
        min_bits: u32,
        min_length: Option<usize>,
        detail: String,
    },
    #[error("unreachable generation constraints: {0}")]
    UnreachableConstraints(String),
    #[error("invalid email address: {0}")]
    InvalidEmail(String),
    #[error("random number generation failed")]
    RngFailed,
}

fn length_hint(length: Option<usize>) -> String {
    match length {
        Some(n) => format!("Minimum passing length is {n}."),
        None => "No permitted length meets these constraints.".to_owned(),
    }
}

fn below_floor(bits: f64, min_bits: u32, min_length: Option<usize>, detail: &str) -> GenerateError {
    GenerateError::BelowEntropyFloor {
        bits_tenths: (bits * 10.0).floor() as u32,
        min_bits,
        min_length,
        detail: detail.to_owned(),
    }
}

/// A generated value that is redacted in debug output and zeroized on drop.
pub struct GeneratedSecret {
    value: Zeroizing<String>,
    /// The generation mode: `random`, `passphrase`, or `bytes`.
    pub mode: String,
    /// Whole bits of entropy. Passphrases count only independent word choices.
    pub entropy_bits: u32,
}

impl GeneratedSecret {
    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn into_zeroizing(self) -> Zeroizing<String> {
        self.value
    }
}

impl fmt::Debug for GeneratedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedSecret")
            .field("value", &"<REDACTED>")
            .field("mode", &self.mode)
            .field("entropy_bits", &self.entropy_bits)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RandomPasswordOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub symbol_set: Option<String>,
    pub avoid_ambiguous: bool,
    pub exclude: String,
    pub min_lowercase: u8,
    pub min_uppercase: u8,
    pub min_digits: u8,
    pub min_symbols: u8,
}

impl Default for RandomPasswordOptions {
    fn default() -> Self {
        Self {
            length: DEFAULT_PASSWORD_LENGTH,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            symbol_set: None,
            avoid_ambiguous: false,
            exclude: String::new(),
            min_lowercase: 1,
            min_uppercase: 1,
            min_digits: 1,
            min_symbols: 1,
        }
    }
}

pub fn default_random_options() -> RandomPasswordOptions {
    RandomPasswordOptions::default()
}

pub fn strong_random_options() -> RandomPasswordOptions {
    RandomPasswordOptions {
        length: 32,
        ..default_random_options()
    }
}

pub fn alnum_options() -> RandomPasswordOptions {
    RandomPasswordOptions {
        length: 20,
        symbols: false,
        min_symbols: 0,
        ..default_random_options()
    }
}

pub fn legacy16_options() -> RandomPasswordOptions {
    RandomPasswordOptions {
        length: 16,
        ..alnum_options()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapitalizeMode {
    None,
    Title,
    Random,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: String,
    pub capitalize: CapitalizeMode,
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: DEFAULT_PASSPHRASE_WORDS,
            separator: "-".to_owned(),
            capitalize: CapitalizeMode::Title,
            include_number: false,
        }
    }
}

pub fn default_passphrase_options() -> PassphraseOptions {
    PassphraseOptions::default()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretByteEncoding {
    Hex,
    Base64Url,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BytesSecretOptions {
    pub bytes: usize,
    pub encoding: SecretByteEncoding,
}

impl Default for BytesSecretOptions {
    fn default() -> Self {
        Self {
            bytes: DEFAULT_SECRET_BYTES,
            encoding: SecretByteEncoding::Base64Url,
        }
    }
}

pub fn default_token_options() -> BytesSecretOptions {
    BytesSecretOptions::default()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WordUsernameOptions {
    pub words: usize,
    pub digits: usize,
    pub separator: String,
    pub max_len: usize,
}

impl Default for WordUsernameOptions {
    fn default() -> Self {
        Self {
            words: 2,
            digits: 4,
            separator: String::new(),
            max_len: 24,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleOptions {
    pub length: usize,
}

impl Default for HandleOptions {
    fn default() -> Self {
        Self { length: 12 }
    }
}

fn uniform_index(bound: usize) -> Result<usize, GenerateError> {
    let bound = u32::try_from(bound)
        .ok()
        .filter(|&n| n != 0)
        .ok_or_else(|| GenerateError::InvalidOptions("invalid sampling range".to_owned()))?;
    // Discard the first 2^32 mod bound values so every residue has equal weight.
    let reject_below = bound.wrapping_neg() % bound;
    let mut bytes = Zeroizing::new([0u8; 4]);
    for _ in 0..MAX_REJECTION_DRAWS {
        getrandom::getrandom(bytes.as_mut()).map_err(|_| GenerateError::RngFailed)?;
        let draw = u32::from_ne_bytes(*bytes);
        if draw >= reject_below {
            return Ok((draw % bound) as usize);
        }
    }
    Err(GenerateError::RngFailed)
}

fn draw_char(alphabet: &str) -> Result<char, GenerateError> {
    Ok(char::from(
        alphabet.as_bytes()[uniform_index(alphabet.len())?],
    ))
}

struct PasswordAlphabet {
    characters: Vec<(u8, usize)>,
    sizes: [usize; 4],
    minima: [u8; 4],
}

impl PasswordAlphabet {
    fn new(opts: &RandomPasswordOptions) -> Result<Self, GenerateError> {
        let symbols = opts.symbol_set.as_deref().unwrap_or(DEFAULT_SYMBOLS);
        if symbols.is_empty()
            || symbols.len() > MAX_CUSTOM_SYMBOL_LEN
            || !symbols.bytes().all(|b| b.is_ascii_punctuation())
        {
            return Err(GenerateError::InvalidOptions(format!(
                "symbol_set must contain 1..={MAX_CUSTOM_SYMBOL_LEN} ASCII punctuation characters"
            )));
        }
        let mut excluded = [false; 128];
        for byte in opts.exclude.bytes() {
            if !matches!(byte, b' '..=b'~') {
                return Err(GenerateError::InvalidOptions(
                    "exclude must contain only printable ASCII".to_owned(),
                ));
            }
            excluded[usize::from(byte)] = true;
        }
        if opts.avoid_ambiguous {
            for byte in AMBIGUOUS_CHARS.bytes() {
                excluded[usize::from(byte)] = true;
            }
        }

        let classes = [
            ("lowercase", opts.lowercase, LOWERCASE, opts.min_lowercase),
            ("uppercase", opts.uppercase, UPPERCASE, opts.min_uppercase),
            ("digits", opts.digits, DIGITS, opts.min_digits),
            ("symbols", opts.symbols, symbols, opts.min_symbols),
        ];
        let mut characters = Vec::new();
        let mut sizes = [0; 4];
        for (index, (name, enabled, alphabet, minimum)) in classes.into_iter().enumerate() {
            if minimum > MAX_CLASS_MIN {
                return Err(GenerateError::InvalidOptions(format!(
                    "min_{name} must be at most {MAX_CLASS_MIN}"
                )));
            }
            if enabled {
                for byte in alphabet.bytes() {
                    let seen = &mut excluded[usize::from(byte)];
                    if !*seen {
                        *seen = true;
                        characters.push((byte, index));
                        sizes[index] += 1;
                    }
                }
            }
            if minimum != 0 && sizes[index] == 0 {
                return Err(GenerateError::InvalidOptions(format!(
                    "min_{name} must be zero when {name} is disabled or empty"
                )));
            }
        }
        if characters.len() < MIN_ALPHABET_SIZE {
            return Err(GenerateError::InvalidOptions(format!(
                "password alphabet must contain at least {MIN_ALPHABET_SIZE} distinct characters"
            )));
        }
        let minima = classes.map(|(_, _, _, minimum)| minimum);
        if minima.into_iter().map(usize::from).sum::<usize>() > opts.length {
            return Err(GenerateError::InvalidOptions(
                "sum of class minima exceeds password length".to_owned(),
            ));
        }
        Ok(Self {
            characters,
            sizes,
            minima,
        })
    }

    fn entropy_bits(&self, length: usize) -> Result<u32, GenerateError> {
        if length == 0 || length > MAX_PASSWORD_LENGTH {
            return Err(GenerateError::InvalidOptions(format!(
                "password length must be {MIN_PASSWORD_LENGTH}..={MAX_PASSWORD_LENGTH}"
            )));
        }
        let size = self.characters.len();
        let bits_per_char = (size as f64).log2();
        let restricted = self
            .minima
            .iter()
            .zip(self.sizes)
            .any(|(&min, n)| min > 0 && n < size);
        let mut strengths = acceptance_probabilities(self.sizes, self.minima)
            .enumerate()
            .skip(length - 1)
            .map(|(index, probability)| {
                let len = index + 1;
                let raw_bits = len as f64 * bits_per_char;
                let bits = raw_bits + probability.log2();
                // Even one forbidden string makes a power-of-two search space
                // strictly smaller. Rounding p to 1 must not erase that fact.
                let bits = if restricted {
                    bits.min(raw_bits.next_down())
                } else {
                    bits
                };
                (len, bits, probability)
            });
        let Some((_, bits, probability)) = strengths.next() else {
            return Err(GenerateError::InvalidOptions(
                "invalid password length".to_owned(),
            ));
        };
        let too_weak = length < MIN_PASSWORD_LENGTH || bits < MIN_PASSWORD_ENTROPY_BITS;
        if too_weak || probability < MIN_ACCEPTANCE_PROB {
            // Both the number of valid strings and acceptance are monotone in length.
            let min_length = strengths.find_map(|(len, bits, p)| {
                (len >= MIN_PASSWORD_LENGTH
                    && bits >= MIN_PASSWORD_ENTROPY_BITS
                    && p >= MIN_ACCEPTANCE_PROB)
                    .then_some(len)
            });
            if too_weak {
                return Err(below_floor(
                    bits,
                    MIN_PASSWORD_ENTROPY_BITS as u32,
                    min_length,
                    "password",
                ));
            }
            return Err(GenerateError::UnreachableConstraints(format!(
                "password has {bits:.1} bits but only {:.4}% of draws pass (minimum {}%). {}",
                probability * 100.0,
                MIN_ACCEPTANCE_PROB * 100.0,
                length_hint(min_length)
            )));
        }
        Ok(bits.floor() as u32)
    }

    fn sample(
        &self,
        length: usize,
        mut draw: impl FnMut(usize) -> Result<usize, GenerateError>,
    ) -> Result<Zeroizing<String>, GenerateError> {
        let mut value = Zeroizing::new(String::with_capacity(length));
        for _ in 0..MAX_REJECTION_DRAWS {
            let mut remaining = Zeroizing::new(self.minima);
            for _ in 0..length {
                let (byte, class) = self.characters[draw(self.characters.len())?];
                value.push(char::from(byte));
                remaining[class] = remaining[class].saturating_sub(1);
            }
            if *remaining == [0; 4] {
                return Ok(value);
            }
            value.zeroize();
        }
        Err(GenerateError::UnreachableConstraints(format!(
            "no password satisfied the class minima in {MAX_REJECTION_DRAWS} draws"
        )))
    }
}

/// Probability of satisfying all minima in 1, 2, ... independent draws.
/// Each mixed-radix state records how many characters of each class are still needed.
fn acceptance_probabilities(sizes: [usize; 4], minima: [u8; 4]) -> impl Iterator<Item = f64> {
    let total = sizes.iter().sum::<usize>() as f64;
    let [lower, upper, digits, symbols] = sizes.map(|size| size as f64);
    let mut states = 1;
    let dimensions = minima.map(|min| {
        let stride = states;
        let radix = usize::from(min) + 1;
        states *= radix;
        (stride, radix)
    });
    let transitions: Vec<_> = (1..states)
        .map(|state| {
            dimensions.map(|(stride, radix)| {
                if (state / stride) % radix == 0 {
                    state
                } else {
                    state - stride
                }
            })
        })
        .collect();
    let mut probabilities = vec![0.0; states];
    probabilities[0] = 1.0;
    (1..=MAX_PASSWORD_LENGTH).map(move |_| {
        // Every transition stays put or reduces the state, so descending
        // updates always read the previous length's probabilities.
        for (i, &[l, u, d, s]) in transitions.iter().enumerate().rev() {
            probabilities[i + 1] = (lower * probabilities[l]
                + upper * probabilities[u]
                + digits * probabilities[d]
                + symbols * probabilities[s])
                / total;
        }
        probabilities[states - 1]
    })
}

pub fn generate_random_password(
    opts: &RandomPasswordOptions,
) -> Result<GeneratedSecret, GenerateError> {
    let alphabet = PasswordAlphabet::new(opts)?;
    let entropy_bits = alphabet.entropy_bits(opts.length)?;
    Ok(GeneratedSecret {
        value: alphabet.sample(opts.length, uniform_index)?,
        mode: "random".to_owned(),
        entropy_bits,
    })
}

pub fn generate_passphrase(opts: &PassphraseOptions) -> Result<GeneratedSecret, GenerateError> {
    let bits = opts.words as f64 * (EFF_WORDLIST_LEN as f64).log2();
    if opts.words < MIN_PASSPHRASE_WORDS {
        return Err(below_floor(
            bits,
            MIN_PASSWORD_ENTROPY_BITS as u32,
            Some(MIN_PASSPHRASE_WORDS),
            "passphrase (words)",
        ));
    }
    if opts.words > MAX_PASSPHRASE_WORDS {
        return Err(GenerateError::InvalidOptions(format!(
            "passphrase must contain at most {MAX_PASSPHRASE_WORDS} words"
        )));
    }
    if !matches!(opts.separator.as_str(), "-" | "_" | "." | " " | "") {
        return Err(GenerateError::InvalidOptions(
            "passphrase separator must be a hyphen, underscore, dot, space, or empty".to_owned(),
        ));
    }

    let numbered = opts
        .include_number
        .then(|| uniform_index(opts.words))
        .transpose()?;
    // Reserve the maximum possible size up front so no secret prefix is reallocated.
    let mut value = Zeroizing::new(String::with_capacity(
        opts.words * (MAX_WORD_LEN + opts.separator.len()) + 1,
    ));
    for i in 0..opts.words {
        if i != 0 {
            value.push_str(&opts.separator);
        }
        let mut chars = WORDS[uniform_index(EFF_WORDLIST_LEN)?].chars();
        let capitalize = match opts.capitalize {
            CapitalizeMode::None => false,
            CapitalizeMode::Title => true,
            CapitalizeMode::Random => uniform_index(2)? == 1,
        };
        if capitalize && let Some(first) = chars.next() {
            value.push(first.to_ascii_uppercase());
        }
        value.push_str(chars.as_str());
        if numbered == Some(i) {
            value.push(draw_char(DIGITS)?);
        }
    }
    Ok(GeneratedSecret {
        value,
        mode: "passphrase".to_owned(),
        entropy_bits: bits.floor() as u32,
    })
}

pub fn generate_bytes_secret(opts: &BytesSecretOptions) -> Result<GeneratedSecret, GenerateError> {
    if opts.bytes < MIN_SECRET_BYTES {
        return Err(below_floor(
            (opts.bytes * 8) as f64,
            (MIN_SECRET_BYTES * 8) as u32,
            Some(MIN_SECRET_BYTES),
            "secret (bytes)",
        ));
    }
    if opts.bytes > MAX_SECRET_BYTES {
        return Err(GenerateError::InvalidOptions(format!(
            "secret must contain at most {MAX_SECRET_BYTES} bytes"
        )));
    }
    let mut bytes = Zeroizing::new(vec![0u8; opts.bytes]);
    getrandom::getrandom(&mut bytes).map_err(|_| GenerateError::RngFailed)?;
    let value = Zeroizing::new(match opts.encoding {
        SecretByteEncoding::Hex => hex::encode(bytes.as_slice()),
        SecretByteEncoding::Base64Url => URL_SAFE_NO_PAD.encode(bytes.as_slice()),
    });
    Ok(GeneratedSecret {
        value,
        mode: "bytes".to_owned(),
        entropy_bits: (opts.bytes * 8) as u32,
    })
}

fn append_random(output: &mut String, alphabet: &str, count: usize) -> Result<(), GenerateError> {
    for _ in 0..count {
        output.push(draw_char(alphabet)?);
    }
    Ok(())
}

pub fn generate_handle(length: usize) -> Result<String, GenerateError> {
    if !(8..=32).contains(&length) {
        return Err(GenerateError::InvalidOptions(
            "handle length must be 8..=32".to_owned(),
        ));
    }
    let mut handle = String::with_capacity(length);
    handle.push(draw_char(LOWERCASE)?);
    append_random(&mut handle, LOWER_ALNUM, length - 1)?;
    Ok(handle)
}

// The pinned EFF list includes four hyphenated entries. Keep all entries
// for passphrases, but reserve punctuation in identifiers for separators.
static IDENTIFIER_WORDS: LazyLock<Vec<&str>> = LazyLock::new(|| {
    let mut words: Vec<_> = WORDS
        .iter()
        .copied()
        .filter(|word| word.bytes().all(|b| b.is_ascii_lowercase()))
        .collect();
    words.sort_unstable_by_key(|word| word.len());
    words
});

fn identifier_word(max_len: usize) -> Result<&'static str, GenerateError> {
    let count = IDENTIFIER_WORDS.partition_point(|word| word.len() <= max_len);
    if count == 0 {
        return Err(GenerateError::UnreachableConstraints(
            "no word fits the identifier length limit".to_owned(),
        ));
    }
    Ok(IDENTIFIER_WORDS[uniform_index(count)?])
}

pub fn generate_word_username(opts: &WordUsernameOptions) -> Result<String, GenerateError> {
    if !(1..=3).contains(&opts.words)
        || opts.digits > 6
        || !matches!(opts.separator.as_str(), "" | "-" | "_" | ".")
        || !(8..=48).contains(&opts.max_len)
    {
        return Err(GenerateError::InvalidOptions(
            "username requires 1..=3 words, 0..=6 digits, separator empty, -, _ or ., and max_len 8..=48".to_owned(),
        ));
    }
    let mut username = String::with_capacity(opts.max_len);
    let mut budget = opts.max_len - opts.digits - (opts.words - 1) * opts.separator.len();
    for remaining in (0..opts.words).rev() {
        // Leave room for a shortest possible word at every subsequent position.
        let word = identifier_word(budget.saturating_sub(remaining * IDENTIFIER_WORDS[0].len()))?;
        if !username.is_empty() {
            username.push_str(&opts.separator);
        }
        username.push_str(word);
        budget -= word.len();
    }
    append_random(&mut username, DIGITS, opts.digits)?;
    Ok(username)
}

fn validate_domain(domain: &str) -> Result<(), GenerateError> {
    if domain.len() > 253
        || !domain.contains('.')
        || domain.split('.').any(|label| {
            !(1..=63).contains(&label.len())
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    {
        return Err(GenerateError::InvalidEmail(
            "expected a lowercase domain with at least two valid DNS labels".to_owned(),
        ));
    }
    Ok(())
}

fn email_parts(email: &str) -> Result<(&str, &str), GenerateError> {
    if email.len() > 254 || !email.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(GenerateError::InvalidEmail(
            "expected at most 254 visible ASCII characters with no whitespace".to_owned(),
        ));
    }
    let (local, domain) = email
        .split_once('@')
        .ok_or_else(|| GenerateError::InvalidEmail("missing @".to_owned()))?;
    if !(1..=64).contains(&local.len())
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    {
        return Err(GenerateError::InvalidEmail("invalid local part".to_owned()));
    }
    validate_domain(domain)?;
    Ok((local, domain))
}

/// Accept only the configured spelling. No trimming, case folding, or subdomain matching.
pub fn validate_ascii_email(
    email: &str,
    allowed_domains: Option<&[String]>,
) -> Result<String, GenerateError> {
    let (_, domain) = email_parts(email)?;
    if allowed_domains.is_some_and(|domains| !domains.iter().any(|allowed| allowed == domain)) {
        return Err(GenerateError::InvalidEmail(
            "domain is not allowed".to_owned(),
        ));
    }
    Ok(email.to_owned())
}

fn site_prefix(origin_host: Option<&str>, include_site_hint: bool) -> String {
    if !include_site_hint {
        return String::new();
    }
    let Some(label) = origin_host.and_then(|host| {
        host.split('.')
            .find(|label| !label.is_empty() && !label.eq_ignore_ascii_case("www"))
    }) else {
        return String::new();
    };
    let mut prefix: String = label
        .bytes()
        .filter(u8::is_ascii_alphanumeric)
        .take(16)
        .map(|b| char::from(b.to_ascii_lowercase()))
        .collect();
    if !prefix.is_empty() {
        prefix.push('.');
    }
    prefix
}

pub fn generate_plus_address(
    base_email: &str,
    origin_host: Option<&str>,
    include_site_hint: bool,
) -> Result<String, GenerateError> {
    let (local, domain) = email_parts(base_email)?;
    let prefix = site_prefix(origin_host, include_site_hint);
    let mut alias = format!("{local}+{prefix}");
    append_random(&mut alias, LOWER_ALNUM, 8)?;
    alias.push('@');
    alias.push_str(domain);
    validate_ascii_email(&alias, None)
}

pub fn generate_catchall_address(
    domain: &str,
    origin_host: Option<&str>,
    include_site_hint: bool,
) -> Result<String, GenerateError> {
    validate_domain(domain)?;
    let mut alias = site_prefix(origin_host, include_site_hint);
    let fixed_len = alias.len() + 1 + 6 + 1 + domain.len();
    alias.push_str(identifier_word(254usize.saturating_sub(fixed_len))?);
    alias.push('-');
    append_random(&mut alias, LOWER_ALNUM, 6)?;
    alias.push('@');
    alias.push_str(domain);
    validate_ascii_email(&alias, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest as _, Sha256};
    use std::collections::HashSet;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn pinned_eff_wordlist() {
        assert_eq!(
            hex::encode(Sha256::digest(EFF_WORDLIST)),
            EFF_WORDLIST_SHA256
        );
        assert_eq!(WORDS.len(), EFF_WORDLIST_LEN);
        assert_eq!(WORDS.iter().collect::<HashSet<_>>().len(), 7776);
        assert_eq!(
            WORDS.iter().map(|word| word.len()).max(),
            Some(MAX_WORD_LEN)
        );
        let mut hyphenated = Vec::new();
        for &word in WORDS.iter() {
            assert!(
                word.split('-').all(|part| {
                    !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase())
                })
            );
            if word.contains('-') {
                hyphenated.push(word);
            }
        }
        assert_eq!(hyphenated, ["drop-down", "felt-tip", "t-shirt", "yo-yo"]);
        assert_eq!(IDENTIFIER_WORDS.len(), 7772);
        assert!(
            IDENTIFIER_WORDS
                .iter()
                .all(|word| word.bytes().all(|b| b.is_ascii_lowercase()))
        );
    }

    fn brute_force(sizes: [usize; 4], minima: [u8; 4], length: usize) -> f64 {
        // Give every distinct character a position, including repeated class IDs.
        let classes: Vec<_> = sizes
            .into_iter()
            .enumerate()
            .flat_map(|(id, size)| std::iter::repeat_n(id, size))
            .collect();
        let total = classes.len().pow(length as u32);
        let mut valid = 0;
        for mut code in 0..total {
            let mut counts = [0; 4];
            for _ in 0..length {
                counts[classes[code % classes.len()]] += 1;
                code /= classes.len();
            }
            if counts.into_iter().zip(minima).all(|(n, min)| n >= min) {
                valid += 1;
            }
        }
        f64::from(valid) / total as f64
    }

    #[test]
    fn dp_matches_every_string_of_small_alphabets() {
        for sizes in [[1, 2, 1, 1], [2, 0, 1, 1], [1, 1, 1, 1]] {
            for minima in [[0; 4], [1; 4], [2, 0, 1, 0], [0, 1, 0, 2], [4, 0, 0, 0]] {
                for (i, p) in acceptance_probabilities(sizes, minima).take(4).enumerate() {
                    let expected = brute_force(sizes, minima, i + 1);
                    assert!(
                        (p - expected).abs() < 1e-14,
                        "sizes={sizes:?}, minima={minima:?}, length={}, {p} != {expected}",
                        i + 1
                    );
                }
            }
        }
    }

    #[test]
    fn password_presets_and_entropy_boundaries() -> TestResult {
        for (opts, length, bits) in [
            (default_random_options(), 24, 149),
            (strong_random_options(), 32, 199),
            (alnum_options(), 20, 119),
            (legacy16_options(), 16, 95),
            (
                RandomPasswordOptions {
                    length: 13,
                    ..default_random_options()
                },
                13,
                80,
            ),
            (
                RandomPasswordOptions {
                    length: 14,
                    ..alnum_options()
                },
                14,
                83,
            ),
            (
                RandomPasswordOptions {
                    uppercase: false,
                    min_uppercase: 0,
                    ..legacy16_options()
                },
                16,
                82,
            ),
            (
                RandomPasswordOptions {
                    length: 128,
                    min_lowercase: 4,
                    min_uppercase: 4,
                    min_digits: 4,
                    min_symbols: 4,
                    ..default_random_options()
                },
                128,
                799,
            ),
        ] {
            let secret = generate_random_password(&opts)?;
            assert_eq!(secret.mode, "random");
            assert_eq!(secret.value().len(), length);
            assert_eq!(secret.entropy_bits, bits);
            for (class, minimum) in [
                (LOWERCASE, opts.min_lowercase),
                (UPPERCASE, opts.min_uppercase),
                (DIGITS, opts.min_digits),
                (DEFAULT_SYMBOLS, opts.min_symbols),
            ] {
                let count = secret
                    .value()
                    .chars()
                    .filter(|&ch| class.contains(ch))
                    .count();
                assert!(count >= usize::from(minimum));
                if minimum == 0 {
                    assert_eq!(count, 0);
                }
            }
        }
        let short = RandomPasswordOptions {
            length: 12,
            ..default_random_options()
        };
        assert!(matches!(
            generate_random_password(&short),
            Err(GenerateError::BelowEntropyFloor {
                bits_tenths: 745,
                min_length: Some(13),
                ..
            })
        ));
        let opts = RandomPasswordOptions {
            length: 13,
            ..alnum_options()
        };
        let err = generate_random_password(&opts)
            .err()
            .ok_or("accepted a weak password")?;
        assert!(matches!(
            err,
            GenerateError::BelowEntropyFloor {
                bits_tenths: 772,
                min_bits: 80,
                min_length: Some(14),
                ..
            }
        ));
        let message = err.to_string();
        assert!(message.contains("77.2 bits"));
        assert!(message.contains("length is 14"));
        let unconstrained = RandomPasswordOptions {
            min_lowercase: 0,
            min_uppercase: 0,
            min_digits: 0,
            ..opts
        };
        assert!(matches!(
            generate_random_password(&unconstrained),
            Err(GenerateError::BelowEntropyFloor {
                bits_tenths: 774,
                min_length: Some(14),
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn exact_power_of_two_floor_rejects_even_one_forbidden_string() -> TestResult {
        // 15 lowercase letters and one digit yield exactly 16^20 = 2^80 strings.
        let mut opts = RandomPasswordOptions {
            uppercase: false,
            min_uppercase: 0,
            min_lowercase: 0,
            min_digits: 0,
            exclude: "pqrstuvwxyz123456789".to_owned(),
            ..alnum_options()
        };
        assert_eq!(generate_random_password(&opts)?.entropy_bits, 80);
        // Only the all-zero string is forbidden. Its probability is below f64 precision at 1.
        opts.min_lowercase = 1;
        assert!(matches!(
            generate_random_password(&opts),
            Err(GenerateError::BelowEntropyFloor {
                bits_tenths: 799,
                min_length: Some(21),
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn length_advice_accounts_for_acceptance_probability() -> TestResult {
        let mut opts = RandomPasswordOptions {
            length: 13,
            symbol_set: Some("!".to_owned()),
            min_symbols: 4,
            ..default_random_options()
        };
        assert!(matches!(
            generate_random_password(&opts),
            Err(GenerateError::BelowEntropyFloor {
                min_length: Some(87),
                ..
            })
        ));
        let alphabet = PasswordAlphabet::new(&opts)?;
        // These passwords have >80 bits but the required symbol occurs too rarely.
        for len in [16, 86] {
            opts.length = len;
            assert!(matches!(
                generate_random_password(&opts),
                Err(GenerateError::UnreachableConstraints(_))
            ));
        }
        assert_eq!(alphabet.entropy_bits(87)?, 515);
        Ok(())
    }

    #[test]
    fn validates_alphabet_and_class_minima() {
        for opts in [
            RandomPasswordOptions {
                length: 0,
                ..default_random_options()
            },
            RandomPasswordOptions {
                length: 129,
                ..default_random_options()
            },
            RandomPasswordOptions {
                min_digits: 14,
                ..legacy16_options()
            },
            RandomPasswordOptions {
                lowercase: false,
                ..default_random_options()
            },
            RandomPasswordOptions {
                exclude: DIGITS.to_owned(),
                ..default_random_options()
            },
            RandomPasswordOptions {
                exclude: "é".to_owned(),
                ..default_random_options()
            },
            RandomPasswordOptions {
                exclude: "\n".to_owned(),
                ..default_random_options()
            },
            RandomPasswordOptions {
                length: 13,
                min_lowercase: 4,
                min_uppercase: 4,
                min_symbols: 4,
                min_digits: 2,
                ..default_random_options()
            },
            RandomPasswordOptions {
                lowercase: false,
                uppercase: false,
                min_lowercase: 0,
                min_uppercase: 0,
                exclude: "0".to_owned(),
                ..alnum_options()
            },
        ] {
            assert!(matches!(
                generate_random_password(&opts),
                Err(GenerateError::InvalidOptions(_))
            ));
        }
        for symbols in ["", "a?", "12", " ", "é", "\n", &"!".repeat(65)] {
            let opts = RandomPasswordOptions {
                symbol_set: Some(symbols.to_owned()),
                ..default_random_options()
            };
            assert!(matches!(
                generate_random_password(&opts),
                Err(GenerateError::InvalidOptions(_))
            ));
        }
    }

    #[test]
    fn ambiguous_excluded_and_duplicate_characters_are_removed_before_sampling() -> TestResult {
        let opts = RandomPasswordOptions {
            avoid_ambiguous: true,
            exclude: "azA3#".to_owned(),
            symbol_set: Some("|!!#!!".to_owned()),
            ..default_random_options()
        };
        let alphabet = PasswordAlphabet::new(&opts)?;
        assert_eq!(alphabet.sizes, [23, 23, 7, 1]);
        let secret = generate_random_password(&opts)?;
        assert!(secret.value().contains('!'));
        assert!(secret.value().chars().all(|ch| {
            (ch.is_ascii_alphanumeric() || ch == '!')
                && !opts.exclude.contains(ch)
                && !AMBIGUOUS_CHARS.contains(ch)
        }));
        Ok(())
    }

    #[test]
    fn rejection_discards_whole_candidates_and_fails_closed() -> TestResult {
        let alphabet = PasswordAlphabet::new(&default_random_options())?;
        let mut draws = [0, 0, 0, 0, 0, 26, 52, 62].into_iter();
        let value = alphabet.sample(4, |_| draws.next().ok_or(GenerateError::RngFailed))?;
        assert_eq!(value.as_str(), "aA0!");
        let mut count = 0;
        let result = alphabet.sample(13, |_| {
            count += 1;
            Ok(0)
        });
        assert!(matches!(
            result,
            Err(GenerateError::UnreachableConstraints(_))
        ));
        assert_eq!(count, 13 * MAX_REJECTION_DRAWS);
        assert!(matches!(
            alphabet.sample(13, |_| Err(GenerateError::RngFailed)),
            Err(GenerateError::RngFailed)
        ));
        Ok(())
    }

    #[test]
    fn debug_never_prints_the_secret() -> TestResult {
        for secret in [
            generate_random_password(&default_random_options())?,
            generate_passphrase(&default_passphrase_options())?,
            generate_bytes_secret(&default_token_options())?,
        ] {
            for debug in [format!("{secret:?}"), format!("{secret:#?}")] {
                assert!(debug.contains("<REDACTED>"));
                assert!(!debug.contains(secret.value()));
            }
            let len = secret.value().len();
            let moved: Zeroizing<String> = secret.into_zeroizing();
            assert_eq!(moved.len(), len);
        }
        Ok(())
    }

    #[test]
    fn passphrase_entropy_counts_only_independent_words() -> TestResult {
        let mut opts = default_passphrase_options();
        let secret = generate_passphrase(&opts)?;
        assert_eq!(secret.mode, "passphrase");
        assert_eq!(secret.entropy_bits, 103);
        assert_eq!(
            secret
                .value()
                .bytes()
                .filter(u8::is_ascii_uppercase)
                .count(),
            8
        );
        assert!(!secret.value().bytes().any(|b| b.is_ascii_digit()));

        opts.words = 6;
        opts.include_number = true;
        opts.capitalize = CapitalizeMode::Random;
        assert!(matches!(
            generate_passphrase(&opts),
            Err(GenerateError::BelowEntropyFloor {
                bits_tenths: 775,
                min_bits: 80,
                min_length: Some(7),
                ..
            })
        ));
        opts.words = 7;
        opts.separator = "_".to_owned();
        for mode in [
            CapitalizeMode::None,
            CapitalizeMode::Title,
            CapitalizeMode::Random,
        ] {
            opts.capitalize = mode;
            let phrase = generate_passphrase(&opts)?;
            assert_eq!(phrase.entropy_bits, 90);
            assert_eq!(phrase.value().split('_').count(), 7);
            assert_eq!(phrase.value().bytes().filter(u8::is_ascii_digit).count(), 1);
            for part in phrase.value().split('_') {
                let word = part.trim_end_matches(|c: char| c.is_ascii_digit());
                let first = word.bytes().next().ok_or("missing word")?;
                match mode {
                    CapitalizeMode::None => assert!(first.is_ascii_lowercase()),
                    CapitalizeMode::Title => assert!(first.is_ascii_uppercase()),
                    CapitalizeMode::Random => assert!(first.is_ascii_alphabetic()),
                }
                assert!(WORDS.contains(&word.to_ascii_lowercase().as_str()));
            }
        }
        opts.words = 16;
        for separator in [".", "", " "] {
            opts.separator = separator.to_owned();
            assert_eq!(generate_passphrase(&opts)?.entropy_bits, 206);
        }
        opts.words = 17;
        assert!(generate_passphrase(&opts).is_err());
        opts.words = 8;
        opts.separator = ":".to_owned();
        assert!(generate_passphrase(&opts).is_err());
        Ok(())
    }

    #[test]
    fn byte_secret_limits_and_encodings() -> TestResult {
        let mut opts = default_token_options();
        assert_eq!(opts.bytes, 32);
        assert_eq!(opts.encoding, SecretByteEncoding::Base64Url);
        opts.bytes = 15;
        assert!(matches!(
            generate_bytes_secret(&opts),
            Err(GenerateError::BelowEntropyFloor {
                bits_tenths: 1200,
                min_bits: 128,
                min_length: Some(16),
                ..
            })
        ));
        opts.bytes = 513;
        assert!(generate_bytes_secret(&opts).is_err());
        for bytes in [16, 32, 512] {
            for encoding in [SecretByteEncoding::Hex, SecretByteEncoding::Base64Url] {
                let secret = generate_bytes_secret(&BytesSecretOptions { bytes, encoding })?;
                assert_eq!(secret.mode, "bytes");
                assert_eq!(secret.entropy_bits, (8 * bytes) as u32);
                match encoding {
                    SecretByteEncoding::Hex => {
                        assert!(!secret.value().bytes().any(|b| b.is_ascii_uppercase()));
                        assert_eq!(hex::decode(secret.value())?.len(), bytes);
                    }
                    SecretByteEncoding::Base64Url => {
                        assert!(!secret.value().contains('='));
                        assert_eq!(URL_SAFE_NO_PAD.decode(secret.value())?.len(), bytes);
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn handles_and_word_usernames_obey_character_and_length_limits() -> TestResult {
        assert_eq!(HandleOptions::default().length, 12);
        for len in [8, 12, 32] {
            let handle = generate_handle(len)?;
            assert_eq!(handle.len(), len);
            assert!(handle.starts_with(|c: char| c.is_ascii_lowercase()));
            assert!(handle.chars().all(|c| LOWER_ALNUM.contains(c)));
        }
        for len in [7, 33] {
            assert!(generate_handle(len).is_err());
        }
        let username = generate_word_username(&WordUsernameOptions::default())?;
        assert!(username.starts_with(|c: char| c.is_ascii_lowercase()));
        assert!(username.len() <= 24);
        assert!(username.chars().all(|c| LOWER_ALNUM.contains(c)));
        assert_eq!(username.bytes().filter(u8::is_ascii_digit).count(), 4);
        for separator in ["-", "_", "."] {
            let mut opts = WordUsernameOptions {
                words: 3,
                digits: 6,
                separator: separator.to_owned(),
                max_len: 17,
            };
            let name = generate_word_username(&opts)?;
            assert_eq!(name.len(), 17);
            let letters = name.trim_end_matches(|c: char| c.is_ascii_digit());
            assert_eq!(letters.len(), 11);
            assert_eq!(letters.split(separator).count(), 3);
            assert!(
                letters
                    .split(separator)
                    .all(|word| IDENTIFIER_WORDS.contains(&word))
            );
            opts.max_len -= 1;
            assert!(matches!(
                generate_word_username(&opts),
                Err(GenerateError::UnreachableConstraints(_))
            ));
        }
        let opts = WordUsernameOptions {
            words: 1,
            digits: 0,
            max_len: 8,
            ..Default::default()
        };
        assert!(IDENTIFIER_WORDS.contains(&generate_word_username(&opts)?.as_str()));
        for invalid in [
            WordUsernameOptions {
                words: 0,
                ..opts.clone()
            },
            WordUsernameOptions {
                words: 4,
                ..opts.clone()
            },
            WordUsernameOptions {
                digits: 7,
                ..opts.clone()
            },
            WordUsernameOptions {
                max_len: 7,
                ..opts.clone()
            },
            WordUsernameOptions {
                max_len: 49,
                ..opts.clone()
            },
            WordUsernameOptions {
                separator: " ".to_owned(),
                ..opts
            },
        ] {
            assert!(generate_word_username(&invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn email_validation_is_strict_and_does_not_normalize() -> TestResult {
        let allowed = ["mail.example".to_owned(), "x1.y-z.test".to_owned()];
        let valid = "Test_2+foo.B-ar@x1.y-z.test";
        assert_eq!(validate_ascii_email(valid, Some(&allowed))?, valid);
        assert!(validate_ascii_email(valid, Some(&[])).is_err());
        for invalid in [
            "",
            "@mail.example",
            "name@",
            "missing.at",
            "a@b@mail.example",
            " name@mail.example",
            "name@mail.example ",
            "a b@mail.example",
            "a\t@mail.example",
            "a\n@mail.example",
            "a\0@mail.example",
            "a\u{202e}@mail.example",
            "ä@mail.example",
            "name@máil.example",
            "\"name\"@mail.example",
            "a..b@mail.example",
            ".ab@mail.example",
            "ab.@mail.example",
            "a@Mail.example",
            "a@example",
            "a@.mail.example",
            "a@mail.example.",
            "a@mail..example",
            "a@-mail.example",
            "a@mail-.example",
            "a@mail_exam.ple",
            "a@exa mple.org",
        ] {
            assert!(
                matches!(
                    validate_ascii_email(invalid, None),
                    Err(GenerateError::InvalidEmail(_))
                ),
                "accepted invalid email {invalid:?}"
            );
        }
        for domain in [
            "other.example",
            "sub.mail.example",
            "mail.example.test",
            "xmail.example",
        ] {
            assert!(validate_ascii_email(&format!("a@{domain}"), Some(&allowed)).is_err());
        }
        assert!(validate_ascii_email(&format!("{}@mail.example", "a".repeat(65)), None).is_err());
        assert!(validate_ascii_email(&format!("a@{}.example", "x".repeat(64)), None).is_err());
        let max = format!(
            "{}@{}.{}.{}",
            "a".repeat(64),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(max.len(), 254);
        assert_eq!(validate_ascii_email(&max, None)?, max);
        assert!(validate_ascii_email(&format!("{max}x"), None).is_err());
        Ok(())
    }

    #[test]
    fn aliases_validate_inputs_sanitize_hints_and_validate_final_length() -> TestResult {
        let host = Some("www.Site-12_Test%ABCDefghij.example");
        for (hint, enabled, prefix) in [
            (host, true, "site12testabcdef."),
            (host, false, ""),
            (None, true, ""),
            (Some("!&-"), true, ""),
        ] {
            let plus = generate_plus_address("Me@test.example", hint, enabled)?;
            let suffix = plus
                .strip_prefix(&format!("Me+{prefix}"))
                .and_then(|s| s.strip_suffix("@test.example"))
                .ok_or("invalid plus alias")?;
            assert_eq!(suffix.len(), 8);
            assert!(suffix.chars().all(|ch| LOWER_ALNUM.contains(ch)));
            let catchall = generate_catchall_address("test.example", hint, enabled)?;
            let (word, suffix) = catchall
                .strip_prefix(prefix)
                .and_then(|s| s.strip_suffix("@test.example"))
                .and_then(|s| s.split_once('-'))
                .ok_or("invalid catchall alias")?;
            assert!(IDENTIFIER_WORDS.contains(&word));
            assert_eq!(suffix.len(), 6);
            assert!(suffix.chars().all(|ch| LOWER_ALNUM.contains(ch)));
        }
        assert!(generate_plus_address("a@MiXeD.example", None, false).is_err());
        assert!(
            generate_plus_address(&format!("{}@test.example", "x".repeat(56)), None, false)
                .is_err()
        );
        assert!(generate_catchall_address("a@domain.example", None, false).is_err());
        assert!(generate_catchall_address("invalid", None, false).is_err());
        let long_domain = format!(
            "{}.{}.{}.{}",
            "x".repeat(63),
            "y".repeat(63),
            "z".repeat(63),
            "a".repeat(51)
        );
        assert_eq!(
            generate_catchall_address(&long_domain, None, false)?.len(),
            254
        );
        assert!(generate_catchall_address(&format!("{long_domain}x"), None, false).is_err());
        assert!(generate_plus_address(&format!("abc@{long_domain}"), None, false).is_err());
        Ok(())
    }
}

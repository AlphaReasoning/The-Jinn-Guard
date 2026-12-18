// ts_cli/src/output_redaction.rs — secret redaction for brokered tool output
//
// Applied to brokered `stdout` / `body` when a decision carries the
// `redact_output` constraint. The scan is a single left-to-right pass, so every
// occurrence of every pattern is redacted (not just the first per keyword).
//
// Patterns:
//   • Token prefixes (`ghp_`, `AKIA`, `sk-`): the token runs to the next
//     whitespace or quote character and is replaced as a whole.
//   • Bearer credentials: the scheme word is matched case-insensitively
//     (`Bearer`, `bearer`, `BEARER`, ...), followed by spaces or tabs. The scheme
//     is kept and the credential after it is replaced.
//   • PEM private keys: any `-----BEGIN <label>-----` block whose label ends in
//     `PRIVATE KEY` (PKCS#8, RSA, EC, OPENSSH, ENCRYPTED, ...) is replaced from
//     the BEGIN line through the matching END line. A block with no END line is
//     redacted to the end of the text (fail closed). Certificates and public
//     keys are left alone.

pub const REDACTION_PLACEHOLDER: &str = "[REDACTED_SECRET]";

const TOKEN_PREFIXES: [&str; 3] = ["ghp_", "AKIA", "sk-"];
const BEARER: &[u8] = b"bearer";
const PEM_BEGIN: &str = "-----BEGIN ";
const PEM_DASHES: &str = "-----";
const PRIVATE_KEY_LABEL_SUFFIX: &str = "PRIVATE KEY";

/// Redact every known secret pattern in `s`.
pub fn redact_output_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let rest = &s[i..];

        if let Some(len) = pem_private_key_len(rest) {
            out.push_str(REDACTION_PLACEHOLDER);
            i += len;
            continue;
        }

        if let Some((keep, len)) = bearer_credential_len(rest) {
            out.push_str(&rest[..keep]);
            out.push_str(REDACTION_PLACEHOLDER);
            i += len;
            continue;
        }

        if TOKEN_PREFIXES.iter().any(|p| rest.starts_with(p)) {
            out.push_str(REDACTION_PLACEHOLDER);
            i += token_len(rest);
            continue;
        }

        // `i` is always on a char boundary: every match above ends on an ASCII
        // delimiter, at a char boundary found by `find`, or at the end of `s`.
        let ch = rest.chars().next().expect("non-empty remainder");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_token_delimiter(c: char) -> bool {
    c.is_whitespace() || c == '"' || c == '\''
}

/// Length of the token at the start of `s`, up to the first delimiter.
fn token_len(s: &str) -> usize {
    s.find(is_token_delimiter).unwrap_or(s.len())
}

/// If `s` starts with a bearer credential, return (bytes to keep, bytes consumed).
/// The kept part is the scheme word plus the spaces after it.
fn bearer_credential_len(s: &str) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    if bytes.len() <= BEARER.len() || !bytes[..BEARER.len()].eq_ignore_ascii_case(BEARER) {
        return None;
    }
    let gap = bytes[BEARER.len()..]
        .iter()
        .take_while(|&&b| b == b' ' || b == b'\t')
        .count();
    if gap == 0 {
        return None;
    }
    let keep = BEARER.len() + gap;
    let credential = token_len(&s[keep..]);
    if credential == 0 {
        return None;
    }
    Some((keep, keep + credential))
}

/// If `s` starts with a PEM private-key block, return the number of bytes to
/// replace (through the END line, or to the end of `s` if there is none).
fn pem_private_key_len(s: &str) -> Option<usize> {
    let after_begin = s.strip_prefix(PEM_BEGIN)?;
    let label_len = after_begin.find(PEM_DASHES)?;
    let label = &after_begin[..label_len];
    if label.contains('\n') || !label.ends_with(PRIVATE_KEY_LABEL_SUFFIX) {
        return None;
    }
    let end_marker = format!("-----END {label}-----");
    Some(match s.find(&end_marker) {
        Some(pos) => pos + end_marker.len(),
        None => s.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: &str = REDACTION_PLACEHOLDER;

    // ── Existing behaviour ──────────────────────────────────────────────────

    #[test]
    fn text_without_secrets_is_unchanged() {
        let s = "build ok: 3 tests passed in 0.2s — ✓ héllo";
        assert_eq!(redact_output_string(s), s);
    }

    #[test]
    fn redacts_single_github_token() {
        assert_eq!(
            redact_output_string("token=ghp_abc123XYZ done"),
            format!("token={R} done")
        );
    }

    #[test]
    fn redacts_aws_access_key_id() {
        assert_eq!(
            redact_output_string("key AKIAIOSFODNN7EXAMPLE end"),
            format!("key {R} end")
        );
    }

    #[test]
    fn redacts_sk_key() {
        assert_eq!(
            redact_output_string("OPENAI_API_KEY=sk-proj-abc123"),
            format!("OPENAI_API_KEY={R}")
        );
    }

    #[test]
    fn token_stops_at_quotes() {
        assert_eq!(
            redact_output_string(r#"{"token":"ghp_abc123","user":'sk-xyz'}"#),
            format!(r#"{{"token":"{R}","user":'{R}'}}"#)
        );
    }

    // ── Cases that previously leaked ────────────────────────────────────────

    #[test]
    fn redacts_every_github_token_not_just_the_first() {
        assert_eq!(
            redact_output_string("a=ghp_FIRST111 b=ghp_SECOND222"),
            format!("a={R} b={R}")
        );
    }

    #[test]
    fn redacts_every_occurrence_of_each_prefix() {
        let out = redact_output_string("AKIAONE111 AKIATWO222 sk-one sk-two ghp_one ghp_two");
        assert_eq!(out, [R; 6].join(" "));
    }

    #[test]
    fn redacts_lowercase_bearer_credential() {
        assert_eq!(
            redact_output_string("authorization: bearer SECRETVALUE"),
            format!("authorization: bearer {R}")
        );
    }

    #[test]
    fn redacts_capitalised_bearer_credential() {
        assert_eq!(
            redact_output_string("Authorization: Bearer eyJhbGciOi.payload.sig"),
            format!("Authorization: Bearer {R}")
        );
    }

    #[test]
    fn redacts_bearer_any_case_and_tab_gap() {
        assert_eq!(
            redact_output_string("BEARER\tTOKEN1 BeArEr  TOKEN2"),
            format!("BEARER\t{R} BeArEr  {R}")
        );
    }

    #[test]
    fn redacts_bearer_inside_json_header() {
        assert_eq!(
            redact_output_string(r#"{"Authorization": "Bearer abc.def.ghi"}"#),
            format!(r#"{{"Authorization": "Bearer {R}"}}"#)
        );
    }

    #[test]
    fn bearer_word_without_credential_is_unchanged() {
        assert_eq!(redact_output_string("bearer"), "bearer");
        assert_eq!(redact_output_string("bearer \"x\""), "bearer \"x\"");
    }

    #[test]
    fn redacts_whole_pkcs8_private_key_block() {
        let s = "before\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nAbCdEf==\n-----END PRIVATE KEY-----\nafter";
        let out = redact_output_string(s);
        assert_eq!(out, format!("before\n{R}\nafter"));
        assert!(!out.contains("MIIEvQ"));
    }

    #[test]
    fn redacts_rsa_ec_and_openssh_private_key_blocks() {
        for label in [
            "RSA PRIVATE KEY",
            "EC PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
        ] {
            let s = format!("x -----BEGIN {label}-----\nSECRETBODY\n-----END {label}----- y");
            assert_eq!(
                redact_output_string(&s),
                format!("x {R} y"),
                "label {label}"
            );
        }
    }

    #[test]
    fn private_key_without_end_line_is_redacted_to_end() {
        let s = "log\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq truncated";
        assert_eq!(redact_output_string(s), format!("log\n{R}"));
    }

    #[test]
    fn certificates_and_public_keys_are_unchanged() {
        let cert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
        let pubkey = "-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----";
        assert_eq!(redact_output_string(cert), cert);
        assert_eq!(redact_output_string(pubkey), pubkey);
    }

    #[test]
    fn mixed_output_redacts_everything() {
        let s = "ghp_A ghp_B\nAuthorization: Bearer T1\n-----BEGIN PRIVATE KEY-----\nK\n-----END PRIVATE KEY-----\nok";
        let out = redact_output_string(s);
        assert_eq!(out, format!("{R} {R}\nAuthorization: Bearer {R}\n{R}\nok"));
    }
}

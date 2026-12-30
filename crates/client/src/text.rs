// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! CLI certificate decoding and RFC 3339 timestamp rendering.

/// Strip a certificate envelope before passing its bytes to X.509.
pub(crate) fn decode_cert_pem_or_der(bytes: &[u8]) -> Option<Vec<u8>> {
    refineid_doc_sign::text::UnvalidatedCertificate::decode(bytes)
        .map(refineid_doc_sign::text::UnvalidatedCertificate::into_bytes)
}

/// Web eID fields require unwrapped RFC 4648 base64, including canonical
/// padding. The shared XML decoder also tolerates surrounding whitespace.
#[must_use]
pub(crate) fn base64_decode(s: &str) -> Option<Vec<u8>> {
    if s.trim_ascii() != s {
        return None;
    }
    refineid_doc_sign::base64::decode(s).ok()
}

/// Render a [`DateTime`](refineid_cms::x509::DateTime) as
/// RFC 3339 `YYYY-MM-DDTHH:MM:SSZ` for the `card`/`cert` reports.
///
/// The trailing `Z` is fixed: `der::DateTime` is always UTC (RFC
/// 5280 sec.4.1.2.5 -- certs encode `UTCTime` / `GeneralizedTime`
/// in UTC). Zero-padding keeps report columns aligned.
#[must_use]
pub(crate) fn fmt_rfc3339(t: refineid_cms::x509::DateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year(),
        t.month(),
        t.day(),
        t.hour(),
        t.minutes(),
        t.seconds()
    )
}

#[cfg(test)]
mod tests {
    use super::{base64_decode, decode_cert_pem_or_der};

    #[test]
    fn base64_known_vectors() {
        assert_eq!(base64_decode("").as_deref(), Some(b"".as_slice()));
        assert_eq!(base64_decode("Zg==").as_deref(), Some(b"f".as_slice()));
        assert_eq!(base64_decode("Zm8=").as_deref(), Some(b"fo".as_slice()));
        assert_eq!(base64_decode("Zm9v").as_deref(), Some(b"foo".as_slice()));
        assert_eq!(
            base64_decode("Zm9vYg==").as_deref(),
            Some(b"foob".as_slice())
        );
        assert_eq!(
            base64_decode("Zm9vYmE=").as_deref(),
            Some(b"fooba".as_slice())
        );
        assert_eq!(
            base64_decode("Zm9vYmFy").as_deref(),
            Some(b"foobar".as_slice())
        );
    }

    #[test]
    fn base64_rejects_garbage() {
        for malformed in ["=AAA", "Zg=A", "Zg==AAAA", "Zh==", " Zg==", "Zg== "] {
            assert!(base64_decode(malformed).is_none());
        }
        assert!(base64_decode("ZZZ!").is_none()); // non-alphabet char
        assert!(base64_decode("AAA").is_none()); // length not %4
    }

    #[test]
    fn pem_with_matching_label_decodes() {
        let pem = b"-----BEGIN CERTIFICATE-----\nZm9vYmFy\n-----END CERTIFICATE-----\n";
        assert_eq!(decode_cert_pem_or_der(pem), Some(b"foobar".to_vec()));
    }

    #[test]
    fn pem_with_wrong_label_rejected() {
        let pem = b"-----BEGIN PUBLIC KEY-----\nZm9vYmFy\n-----END PUBLIC KEY-----\n";
        assert!(decode_cert_pem_or_der(pem).is_none());
    }

    #[test]
    fn raw_der_passes_through() {
        // X.690 section 8.9, a SEQUENCE containing a single INTEGER.
        const DER_SEQUENCE: &[u8] = b"\x30\x03\x02\x01\x01";
        let der = DER_SEQUENCE.to_vec();
        assert_eq!(decode_cert_pem_or_der(&der), Some(der));
    }
}

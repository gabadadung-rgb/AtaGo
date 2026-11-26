//! Strict reading of the OpenBao Transit sign response (Step 6H-2).
//!
//! Every test changes exactly one thing from a valid response. The accepted shape is
//! `{"data":{"signature":"vault:v<N>:<canonical base64 of 64 bytes>"}}` plus unrelated fields.

use atago_admit::openbao_seal_signer::parse_transit_signature_response;

const SIGNATURE_LEN: usize = 64;
const SIGNATURE_BYTE: u8 = 0xAB;
const FULL_QUADS: usize = 21;
const DEEP_NESTING: usize = 64;

fn canonical_b64() -> String {
    format!("{}qw==", "q6ur".repeat(FULL_QUADS))
}

fn zero_b64() -> String {
    format!("{}AA==", "AAAA".repeat(FULL_QUADS))
}

fn sig_string(version: &str, b64: &str) -> String {
    format!("vault:v{version}:{b64}")
}

fn valid_sig() -> String {
    sig_string("1", &canonical_b64())
}

fn body_with(signature_text: &str) -> String {
    format!(
        r#"{{"request_id":"r-1","lease_id":"","renewable":false,"lease_duration":0,"data":{{"key_version":1,"signature":"{signature_text}"}},"wrap_info":null,"warnings":null,"auth":null,"mount_type":"transit"}}"#
    )
}

fn valid_body() -> String {
    body_with(&valid_sig())
}

fn data_only(pairs: &str) -> String {
    format!(r#"{{"data":{{{pairs}}}}}"#)
}

fn with_extra(extra_field: &str) -> String {
    let s = valid_sig();
    format!(r#"{{{extra_field},"data":{{"signature":"{s}"}}}}"#)
}

fn expected() -> Option<[u8; SIGNATURE_LEN]> {
    Some([SIGNATURE_BYTE; SIGNATURE_LEN])
}

fn assert_refused(body: &str, why: &str) {
    assert_eq!(parse_transit_signature_response(body), None, "{why}");
}

#[test]
fn a_valid_openbao_response_is_accepted() {
    assert_eq!(parse_transit_signature_response(&valid_body()), expected());
}

#[test]
fn data_fields_may_come_in_any_order() {
    let s = valid_sig();
    let body = data_only(&format!(r#""signature":"{s}","key_version":1"#));
    assert_eq!(parse_transit_signature_response(&body), expected());
}

#[test]
fn whitespace_between_tokens_and_a_trailing_newline_are_accepted() {
    let s = valid_sig();
    let body = format!("{{\n  \"data\": {{\n    \"signature\": \"{s}\"\n  }}\n}}\n");
    assert_eq!(parse_transit_signature_response(&body), expected());
}

#[test]
fn unrelated_fields_of_any_json_kind_are_accepted() {
    let s = valid_sig();
    let body = format!(
        r#"{{"request_id":"a\"b\\c\u00e9","n":[-1,1.5,2e3,0],"o":{{"x":[true,false,null,{{}}]}},"data":{{"signature":"{s}"}}}}"#
    );
    assert_eq!(parse_transit_signature_response(&body), expected());
}

#[test]
fn a_signature_at_the_root_without_data_is_refused() {
    let s = valid_sig();
    let body = format!(r#"{{"signature":"{s}"}}"#);
    assert_refused(&body, "signature must live under data");
}

#[test]
fn a_signature_nested_deeper_or_elsewhere_is_refused() {
    let s = valid_sig();
    let elsewhere = format!(r#"{{"meta":{{"signature":"{s}"}},"data":{{"key_version":1}}}}"#);
    assert_refused(&elsewhere, "signature under another root key");
    let deeper = format!(r#"{{"data":{{"meta":{{"signature":"{s}"}}}}}}"#);
    assert_refused(&deeper, "signature below data");
}

#[test]
fn an_identical_duplicate_signature_key_is_refused() {
    let s = valid_sig();
    let body = data_only(&format!(r#""signature":"{s}","signature":"{s}""#));
    assert_refused(&body, "duplicate key");
}

#[test]
fn a_different_duplicate_signature_key_is_refused() {
    let first = valid_sig();
    let second = sig_string("1", &zero_b64());
    let body = data_only(&format!(r#""signature":"{first}","signature":"{second}""#));
    assert_refused(&body, "duplicate key with another value");
}

#[test]
fn a_duplicate_data_key_is_refused() {
    let s = valid_sig();
    let body = format!(r#"{{"data":{{"signature":"{s}"}},"data":{{"key_version":1}}}}"#);
    assert_refused(&body, "duplicate data");
}

#[test]
fn an_errors_key_at_the_root_is_refused() {
    let s = valid_sig();
    let body = format!(r#"{{"errors":["permission denied"],"data":{{"signature":"{s}"}}}}"#);
    assert_refused(&body, "errors at root");
}

#[test]
fn text_after_the_object_is_refused() {
    let body = format!("{} x", valid_body());
    assert_refused(&body, "trailing text");
    let two = format!("{}{}", valid_body(), valid_body());
    assert_refused(&two, "two objects");
}

#[test]
fn a_truncated_body_is_refused() {
    let body = valid_body();
    let cut = body.trim_end_matches('}');
    assert_refused(cut, "missing the closing brace");
}

#[test]
fn a_body_that_is_not_an_object_is_refused() {
    for body in ["", "null", "[]", "\"x\"", "42"] {
        assert_refused(body, "root must be an object");
    }
}

#[test]
fn data_that_is_not_an_object_is_refused() {
    assert_refused(r#"{"data":[1]}"#, "data as array");
    assert_refused(r#"{"data":"x"}"#, "data as string");
}

#[test]
fn a_signature_that_is_not_a_string_is_refused() {
    assert_refused(&data_only(r#""signature":123"#), "number");
    assert_refused(&data_only(r#""signature":null"#), "null");
}

#[test]
fn an_escape_inside_the_signature_is_refused() {
    let rest = canonical_b64();
    let escaped = format!("vault:v1:\\u0071{}", &rest[1..]);
    assert_refused(&body_with(&escaped), "escape in signature");
}

#[test]
fn non_canonical_base64_is_refused() {
    let tail_bits_set = format!("{}qx==", "q6ur".repeat(FULL_QUADS));
    assert_refused(
        &body_with(&sig_string("1", &tail_bits_set)),
        "unused bits set",
    );
}

#[test]
fn versions_start_at_one_without_leading_zeros() {
    for version in ["0", "00", "01", "", "x", "1x"] {
        let body = body_with(&sig_string(version, &canonical_b64()));
        assert_refused(&body, &format!("version {version:?}"));
    }
    for version in ["1", "12", "100"] {
        let body = body_with(&sig_string(version, &canonical_b64()));
        assert_eq!(
            parse_transit_signature_response(&body),
            expected(),
            "{version}"
        );
    }
}

#[test]
fn deep_nesting_in_an_unrelated_field_is_refused() {
    let deep = format!("{}{}", "[".repeat(DEEP_NESTING), "]".repeat(DEEP_NESTING));
    assert_refused(&with_extra(&format!(r#""warnings":{deep}"#)), "too deep");
}

#[test]
fn invalid_json_in_an_unrelated_field_is_refused() {
    assert_refused(&with_extra(r#""warnings":[1,]"#), "trailing comma");
    assert_refused(&with_extra(r#""auth":nul"#), "bare word");
    assert_refused(&with_extra(r#""n":01"#), "leading zero number");
    assert_refused(&with_extra(r#""s":'x'"#), "single quotes");
}

#[test]
fn an_escaped_key_at_the_root_is_refused() {
    let disguised_errors = with_extra(r#""err\u006frs":["x"]"#);
    assert_refused(&disguised_errors, "escaped errors key");
    let disguised_data = with_extra(r#""d\u0061ta":{"signature":"x"}"#);
    assert_refused(&disguised_data, "escaped second data key");
}

#[test]
fn an_escaped_key_inside_data_is_refused() {
    let s = valid_sig();
    let body = data_only(&format!(r#""signature":"{s}","sign\u0061ture":"{s}""#));
    assert_refused(&body, "escaped second signature key");
}

#[test]
fn a_signature_of_the_wrong_length_is_refused() {
    for quads in [FULL_QUADS, FULL_QUADS + 1] {
        let body = body_with(&sig_string("1", &"q6ur".repeat(quads)));
        assert_refused(&body, &format!("{quads} full quads"));
    }
}

#[test]
fn a_raw_control_character_inside_a_string_is_refused() {
    assert_refused(&with_extra("\"w\":\"a\nb\""), "raw newline in a string");
}

#[test]
fn invalid_escapes_in_an_unrelated_string_are_refused() {
    assert_refused(&with_extra(r#""w":"\q""#), "unknown escape");
    assert_refused(&with_extra(r#""w":"\u12G4""#), "bad unicode digits");
}

#[test]
fn a_member_without_a_colon_is_refused() {
    assert_refused(&with_extra(r#""a" 1"#), "missing colon");
}

#[test]
fn a_second_data_object_with_its_own_valid_signature_is_refused() {
    let first = valid_sig();
    let second = sig_string("1", &zero_b64());
    let body = format!(r#"{{"data":{{"signature":"{first}"}},"data":{{"signature":"{second}"}}}}"#);
    assert_refused(&body, "second data object carries a valid signature");
    let same = format!(r#"{{"data":{{"signature":"{first}"}},"data":{{"signature":"{first}"}}}}"#);
    assert_refused(&same, "identical second data object");
}

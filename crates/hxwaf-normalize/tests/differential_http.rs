use std::time::Duration;

use hxwaf_core::{BackendProfile, CompatProfile, CooperativeBudget};
use hxwaf_normalize::{
    normalize_path_for_backend, normalize_value, parse_bounded_body,
    parse_query_params_for_backend, BodyContentKind, BodyParseLimits, ParamSource,
};

#[test]
fn differential_backend_hpp_matrix_prevents_split_and_path_bypasses() {
    // 1. IIS/ASP HPP comma-joining (`?id=1 union&id=select 2` -> synthetic `1 union,select 2`).
    let iis_res = parse_query_params_for_backend(
        b"id=1%20union&id=select%202",
        r"\static\..\..\etc\passwd",
        BackendProfile::IisAsp,
        CompatProfile::Balanced,
        64,
        ParamSource::Query,
    );
    assert!(iis_res.had_duplicate_keys);
    assert!(iis_res.backslash_normalized);
    assert_eq!(iis_res.normalized_path, "/etc/passwd");
    let synthetic = iis_res
        .params
        .iter()
        .find(|p| p.source == ParamSource::SyntheticHpp)
        .expect("IIS profile must synthesize comma-joined parameter");
    assert_eq!(synthetic.name, "id");
    assert_eq!(synthetic.value.canonical_sql, "1 union,select 2");

    // 2. Tomcat/Spring matrix parameter stripping (`;jsessionid=xyz`).
    let (tomcat_path, stripped, _) = normalize_path_for_backend(
        "/public;jsessionid=123/admin/users",
        BackendProfile::TomcatSpring,
    );
    assert!(stripped);
    assert_eq!(tomcat_path, "/public/admin/users");

    let (nginx_path, nginx_stripped, _) = normalize_path_for_backend(
        "/public;jsessionid=123/admin/users",
        BackendProfile::NginxGo,
    );
    assert!(!nginx_stripped);
    assert_eq!(nginx_path, "/public;jsessionid=123/admin/users");

    // 3. PHP/Apache normalizes spaces & dots in parameter names to underscores.
    let php_res = parse_query_params_for_backend(
        b"user.id=1&user%20id=2",
        "/",
        BackendProfile::PhpApache,
        CompatProfile::Balanced,
        64,
        ParamSource::Query,
    );
    assert!(php_res.had_duplicate_keys);
    assert!(php_res.params.iter().all(|p| p.name == "user_id"));
}

#[test]
fn wide_byte_gbk_html_unicode_and_sql_comment_normalization() {
    // Wide-byte `%bf%27 OR 1=1--` preserves the quote instead of dropping it into U+FFFD!
    let gbk_norm = normalize_value(b"1%bf%27 OR 1=1--", CompatProfile::LegacyCompat, 2);
    assert!(gbk_norm.had_gbk_transcoding);
    assert!(gbk_norm.wide_byte_escape_suspected);
    assert!(gbk_norm.canonical_sql.contains("' OR 1=1--"));

    // HTML entity + SQL inline comment folding + MySQL conditional comment exposure.
    let html_norm = normalize_value(
        b"&lt;script&gt;alert(1)&lt;/script&gt;",
        CompatProfile::Balanced,
        2,
    );
    assert_eq!(html_norm.decoded, "<script>alert(1)</script>");

    let sql_norm = normalize_value(
        b"1 UN/**/ION/*!50000 SELECT*/ 1,2",
        CompatProfile::Balanced,
        2,
    );
    assert!(sql_norm.canonical_sql.contains("UN ION"));
    assert!(sql_norm.canonical_sql.contains("SELECT"));
}

#[test]
fn bounded_body_parsers_enforce_depth_truncation_xxe_and_file_skip() {
    let limits = BodyParseLimits {
        max_bytes: 2048,
        max_fields: 32,
        max_depth: 8,
    };

    // 1. JSON flattening + deep-nesting cap.
    let mut b1 = CooperativeBudget::new(200, Duration::from_secs(1), 16);
    let json_parsed = parse_bounded_body(
        "application/json",
        br#"{"user":{"name":"admin' OR 1=1--","age":30},"tags":["a","b"]}"#,
        BackendProfile::NginxGo,
        CompatProfile::Balanced,
        limits,
        &mut b1,
    );
    assert_eq!(json_parsed.content_kind, BodyContentKind::Json);
    assert!(!json_parsed.truncated);
    assert!(json_parsed
        .fields
        .iter()
        .any(|f| f.name == "body.json.user.name" && f.raw_bytes == b"admin' OR 1=1--"));

    let mut b_deep = CooperativeBudget::new(200, Duration::from_secs(1), 16);
    let deep_json = format!("{}{}", "[".repeat(12), "]".repeat(12));
    let deep_parsed = parse_bounded_body(
        "application/json",
        deep_json.as_bytes(),
        BackendProfile::NginxGo,
        CompatProfile::Balanced,
        limits,
        &mut b_deep,
    );
    assert!(deep_parsed.parse_error.is_some());

    // 2. Multipart skips raw uploaded file bytes, emitting only filename/ct/16B magic.
    let mut b_mp = CooperativeBudget::new(200, Duration::from_secs(1), 16);
    let multipart_payload: &[u8] = b"\
------bnd123\r\n\
Content-Disposition: form-data; name=\"comment\"\r\n\r\n\
<svg onload=alert(1)>\r\n\
------bnd123\r\n\
Content-Disposition: form-data; name=\"avatar\"; filename=\"test.png\"\r\n\
Content-Type: image/png\r\n\r\n\
\x89PNG\r\n\x1a\nUNION SELECT 1,2,3 FROM users --\r\n\
------bnd123--\r\n";
    let mp_parsed = parse_bounded_body(
        "multipart/form-data; boundary=----bnd123",
        multipart_payload,
        BackendProfile::NginxGo,
        CompatProfile::Balanced,
        limits,
        &mut b_mp,
    );
    assert_eq!(mp_parsed.content_kind, BodyContentKind::Multipart);
    assert!(mp_parsed
        .fields
        .iter()
        .any(|f| f.name == "body.multipart.comment" && !f.is_file_meta));
    assert!(mp_parsed
        .fields
        .iter()
        .any(|f| f.name == "body.multipart.file.avatar.filename" && f.is_file_meta));
    // File binary body is never emitted into inspectable text fields!
    assert!(!mp_parsed
        .fields
        .iter()
        .any(|f| String::from_utf8_lossy(&f.raw_bytes).contains("UNION SELECT")));

    // 3. XML detects XXE DOCTYPE/ENTITY + extracts element text.
    let mut b_xml = CooperativeBudget::new(200, Duration::from_secs(1), 16);
    let xml =
        br#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><req><id>&xxe;</id></req>"#;
    let xml_parsed = parse_bounded_body(
        "application/xml",
        xml,
        BackendProfile::NginxGo,
        CompatProfile::Balanced,
        limits,
        &mut b_xml,
    );
    assert_eq!(xml_parsed.content_kind, BodyContentKind::Xml);
    assert!(xml_parsed.xxe_suspected);

    // 4. Oversized body is safely truncated at max_bytes.
    let mut b_trunc = CooperativeBudget::new(200, Duration::from_secs(1), 16);
    let big = vec![b'A'; 4096];
    let trunc_parsed = parse_bounded_body(
        "text/plain",
        &big,
        BackendProfile::NginxGo,
        CompatProfile::Balanced,
        limits,
        &mut b_trunc,
    );
    assert!(trunc_parsed.truncated);
    assert_eq!(trunc_parsed.fields[0].raw_bytes.len(), 2048);
}

#[test]
fn regression_fixes_for_panics_dos_and_parser_differentials() {
    use hxwaf_normalize::{fold_sql_inline_comments, validate_headers, FramingError};

    let limits = BodyParseLimits {
        max_bytes: 128 * 1024,
        max_fields: 64,
        max_depth: 8,
    };

    // 1. Multipart empty/adjacent boundaries `--b\r\n--b--` and non-ASCII boundary param must not panic.
    let mut b1 = CooperativeBudget::new(200, Duration::from_secs(1), 16);
    let adj = parse_bounded_body(
        "multipart/form-data; boundary=b",
        b"--b\r\n--b--",
        BackendProfile::NginxGo,
        CompatProfile::Balanced,
        limits,
        &mut b1,
    );
    assert!(adj.fields.is_empty());

    let mut b2 = CooperativeBudget::new(200, Duration::from_secs(1), 16);
    let non_ascii_ct = parse_bounded_body(
        "multipart/form-data; aaaaaaaaé",
        b"payload",
        BackendProfile::NginxGo,
        CompatProfile::Balanced,
        limits,
        &mut b2,
    );
    assert!(non_ascii_ct.parse_error.is_some());
    assert!(!non_ascii_ct.fields.is_empty());

    // 2. `name="filename=x"` must NOT trigger file-upload skip!
    let mut b3 = CooperativeBudget::new(200, Duration::from_secs(1), 16);
    let fake_fn = b"--bnd\r\nContent-Disposition: form-data; name=\"filename=x\"\r\n\r\n1' OR 1=1--\r\n--bnd--\r\n";
    let fake_fn_parsed = parse_bounded_body(
        "multipart/form-data; boundary=bnd",
        fake_fn,
        BackendProfile::NginxGo,
        CompatProfile::Balanced,
        limits,
        &mut b3,
    );
    assert!(fake_fn_parsed
        .fields
        .iter()
        .any(|f| !f.is_file_meta && f.raw_bytes == b"1' OR 1=1--"));

    // 3. Empty `&` segments must not exhaust `max_params`.
    let mut query_pad = vec![b'&'; 256];
    query_pad.extend_from_slice(b"id=1'%20OR%201=1--");
    let padded = parse_query_params_for_backend(
        &query_pad,
        "/",
        BackendProfile::NginxGo,
        CompatProfile::Balanced,
        32,
        ParamSource::Query,
    );
    assert_eq!(padded.params.len(), 1);
    assert_eq!(padded.params[0].name, "id");

    // 4. IIS case-insensitive HPP & Tomcat ;matrix before %2f + dot resolution.
    let iis_case = parse_query_params_for_backend(
        b"id=1%20union&ID=select%201",
        "/",
        BackendProfile::IisAsp,
        CompatProfile::Balanced,
        32,
        ParamSource::Query,
    );
    assert!(iis_case.had_duplicate_keys);
    assert!(iis_case
        .params
        .iter()
        .any(|p| p.source == ParamSource::SyntheticHpp));

    let (tomcat_dot, _, _) =
        normalize_path_for_backend("/public/..;/admin", BackendProfile::TomcatSpring);
    assert_eq!(tomcat_dot, "/admin");
    let (tomcat_matrix_enc, _, _) =
        normalize_path_for_backend("/public;foo%2fbar/admin", BackendProfile::TomcatSpring);
    assert_eq!(tomcat_matrix_enc, "/public/admin");

    // 5. XML CDATA, attributes, comment-split coalescing, and UTF-16 XXE.
    let mut b_xml = CooperativeBudget::new(200, Duration::from_secs(1), 16);
    let xml_complex = br#"<req id="1' OR 1=1--"><v>UNI<!---->ON SEL<!---->ECT</v><c><![CDATA[<script>alert(1)</script>]]></c></req>"#;
    let xml_res = parse_bounded_body(
        "application/xml",
        xml_complex,
        BackendProfile::NginxGo,
        CompatProfile::Balanced,
        limits,
        &mut b_xml,
    );
    assert!(xml_res
        .fields
        .iter()
        .any(|f| f.name == "body.xml.req.@id" && f.raw_bytes == b"1' OR 1=1--"));
    assert!(xml_res
        .fields
        .iter()
        .any(|f| f.name == "body.xml.req.v" && f.raw_bytes == b"UNION SELECT"));
    assert!(xml_res
        .fields
        .iter()
        .any(|f| f.name == "body.xml.req.c" && f.raw_bytes == b"<script>alert(1)</script>"));

    let mut b_u16 = CooperativeBudget::new(200, Duration::from_secs(1), 16);
    let mut utf16_xxe = vec![0xFFu8, 0xFE];
    for ch in "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><r/>".encode_utf16() {
        utf16_xxe.extend_from_slice(&ch.to_le_bytes());
    }
    let u16_res = parse_bounded_body(
        "application/xml",
        &utf16_xxe,
        BackendProfile::NginxGo,
        CompatProfile::Balanced,
        limits,
        &mut b_u16,
    );
    assert!(u16_res.xxe_suspected);

    // 6. JSON duplicate keys & suspicious key payload.
    let mut b_json = CooperativeBudget::new(200, Duration::from_secs(1), 16);
    let json_dup = parse_bounded_body(
        "application/json",
        br#"{"id":"1' OR 1=1--","id":"safe","1' OR 1=1--":null}"#,
        BackendProfile::NginxGo,
        CompatProfile::Balanced,
        limits,
        &mut b_json,
    );
    assert!(json_dup.had_hpp_duplicate);
    assert!(json_dup
        .fields
        .iter()
        .any(|f| f.raw_bytes == b"1' OR 1=1--"));

    // 7. Unclosed `/*` inline comment folding is O(N) + GBK Balanced preserves ASCII + post-unescape NUL stripped.
    let unclosed = "/*a".repeat(4096);
    assert_eq!(fold_sql_inline_comments(&unclosed), unclosed);

    let gbk_bal = normalize_value(b"1%20%bfUNION%20%bfSELECT%201", CompatProfile::Balanced, 2);
    assert!(gbk_bal.decoded.contains("UNION") && gbk_bal.decoded.contains("SELECT"));

    let nul_ent = normalize_value(b"UN&#0;ION", CompatProfile::Balanced, 2);
    assert_eq!(nul_ent.decoded, "UNION");

    // 8. Duplicate Content-Type headers rejected.
    assert_eq!(
        validate_headers(
            &[
                ("Content-Type", "application/octet-stream"),
                ("Content-Type", "application/json")
            ],
            CompatProfile::Balanced
        ),
        Err(FramingError::DuplicateContentType)
    );
}

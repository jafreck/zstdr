use zstd_core::{VERSION_NUMBER, VERSION_STRING};

#[test]
fn public_version_matches_upstream_release() {
    let number: u32 = VERSION_NUMBER;
    let version: &str = VERSION_STRING;
    assert_eq!(version, "1.5.7");
    assert_eq!(
        format!(
            "{}.{}.{}",
            number / 10_000,
            number / 100 % 100,
            number % 100
        ),
        version
    );
}

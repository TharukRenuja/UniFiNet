#![allow(non_snake_case)]
pub(crate) fn numbered(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix).is_some_and(|value| {
        !value.is_empty() && value.len() <= 20 && value.bytes().all(|value| value.is_ascii_digit())
    })
}
pub(crate) fn validOwner(value: &str) -> bool {
    let owner = value.strip_prefix(':').is_some_and(|value| {
        value.len() <= 128
            && value.split('.').count() >= 2
            && value
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|value| value.is_ascii_digit()))
    });
    owner
}

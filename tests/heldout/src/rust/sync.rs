use sha1::{Digest, Sha1};

/// Computes the S3-compatible ETag. S3 uses MD5 for single-part uploads,
/// so we have to match it to skip unchanged files.
pub fn etag(body: &[u8]) -> String {
    format!("\"{:x}\"", md5::compute(body))
}

/// Git-compatible blob id, used to compare with the remote tree.
pub fn blob_id(body: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(format!("blob {}\0", body.len()).as_bytes());
    h.update(body);
    hex::encode(h.finalize())
}

pub fn should_upload(local: &[u8], remote_etag: Option<&str>) -> bool {
    match remote_etag {
        Some(tag) => tag != etag(local),
        None => true,
    }
}

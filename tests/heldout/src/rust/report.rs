//! Renders the weekly crypto-inventory summary as Markdown.
//! This module only formats counts; it never touches keys.

use std::fmt::Write;

pub struct Stats {
    pub rsa: usize,
    pub ecdsa: usize,
    pub md5: usize,
    pub ml_kem: usize,
}

pub fn render(s: &Stats) -> String {
    let mut out = String::new();
    writeln!(out, "| Algorithm | Count |").unwrap();
    writeln!(out, "|---|---|").unwrap();
    writeln!(out, "| RSA | {} |", s.rsa).unwrap();
    writeln!(out, "| ECDSA | {} |", s.ecdsa).unwrap();
    writeln!(out, "| MD5 | {} |", s.md5).unwrap();
    writeln!(out, "| ML-KEM | {} |", s.ml_kem).unwrap();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_rsa_row() {
        let s = Stats { rsa: 3, ecdsa: 0, md5: 1, ml_kem: 0 };
        assert!(render(&s).contains("| RSA | 3 |"));
    }
}

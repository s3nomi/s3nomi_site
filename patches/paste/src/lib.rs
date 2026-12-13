#![no_std]

pub use pastey::*;

#[cfg(test)]
mod tests {
    crate::paste! {
        const fn [<s3nomi_ paste _ok>]() -> u32 {
            42
        }
    }

    #[test]
    fn paste_reexport_concatenates_identifiers() {
        assert_eq!(s3nomi_paste_ok(), 42);
    }
}

//! The record macros a facade builds its own on.
//!
//! Each puts a record in its target's section ([`crate::SECTION`] and
//! friends). The `link_section` attribute is the macro's, so a crate with
//! `#![forbid(unsafe_code)]` may invoke them (through its facade's macro
//! too), while writing a record by hand in it is refused.

/// The definition site of the use `NAME`, in the crate invoking the
/// outermost macro: its package name and version, the use's path
/// (`module_path!()::NAME`), its file, line and column.
///
/// ```
/// const SITE: seaworthy_cbom::Site<'static> = seaworthy_cbom::site!(SESSION_TOKEN_MAC);
/// assert!(SITE.path().ends_with("::SESSION_TOKEN_MAC"));
/// ```
#[macro_export]
macro_rules! site {
    ($name:ident) => {
        $crate::Site::new(
            $crate::__private::env!("CARGO_PKG_NAME"),
            $crate::__private::env!("CARGO_PKG_VERSION"),
            $crate::__private::concat!(
                $crate::__private::module_path!(),
                "::",
                $crate::__private::stringify!($name)
            ),
            $crate::__private::file!(),
            $crate::__private::line!(),
            $crate::__private::column!(),
        )
    };
}

/// A use's record, in its own section: an expression of type
/// `Option<&'static [u8]>`, the reference a facade's typed constant keeps
/// so that the linker keeps the record exactly when linked code refers to
/// the constant (`None` on wasm, where the record is `#[used]`).
///
/// `NAME` is the use's name (the ELF section is `.cbom.<crate>.<NAME>`);
/// the second argument a `const` expression of type
/// [`Use<'static>`](crate::Use). A description that breaks a rule of the
/// format fails the build.
///
/// ```
/// use seaworthy_cbom::{Key, Purpose, Use, site, use_record};
///
/// static RECORD: Option<&'static [u8]> = use_record!(
///     CONTENT_ADDRESS,
///     Use::new(
///         site!(CONTENT_ADDRESS),
///         "acme-crypto",
///         "digest.sha256",
///         Purpose::Identifier,
///         "content addresses of uploaded files",
///         Key::None,
///         "names a file by its bytes; a collision would merge two files",
///     )
/// );
/// # #[cfg(not(target_family = "wasm"))]
/// assert_eq!(&RECORD.unwrap()[..4], b"CBOM");
/// ```
// rustfmt re-indents the nested `cfg_attr` below on every run: written by
// hand, and skipped.
#[rustfmt::skip]
#[macro_export]
macro_rules! use_record {
    ($name:ident, $use:expr $(,)?) => {{
        const __CBOM_USE: $crate::Use<'static> = $use;
        const __CBOM_LEN: usize = __CBOM_USE.encoded_len();
        #[cfg_attr(target_vendor = "apple", unsafe(link_section = "__DATA,__cbom"))]
        #[cfg_attr(
            any(target_os = "windows", target_os = "uefi", target_family = "wasm"),
            unsafe(link_section = ".cbom")
        )]
        #[cfg_attr(
            not(any(
                target_vendor = "apple",
                target_os = "windows",
                target_os = "uefi",
                target_family = "wasm"
            )),
            unsafe(link_section = $crate::__private::concat!(
                ".cbom.",
                $crate::__private::env!("CARGO_CRATE_NAME"),
                ".",
                $crate::__private::stringify!($name)
            ))
        )]
        #[cfg_attr(target_family = "wasm", used)]
        static __CBOM_RECORD: [u8; __CBOM_LEN] = __CBOM_USE.encode::<__CBOM_LEN>();
        $crate::__record_ref(&__CBOM_RECORD)
    }};
}

/// A facade's header, `#[used]` in the records' section: an item. The
/// argument is a `const` expression of type
/// [`Header<'static>`](crate::Header).
///
/// **A facade must use the named form**, `header!(pub static HEADER = …)`,
/// which also defines `HEADER`, of type `Option<&'static [u8]>` (`None` on
/// wasm), the header's reference, and **every use of the facade must hold
/// `&HEADER`** beside its own record's reference: then the linker keeps the
/// header whenever it keeps a use, also a linker that honours no `#[used]`
/// across object files (MinGW's GNU ld, `*-windows-gnu`, collects an
/// unreferenced `.cbom` section, `#[used]` or not). The reader refuses uses
/// whose header is missing, so a facade that breaks the rule fails closed
/// there. The anonymous form is for a header no use belongs to.
///
/// ```
/// use seaworthy_cbom::{Algorithm, CryptoFunction, CryptoFunctions, Facade, FipsFlags, Header,
///     Operation, Primitive, header};
///
/// const SHA256: Algorithm<'static> = Algorithm::new("sha-256", "SHA-256", Primitive::Hash)
///     .with_parameter_set("256")
///     .with_oid("2.16.840.1.101.3.4.2.1");
/// const DIGEST: Operation<'static> = Operation::new("digest.sha256", &["sha-256"])
///     .with_functions(CryptoFunctions::of(&[CryptoFunction::Digest]))
///     .with_fips(FipsFlags::NONE.with_approved());
/// header!(Header::new(
///     Facade::new("acme-crypto", "1.0.0").with_uses_on_every_entry_point(),
///     &[SHA256],
///     &[DIGEST],
/// ));
/// ```
#[macro_export]
macro_rules! header {
    ($vis:vis static $name:ident = $header:expr $(;)?) => {
        $vis static $name: Option<&'static [u8]> = {
            const __CBOM_HEADER: $crate::Header<'static> = $header;
            const __CBOM_LEN: usize = __CBOM_HEADER.encoded_len();
            #[cfg_attr(
                target_vendor = "apple",
                unsafe(link_section = "__DATA,__cbom")
            )]
            #[cfg_attr(not(target_vendor = "apple"), unsafe(link_section = ".cbom"))]
            #[used]
            static __CBOM_RECORDS: [u8; __CBOM_LEN] = __CBOM_HEADER.encode::<__CBOM_LEN>();
            $crate::__record_ref(&__CBOM_RECORDS)
        };
    };
    ($header:expr $(,)?) => {
        const _: () = {
            const __CBOM_HEADER: $crate::Header<'static> = $header;
            const __CBOM_LEN: usize = __CBOM_HEADER.encoded_len();
            #[cfg_attr(
                target_vendor = "apple",
                unsafe(link_section = "__DATA,__cbom")
            )]
            #[cfg_attr(not(target_vendor = "apple"), unsafe(link_section = ".cbom"))]
            #[used]
            static __CBOM_RECORDS: [u8; __CBOM_LEN] = __CBOM_HEADER.encode::<__CBOM_LEN>();
        };
    };
}

/// An application's binding of a library's key slot to a key id,
/// `#[used]` in the records' section: an item. The arguments are `const`
/// expressions of type `&'static str`: the slot's path and the key id; the
/// binding crate and site are the invoking crate's.
///
/// ```
/// seaworthy_cbom::binding!(
///     "acme_auth::crypto_uses::OPERATOR_KEY",
///     "feature/acme/operator-key",
/// );
/// ```
#[macro_export]
macro_rules! binding {
    ($slot:expr, $key_id:expr $(,)?) => {
        const _: () = {
            const __CBOM_BINDING: $crate::Binding<'static> = $crate::Binding::new(
                $slot,
                $key_id,
                $crate::__private::env!("CARGO_PKG_NAME"),
                $crate::__private::file!(),
                $crate::__private::line!(),
            );
            const __CBOM_LEN: usize = __CBOM_BINDING.encoded_len();
            #[cfg_attr(target_vendor = "apple", unsafe(link_section = "__DATA,__cbom"))]
            #[cfg_attr(not(target_vendor = "apple"), unsafe(link_section = ".cbom"))]
            #[used]
            static __CBOM_RECORD: [u8; __CBOM_LEN] = __CBOM_BINDING.encode::<__CBOM_LEN>();
        };
    };
}

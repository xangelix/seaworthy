//! The format's vocabulary: record kinds, field tags, and the coded values
//! fields carry.
//!
//! A coded value's code is its position in the format's list, from 0. A
//! value written as text uses CycloneDX 1.7's spelling, so the mapping
//! copies it unchanged.

/// Defines an enum whose values are written as a one-byte code, with a
/// name for each.
macro_rules! coded {
    (
        $(#[$meta:meta])*
        $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident = $code:literal, $text:literal; )*
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum $name {
            $( $(#[$vmeta])* $variant, )*
        }

        impl $name {
            /// Every value, in code order.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            /// The value's code in a record.
            #[must_use]
            pub const fn code(self) -> u8 {
                match self {
                    $( Self::$variant => $code, )*
                }
            }

            /// The value with `code`, if this reader knows it.
            #[must_use]
            pub const fn from_code(code: u8) -> Option<Self> {
                match code {
                    $( $code => Some(Self::$variant), )*
                    _ => None,
                }
            }

            /// The value's name.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $text, )*
                }
            }

            /// The value named `name`, if this reader knows it.
            #[must_use]
            pub fn from_name(name: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|value| value.name() == name)
            }
        }

        impl core::fmt::Display for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(self.name())
            }
        }
    };
}

/// Defines an enum whose values are written as text: CycloneDX 1.7's
/// spelling of one of its enumerations.
macro_rules! named {
    (
        $(#[$meta:meta])*
        $name:ident {
            $( $(#[$vmeta:meta])* $variant:ident = $text:literal; )*
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[non_exhaustive]
        pub enum $name {
            $( $(#[$vmeta])* $variant, )*
        }

        impl $name {
            /// Every value.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            /// The value's text in a record, CycloneDX's spelling.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $( Self::$variant => $text, )*
                }
            }

            /// The value spelled `name`, if this reader knows it.
            #[must_use]
            pub fn from_name(name: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|value| value.name() == name)
            }
        }

        impl core::fmt::Display for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(self.name())
            }
        }
    };
}

coded! {
    /// A record's kind: the frame's sixth byte.
    Kind {
        /// A facade: its backend, module and certificate (part of the
        /// header).
        Facade = 1, "facade";
        /// An algorithm or protocol the facade offers (header).
        Algorithm = 2, "algorithm";
        /// An operation the facade performs, and its FIPS status (header).
        Operation = 3, "operation";
        /// A use: why one constant of linked code needs an operation
        /// (body).
        Use = 4, "use";
        /// An application's binding of a library's key slot to a key id
        /// (body).
        Binding = 5, "binding";
    }
}

coded! {
    /// What a use is for. The macro form is the variant's name
    /// (`Integrity`); records carry the code and the name, so a reader
    /// that does not know a newer purpose still reads it.
    Purpose {
        /// Keeps data secret from anyone without the key: AEAD seal and
        /// open, data keys.
        Confidentiality = 0, "confidentiality";
        /// Detects a change: a MAC, or a digest checked against a value
        /// from a trusted source.
        Integrity = 1, "integrity";
        /// Binds data to a signer that anyone with the public key can
        /// check.
        Signature = 2, "signature";
        /// Proves who a party is, within a protocol.
        Authentication = 3, "authentication";
        /// Agrees, transports or wraps a key.
        KeyEstablishment = 4, "key-establishment";
        /// Derives keys from a secret.
        KeyDerivation = 5, "key-derivation";
        /// Stores a password so it can be checked but not read.
        PasswordStorage = 6, "password-storage";
        /// Stores a one-way image of a high-entropy secret, so the secret
        /// is never stored.
        SecretDigest = 7, "secret-digest";
        /// Makes a value an attacker must not guess: tokens, codes, keys,
        /// nonces, salts.
        SecretGeneration = 8, "secret-generation";
        /// Names data by its bytes; a collision would confuse two items,
        /// nothing more.
        Identifier = 9, "identifier";
        /// Protects a connection: TLS, QUIC.
        Transport = 10, "transport";
        /// Computes what another system's format or protocol fixes; no
        /// security property rests on it.
        Interoperability = 11, "interoperability";
        /// Tests only: refused in every shipped binary.
        Test = 12, "test";
    }
}

coded! {
    /// The form of a use's key reference.
    KeyForm {
        /// Keyless: a digest, randomness.
        None = 0, "none";
        /// Made for one operation or session and never stored.
        Ephemeral = 1, "ephemeral";
        /// A key of the key inventory, by its id (`<class>/<name>`).
        Inventory = 2, "inventory";
        /// A key the code is handed, by the slot's path.
        Slot = 3, "slot";
        /// Keys kept as data (one per user, device or object), by their
        /// class.
        Data = 4, "data";
        /// The output of another use, by that use's path.
        Derived = 5, "derived";
    }
}

coded! {
    /// A module's certificate status, as its vendor states it.
    CertificateStatus {
        /// The facade states nothing.
        Unknown = 0, "unknown";
        /// The module has no certificate and none is in process.
        None = 1, "none";
        /// The module is in a validation program's process: under
        /// validation, not validated.
        InProcess = 2, "in process";
        /// A validated certificate names this module release.
        Validated = 3, "validated";
    }
}

coded! {
    /// A cryptographic function, CycloneDX's `cryptoFunctions`; its code
    /// is its bit in an operation's function set.
    CryptoFunction {
        /// Generates (random) data.
        Generate = 0, "generate";
        /// Generates a key.
        Keygen = 1, "keygen";
        /// Encrypts.
        Encrypt = 2, "encrypt";
        /// Decrypts.
        Decrypt = 3, "decrypt";
        /// Computes a digest.
        Digest = 4, "digest";
        /// Computes or checks a tag.
        Tag = 5, "tag";
        /// Derives a key.
        Keyderive = 6, "keyderive";
        /// Signs.
        Sign = 7, "sign";
        /// Verifies a signature.
        Verify = 8, "verify";
        /// Encapsulates a key.
        Encapsulate = 9, "encapsulate";
        /// Decapsulates a key.
        Decapsulate = 10, "decapsulate";
        /// Another function.
        Other = 11, "other";
        /// The function is not known.
        Unknown = 12, "unknown";
    }
}

named! {
    /// An algorithm's primitive: CycloneDX's `algorithmProperties.primitive`.
    Primitive {
        /// A deterministic random bit generator.
        Drbg = "drbg";
        /// A message authentication code.
        Mac = "mac";
        /// A block cipher.
        BlockCipher = "block-cipher";
        /// A stream cipher.
        StreamCipher = "stream-cipher";
        /// A signature scheme.
        Signature = "signature";
        /// A hash function.
        Hash = "hash";
        /// Public-key encryption.
        Pke = "pke";
        /// An extendable-output function.
        Xof = "xof";
        /// A key derivation function.
        Kdf = "kdf";
        /// Key agreement.
        KeyAgree = "key-agree";
        /// A key encapsulation mechanism.
        Kem = "kem";
        /// Authenticated encryption.
        Ae = "ae";
        /// A combiner of several algorithms.
        Combiner = "combiner";
        /// Key wrapping.
        KeyWrap = "key-wrap";
        /// Another primitive.
        Other = "other";
        /// The primitive is not known.
        Unknown = "unknown";
    }
}

named! {
    /// A block cipher mode: CycloneDX's `algorithmProperties.mode`.
    Mode {
        /// Cipher block chaining.
        Cbc = "cbc";
        /// Electronic codebook.
        Ecb = "ecb";
        /// Counter with CBC-MAC.
        Ccm = "ccm";
        /// Galois/counter mode.
        Gcm = "gcm";
        /// Cipher feedback.
        Cfb = "cfb";
        /// Output feedback.
        Ofb = "ofb";
        /// Counter mode.
        Ctr = "ctr";
        /// Another mode.
        Other = "other";
        /// The mode is not known.
        Unknown = "unknown";
    }
}

named! {
    /// A padding scheme: CycloneDX's `algorithmProperties.padding`.
    Padding {
        /// PKCS#5.
        Pkcs5 = "pkcs5";
        /// PKCS#7.
        Pkcs7 = "pkcs7";
        /// PKCS#1 v1.5.
        Pkcs1v15 = "pkcs1v15";
        /// OAEP.
        Oaep = "oaep";
        /// No padding.
        Raw = "raw";
        /// Another scheme.
        Other = "other";
        /// The scheme is not known.
        Unknown = "unknown";
    }
}

named! {
    /// A protocol's type: CycloneDX 1.7's `protocolProperties.type`.
    ProtocolType {
        /// TLS.
        Tls = "tls";
        /// SSH.
        Ssh = "ssh";
        /// IPsec.
        Ipsec = "ipsec";
        /// IKE.
        Ike = "ike";
        /// SSTP.
        Sstp = "sstp";
        /// WPA.
        Wpa = "wpa";
        /// DTLS.
        Dtls = "dtls";
        /// QUIC.
        Quic = "quic";
        /// EAP-AKA.
        EapAka = "eap-aka";
        /// EAP-AKA'.
        EapAkaPrime = "eap-aka-prime";
        /// PRINS.
        Prins = "prins";
        /// 5G-AKA.
        FiveGAka = "5g-aka";
        /// Another protocol.
        Other = "other";
        /// The protocol is not known.
        Unknown = "unknown";
    }
}

named! {
    /// A validated certificate's level: CycloneDX's
    /// `algorithmProperties.certificationLevel` (but `none` and `unknown`,
    /// which the mapping derives from the certificate's status).
    CertificationLevel {
        /// FIPS 140-1, level 1.
        Fips140v1Level1 = "fips140-1-l1";
        /// FIPS 140-1, level 2.
        Fips140v1Level2 = "fips140-1-l2";
        /// FIPS 140-1, level 3.
        Fips140v1Level3 = "fips140-1-l3";
        /// FIPS 140-1, level 4.
        Fips140v1Level4 = "fips140-1-l4";
        /// FIPS 140-2, level 1.
        Fips140v2Level1 = "fips140-2-l1";
        /// FIPS 140-2, level 2.
        Fips140v2Level2 = "fips140-2-l2";
        /// FIPS 140-2, level 3.
        Fips140v2Level3 = "fips140-2-l3";
        /// FIPS 140-2, level 4.
        Fips140v2Level4 = "fips140-2-l4";
        /// FIPS 140-3, level 1.
        Fips140v3Level1 = "fips140-3-l1";
        /// FIPS 140-3, level 2.
        Fips140v3Level2 = "fips140-3-l2";
        /// FIPS 140-3, level 3.
        Fips140v3Level3 = "fips140-3-l3";
        /// FIPS 140-3, level 4.
        Fips140v3Level4 = "fips140-3-l4";
        /// Common Criteria EAL1.
        CcEal1 = "cc-eal1";
        /// Common Criteria EAL1 augmented.
        CcEal1Plus = "cc-eal1+";
        /// Common Criteria EAL2.
        CcEal2 = "cc-eal2";
        /// Common Criteria EAL2 augmented.
        CcEal2Plus = "cc-eal2+";
        /// Common Criteria EAL3.
        CcEal3 = "cc-eal3";
        /// Common Criteria EAL3 augmented.
        CcEal3Plus = "cc-eal3+";
        /// Common Criteria EAL4.
        CcEal4 = "cc-eal4";
        /// Common Criteria EAL4 augmented.
        CcEal4Plus = "cc-eal4+";
        /// Common Criteria EAL5.
        CcEal5 = "cc-eal5";
        /// Common Criteria EAL5 augmented.
        CcEal5Plus = "cc-eal5+";
        /// Common Criteria EAL6.
        CcEal6 = "cc-eal6";
        /// Common Criteria EAL6 augmented.
        CcEal6Plus = "cc-eal6+";
        /// Common Criteria EAL7.
        CcEal7 = "cc-eal7";
        /// Common Criteria EAL7 augmented.
        CcEal7Plus = "cc-eal7+";
        /// Another certification level.
        Other = "other";
    }
}

/// A set of [`CryptoFunction`]s: an operation's field `22`, one bit per
/// function in CycloneDX's order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CryptoFunctions(u16);

impl CryptoFunctions {
    /// No function.
    pub const NONE: Self = Self(0);
    /// Every bit a function of this format has.
    const KNOWN: u16 = 0x1fff;

    /// The set with `function` added.
    #[must_use]
    pub const fn with(self, function: CryptoFunction) -> Self {
        match 1u16.checked_shl(function.code() as u32) {
            Some(bit) => Self(self.0 | bit),
            None => self,
        }
    }

    /// The set of `functions`.
    #[must_use]
    pub const fn of(functions: &[CryptoFunction]) -> Self {
        let mut set = Self::NONE;
        let mut rest = functions;
        while let [first, tail @ ..] = rest {
            set = set.with(*first);
            rest = tail;
        }
        set
    }

    /// Whether `function` is in the set.
    #[must_use]
    pub const fn contains(self, function: CryptoFunction) -> bool {
        match 1u16.checked_shl(function.code() as u32) {
            Some(bit) => self.0 & bit != 0,
            None => false,
        }
    }

    /// Whether the set is empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The field's bits.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// The set with these bits, or `None` when a bit names no function
    /// this reader knows.
    #[must_use]
    pub const fn from_bits(bits: u16) -> Option<Self> {
        if bits & !Self::KNOWN == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// The functions in the set, in CycloneDX's order.
    pub fn iter(self) -> impl Iterator<Item = CryptoFunction> {
        CryptoFunction::ALL
            .iter()
            .copied()
            .filter(move |function| self.contains(*function))
    }
}

/// An operation's FIPS flags (field `23`): whether the linked module's
/// approved-service indicator approves it in this build, whether a
/// validated certificate lists it, and whether this build refuses it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FipsFlags(u8);

impl FipsFlags {
    /// No flag.
    pub const NONE: Self = Self(0);
    const APPROVED: u8 = 1;
    const CERTIFIED: u8 = 2;
    const REFUSED: u8 = 4;
    const KNOWN: u8 = 7;

    /// The flags, with the module's indicator approving the operation.
    #[must_use]
    pub const fn with_approved(self) -> Self {
        Self(self.0 | Self::APPROVED)
    }

    /// The flags, with a validated certificate listing the operation.
    #[must_use]
    pub const fn with_certified(self) -> Self {
        Self(self.0 | Self::CERTIFIED)
    }

    /// The flags, with this build refusing the operation (a FIPS build
    /// that refuses a service the module does not approve).
    #[must_use]
    pub const fn with_refused(self) -> Self {
        Self(self.0 | Self::REFUSED)
    }

    /// Whether the module's indicator approves the operation.
    #[must_use]
    pub const fn approved(self) -> bool {
        self.0 & Self::APPROVED != 0
    }

    /// Whether a validated certificate lists the operation.
    #[must_use]
    pub const fn certified(self) -> bool {
        self.0 & Self::CERTIFIED != 0
    }

    /// Whether this build refuses the operation.
    #[must_use]
    pub const fn refused(self) -> bool {
        self.0 & Self::REFUSED != 0
    }

    /// The field's bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// The flags with these bits, or `None` when a bit names no flag this
    /// reader knows.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Option<Self> {
        if bits & !Self::KNOWN == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }
}

/// The field tags. A tag means one thing in every kind; a reader skips a
/// tag it does not know, so a later addition is a new tag, never a new
/// format major.
pub mod tag {
    /// The facade's name (facade, algorithm, operation and use records).
    pub const FACADE: u8 = 0x01;
    /// The facade's version.
    pub const FACADE_VERSION: u8 = 0x02;
    /// An enabled cargo feature of the facade (repeated: a list).
    pub const FEATURE: u8 = 0x03;
    /// The backend's name (a crate).
    pub const BACKEND: u8 = 0x04;
    /// The backend's version.
    pub const BACKEND_VERSION: u8 = 0x05;
    /// The library the backend builds on (`AWS-LC`).
    pub const BACKEND_LIBRARY: u8 = 0x06;
    /// The cryptographic module's name.
    pub const MODULE: u8 = 0x07;
    /// The module's version.
    pub const MODULE_VERSION: u8 = 0x08;
    /// Whether this build is the module's FIPS build (u8: 0 or 1).
    pub const FIPS_BUILD: u8 = 0x09;
    /// The module's certificate status (u8, [`CertificateStatus`](super::CertificateStatus)).
    pub const CERTIFICATE_STATUS: u8 = 0x0A;
    /// The certificate's number.
    pub const CERTIFICATE_NUMBER: u8 = 0x0B;
    /// The date of the status statement (`YYYY-MM-DD`).
    pub const CERTIFICATE_DATE: u8 = 0x0C;
    /// Where the status is published (a URL).
    pub const CERTIFICATE_URL: u8 = 0x0D;
    /// Whether every cryptographic entry point of the facade takes a use
    /// (u8: 0 or 1).
    pub const USES_ON_EVERY_ENTRY_POINT: u8 = 0x0E;
    /// The module's symbol prefix, where its build has one.
    pub const SYMBOL_PREFIX: u8 = 0x0F;
    /// An algorithm's id, unique within its facade.
    pub const ALGORITHM: u8 = 0x10;
    /// An algorithm's name (`AES-256-GCM`).
    pub const NAME: u8 = 0x11;
    /// An algorithm's CycloneDX primitive.
    pub const PRIMITIVE: u8 = 0x12;
    /// An algorithm's parameter set (`256`).
    pub const PARAMETER_SET: u8 = 0x13;
    /// An algorithm's mode (CycloneDX's spelling).
    pub const MODE: u8 = 0x14;
    /// An algorithm's padding (CycloneDX's spelling).
    pub const PADDING: u8 = 0x15;
    /// An algorithm's elliptic curve.
    pub const CURVE: u8 = 0x16;
    /// An algorithm's OID.
    pub const OID: u8 = 0x17;
    /// The classical security level in bits (u16).
    pub const CLASSICAL_BITS: u8 = 0x18;
    /// The NIST quantum security level (u8, 0 to 6).
    pub const QUANTUM_LEVEL: u8 = 0x19;
    /// A protocol's type (CycloneDX's spelling): makes the algorithm
    /// record a protocol's.
    pub const PROTOCOL: u8 = 0x1A;
    /// A protocol version (repeated).
    pub const PROTOCOL_VERSION: u8 = 0x1B;
    /// A cipher suite (repeated): its name, IANA identifier and algorithm
    /// ids, each a u16 length and its bytes.
    pub const CIPHER_SUITE: u8 = 0x1C;
    /// A key-exchange group's algorithm id (repeated, in preference
    /// order).
    pub const GROUP: u8 = 0x1D;
    /// A certificate signature algorithm (repeated).
    pub const SIGNATURE_ALGORITHM: u8 = 0x1E;
    /// An operation's id, unique within its facade.
    pub const OPERATION: u8 = 0x20;
    /// An algorithm id the operation may run (repeated).
    pub const RUNS: u8 = 0x21;
    /// The operation's crypto functions (u16, [`CryptoFunctions`](super::CryptoFunctions)).
    pub const FUNCTIONS: u8 = 0x22;
    /// The operation's FIPS flags (u8, [`FipsFlags`](super::FipsFlags)).
    pub const FIPS: u8 = 0x23;
    /// A condition of the approval ("keys of at least 112 bits").
    pub const CONDITION: u8 = 0x24;
    /// The key-use policy the operation applies.
    pub const KEY_USE_POLICY: u8 = 0x25;
    /// The crate (package) that defines the use.
    pub const CRATE: u8 = 0x30;
    /// That crate's version.
    pub const CRATE_VERSION: u8 = 0x31;
    /// The use's path, `<crate>::<module>::<NAME>`: its id.
    pub const PATH: u8 = 0x32;
    /// The purpose's code (u8, [`Purpose`](super::Purpose)).
    pub const PURPOSE: u8 = 0x33;
    /// The purpose's name.
    pub const PURPOSE_NAME: u8 = 0x34;
    /// What an attacker gets if the use fails (one line, at most 120
    /// bytes).
    pub const PROTECTS: u8 = 0x35;
    /// The key reference's form (u8, [`KeyForm`](super::KeyForm)).
    pub const KEY_FORM: u8 = 0x36;
    /// The key reference's text: an id, a slot's path, a data class or a
    /// use's path.
    pub const KEY: u8 = 0x37;
    /// A data key's sealing: the path of the use that seals the keys.
    pub const SEALED_BY: u8 = 0x38;
    /// Why the use must exist (one line, at most 400 bytes).
    pub const REASON: u8 = 0x39;
    /// The external specification that fixes the algorithm.
    pub const FIXED_BY: u8 = 0x3A;
    /// The definition's file.
    pub const FILE: u8 = 0x3B;
    /// The definition's line (u32).
    pub const LINE: u8 = 0x3C;
    /// The definition's column (u32).
    pub const COLUMN: u8 = 0x3D;
    /// A binding's slot path.
    pub const SLOT: u8 = 0x40;
    /// A binding's key id.
    pub const KEY_ID: u8 = 0x41;
    /// The crate that binds the slot.
    pub const BINDING_CRATE: u8 = 0x42;
    /// A level the module's validated certificate states (repeated: a list;
    /// CycloneDX's `certificationLevel` spelling): only with the
    /// certificate status `validated`.
    pub const CERTIFICATION_LEVEL: u8 = 0x50;
}

/// The largest `protects` text: one line of at most 120 bytes.
pub const MAX_PROTECTS: usize = 120;
/// The largest `reason` text: one line of at most 400 bytes.
pub const MAX_REASON: usize = 400;

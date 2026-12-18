//! What a binary's target decides about its records: its object format,
//! its architecture, whether it was built with LTO, and so the [`Scope`]
//! of its list of uses.

/// A binary's object format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ObjectFormat {
    /// ELF (Linux and other Unix systems).
    Elf,
    /// PE (Windows).
    Pe,
    /// Mach-O (macOS), a single architecture.
    MachO,
    /// A WebAssembly module.
    Wasm,
}

/// The architecture a binary is built for, as its headers state it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Architecture {
    /// 32-bit x86.
    X86,
    /// x86-64.
    X86_64,
    /// 32-bit Arm.
    Arm,
    /// 64-bit Arm (AArch64).
    Aarch64,
    /// 64-bit PowerPC, big-endian.
    PowerPc64,
    /// 64-bit PowerPC, little-endian.
    PowerPc64Le,
    /// IBM Z.
    S390x,
    /// 64-bit RISC-V.
    RiscV64,
    /// WebAssembly.
    Wasm,
    /// Another architecture.
    Other,
}

impl Architecture {
    /// The architecture a target triple names (`x86_64-unknown-linux-gnu`),
    /// by its first component.
    #[must_use]
    pub fn from_target_triple(triple: &str) -> Self {
        match triple.split('-').next().unwrap_or_default() {
            "i386" | "i586" | "i686" | "x86" => Self::X86,
            "x86_64" => Self::X86_64,
            "aarch64" | "arm64" | "arm64e" => Self::Aarch64,
            arm if arm.starts_with("arm") || arm.starts_with("thumb") => Self::Arm,
            "powerpc64" => Self::PowerPc64,
            "powerpc64le" => Self::PowerPc64Le,
            "s390x" => Self::S390x,
            "riscv64gc" | "riscv64" => Self::RiscV64,
            "wasm32" | "wasm64" => Self::Wasm,
            _ => Self::Other,
        }
    }
}

/// Whether the binary was built with link-time optimization: what decides
/// a PE binary's scope (and an ELF binary's whose uses share a section).
/// The binary does not say; only its build does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Lto {
    /// Not known: the scope is the one without LTO.
    #[default]
    Unknown,
    /// Built without LTO.
    Off,
    /// Built with thin or fat LTO.
    On,
}

/// How exactly a binary's list of uses matches what its linked code refers
/// to: the property `seaworthy:crypto-scope` of its document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Scope {
    /// Exactly the uses linked code refers to: ELF with one section per
    /// use, Mach-O, PE with LTO.
    Linked,
    /// Every linked use and perhaps more of the same crates, an upper
    /// bound: wasm, PE without LTO (or where the writer cannot tell), ELF
    /// whose uses share a section.
    Compiled,
    /// A facade whose header says not every entry point takes a use: every
    /// operation of its header, an upper bound.
    Declared,
    /// No records: no cryptography stated.
    None,
}

impl Scope {
    /// The scope's name in a document.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Linked => "linked",
            Self::Compiled => "compiled",
            Self::Declared => "declared",
            Self::None => "none",
        }
    }
}

impl core::fmt::Display for Scope {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

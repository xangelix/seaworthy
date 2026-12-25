//! The Windows Installer package: a WiX `.wxs` generated from a laid-out
//! Windows tree and the product's service, built with the pinned WiX
//! on the Windows runner:
//!
//! ```text
//! wix build -arch x64 -bindpath tree=<tree> -o <name>.msi <name>.wxs
//! ```
//!
//! `<tree>` is the layout's staging tree (`<out>/<product>/<triple>/tree`).
//! Every `File/@Source` names it through the bind path
//! (`!(bindpath.tree)\<Vendor>\<Directory>\<file>`), so the `.wxs` builds
//! wherever the tree is copied, and a plain relative path can't pick up a
//! same-named file from the working directory instead (WiX tries the
//! working directory before unnamed bind paths). It uses the WiX v4 schema,
//! which WiX v5, v6 and v7 all read.
//!
//! What the package does:
//!
//! - **Scope** (`[product.<id>.msi] install-scope`): machine-wide (WiX's
//!   `perMachine`, `ALLUSERS=1`), or Windows Installer 5's dual-purpose
//!   package (`perUserOrMachine`: `ALLUSERS=2`, `MSIINSTALLPERUSER=1`),
//!   which installs per user (`ProgramFiles64Folder` redirected to
//!   `%LocalAppData%\Programs`, `HKMU` and `HKCR` rows to `HKCU`, the
//!   shortcuts to the user's folders) unless `ALLUSERS=1
//!   MSIINSTALLPERUSER=""` asks for everyone; `user` adds a launch
//!   condition refusing that. Nothing else in the package changes with
//!   the scope but `PATH` (below); validation keeps a service and the
//!   update helper, and so every machine-wide part, out of a per-user one.
//! - **Files:** the tree under `%ProgramFiles%\<Vendor>\<Directory>`, one
//!   component per file (Rust binaries carry no version resource until
//!   [`crate::pe_version`] stamps one, and WiX derives a stable component
//!   GUID only for a single-file component). The directories have mixed-case ids, so they
//!   are private properties: the install location can't be moved from the
//!   command line.
//! - **Program directory DACL** (service products): `MsiLockPermissionsEx`
//!   with `render::windows::program_dir_sddl`: protected, SYSTEM and
//!   Administrators full control, the service account read and execute.
//! - **The service** (`render::windows::service_record`): `ServiceInstall`
//!   (auto-start, its account, arguments in their own column) and two
//!   `ServiceControl` rows. One stops it on upgrade and removal, waiting
//!   until it has stopped so no file is replaced under it, and removes it
//!   on removal. The other starts it on install without waiting for it to
//!   stay running (`Wait="no"`): a service may retire at once with
//!   exit 0 (an agent not yet enrolled), which isn't a failed install,
//!   yet with `Wait="yes"` Windows Installer waits 30 s for `Running`,
//!   retries, and fails the install with error 1920. A start the service
//!   manager refuses (an image Windows can't load) still fails it.
//! - **Recovery** (the failure actions, also on non-crash exits): two
//!   deferred custom actions running the system's `sc.exe failure` and
//!   `sc.exe failureflag` as LocalSystem, right after `InstallServices`,
//!   on a first install or an upgrade only (`NOT Installed`). A
//!   repair, which a standard user can start, never runs them: a console
//!   program running as SYSTEM during a user-started repair is a known
//!   escalation path, and a repair leaves the recovery settings in place. Not `MsiServiceConfigFailureActions`: Microsoft documents
//!   that table as not working (a restart action fails the install with
//!   error 1939, `MsiConfigureServices` opening the service without
//!   `SERVICE_START`), and recommends `sc.exe` in a custom action. WiX's
//!   `util:ServiceConfig` holds only three actions with one delay. The
//!   commands sit in the `CustomAction` table, readable like any other.
//! - **A rolled-back removal:** an upgrade removes the old version first
//!   (below), so a failed upgrade, like a failed uninstall, has Windows
//!   Installer recreate the removed version's services from its own
//!   record, which holds neither the recovery settings nor the helper's
//!   DACL. The removal sequence carries rollback custom actions that put
//!   them back (`sc.exe failure`, `failureflag`, `sdset`), scheduled just
//!   before `DeleteServices` so a rollback runs them once the services are
//!   back, on a removal only (`REMOVE="ALL"`, which an upgrade's removal of
//!   the old version is). So the version being removed restores its own
//!   values. Not in the upgrading package's sequence: Windows Installer
//!   allows nothing that writes to the script between `InstallInitialize`
//!   and `RemoveExistingProducts` (error 1603).
//! - **The `%ProgramData%` folders** (a service product or a shipped
//!   helper): `%ProgramData%\<Vendor>\<Directory>` and below it the
//!   service's `state` and `logs` (protected, the service account Modify:
//!   `render::windows::state_dir_sddl`) and the helper's `updates` (its
//!   staging) and `update-logs` (its log, `seaworthy_updater::helper::
//!   log_file`), both SYSTEM and Administrators only (`updates_dir_sddl`,
//!   `helper_log_dir_sddl`), none readable by every user. Each descriptor
//!   names SYSTEM the owner and carries an OWNER RIGHTS entry that strips an
//!   owner's implicit `WRITE_DAC`; the two above are `data_dir_sddl`. Any
//!   user may create directories in `%ProgramData%`, before the product is
//!   installed, and fill them; Windows Installer's `CreateFolder` and
//!   `MsiLockPermissionsEx` work by path and follow a junction a user put
//!   there, and a child with its own protected DACL keeps its owner and
//!   grants under a locked parent. So no component creates these folders:
//!   a deferred, no-impersonate custom action runs the installed launcher
//!   as SYSTEM with `--seaworthy-install-programdata`, the folders and the
//!   service's account (`PROGRAMDATA_ARGUMENT`), right after `InstallFiles`, on a first install or an
//!   upgrade (`NOT Installed`, never a repair a standard user can start).
//!   The launcher (`seaworthy-launcher`'s guard) creates each folder with
//!   its descriptor or takes an existing one back by handle (never through
//!   a reparse point, refusing one that moved), audits everything below
//!   the product's directory (no reparse point, every object owned and
//!   writable only by SYSTEM, Administrators, TrustedInstaller or the
//!   account its folder admits), and refuses the install otherwise, naming
//!   the object in the Application event log; then it propagates the
//!   descriptors. The folders stay on removal: an upgrade removes the old
//!   product first, and the service's state and logs must survive it. A
//!   folder deleted by hand comes back with the next upgrade, not with a
//!   repair.
//! - **The update helper** (service products, when it ships): a second
//!   `ServiceInstall`, `<service>-update`, LocalSystem, demand-start, whose
//!   DACL lets the main service's account start it and query it, nothing
//!   more (`render::windows::helper_service_sddl`). A desktop product's
//!   helper is the same service under the product's
//!   `<package>-update` (`Product::helper_name`), whose DACL lets
//!   interactive users (`IU`) start it and query it, nothing more: the
//!   helper takes no input, so the most a local user can do is make the
//!   machine install the release the server names. A tool product's helper
//!   ships as a file only (an administrator runs it).
//! - **Update policy default:** `UPDATES=auto|notify|off` (default from
//!   `updates.default`) written to `HKLM\SOFTWARE\<Vendor>\<Directory>`
//!   `UpdatePolicy`. A first install or an upgrade takes `UPDATES=` from
//!   the command line, else the value already installed, else the default;
//!   a command-line value other than the three fails the install (never a
//!   removal). A repair or other maintenance run ignores a command-line
//!   `UPDATES=`, since a standard user can start one, and keeps the
//!   installed value. An installed value that isn't one of the three is
//!   ignored, so a hand edit can't block upgrades. Group Policy's key under
//!   `SOFTWARE\Policies` (the ADMX template, [`crate::admx`]) wins over it.
//! - **The installed release** (when the helper ships): the same key's
//!   `Release`, deb's spelling (`1.4.0~rc.2-812`, `PackageVersions::
//!   msi_release`). ProductVersion holds neither a pre-release nor the
//!   sequence, and the helper's version floor compares both.
//! - **The machine's update server** (when the helper ships): the
//!   optional `SERVER=https://…`, written to the same key's `Server` only
//!   when set (a conditioned component), and kept like `UPDATES=`: a first
//!   install or an upgrade takes the command line, else the installed
//!   value; a repair keeps the installed value. A value not starting with
//!   `https://` fails the install (never a removal); the helper checks the
//!   whole URL (`seaworthy_updater::read_admin_server`). Group Policy's
//!   `Server` wins over it.
//! - **A desktop app** (`[product.<id>.desktop]`, the `gui` program): the icon
//!   (`desktop.windows-icon`, staged as `tree/<Vendor>/<Directory>.ico`) in
//!   the Icon table, as Programs and Features' icon (`ARPPRODUCTICON`) and
//!   the shortcuts'; a Start-menu shortcut (`ProgramMenuFolder\<display
//!   name>.lnk`, unless `start-menu = false`) and a desktop one
//!   (`desktop-shortcut = true`, every user's desktop) to the `gui`
//!   program's launcher,
//!   started in the install directory. Each shortcut's component keys on an
//!   HKCU value under the product's key, as Windows Installer's validation
//!   requires of a component in the Start-menu or desktop folder: ICE38 and
//!   ICE43 want an HKCU key path there, and ICE57 counts the shortcut as
//!   per-user data even in a per-machine package, refusing an HKLM key path
//!   beside it (the Windows runner). The shortcuts still go to the
//!   all-users folders (`ALLUSERS=1`); the value lands in the installing
//!   user's hive. Non-advertised, they never start a repair for another
//!   user; another administrator's removal leaves that one value behind.
//! - **Setup dialogs** (`[product.<id>.msi] license`, or `install-scope
//!   = "either"`): seaworthy's own text-only dialog set (`setup_ui`): the
//!   licence to accept (`license`, staged as `tree/<Vendor>/<Directory>.rtf`
//!   for WiX to read) and the scope to choose, progress, a cancel
//!   confirmation, and Windows Installer's standard error, files-in-use and
//!   exit dialogs. No event runs code; a quiet install shows none.
//! - **`PATH`** (`[product.<id>.msi] path`): the install directory
//!   appended to the system's `PATH` (machine-wide) or the user's (per
//!   user), removed on uninstall; for `either`, one component each,
//!   conditioned on the scope Windows Installer chose (`ALLUSERS = 1`,
//!   `NOT ALLUSERS`), since WiX's `System` is fixed at build time.
//! - **Windows Error Reporting** (`[product.<id>.msi] wer-exclude`): a
//!   DWORD 1 named for each excluded program's executable under
//!   `…\Windows Error Reporting\ExcludedApplications` ([`WER_EXCLUDED_KEY`]),
//!   in `HKLM`, or `HKMU` for a package that may install per user.
//! - **File types** (`[[product.<id>.file-types]]`): each type's ProgID
//!   (its name, `DefaultIcon` the installed `<ProgID>.ico`, its verbs'
//!   labels and commands: the `gui` launcher, the file as `"%1"` after
//!   `--`) and each extension's `OpenWithProgids` entry, plus an owner's
//!   extension default, `Content Type` and MIME database entry: plain HKCR
//!   values (HKLM's or HKCU's classes, as the install's scope is), as WiX's
//!   non-advertised `<ProgId>` compiles, so no advertising table is used.
//! - **Data files** (`[[product.<id>.files]]`) in their subdirectories of
//!   the install directory, one component each like every file.
//! - **Programs and Features:** the entry can't be modified
//!   (`ARPNOMODIFY`), names the maintainer and the homepage, and records the
//!   install directory (`ARPINSTALLLOCATION`, set after `CostFinalize`).
//!   The database's code page is UTF-8 (`Codepage="65001"`, WiX's default
//!   pinned): a display name outside one Windows code page still reaches
//!   the entry whole (the Windows update lane's product has one).
//! - **Conflicts** (`conflicts`, both ways): for each product it can't be
//!   installed beside that ships an MSI, a detect-only `Upgrade` row on
//!   that product's UpgradeCode (`FindRelatedProducts` sets
//!   `CONFLICT_<ID>`, [`conflict_property`]; the other product is never
//!   removed) and a launch condition refusing the install while it's
//!   there, naming it. A repair or a removal is never refused.
//! - **Upgrades:** `MajorUpgrade` removes the installed version first
//!   (`afterInstallInitialize`), allows two builds of one version (the
//!   sequence orders them) and refuses downgrades, unless the product has
//!   first-paint probation, whose helper may put the previous release back
//!   ([`MAJOR_UPGRADE_DOWNGRADES`]). The UpgradeCode is
//!   `upgrade-code` from `seaworthy.toml`, else derived from the vendor and the
//!   product id ([`upgrade_code`]).
//!
//! Every value written into the `.wxs` was validated (`config`,
//! `render::windows`) and goes through [`wix_text`]: XML-escaped, and with
//! WiX's own expansions (`$(env.X)`, `$(var.X)`, `$(sys.X)`, `!(bind.X)`,
//! `!(wix.X)`) doubled into literals, so a `seaworthy.toml` value can't pull a
//! CI secret or a build path into the package, or break the build. Several
//! WiX columns are MSI *Formatted* strings, where `[PROPERTY]` expands: the
//! service record refuses brackets, and vendor and directory names can't
//! contain them. No free text goes into XML comments.
//! The `.wxs` is deterministic; the MSI is not byte-reproducible, since
//! WiX gives every build a fresh package code.

use std::collections::{BTreeMap, BTreeSet};

use crate::DistError;
use crate::config::{Config, InstallScope, UpdatePolicy};
use crate::layout::{Layout, Role};
use crate::version::Release;
use seaworthy_service::render::windows::{self as win, HelperGrantee};

/// The `<MajorUpgrade>` element: same-version upgrades allowed and
/// downgrades refused, or, for a product with first-paint probation
/// (`allows_downgrades`), every other version removed, older ones included.
/// `crate::msi_check` models exactly these two.
#[must_use]
pub fn major_upgrade(allows_downgrades: bool) -> &'static str {
    if allows_downgrades {
        MAJOR_UPGRADE_DOWNGRADES
    } else {
        MAJOR_UPGRADE
    }
}

/// `<MajorUpgrade>` refusing downgrades (every product without probation).
pub const MAJOR_UPGRADE: &str = "<MajorUpgrade AllowSameVersionUpgrades=\"yes\" Schedule=\"afterInstallInitialize\" DowngradeErrorMessage=\"A newer version of [ProductName] is already installed.\" />";

/// `<MajorUpgrade>` allowing downgrades (a product with first-paint
/// probation, whose helper may reinstall the previous release).
pub const MAJOR_UPGRADE_DOWNGRADES: &str =
    "<MajorUpgrade AllowDowngrades=\"yes\" Schedule=\"afterInstallInitialize\" />";

/// The argument the MSI's custom action starts the installed launcher with
/// to make the product's `%ProgramData%` folders: seaworthy-launcher's
/// guard (`programdata.rs` there) reads exactly this, then `<Vendor>
/// <Directory> <account SID or -> [<folder>[:account]]...`, and applies
/// to each folder the descriptor `render::windows` renders for it
/// (`data_dir_sddl`, `state_dir_sddl` for a `:account` folder,
/// `updates_dir_sddl`, `helper_log_dir_sddl`). Short, because Windows
/// Installer's `CustomAction` target column holds 255 characters.
pub const PROGRAMDATA_ARGUMENT: &str = "--seaworthy-install-programdata";

/// Where Windows Error Reporting reads the programs it leaves alone
/// (`[product.<id>.msi] wer-exclude`), under `HKLM` or `HKCU`.
pub const WER_EXCLUDED_KEY: &str =
    "Software\\Microsoft\\Windows\\Windows Error Reporting\\ExcludedApplications";

/// A deterministic GUID (an RFC 9562 version 8 UUID) from SHA-256 of
/// `parts`, NUL-joined, in registry form (`{…}`, uppercase).
#[must_use]
pub fn derived_guid(parts: &[&str]) -> String {
    let hash = seaworthy_crypto::digest::sha256(parts.join("\0").as_bytes());
    let mut hex = String::with_capacity(38);
    hex.push('{');
    for (i, byte) in hash.iter().take(16).enumerate() {
        let byte = match i {
            6 => (byte & 0x0F) | 0x80, // version 8
            8 => (byte & 0x3F) | 0x80, // the RFC 9562 variant
            _ => *byte,
        };
        if matches!(i, 4 | 6 | 8 | 10) {
            hex.push('-');
        }
        hex.push_str(&format!("{byte:02X}"));
    }
    hex.push('}');
    hex
}

/// The product's UpgradeCode: `upgrade-code` from `seaworthy.toml`, uppercase,
/// else derived from the vendor and product id. Renaming either changes
/// the derived code, and an MSI with another UpgradeCode installs beside
/// the old product instead of upgrading it, so pin `upgrade-code` before
/// renaming.
///
/// # Errors
/// [`DistError::Config`] for an unknown product.
pub fn upgrade_code(config: &Config, id: &str) -> Result<String, DistError> {
    let product = config
        .products
        .get(id)
        .ok_or_else(|| DistError::Config(format!("no product {id:?} in seaworthy.toml")))?;
    Ok(product.upgrade_code.as_ref().map_or_else(
        || derived_guid(&["seaworthy upgrade code", &config.defaults.vendor, id]),
        |code| code.to_ascii_uppercase(),
    ))
}

/// A value for a `.wxs` attribute: XML-escaped, with WiX's preprocessor
/// (`$(…)`) and bind-time (`!(…)`) variable syntax doubled so WiX writes it
/// literally (`$$(` and `!!(` are WiX's escapes).
#[must_use]
pub fn wix_text(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
        .replace("$(", "$$(")
        .replace("!(", "!!(")
}

fn xml(text: &str) -> String {
    wix_text(text)
}

/// Where Explorer reads a folder's verbs, and how each names the folder on a
/// command line: a folder, a drive, and the background of an open one.
///
/// `%1` and `%V` are the path as it is. A drive's (`C:\`) ends in a
/// backslash, which would escape the quote after it, so where the path may
/// be a drive's it is the folder itself (`C:\\.`, `C:\Data\.`): Windows
/// resolves both to the folder.
const FOLDER_CLASSES: [(&str, &str); 3] = [
    ("Directory", "\"%1\""),
    ("Drive", "\"%V\\.\""),
    ("Directory\\Background", "\"%V\\.\""),
];

/// A string value of `HKCR\<key>`, its default one without a `name`.
fn class_value(key: &str, name: Option<&str>, value: &str, key_path: bool) -> String {
    format!(
        "<RegistryValue Root=\"HKCR\" Key=\"{}\"{} Type=\"string\" Value=\"{}\"{} />",
        xml(key),
        name.map(|n| format!(" Name=\"{}\"", xml(n)))
            .unwrap_or_default(),
        xml(value),
        if key_path { " KeyPath=\"yes\"" } else { "" }
    )
}

/// The command line of `verb` for the launcher `gui` (its file's id), with
/// `path` (quoted) after `--`; config keeps every other argument to
/// characters needing no quotes.
fn verb_command(gui: &str, verb: &crate::config::Verb, path: &str) -> String {
    let arguments: Vec<&str> = verb
        .arguments
        .iter()
        .map(|a| {
            if a == crate::config::PATH_PLACEHOLDER {
                path
            } else {
                a.as_str()
            }
        })
        .collect();
    format!("\"[#{gui}]\" {}", arguments.join(" "))
}

/// A WiX identifier from a file name: `[A-Za-z0-9_.]`, starting with a
/// letter or underscore, at most 72 characters.
fn identifier(prefix: &str, name: &str, n: usize) -> String {
    let clean: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut id = format!("{prefix}{n:03}_{clean}");
    id.truncate(72);
    id
}

/// The property the MSI's search for conflicting product `id` sets:
/// `CONFLICT_<ID>`, uppercase (a public property, which
/// `FindRelatedProducts` sets), `-` as `_`.
#[must_use]
pub fn conflict_property(id: &str) -> String {
    format!("CONFLICT_{}", id.to_ascii_uppercase().replace('-', "_"))
}

/// `text` as literal text in an MSI *Formatted* string: `[`, `]`, `{` and
/// `}` written as Windows Installer's escapes (`[\[]`, …), so a display
/// name never expands a property.
fn formatted_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '[' | ']' | '{' | '}') {
            out.push_str("[\\");
            out.push(c);
            out.push(']');
        } else {
            out.push(c);
        }
    }
    out
}

/// The setup dialogs a product's MSI shows in a full-UI install, when it
/// has a licence page or lets the person installing choose the scope
/// (`either`): seaworthy's own text-only set, in place of WiX's WixUI
/// sets, whose licence page carries a Print button running a native DLL
/// custom action from the `Binary` table (`WixUIPrintEula`) and whose
/// Advanced set adds a folder browser and path validation the same way.
/// Nothing here runs code: every event ends, opens or spawns a dialog, or
/// (the scope choice) sets `ALLUSERS` and `MSIINSTALLPERUSER`, as
/// Microsoft's single-package authoring describes. Windows Installer's
/// standard dialogs are all there (an error dialog, files in use, and the
/// exit, user-exit and fatal-error dialogs in both UI sequences, as ICE20
/// wants), plus a progress dialog and a cancel confirmation. A quiet or
/// basic-UI install (`/qn`, `/qb`) shows none of them.
///
/// `license` is the licence RTF's `!(bindpath.tree)` path (an attribute
/// value, escaped), `choose`
/// whether the first dialog offers the scope. Returns `(indent, line)`
/// pairs under `<Package>`.
fn setup_ui(license: Option<&str>, choose: bool) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut add = |indent: usize, text: &str| out.push((indent, text.to_owned()));
    let push = |dialog: &str| format!("<Control Id=\"{dialog}\"");
    let button = |id: &str, x: u32, text: &str, extra: &str| {
        format!(
            "{} Type=\"PushButton\" X=\"{x}\" Y=\"243\" Width=\"56\" Height=\"17\" Text=\"{text}\"{extra}>",
            push(id)
        )
    };
    let publish = |event: &str, value: &str, condition: &str, order: u32| {
        format!(
            "<Publish Event=\"{event}\" Value=\"{value}\" Condition=\"{condition}\" Order=\"{order}\" />"
        )
    };
    let title = |dialog: &str| {
        format!(
            "<Control Id=\"Title\" Type=\"Text\" X=\"15\" Y=\"10\" Width=\"340\" Height=\"20\" Transparent=\"yes\" NoPrefix=\"yes\" Text=\"{{\\SeaworthyTitle}}{dialog}\" />"
        )
    };
    let text = |id: &str, y: u32, height: u32, value: &str| {
        format!(
            "<Control Id=\"{id}\" Type=\"Text\" X=\"15\" Y=\"{y}\" Width=\"340\" Height=\"{height}\" NoPrefix=\"yes\" Text=\"{value}\" />"
        )
    };
    add(4, "");
    add(
        4,
        "<!-- The setup dialogs (a full-UI install only): seaworthy's own, text only; no event runs code. -->",
    );
    add(4, "<UI>");
    add(
        6,
        "<TextStyle Id=\"SeaworthyText\" FaceName=\"Segoe UI\" Size=\"9\" />",
    );
    add(
        6,
        "<TextStyle Id=\"SeaworthyTitle\" FaceName=\"Segoe UI\" Size=\"12\" Bold=\"yes\" />",
    );
    add(
        6,
        "<Property Id=\"DefaultUIFont\" Value=\"SeaworthyText\" />",
    );
    add(6, "<Property Id=\"ErrorDialog\" Value=\"ErrorDlg\" />");
    if choose {
        add(6, "<Property Id=\"INSTALLSCOPE\" Value=\"user\" />");
    }

    // The first dialog: the licence to accept, the scope to choose.
    add(
        6,
        "<Dialog Id=\"SetupDlg\" Width=\"370\" Height=\"270\" Title=\"[ProductName] Setup\">",
    );
    add(8, &title("[ProductName]"));
    let mut y = 36;
    if let Some(source) = license {
        let height = if choose { 128 } else { 168 };
        add(
            8,
            &format!(
                "<Control Id=\"LicenseText\" Type=\"ScrollableText\" X=\"15\" Y=\"{y}\" Width=\"340\" Height=\"{height}\" Sunken=\"yes\" TabSkip=\"no\">"
            ),
        );
        add(10, &format!("<Text SourceFile=\"{source}\" />"));
        add(8, "</Control>");
        y += height + 6;
        add(
            8,
            &format!(
                "<Control Id=\"Accept\" Type=\"CheckBox\" X=\"15\" Y=\"{y}\" Width=\"340\" Height=\"15\" Property=\"LICENSEACCEPTED\" CheckBoxValue=\"1\" Text=\"I &amp;accept the terms of the license agreement\" />"
            ),
        );
        y += 21;
    } else {
        add(
            8,
            &text(
                "Description",
                y,
                15,
                "Choose who [ProductName] is installed for.",
            ),
        );
        y += 21;
    }
    if choose {
        add(
            8,
            &format!(
                "<Control Id=\"Scope\" Type=\"RadioButtonGroup\" X=\"15\" Y=\"{y}\" Width=\"340\" Height=\"34\" Property=\"INSTALLSCOPE\">"
            ),
        );
        add(10, "<RadioButtonGroup Property=\"INSTALLSCOPE\">");
        add(
            12,
            "<RadioButton Value=\"user\" X=\"0\" Y=\"0\" Width=\"340\" Height=\"15\" Text=\"Install just for &amp;me\" />",
        );
        add(
            12,
            "<RadioButton Value=\"machine\" X=\"0\" Y=\"17\" Width=\"340\" Height=\"15\" Text=\"Install for &amp;everyone on this computer (needs administrator rights)\" />",
        );
        add(10, "</RadioButtonGroup>");
        add(8, "</Control>");
    }
    let accepted = "LICENSEACCEPTED = &quot;1&quot;";
    let enable = if license.is_some() {
        format!(
            " DisableCondition=\"LICENSEACCEPTED &lt;&gt; &quot;1&quot;\" EnableCondition=\"{accepted}\""
        )
    } else {
        String::new()
    };
    add(
        8,
        &button(
            "Install",
            236,
            "&amp;Install",
            &format!(" Default=\"yes\"{enable}"),
        ),
    );
    let mut order = 0;
    if choose {
        // Microsoft's single-package authoring: ALLUSERS=2, and
        // MSIINSTALLPERUSER 1 for the user alone or empty for everyone.
        for (property, value, condition) in [
            ("ALLUSERS", "2", "1"),
            ("MSIINSTALLPERUSER", "1", "INSTALLSCOPE = &quot;user&quot;"),
            (
                "MSIINSTALLPERUSER",
                "{}",
                "INSTALLSCOPE = &quot;machine&quot;",
            ),
        ] {
            order += 1;
            add(
                10,
                &format!(
                    "<Publish Property=\"{property}\" Value=\"{value}\" Condition=\"{condition}\" Order=\"{order}\" />"
                ),
            );
        }
    }
    order += 1;
    let go = if license.is_some() { accepted } else { "1" };
    add(10, &publish("EndDialog", "Return", go, order));
    add(8, "</Control>");
    add(8, &button("Cancel", 304, "Cancel", " Cancel=\"yes\""));
    add(10, &publish("SpawnDialog", "CancelDlg", "1", 1));
    add(8, "</Control>");
    add(6, "</Dialog>");

    // Progress, while the install runs.
    add(
        6,
        "<Dialog Id=\"ProgressDlg\" Width=\"370\" Height=\"270\" Title=\"[ProductName] Setup\" Modeless=\"yes\">",
    );
    add(8, &title("[ProductName]"));
    add(
        8,
        "<Control Id=\"ActionText\" Type=\"Text\" X=\"15\" Y=\"60\" Width=\"340\" Height=\"15\" NoPrefix=\"yes\">",
    );
    add(10, "<Subscribe Event=\"ActionText\" Attribute=\"Text\" />");
    add(8, "</Control>");
    add(
        8,
        "<Control Id=\"ProgressBar\" Type=\"ProgressBar\" X=\"15\" Y=\"80\" Width=\"340\" Height=\"10\" ProgressBlocks=\"yes\" Text=\"Progress\">",
    );
    add(
        10,
        "<Subscribe Event=\"SetProgress\" Attribute=\"Progress\" />",
    );
    add(8, "</Control>");
    add(
        8,
        &button("Cancel", 304, "Cancel", " Default=\"yes\" Cancel=\"yes\""),
    );
    add(10, &publish("SpawnDialog", "CancelDlg", "1", 1));
    add(8, "</Control>");
    add(6, "</Dialog>");

    // Cancelling: asked once.
    add(
        6,
        "<Dialog Id=\"CancelDlg\" Width=\"260\" Height=\"85\" Title=\"[ProductName] Setup\" NoMinimize=\"yes\">",
    );
    add(
        8,
        "<Control Id=\"No\" Type=\"PushButton\" X=\"132\" Y=\"57\" Width=\"56\" Height=\"17\" Default=\"yes\" Cancel=\"yes\" Text=\"&amp;No\">",
    );
    add(10, &publish("EndDialog", "Return", "1", 1));
    add(8, "</Control>");
    add(
        8,
        "<Control Id=\"Yes\" Type=\"PushButton\" X=\"72\" Y=\"57\" Width=\"56\" Height=\"17\" Text=\"&amp;Yes\">",
    );
    add(10, &publish("EndDialog", "Exit", "1", 1));
    add(8, "</Control>");
    add(
        8,
        "<Control Id=\"Text\" Type=\"Text\" X=\"15\" Y=\"15\" Width=\"230\" Height=\"30\" NoPrefix=\"yes\" Text=\"Cancel the setup of [ProductName]?\" />",
    );
    add(6, "</Dialog>");

    // The end of setup: done, cancelled, failed.
    for (dialog, message, end) in [
        ("ExitDlg", "Setup has finished.", "Return"),
        (
            "UserExitDlg",
            "Setup was cancelled: nothing was changed.",
            "Exit",
        ),
        (
            "FatalErrorDlg",
            "Setup ended because of an error: nothing was changed.",
            "Exit",
        ),
    ] {
        add(
            6,
            &format!(
                "<Dialog Id=\"{dialog}\" Width=\"370\" Height=\"270\" Title=\"[ProductName] Setup\">"
            ),
        );
        add(
            8,
            &button(
                "Finish",
                304,
                "&amp;Finish",
                " Default=\"yes\" Cancel=\"yes\"",
            ),
        );
        add(10, &publish("EndDialog", end, "1", 1));
        add(8, "</Control>");
        add(8, &title("[ProductName]"));
        add(8, &text("Description", 40, 30, message));
        add(6, "</Dialog>");
    }

    // Windows Installer's error dialog (ICE20: ErrorText first, then the
    // buttons A, C, I, N, O, R and Y, which it shows as an error needs).
    add(
        6,
        "<Dialog Id=\"ErrorDlg\" Width=\"270\" Height=\"105\" Title=\"[ProductName] Setup\" ErrorDialog=\"yes\">",
    );
    add(
        8,
        "<Control Id=\"ErrorText\" Type=\"Text\" X=\"15\" Y=\"15\" Width=\"240\" Height=\"60\" TabSkip=\"no\" NoPrefix=\"yes\" Text=\"Information text\" />",
    );
    for (control, text, end) in [
        ("A", "Cancel", "ErrorAbort"),
        ("C", "Cancel", "ErrorCancel"),
        ("I", "Ignore", "ErrorIgnore"),
        ("N", "No", "ErrorNo"),
        ("O", "OK", "ErrorOk"),
        ("R", "Retry", "ErrorRetry"),
        ("Y", "Yes", "ErrorYes"),
    ] {
        add(
            8,
            &format!(
                "<Control Id=\"{control}\" Type=\"PushButton\" X=\"100\" Y=\"80\" Width=\"56\" Height=\"17\" TabSkip=\"yes\" Text=\"{text}\">"
            ),
        );
        add(10, &publish("EndDialog", end, "1", 1));
        add(8, "</Control>");
    }
    add(6, "</Dialog>");

    // Files in use (ICE20: the FileInUseProcess list, and Retry, Ignore
    // and Exit).
    add(
        6,
        "<Dialog Id=\"FilesInUse\" Width=\"370\" Height=\"270\" Title=\"[ProductName] Setup\" KeepModeless=\"yes\">",
    );
    for (control, x, text, extra) in [
        (
            "Retry",
            304,
            "&amp;Retry",
            " Default=\"yes\" Cancel=\"yes\"",
        ),
        ("Ignore", 236, "&amp;Ignore", ""),
        ("Exit", 168, "E&amp;xit", ""),
    ] {
        add(8, &button(control, x, text, extra));
        add(10, &publish("EndDialog", control, "1", 1));
        add(8, "</Control>");
    }
    add(8, &title("Files in use"));
    add(
        8,
        &text(
            "Text",
            36,
            30,
            "These applications use files Setup needs to change. Close them and choose Retry, or choose Ignore to go on (a restart may be needed).",
        ),
    );
    add(
        8,
        "<Control Id=\"List\" Type=\"ListBox\" X=\"15\" Y=\"72\" Width=\"340\" Height=\"150\" Property=\"FileInUseProcess\" Sunken=\"yes\" TabSkip=\"yes\" />",
    );
    add(6, "</Dialog>");

    for table in ["InstallUISequence", "AdminUISequence"] {
        add(6, &format!("<{table}>"));
        if table == "InstallUISequence" {
            if choose {
                // An install asked for everyone (ALLUSERS=1, or
                // MSIINSTALLPERUSER cleared) starts with that chosen.
                add(
                    8,
                    "<Custom Action=\"SetInstallScopeMachine\" After=\"CostFinalize\" Condition=\"ALLUSERS = 1\" />",
                );
            }
            add(
                8,
                "<Show Dialog=\"SetupDlg\" Before=\"ProgressDlg\" Condition=\"NOT Installed\" />",
            );
            add(
                8,
                "<Show Dialog=\"ProgressDlg\" Before=\"ExecuteAction\" />",
            );
        }
        add(8, "<Show Dialog=\"ExitDlg\" OnExit=\"success\" />");
        add(8, "<Show Dialog=\"UserExitDlg\" OnExit=\"cancel\" />");
        add(8, "<Show Dialog=\"FatalErrorDlg\" OnExit=\"error\" />");
        add(6, &format!("</{table}>"));
    }
    add(4, "</UI>");
    if choose {
        add(
            4,
            "<CustomAction Id=\"SetInstallScopeMachine\" Property=\"INSTALLSCOPE\" Value=\"machine\" />",
        );
    }
    out
}

fn policy_value(policy: UpdatePolicy) -> &'static str {
    match policy {
        UpdatePolicy::Auto => "auto",
        UpdatePolicy::Notify => "notify",
        UpdatePolicy::Off => "off",
    }
}

/// The `.wxs` for product `id`'s Windows layout, for `release`
/// (ProductVersion `PackageVersions::msi`).
///
/// # Errors
/// [`DistError::Config`] for an unknown product, a non-Windows layout, a
/// file outside the install root, or a service the renderers refuse.
pub fn wxs(
    config: &Config,
    id: &str,
    layout: &Layout,
    release: &Release,
) -> Result<String, DistError> {
    let versions = release.package_versions()?;
    let msi_version = versions.msi.as_str();
    let product = config
        .products
        .get(id)
        .ok_or_else(|| DistError::Config(format!("no product {id:?} in seaworthy.toml")))?;
    if layout.triple != crate::inputs::WINDOWS {
        return Err(DistError::Config(format!(
            "an MSI is built from the Windows layout, not {}",
            layout.triple
        )));
    }
    let d = &config.defaults;
    let vendor = &d.vendor;
    let directory = product.windows_directory();
    // The key the app and the helper read the MSI's policy default from.
    let registry_key = config.update_product(id, product)?.install_key();
    let upgrade = upgrade_code(config, id)?;
    let component_guid = |what: &str| derived_guid(&["seaworthy component", &upgrade, what]);
    let render = |e: seaworthy_service::ServiceError| {
        DistError::Config(format!("product.{id}.service: {e}"))
    };
    let helper_ships = layout.helper().is_some();
    let options = product.msi_options();
    // Windows Installer 5's dual-purpose package for anything but a
    // machine-wide one: ALLUSERS=2 and MSIINSTALLPERUSER=1 (WiX's
    // perUserOrMachine), so a per-user install puts ProgramFiles64Folder
    // in %LocalAppData%\Programs and HKCR in HKCU\Software\Classes, with
    // every component keyed as it is for a machine-wide one. (WiX's
    // `perUser` sets no ALLUSERS: Program Files would stay the machine's.)
    let scope = match options.install_scope {
        InstallScope::Machine => "perMachine",
        InstallScope::User | InstallScope::Either => "perUserOrMachine",
    };
    if options.install_scope != InstallScope::Machine && (product.service.is_some() || helper_ships)
    {
        // Validation refuses this; the .wxs never holds machine-wide state
        // in a per-user package.
        return Err(DistError::Config(format!(
            "product.{id}.msi.install-scope: a service or the update helper installs machine-wide only"
        )));
    }
    // A desktop product's helper service: its name and the DACL that
    // lets interactive users start it.
    let desktop_helper = if helper_ships && product.kind == crate::config::Kind::Desktop {
        let sddl = win::helper_service_sddl(&HelperGrantee::InteractiveUsers).map_err(render)?;
        Some((config.update_product(id, product)?.helper_name(), sddl))
    } else {
        None
    };

    // The service, rendered once for every table it feeds.
    let service = match (&product.service, layout.launcher()) {
        (Some(_), Some(launcher)) => {
            let spec = config.service_spec(
                id,
                product,
                std::path::Path::new(&format!("C:\\Program Files\\{}", launcher.install_path)),
            )?;
            let record = win::service_record(&spec).map_err(render)?;
            let program_sddl = win::program_dir_sddl(&spec).map_err(render)?;
            let state_sddl = win::state_dir_sddl(&spec).map_err(render)?;
            let grantee = record.account_sid.clone().ok_or_else(|| {
                DistError::Config(format!(
                    "product.{id}.service: the account has no SID to grant the helper"
                ))
            })?;
            let helper_sddl =
                win::helper_service_sddl(&HelperGrantee::Service(grantee)).map_err(render)?;
            Some((record, program_sddl, state_sddl, helper_sddl))
        }
        (Some(_), None) => {
            return Err(DistError::Config(format!(
                "product {id}'s Windows layout has no launcher"
            )));
        }
        (None, _) => None,
    };

    let mut w = String::new();
    let mut line = |indent: usize, text: &str| {
        if !text.is_empty() {
            w.push_str(&" ".repeat(indent));
            w.push_str(text);
        }
        w.push('\n');
    };
    line(0, "<?xml version=\"1.0\" encoding=\"utf-8\"?>");
    line(0, "<!--");
    line(
        2,
        &format!(
            "Generated by seaworthy from seaworthy.toml: product {id}, ProductVersion {msi_version}."
        ),
    );
    line(2, "Build it with the pinned WiX:");
    line(
        4,
        "wix build -arch x64 -bindpath tree=<tree> -o <name>.msi <name>.wxs",
    );
    line(
        2,
        "where <tree> is the Windows layout's staging tree. Don't edit: regenerate.",
    );
    line(0, "-->");
    line(0, "<Wix xmlns=\"http://wixtoolset.org/schemas/v4/wxs\">");
    line(
        2,
        &format!(
            "<Package Name=\"{}\" Manufacturer=\"{}\" Version=\"{}\" UpgradeCode=\"{upgrade}\" Scope=\"{scope}\" Language=\"1033\" Codepage=\"65001\" Compressed=\"yes\" InstallerVersion=\"500\">",
            xml(&product.display_name),
            xml(vendor),
            xml(msi_version)
        ),
    );
    line(
        4,
        &format!(
            "<SummaryInformation Description=\"{}\" Manufacturer=\"{}\" />",
            xml(&product.description),
            xml(vendor)
        ),
    );
    // Every other release of the product is removed first. A product with
    // first-paint probation also lets an older release replace a newer one
    // (its update helper reinstalls exactly the previous release when a new
    // one never paints; its version floor still refuses any other older
    // release); every other product refuses a downgrade.
    line(4, major_upgrade(product.updates.probation.is_some()));
    // The products this one can't be installed beside (`conflicts`, both
    // ways) that ship an MSI: each found by its UpgradeCode, detect-only
    // (never removed), and the install refused while one is there. A
    // maintenance run (repair, removal) is never refused.
    for other in config.conflicting_products(id) {
        let Some(other_product) = config
            .products
            .get(&other)
            .filter(|p| p.outputs.contains(&crate::config::Output::Msi))
        else {
            continue;
        };
        let property = conflict_property(&other);
        line(
            4,
            &format!("<Upgrade Id=\"{}\">", upgrade_code(config, &other)?),
        );
        line(
            6,
            &format!(
                "<UpgradeVersion Minimum=\"0.0.0\" IncludeMinimum=\"yes\" OnlyDetect=\"yes\" Property=\"{property}\" />"
            ),
        );
        line(4, "</Upgrade>");
        let name = xml(&formatted_literal(&other_product.display_name));
        line(
            4,
            &format!(
                "<Launch Condition=\"Installed OR NOT {property}\" Message=\"[ProductName] can't be installed while {name} is installed: uninstall {name} first.\" />"
            ),
        );
    }
    line(
        4,
        "<MediaTemplate EmbedCab=\"yes\" CompressionLevel=\"high\" />",
    );
    line(
        4,
        "<Launch Condition=\"VersionNT64\" Message=\"[ProductName] requires 64-bit Windows.\" />",
    );
    if options.install_scope == InstallScope::User {
        // Per user only. With ALLUSERS=2, Windows Installer resets ALLUSERS
        // to "" for a per-user install and to 1 for a per-machine one (the
        // ALLUSERS property's documentation); ALLUSERS=1, or
        // MSIINSTALLPERUSER cleared, would install for everyone, which this
        // product doesn't. A removal is never refused.
        line(
            4,
            "<Launch Condition=\"Installed OR NOT ALLUSERS\" Message=\"[ProductName] installs for the current user only: leave ALLUSERS and MSIINSTALLPERUSER as they are.\" />",
        );
    }
    line(4, "<Property Id=\"ARPNOMODIFY\" Value=\"1\" />");
    // Programs and Features' install location (the Uninstall key's
    // `InstallLocation`), which inventory tools read; an MSI leaves it
    // empty unless the package sets it.
    line(
        4,
        "<SetProperty Id=\"ARPINSTALLLOCATION\" Value=\"[InstallDir]\" After=\"CostFinalize\" Sequence=\"execute\" />",
    );
    let choose = options.install_scope == InstallScope::Either;
    if options.license.is_some() && layout.license.is_none() {
        return Err(DistError::Config(format!(
            "product {id}'s Windows layout has no licence to show (msi.license)"
        )));
    }
    if let Some(license) = &layout.license {
        let source = format!("!(bindpath.tree)\\{}", xml(&license.install_path));
        for (indent, text) in setup_ui(Some(&source), choose) {
            line(indent, &text);
        }
    } else if choose {
        for (indent, text) in setup_ui(None, true) {
            line(indent, &text);
        }
    }
    if let Some(icon) = &layout.icon {
        line(
            4,
            &format!(
                "<Icon Id=\"ProductIcon.ico\" SourceFile=\"!(bindpath.tree)\\{}\" />",
                xml(&icon.install_path)
            ),
        );
        line(
            4,
            "<Property Id=\"ARPPRODUCTICON\" Value=\"ProductIcon.ico\" />",
        );
    }
    line(
        4,
        &format!(
            "<Property Id=\"ARPCONTACT\" Value=\"{}\" />",
            xml(&d.maintainer)
        ),
    );
    if let Some(homepage) = &d.homepage {
        line(
            4,
            &format!(
                "<Property Id=\"ARPURLINFOABOUT\" Value=\"{}\" />",
                xml(homepage)
            ),
        );
    }
    if helper_ships {
        let default = policy_value(product.updates.default);
        // The installed value counts only when it's one of the three: a
        // hand edit must never block every later upgrade.
        let saved_ok = "(SAVEDUPDATES = &quot;auto&quot; OR SAVEDUPDATES = &quot;notify&quot; OR SAVEDUPDATES = &quot;off&quot;)";
        line(4, "");
        line(
            4,
            "<!-- The update policy default. First install or upgrade: UPDATES= from the command line, else the",
        );
        line(
            4,
            "     installed value, else seaworthy.toml's. Maintenance (repair), which a standard user can start: the",
        );
        line(
            4,
            "     installed value, else seaworthy.toml's; a command-line UPDATES= is ignored. Group Policy wins. -->",
        );
        line(4, "<Property Id=\"SAVEDUPDATES\">");
        line(
            6,
            &format!(
                "<RegistrySearch Id=\"SavedUpdatePolicy\" Root=\"HKLM\" Key=\"{}\" Name=\"UpdatePolicy\" Type=\"raw\" Bitness=\"always64\" />",
                xml(&registry_key)
            ),
        );
        line(4, "</Property>");
        line(4, "<Property Id=\"UPDATES\" Secure=\"yes\" />");
        line(
            4,
            &format!(
                "<SetProperty Id=\"UPDATES\" Action=\"SetUpdatesForMaintenance\" Value=\"[SAVEDUPDATES]\" After=\"AppSearch\" Condition=\"Installed AND {saved_ok}\" Sequence=\"both\" />"
            ),
        );
        line(
            4,
            &format!(
                "<SetProperty Id=\"UPDATES\" Action=\"SetUpdatesDefaultForMaintenance\" Value=\"{default}\" After=\"SetUpdatesForMaintenance\" Condition=\"Installed AND NOT {saved_ok}\" Sequence=\"both\" />"
            ),
        );
        line(
            4,
            &format!(
                "<SetProperty Id=\"UPDATES\" Action=\"SetUpdatesFromInstalled\" Value=\"[SAVEDUPDATES]\" After=\"SetUpdatesDefaultForMaintenance\" Condition=\"NOT Installed AND NOT UPDATES AND {saved_ok}\" Sequence=\"both\" />"
            ),
        );
        line(
            4,
            &format!(
                "<SetProperty Id=\"UPDATES\" Action=\"SetUpdatesDefault\" Value=\"{default}\" After=\"SetUpdatesFromInstalled\" Condition=\"NOT UPDATES\" Sequence=\"both\" />"
            ),
        );
        // Never on removal: nothing about the policy may block an uninstall.
        line(
            4,
            "<Launch Condition=\"REMOVE = &quot;ALL&quot; OR UPDATES = &quot;auto&quot; OR UPDATES = &quot;notify&quot; OR UPDATES = &quot;off&quot;\" Message=\"UPDATES must be auto, notify or off.\" />",
        );
        line(4, "");
        line(
            4,
            "<!-- The machine's update server, optional. First install or upgrade: SERVER= from the command",
        );
        line(
            4,
            "     line, else the installed value. Maintenance (repair): the installed value; a command-line SERVER= is",
        );
        line(
            4,
            "     ignored. Written only when set; Group Policy's Server wins. The helper checks the URL itself. -->",
        );
        line(4, "<Property Id=\"SAVEDSERVER\">");
        line(
            6,
            &format!(
                "<RegistrySearch Id=\"SavedServer\" Root=\"HKLM\" Key=\"{}\" Name=\"Server\" Type=\"raw\" Bitness=\"always64\" />",
                xml(&registry_key)
            ),
        );
        line(4, "</Property>");
        line(4, "<Property Id=\"SERVER\" Secure=\"yes\" />");
        line(
            4,
            "<SetProperty Id=\"SERVER\" Action=\"SetServerForMaintenance\" Value=\"[SAVEDSERVER]\" After=\"SetUpdatesDefault\" Condition=\"Installed\" Sequence=\"both\" />",
        );
        line(
            4,
            "<SetProperty Id=\"SERVER\" Action=\"SetServerFromInstalled\" Value=\"[SAVEDSERVER]\" After=\"SetServerForMaintenance\" Condition=\"NOT Installed AND NOT SERVER AND SAVEDSERVER\" Sequence=\"both\" />",
        );
        // Never on removal, like UPDATES.
        line(
            4,
            "<Launch Condition=\"REMOVE = &quot;ALL&quot; OR NOT SERVER OR SERVER ~&lt;&lt; &quot;https://&quot;\" Message=\"SERVER must be an https:// URL.\" />",
        );
    }
    // The helper service the package installs, if any: its name and DACL.
    let helper_service = match (&service, &desktop_helper) {
        (Some((record, _, _, sddl)), _) if helper_ships => {
            Some((format!("{}-update", record.name), sddl.as_str()))
        }
        (None, Some((name, sddl))) => Some((name.clone(), sddl.as_str())),
        _ => None,
    };
    let sc = |arguments: &str| xml(&format!("\"[System64Folder]sc.exe\" {arguments}"));
    // `deferred` runs on a first install or an upgrade; `rollback`, when a
    // removal (an upgrade's of this version, or an uninstall) fails, once
    // Windows Installer has put this version's services back (their
    // scheduling below).
    let custom_action = |id: &str, execute: &str, command: &str| {
        let ret = if execute == "rollback" {
            "ignore"
        } else {
            "check"
        };
        format!(
            "<CustomAction Id=\"{id}\" Directory=\"System64Folder\" ExeCommand=\"{}\" Execute=\"{execute}\" Impersonate=\"no\" Return=\"{ret}\" />",
            sc(command)
        )
    };
    // Every file's path below the install directory, and the directories
    // they need, each with its id (sorted by component: a depth-first walk).
    let prefix = format!("{}\\", layout.install_root);
    let relatives = layout
        .files
        .iter()
        .map(|file| {
            file.install_path
                .strip_prefix(&prefix)
                .filter(|relative| {
                    !relative.is_empty() && relative.split('\\').all(|part| !part.is_empty())
                })
                .ok_or_else(|| {
                    DistError::Config(format!(
                        "{} is not a file under {}",
                        file.install_path, layout.install_root
                    ))
                })
        })
        .collect::<Result<Vec<&str>, DistError>>()?;
    // The launcher's File id, as the file loop below names it.
    let launcher_file = layout
        .files
        .iter()
        .zip(&relatives)
        .enumerate()
        .find(|(_, (file, _))| file.role == Role::Launcher)
        .map(|(n, (_, relative))| identifier("f", relative, n));
    // The %ProgramData% folders: made and locked by the launcher's guard
    // (the module docs), never by CreateFolder, which follows junctions.
    let programdata = if service.is_some() || helper_ships {
        let launcher = launcher_file.clone().ok_or_else(|| {
            DistError::Config(format!(
                "product {id}'s Windows layout has no launcher to make its %ProgramData% folders"
            ))
        })?;
        // The service's virtual account, which its `state` and `logs`
        // grant Modify (LocalSystem needs no grant: SYSTEM has full
        // control); `-` for none. The guard builds each descriptor from
        // this (the descriptors render::windows renders, byte for byte).
        let account = service
            .as_ref()
            .and_then(|(record, ..)| record.account_sid.as_deref())
            .filter(|sid| *sid != "SY");
        let mut command = format!(
            "{PROGRAMDATA_ARGUMENT} {vendor} {directory} {}",
            account.unwrap_or("-")
        );
        if service.is_some() {
            let grant = if account.is_some() { ":account" } else { "" };
            command.push_str(&format!(" state{grant} logs{grant}"));
        }
        if helper_ships {
            command.push_str(" updates update-logs");
        }
        Some((launcher, command))
    } else {
        None
    };
    let mut sequence: Vec<String> = Vec::new();
    let mut rollbacks: Vec<&str> = Vec::new();
    if let Some((launcher, command)) = &programdata {
        line(4, "");
        line(
            4,
            "<!-- The %ProgramData% folders: made, or taken back and audited, by the launcher as SYSTEM, by",
        );
        line(
            4,
            "     handle (CreateFolder follows junctions). First install and upgrade only; refuses the install",
        );
        line(
            4,
            "     when anything below them was planted by someone else (the Application event log says what). -->",
        );
        line(
            4,
            &format!(
                "<CustomAction Id=\"ProgramDataFolders\" FileRef=\"{launcher}\" ExeCommand=\"{}\" Execute=\"deferred\" Impersonate=\"no\" Return=\"check\" />",
                xml(command)
            ),
        );
        sequence.push(
            "<Custom Action=\"ProgramDataFolders\" After=\"InstallFiles\" Condition=\"NOT Installed AND NOT REMOVE=&quot;ALL&quot;\" />".to_owned(),
        );
    }
    if service.is_some() || helper_service.is_some() {
        line(4, "");
        line(4, "<StandardDirectory Id=\"System64Folder\" />");
    }
    if let Some((record, _, _, _)) = &service {
        let actions = &record.failure_actions;
        let restarts: Vec<String> = actions
            .restart_delays_ms
            .iter()
            .map(|delay| format!("restart/{delay}"))
            .collect();
        let failure = format!(
            "failure {} reset= {} actions= {}",
            record.name,
            actions.reset_period_secs,
            restarts.join("/")
        );
        let flag = format!(
            "failureflag {} {}",
            record.name,
            u8::from(actions.on_non_crash_failures)
        );
        line(
            4,
            "<!-- Recovery: sc.exe, as MsiServiceConfigFailureActions is documented broken.",
        );
        line(
            4,
            "     First install and upgrade only: never in a repair a standard user can start.",
        );
        line(
            4,
            "     Again when this version's removal rolls back: the service comes back without them. -->",
        );
        line(4, &custom_action("ServiceRecovery", "deferred", &failure));
        line(
            4,
            &custom_action("ServiceRecoveryOnErrorExit", "deferred", &flag),
        );
        line(
            4,
            &custom_action("ServiceRecoveryRollback", "rollback", &failure),
        );
        line(
            4,
            &custom_action("ServiceRecoveryOnErrorExitRollback", "rollback", &flag),
        );
        sequence.push(
            "<Custom Action=\"ServiceRecovery\" After=\"InstallServices\" Condition=\"NOT Installed AND NOT REMOVE=&quot;ALL&quot;\" />".to_owned(),
        );
        sequence.push(
            "<Custom Action=\"ServiceRecoveryOnErrorExit\" After=\"ServiceRecovery\" Condition=\"NOT Installed AND NOT REMOVE=&quot;ALL&quot;\" />".to_owned(),
        );
        rollbacks.extend([
            "ServiceRecoveryRollback",
            "ServiceRecoveryOnErrorExitRollback",
        ]);
    }
    if let Some((name, sddl)) = &helper_service {
        line(
            4,
            "<!-- When this version's removal rolls back, the helper service comes back without its DACL. -->",
        );
        line(
            4,
            &custom_action(
                "HelperServiceDaclRollback",
                "rollback",
                &format!("sdset {name} {sddl}"),
            ),
        );
        rollbacks.push("HelperServiceDaclRollback");
    }
    // A rollback action runs when the rollback reaches its place in the
    // script, so these go before DeleteServices: its deletions are undone
    // first, then they run.
    for action in &rollbacks {
        sequence.push(format!(
            "<Custom Action=\"{action}\" Before=\"DeleteServices\" Condition=\"Installed AND REMOVE=&quot;ALL&quot;\" />"
        ));
    }
    if !sequence.is_empty() {
        line(4, "<InstallExecuteSequence>");
        for custom in &sequence {
            line(6, custom);
        }
        line(4, "</InstallExecuteSequence>");
    }
    let mut directories: BTreeSet<Vec<&str>> = BTreeSet::new();
    for relative in &relatives {
        let parts: Vec<&str> = relative.split('\\').collect();
        for depth in 1..parts.len() {
            directories.insert(parts[..depth].to_vec());
        }
    }
    let directory_ids: BTreeMap<Vec<&str>, String> = directories
        .iter()
        .enumerate()
        .map(|(n, parts)| (parts.clone(), identifier("d", &parts.join("_"), n)))
        .collect();
    let directory_of = |relative: &str| -> String {
        let mut parts: Vec<&str> = relative.split('\\').collect();
        parts.pop();
        directory_ids
            .get(&parts)
            .cloned()
            .unwrap_or_else(|| "InstallDir".to_owned())
    };
    line(4, "");
    line(4, "<StandardDirectory Id=\"ProgramFiles64Folder\">");
    line(
        6,
        &format!("<Directory Id=\"VendorDir\" Name=\"{}\">", xml(vendor)),
    );
    if directories.is_empty() {
        line(
            8,
            &format!(
                "<Directory Id=\"InstallDir\" Name=\"{}\" />",
                xml(&directory)
            ),
        );
    } else {
        line(
            8,
            &format!("<Directory Id=\"InstallDir\" Name=\"{}\">", xml(&directory)),
        );
        let mut open: Vec<&str> = Vec::new();
        for parts in &directories {
            while !(open.len() < parts.len() && parts[..open.len()] == open[..]) {
                open.pop();
                line(10 + 2 * open.len(), "</Directory>");
            }
            let name = parts.last().copied().unwrap_or_default();
            line(
                10 + 2 * open.len(),
                &format!(
                    "<Directory Id=\"{}\" Name=\"{}\">",
                    directory_ids[parts],
                    xml(name)
                ),
            );
            open.push(name);
        }
        while !open.is_empty() {
            open.pop();
            line(10 + 2 * open.len(), "</Directory>");
        }
        line(8, "</Directory>");
    }
    line(6, "</Directory>");
    line(4, "</StandardDirectory>");
    let shortcuts: Vec<(&str, &str)> = product
        .desktop
        .as_ref()
        .map(|desktop| {
            let mut wanted = Vec::new();
            if desktop.start_menu {
                wanted.push(("StartMenuShortcut", "ProgramMenuFolder"));
            }
            if desktop.desktop_shortcut {
                wanted.push(("DesktopShortcut", "DesktopFolder"));
            }
            wanted
        })
        .unwrap_or_default();
    for (_, folder) in &shortcuts {
        line(4, &format!("<StandardDirectory Id=\"{folder}\" />"));
    }
    line(4, "");
    line(
        4,
        &format!(
            "<Feature Id=\"Main\" Title=\"{}\" AllowAbsent=\"no\">",
            xml(&product.display_name)
        ),
    );

    // The shortcuts and the file types' verbs start the gui program's
    // launcher.
    let gui = product.gui_program().map(|p| p.executable);
    let mut launcher_id = None;
    // Every file's install path, role and File id (as the loop below
    // names it).
    let file_ids: Vec<(String, Role, String)> = layout
        .files
        .iter()
        .zip(&relatives)
        .enumerate()
        .map(|(n, (file, relative))| {
            (
                file.install_path.clone(),
                file.role.clone(),
                identifier("f", relative, n),
            )
        })
        .collect();
    let gui_launcher_id = file_ids
        .iter()
        .zip(&layout.files)
        .find(|(_, file)| file.role == Role::Launcher && file.program == gui)
        .map(|((_, _, id), _)| id.clone());
    for (n, (file, relative)) in layout.files.iter().zip(&relatives).enumerate() {
        let file_id = identifier("f", relative, n);
        let component_id = identifier("c", relative, n);
        if file.role == Role::Launcher && file.program == gui {
            launcher_id = Some(file_id.clone());
        }
        line(
            6,
            &format!(
                "<Component Id=\"{component_id}\" Directory=\"{}\" Bitness=\"always64\">",
                directory_of(relative)
            ),
        );
        line(
            8,
            &format!(
                "<File Id=\"{file_id}\" Source=\"!(bindpath.tree)\\{}\" KeyPath=\"yes\" />",
                xml(&file.install_path)
            ),
        );
        // The service runs the first program's launcher (the layout's
        // first launcher).
        let service_launcher = file.role == Role::Launcher
            && layout
                .launcher()
                .is_some_and(|first| first.install_path == file.install_path);
        match (&file.role, &service) {
            (Role::Launcher, Some((record, _, _, _))) if service_launcher => {
                let mut install = format!(
                    "<ServiceInstall Id=\"Service\" Name=\"{}\" DisplayName=\"{}\" Description=\"{}\" Type=\"ownProcess\" Start=\"auto\" ErrorControl=\"normal\" Vital=\"yes\" Account=\"{}\"",
                    xml(&record.name),
                    xml(&record.display_name),
                    xml(&record.description),
                    xml(&record.account)
                );
                if !record.arguments.is_empty() {
                    install.push_str(&format!(" Arguments=\"{}\"", xml(&record.arguments)));
                }
                install.push_str(" />");
                line(8, &install);
                line(
                    8,
                    &format!(
                        "<ServiceControl Id=\"ServiceControl\" Name=\"{}\" Stop=\"both\" Remove=\"uninstall\" Wait=\"yes\" />",
                        xml(&record.name)
                    ),
                );
                line(
                    8,
                    &format!(
                        "<ServiceControl Id=\"ServiceStart\" Name=\"{}\" Start=\"install\" Wait=\"no\" />",
                        xml(&record.name)
                    ),
                );
            }
            (Role::Helper, Some((record, _, _, helper_sddl))) => {
                let name = format!("{}-update", record.name);
                line(
                    8,
                    &format!(
                        "<ServiceInstall Id=\"HelperService\" Name=\"{}\" DisplayName=\"{} updater\" Description=\"Installs signed releases of {}.\" Type=\"ownProcess\" Start=\"demand\" ErrorControl=\"normal\" Vital=\"yes\" Account=\"LocalSystem\">",
                        xml(&name),
                        xml(&record.display_name),
                        xml(&record.display_name)
                    ),
                );
                line(
                    10,
                    &format!("<PermissionEx Sddl=\"{}\" />", xml(helper_sddl)),
                );
                line(8, "</ServiceInstall>");
                line(
                    8,
                    &format!(
                        "<ServiceControl Id=\"HelperServiceControl\" Name=\"{}\" Stop=\"both\" Remove=\"uninstall\" Wait=\"yes\" />",
                        xml(&name)
                    ),
                );
            }
            (Role::Helper, None) => {
                if let Some((name, helper_sddl)) = &desktop_helper {
                    line(
                        8,
                        &format!(
                            "<ServiceInstall Id=\"HelperService\" Name=\"{}\" DisplayName=\"{} updater\" Description=\"Installs signed releases of {}.\" Type=\"ownProcess\" Start=\"demand\" ErrorControl=\"normal\" Vital=\"yes\" Account=\"LocalSystem\">",
                            xml(name),
                            xml(&product.display_name),
                            xml(&product.display_name)
                        ),
                    );
                    line(
                        10,
                        &format!("<PermissionEx Sddl=\"{}\" />", xml(helper_sddl)),
                    );
                    line(8, "</ServiceInstall>");
                    line(
                        8,
                        &format!(
                            "<ServiceControl Id=\"HelperServiceControl\" Name=\"{}\" Stop=\"both\" Remove=\"uninstall\" Wait=\"yes\" />",
                            xml(name)
                        ),
                    );
                }
            }
            _ => {}
        }
        line(6, "</Component>");
    }
    if let Some((_, program_sddl, _, _)) = &service {
        line(
            6,
            &format!(
                "<Component Id=\"InstallDirAcl\" Directory=\"InstallDir\" Guid=\"{}\" Bitness=\"always64\">",
                component_guid("InstallDirAcl")
            ),
        );
        line(8, "<CreateFolder>");
        line(
            10,
            &format!("<PermissionEx Sddl=\"{}\" />", xml(program_sddl)),
        );
        line(8, "</CreateFolder>");
        line(6, "</Component>");
    }
    if helper_ships {
        line(
            6,
            &format!(
                "<Component Id=\"UpdatePolicyDefault\" Directory=\"InstallDir\" Guid=\"{}\" Bitness=\"always64\">",
                component_guid("UpdatePolicyDefault")
            ),
        );
        line(
            8,
            &format!(
                "<RegistryValue Root=\"HKLM\" Key=\"{}\" Name=\"UpdatePolicy\" Type=\"string\" Value=\"[UPDATES]\" KeyPath=\"yes\" />",
                xml(&registry_key)
            ),
        );
        line(
            8,
            &format!(
                "<RegistryValue Root=\"HKLM\" Key=\"{}\" Name=\"{}\" Type=\"string\" Value=\"{}\" />",
                xml(&registry_key),
                seaworthy_updater::MSI_RELEASE_VALUE,
                xml(&versions.msi_release)
            ),
        );
        line(6, "</Component>");
        // Only when SERVER is set: no empty value stands in for "unset".
        line(
            6,
            &format!(
                "<Component Id=\"UpdateServer\" Directory=\"InstallDir\" Guid=\"{}\" Bitness=\"always64\" Condition=\"SERVER\">",
                component_guid("UpdateServer")
            ),
        );
        line(
            8,
            &format!(
                "<RegistryValue Root=\"HKLM\" Key=\"{}\" Name=\"Server\" Type=\"string\" Value=\"[SERVER]\" KeyPath=\"yes\" />",
                xml(&registry_key)
            ),
        );
        line(6, "</Component>");
    }
    // Windows Error Reporting leaves these programs alone: a value per
    // executable under ExcludedApplications, as WerAddExcludedApplication
    // writes it (REG_DWORD 1 named for the executable), in HKLM for a
    // machine-wide install and HKCU for a per-user one (HKMU follows the
    // install's context). The value names an executable file name, not a
    // path: Windows matches every program of that name.
    let wer_root = match options.install_scope {
        InstallScope::Machine => "HKLM",
        InstallScope::User | InstallScope::Either => "HKMU",
    };
    for executable in &options.wer_exclude {
        let name = format!("{executable}.exe");
        line(
            6,
            &format!(
                "<Component Id=\"{}\" Directory=\"InstallDir\" Guid=\"{}\" Bitness=\"always64\">",
                identifier("WerExclude", executable, 0),
                component_guid(&format!("WerExclude\0{executable}"))
            ),
        );
        line(
            8,
            &format!(
                "<RegistryValue Root=\"{wer_root}\" Key=\"{WER_EXCLUDED_KEY}\" Name=\"{}\" Type=\"integer\" Value=\"1\" KeyPath=\"yes\" />",
                xml(&name)
            ),
        );
        line(6, "</Component>");
    }
    // The install directory on PATH, appended (never ahead of the system's
    // own directories) and taken out again on uninstall: the system PATH
    // for a machine-wide install, the user's for a per-user one. WiX's
    // Environment/@System is fixed at build time, so a package for either
    // scope carries both, each conditioned on the scope the install runs
    // in (ALLUSERS is 1 or empty once Windows Installer has chosen).
    if options.path {
        let entries: &[(&str, &str, Option<&str>)] = match options.install_scope {
            InstallScope::Machine => &[("PathMachine", "yes", None)],
            InstallScope::User => &[("PathUser", "no", None)],
            InstallScope::Either => &[
                ("PathMachine", "yes", Some("ALLUSERS = 1")),
                ("PathUser", "no", Some("NOT ALLUSERS")),
            ],
        };
        for (component, system, condition) in entries {
            let condition = condition
                .map(|c| format!(" Condition=\"{c}\""))
                .unwrap_or_default();
            line(
                6,
                &format!(
                    "<Component Id=\"{component}\" Directory=\"InstallDir\" Guid=\"{}\" Bitness=\"always64\"{condition}>",
                    component_guid(component)
                ),
            );
            // No file or registry value of its own: the directory is the
            // key path, which ICE18 wants listed in CreateFolder.
            line(8, "<CreateFolder />");
            line(
                8,
                &format!(
                    "<Environment Id=\"{component}\" Name=\"PATH\" Value=\"[InstallDir]\" Action=\"set\" Part=\"last\" System=\"{system}\" />"
                ),
            );
            line(6, "</Component>");
        }
    }
    if !shortcuts.is_empty() {
        let target = launcher_id.ok_or_else(|| {
            DistError::Config(format!(
                "product {id}'s Windows layout has no launcher for its shortcuts"
            ))
        })?;
        let icon = if layout.icon.is_some() {
            " Icon=\"ProductIcon.ico\""
        } else {
            ""
        };
        // `Shortcut.Description` holds 255 characters (ASCII dots: one
        // byte in the package's UTF-8 code page).
        let description = if product.description.chars().count() > 255 {
            let mut cut: String = product.description.chars().take(252).collect();
            cut.push_str("...");
            cut
        } else {
            product.description.clone()
        };
        for (shortcut, folder) in &shortcuts {
            line(
                6,
                &format!(
                    "<Component Id=\"{shortcut}\" Directory=\"{folder}\" Guid=\"{}\" Bitness=\"always64\">",
                    component_guid(shortcut)
                ),
            );
            line(
                8,
                &format!(
                    "<Shortcut Id=\"{shortcut}\" Name=\"{}\" Description=\"{}\" Target=\"[#{target}]\" WorkingDirectory=\"InstallDir\"{icon} />",
                    xml(&product.display_name),
                    xml(&description)
                ),
            );
            line(
                8,
                &format!(
                    "<RegistryValue Root=\"HKCU\" Key=\"{}\" Name=\"{shortcut}\" Type=\"integer\" Value=\"1\" KeyPath=\"yes\" />",
                    xml(&registry_key)
                ),
            );
            line(6, "</Component>");
        }
    }
    // The file types: each its ProgID with its document icon and verbs,
    // offered for each extension (OpenWithProgids), and an owner's the
    // extension's default, content type and MIME database entry. Plain
    // HKCR registry values, which Windows Installer writes under
    // HKLM\Software\Classes for a machine-wide install and
    // HKCU\Software\Classes for a per-user one: what WiX's non-advertised
    // <ProgId> compiles to (Compiler_Package.cs ParseProgIdElement), so the
    // ProgId, Extension, Verb and MIME tables (advertising) stay empty.
    if !product.file_types.is_empty() {
        let gui = gui_launcher_id.clone().ok_or_else(|| {
            DistError::Config(format!(
                "product {id}'s Windows layout has no gui launcher for its file types"
            ))
        })?;
        for (n, ft) in product.file_types.iter().enumerate() {
            let progid = ft.progid.as_deref().ok_or_else(|| {
                DistError::Config(format!("product.{id}.file-types[{n}]: no progid"))
            })?;
            let icon = file_ids
                .iter()
                .find(|(path, role, _)| {
                    *role == Role::DocumentIcon && path.ends_with(&format!("\\{progid}.ico"))
                })
                .map(|(_, _, file)| file.clone())
                .ok_or_else(|| {
                    DistError::Config(format!(
                        "product {id}'s Windows layout has no document icon for {progid}"
                    ))
                })?;
            let component = format!("FileType{n:03}");
            line(
                6,
                &format!(
                    "<Component Id=\"{component}\" Directory=\"InstallDir\" Guid=\"{}\" Bitness=\"always64\">",
                    component_guid(&format!("FileType\0{progid}"))
                ),
            );
            line(8, &class_value(progid, None, &ft.name, true));
            line(
                8,
                &class_value(
                    &format!("{progid}\\DefaultIcon"),
                    None,
                    &format!("\"[#{icon}]\",0"),
                    false,
                ),
            );
            let verbs = ft.verbs();
            line(
                8,
                &class_value(
                    &format!("{progid}\\shell"),
                    None,
                    &ft.default_verb().id,
                    false,
                ),
            );
            for verb in &verbs {
                let key = format!("{progid}\\shell\\{}", verb.id);
                line(8, &class_value(&key, None, &verb.label, false));
                line(
                    8,
                    &class_value(
                        &format!("{key}\\command"),
                        None,
                        &verb_command(&gui, verb, "\"%1\""),
                        false,
                    ),
                );
            }
            for extension in &ft.extensions {
                // The shell reads OpenWithProgids' value names alone; the
                // data is the type's name, since Windows Installer writes
                // no empty string.
                line(
                    8,
                    &class_value(
                        &format!(".{extension}\\OpenWithProgids"),
                        Some(progid),
                        &ft.name,
                        false,
                    ),
                );
                if ft.role == crate::config::FileTypeRole::Owner {
                    line(
                        8,
                        &class_value(&format!(".{extension}"), None, progid, false),
                    );
                    line(
                        8,
                        &class_value(
                            &format!(".{extension}"),
                            Some("Content Type"),
                            &ft.mime_type,
                            false,
                        ),
                    );
                }
            }
            if let (crate::config::FileTypeRole::Owner, Some(first)) =
                (ft.role, ft.extensions.first())
            {
                line(
                    8,
                    &class_value(
                        &format!("MIME\\Database\\Content Type\\{}", ft.mime_type),
                        Some("Extension"),
                        &format!(".{first}"),
                        false,
                    ),
                );
            }
            line(6, "</Component>");
        }
    }
    // The folder verbs, under the classes Explorer reads them from: one
    // component, named for the menu entry's id in a namespace every program
    // shares.
    if let Some(desktop) = product
        .desktop
        .as_ref()
        .filter(|d| !d.folder_verbs.is_empty())
    {
        let gui = gui_launcher_id.ok_or_else(|| {
            DistError::Config(format!(
                "product {id}'s Windows layout has no gui launcher for its folder verbs"
            ))
        })?;
        line(
            6,
            &format!(
                "<Component Id=\"FolderVerbs\" Directory=\"InstallDir\" Guid=\"{}\" Bitness=\"always64\">",
                component_guid("FolderVerbs")
            ),
        );
        let app_id = desktop.app_id(config, id);
        let mut key_path = true;
        for verb in &desktop.folder_verbs {
            for (class, folder) in FOLDER_CLASSES {
                let key = format!("{class}\\shell\\{app_id}-{}", verb.id);
                line(8, &class_value(&key, None, &verb.label, key_path));
                key_path = false;
                line(
                    8,
                    &class_value(&key, Some("Icon"), &format!("\"[#{gui}]\",0"), false),
                );
                line(
                    8,
                    &class_value(
                        &format!("{key}\\command"),
                        None,
                        &verb_command(&gui, verb, folder),
                        false,
                    ),
                );
            }
        }
        line(6, "</Component>");
    }
    line(4, "</Feature>");
    line(2, "</Package>");
    line(0, "</Wix>");
    Ok(w)
}

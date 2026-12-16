use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::analyzer::SymbolAllowRule;
use crate::isa::{parse_feature_list, IsaFeature, TargetArch, TargetProfile};

/// Typed error returned while parsing an `isa-audit.toml` policy configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    /// 1-based line number where the error occurred.
    pub line: usize,
    /// Human-readable error description.
    pub message: String,
}

impl ConfigError {
    fn new(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for ConfigError {}

/// A user-defined fleet compatibility profile declared via `[profiles.<name>]` in `isa-audit.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomProfile {
    /// Canonical lowercase profile name.
    pub name: String,
    /// Target CPU architecture (inferred from `extends` or set via `arch`).
    pub arch: TargetArch,
    /// Optional parent profile ID (built-in or another custom profile).
    pub extends: Option<String>,
    /// Human-readable description shown by `isa-audit profiles` and `isa-audit explain`.
    pub description: String,
    /// Features explicitly added on top of the parent profile (or baseline).
    pub allow: BTreeSet<IsaFeature>,
    /// Features explicitly removed from the parent profile (or baseline extensions).
    pub forbid: BTreeSet<IsaFeature>,
    /// Resolved complete set of allowed ISA features (including the architecture baseline).
    pub allowed_features: BTreeSet<IsaFeature>,
}

impl CustomProfile {
    /// Returns all ISA extensions of `self.arch` disallowed by this custom profile.
    pub fn forbidden_features(&self) -> BTreeSet<IsaFeature> {
        IsaFeature::ALL_EXTENSIONS
            .iter()
            .copied()
            .filter(|f| f.arch() == self.arch && !self.allowed_features.contains(f))
            .collect()
    }
}

/// Policy configuration parsed from an `isa-audit.toml` file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyConfig {
    /// Optional built-in target microarchitecture profile (`target = "x86-64-v2"`).
    pub target: Option<TargetProfile>,
    /// Optional custom target profile name declared in `[profiles.<name>]`.
    pub custom_target: Option<String>,
    /// When `true`, `target = "host"` (or `"native"`) resolves dynamically to the running CPU.
    pub host_target: bool,
    /// Globally allowed feature exceptions (`allow = ["aes", "pclmulqdq"]`).
    pub allow: BTreeSet<IsaFeature>,
    /// Explicitly forbidden features (`forbid = ["avx512f"]`).
    pub forbid: BTreeSet<IsaFeature>,
    /// Optional executable section filter (`section = ".text"`).
    pub section: Option<String>,
    /// Optional maximum detailed findings retained (`max_findings = 50`).
    pub max_findings: Option<usize>,
    /// Glob exclusion patterns for directory walks (`exclude = ["*.debug", "tests/*"]`).
    pub exclude: Vec<String>,
    /// Optional toggle to suppress violations inside `STT_GNU_IFUNC` symbols (`ignore_ifunc = true`).
    pub ignore_ifunc: Option<bool>,
    /// Optional path to a saved `isa-audit` JSON baseline snapshot used by `check` to suppress pre-existing violations.
    pub baseline: Option<String>,
    /// Scoped per-symbol allowlist rules from `[allow_symbols]`.
    pub allow_symbols: Vec<SymbolAllowRule>,
    /// User-defined named fleet profiles declared via `[profiles.<name>]`.
    pub profiles: BTreeMap<String, CustomProfile>,
}

impl PolicyConfig {
    /// Parses a zero-dependency TOML policy document with 1-based line diagnostics.
    pub fn parse(src: &str) -> Result<Self, ConfigError> {
        let stripped = src.strip_prefix('\u{feff}').unwrap_or(src);
        let mut parser = TomlParser::new(stripped);
        parser.parse_document()
    }

    /// Reads and parses a TOML policy configuration file from disk.
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config '{}': {e}", path.display()))?;
        Self::parse(&raw).map_err(|e| format!("invalid config '{}': {e}", path.display()))
    }

    /// Looks up a custom profile by name (case-insensitive).
    pub fn get_custom_profile(&self, name: &str) -> Option<&CustomProfile> {
        let norm = name.trim().to_ascii_lowercase();
        self.profiles.get(&norm)
    }

    /// Returns true if a built-in, custom, or `host` target profile is configured.
    pub fn has_target(&self) -> bool {
        self.target.is_some() || self.custom_target.is_some() || self.host_target
    }

    /// Resolves `baseline` relative to the directory containing `config_path` when it is relative.
    pub fn resolve_baseline_path(&self, config_path: &Path) -> Option<PathBuf> {
        let raw = self.baseline.as_deref()?;
        let p = Path::new(raw);
        if p.is_absolute() {
            Some(p.to_path_buf())
        } else {
            let parent = config_path
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            Some(parent.join(p))
        }
    }
}

/// Returns a valid, commented starter `isa-audit.toml` template generated by `isa-audit init`.
pub fn render_starter_config() -> &'static str {
    "\
# isa-audit policy configuration
# Usage:
#   isa-audit check  -c isa-audit.toml ./path/to/binary
#   isa-audit matrix -c isa-audit.toml ./path/to/binary
#   isa-audit profiles -c isa-audit.toml

# Default target profile (built-in or a custom [profiles.<name>] defined below).
target = \"prod-fleet\"

# Maximum detailed violation records retained per binary.
max_findings = 50

# Directory walk exclusion globs (*, ?, **).
exclude = [\"*.debug\", \"*.dSYM/**\", \"tests/**\"]

# Suppress violations inside ELF STT_GNU_IFUNC runtime-dispatched symbols.
ignore_ifunc = true

# Optional saved JSON snapshot used by `isa-audit check` to suppress pre-existing
# violations (resolved relative to this config file's directory).
# baseline = \"isa-baseline.json\"

# Custom fleet profile extending a built-in tier with allow/forbid overrides.
# Inspect with: isa-audit explain prod-fleet -c isa-audit.toml
[profiles.prod-fleet]
extends = \"x86-64-v3\"
allow = [\"sha\"]
forbid = [\"avx512\"]
description = \"Production x86-64-v3 fleet with SHA-NI\"

# Scoped per-symbol exemptions for runtime CPU-dispatched kernels.
# Use \"*\" to exempt all extensions, or list specific feature IDs.
[allow_symbols]
\"*_avx2\" = [\"avx\", \"avx2\", \"fma3\"]
\"dispatch_*\" = \"*\"
"
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Section {
    Root,
    AllowSymbols,
    Profile(String),
}

#[derive(Debug, Clone)]
struct RawCustomProfile {
    header_line: usize,
    extends: Option<(usize, String)>,
    arch: Option<(usize, TargetArch)>,
    description: Option<String>,
    allow: Vec<(usize, IsaFeature)>,
    forbid: Vec<(usize, IsaFeature)>,
    seen_keys: BTreeSet<String>,
}

impl RawCustomProfile {
    fn new(header_line: usize) -> Self {
        Self {
            header_line,
            extends: None,
            arch: None,
            description: None,
            allow: Vec::new(),
            forbid: Vec::new(),
            seen_keys: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Str(String),
    Bool(bool),
    Int(usize),
    Array(Vec<(usize, String)>),
}

struct TomlParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
}

impl<'a> TomlParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_hws(&mut self) {
        while let Some(b) = self.peek() {
            if b == b' ' || b == b'\t' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn skip_comment_to_eol(&mut self) {
        while let Some(b) = self.peek() {
            if b == b'\n' {
                break;
            }
            self.pos += 1;
        }
    }

    fn skip_ws_and_comments(&mut self) {
        while let Some(b) = self.peek() {
            match b {
                b' ' | b'\t' | b'\r' => self.pos += 1,
                b'\n' => {
                    self.pos += 1;
                    self.line += 1;
                }
                b'#' => self.skip_comment_to_eol(),
                _ => break,
            }
        }
    }

    fn expect_eol_or_comment(&mut self) -> Result<(), ConfigError> {
        self.skip_hws();
        match self.peek() {
            None => Ok(()),
            Some(b'#') => {
                self.skip_comment_to_eol();
                if self.peek() == Some(b'\n') {
                    self.pos += 1;
                    self.line += 1;
                }
                Ok(())
            }
            Some(b'\r') => {
                self.pos += 1;
                if self.peek() == Some(b'\n') {
                    self.pos += 1;
                    self.line += 1;
                }
                Ok(())
            }
            Some(b'\n') => {
                self.pos += 1;
                self.line += 1;
                Ok(())
            }
            Some(other) => Err(ConfigError::new(
                self.line,
                format!(
                    "unexpected trailing character '{}' at end of line",
                    other as char
                ),
            )),
        }
    }

    fn parse_document(&mut self) -> Result<PolicyConfig, ConfigError> {
        let mut cfg = PolicyConfig::default();
        let mut section = Section::Root;
        let mut seen_root_keys: BTreeSet<String> = BTreeSet::new();
        let mut seen_sym_keys: BTreeSet<String> = BTreeSet::new();
        let mut seen_allow_symbols_table = false;
        let mut raw_target: Option<(usize, String)> = None;
        let mut raw_profiles: BTreeMap<String, RawCustomProfile> = BTreeMap::new();

        loop {
            self.skip_ws_and_comments();
            let Some(b) = self.peek() else {
                break;
            };

            let key_line = self.line;
            if b == b'[' {
                section =
                    self.parse_table_header(&mut seen_allow_symbols_table, &mut raw_profiles)?;
                self.expect_eol_or_comment()?;
                continue;
            }

            let key = self.parse_key()?;
            self.skip_hws();
            if self.peek() != Some(b'=') {
                return Err(ConfigError::new(
                    key_line,
                    format!("expected '=' after key '{key}'"),
                ));
            }
            self.pos += 1;
            self.skip_hws();

            let val_line = self.line;
            let value = self.parse_value()?;
            self.expect_eol_or_comment()?;

            match &section {
                Section::Root => {
                    if !seen_root_keys.insert(key.clone()) {
                        return Err(ConfigError::new(
                            key_line,
                            format!("duplicate top-level key '{key}'"),
                        ));
                    }
                    self.apply_root_entry(
                        &mut cfg,
                        &mut raw_target,
                        &key,
                        value,
                        key_line,
                        val_line,
                    )?;
                }
                Section::AllowSymbols => {
                    if key.trim().is_empty() {
                        return Err(ConfigError::new(
                            key_line,
                            "empty symbol pattern in [allow_symbols]",
                        ));
                    }
                    if !seen_sym_keys.insert(key.clone()) {
                        return Err(ConfigError::new(
                            key_line,
                            format!("duplicate pattern '{key}' in [allow_symbols]"),
                        ));
                    }
                    let rule = parse_symbol_rule_value(key, value, val_line)?;
                    cfg.allow_symbols.push(rule);
                }
                Section::Profile(prof_name) => {
                    let entry = raw_profiles
                        .get_mut(prof_name)
                        .expect("profile table registered before entries");
                    if !entry.seen_keys.insert(key.clone()) {
                        return Err(ConfigError::new(
                            key_line,
                            format!("duplicate key '{key}' in [profiles.{prof_name}]"),
                        ));
                    }
                    apply_profile_entry(prof_name, entry, &key, value, key_line, val_line)?;
                }
            }
        }

        cfg.profiles = resolve_custom_profiles(&raw_profiles)?;

        if let Some((target_line, target_name)) = raw_target {
            if crate::host::is_host_target_name(&target_name) {
                cfg.host_target = true;
            } else if let Ok(builtin) = TargetProfile::from_str(&target_name) {
                cfg.target = Some(builtin);
            } else {
                let norm = target_name.trim().to_ascii_lowercase();
                if cfg.profiles.contains_key(&norm) {
                    cfg.custom_target = Some(norm);
                } else {
                    let err_msg = TargetProfile::from_str(&target_name).unwrap_err();
                    return Err(ConfigError::new(target_line, err_msg));
                }
            }
        }

        Ok(cfg)
    }

    fn parse_table_header(
        &mut self,
        seen_allow_symbols_table: &mut bool,
        raw_profiles: &mut BTreeMap<String, RawCustomProfile>,
    ) -> Result<Section, ConfigError> {
        let start_line = self.line;
        self.pos += 1; // consume '['
        self.skip_hws();
        let name = self.parse_key()?;
        self.skip_hws();

        if self.peek() == Some(b'.') {
            self.pos += 1; // consume '.'
            self.skip_hws();
            let sub = self.parse_key()?;
            self.skip_hws();
            if self.peek() == Some(b'.') {
                return Err(ConfigError::new(
                    start_line,
                    format!(
                        "nested table '[{name}.{sub}...]' is not supported (expected [profiles.<name>])"
                    ),
                ));
            }
            if self.peek() != Some(b']') {
                return Err(ConfigError::new(
                    start_line,
                    format!("unterminated table header '[{name}.{sub}' (expected ']')"),
                ));
            }
            self.pos += 1; // consume ']'
            if name != "profiles" {
                return Err(ConfigError::new(
                    start_line,
                    format!(
                        "unknown table '[{name}.{sub}]' (only [allow_symbols] and [profiles.<name>] are supported)"
                    ),
                ));
            }
            let trimmed = sub.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('-')
                || trimmed.chars().any(char::is_whitespace)
            {
                return Err(ConfigError::new(
                    start_line,
                    format!(
                        "invalid custom profile name '{sub}' (must be non-empty, contain no whitespace, and not start with '-')"
                    ),
                ));
            }
            let norm = trimmed.to_ascii_lowercase();
            if let Ok(builtin) = TargetProfile::from_str(&norm) {
                return Err(ConfigError::new(
                    start_line,
                    format!(
                        "custom profile '{trimmed}' collides with built-in target profile '{}'",
                        builtin.id()
                    ),
                ));
            }
            if raw_profiles.contains_key(&norm) {
                return Err(ConfigError::new(
                    start_line,
                    format!("duplicate [profiles.{norm}] table header"),
                ));
            }
            raw_profiles.insert(norm.clone(), RawCustomProfile::new(start_line));
            return Ok(Section::Profile(norm));
        }

        if self.peek() != Some(b']') {
            return Err(ConfigError::new(
                start_line,
                format!("unterminated table header '[{name}' (expected ']')"),
            ));
        }
        self.pos += 1; // consume ']'
        match name.as_str() {
            "allow_symbols" => {
                if *seen_allow_symbols_table {
                    return Err(ConfigError::new(
                        start_line,
                        "duplicate [allow_symbols] table header",
                    ));
                }
                *seen_allow_symbols_table = true;
                Ok(Section::AllowSymbols)
            }
            "profiles" => Err(ConfigError::new(
                start_line,
                "table '[profiles]' requires a profile name (use [profiles.<name>])",
            )),
            other => Err(ConfigError::new(
                start_line,
                format!(
                    "unknown table '[{other}]' (only [allow_symbols] and [profiles.<name>] are supported)"
                ),
            )),
        }
    }

    fn parse_key(&mut self) -> Result<String, ConfigError> {
        match self.peek() {
            Some(b'"') => self.parse_basic_string(),
            Some(b'\'') => self.parse_literal_string(),
            Some(_) => {
                let start = self.pos;
                while let Some(b) = self.peek() {
                    if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                if self.pos == start {
                    return Err(ConfigError::new(
                        self.line,
                        "expected key name (bare identifier or quoted string)",
                    ));
                }
                Ok(self.src[start..self.pos].to_string())
            }
            None => Err(ConfigError::new(self.line, "unexpected end of file")),
        }
    }

    fn parse_value(&mut self) -> Result<Value, ConfigError> {
        match self.peek() {
            Some(b'"') => Ok(Value::Str(self.parse_basic_string()?)),
            Some(b'\'') => Ok(Value::Str(self.parse_literal_string()?)),
            Some(b'[') => Ok(Value::Array(self.parse_string_array()?)),
            Some(b't') | Some(b'f') => Ok(Value::Bool(self.parse_bool()?)),
            Some(b) if b.is_ascii_digit() || b == b'+' || b == b'-' => {
                Ok(Value::Int(self.parse_usize()?))
            }
            Some(b'\n') | Some(b'\r') | Some(b'#') | None => {
                Err(ConfigError::new(self.line, "missing value after '='"))
            }
            Some(other) => Err(ConfigError::new(
                self.line,
                format!("unexpected value starting with '{}'", other as char),
            )),
        }
    }

    fn parse_basic_string(&mut self) -> Result<String, ConfigError> {
        let start_line = self.line;
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let ch = self.src[self.pos..].chars().next().unwrap();
            self.pos += ch.len_utf8();
            match ch {
                '"' => return Ok(out),
                '\n' | '\r' => {
                    return Err(ConfigError::new(start_line, "unterminated string literal"));
                }
                '\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err(ConfigError::new(start_line, "unterminated escape sequence"));
                    }
                    let esc = self.src[self.pos..].chars().next().unwrap();
                    self.pos += esc.len_utf8();
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000C}'),
                        'u' => {
                            let Some(hex_bytes) = self.bytes.get(self.pos..self.pos + 4) else {
                                return Err(ConfigError::new(
                                    start_line,
                                    "incomplete \\uXXXX unicode escape",
                                ));
                            };
                            if !hex_bytes.iter().all(|b| b.is_ascii_hexdigit()) {
                                return Err(ConfigError::new(
                                    start_line,
                                    "invalid unicode escape (expected 4 ASCII hex digits after \\u)",
                                ));
                            }
                            let hex = &self.src[self.pos..self.pos + 4];
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                ConfigError::new(
                                    start_line,
                                    format!("invalid unicode escape '\\u{hex}'"),
                                )
                            })?;
                            let decoded = char::from_u32(code).ok_or_else(|| {
                                ConfigError::new(
                                    start_line,
                                    format!("invalid unicode scalar '\\u{hex}'"),
                                )
                            })?;
                            out.push(decoded);
                            self.pos += 4;
                        }
                        other => {
                            return Err(ConfigError::new(
                                start_line,
                                format!("unsupported escape sequence '\\{other}'"),
                            ));
                        }
                    }
                }
                other => out.push(other),
            }
        }
        Err(ConfigError::new(start_line, "unterminated string literal"))
    }

    fn parse_literal_string(&mut self) -> Result<String, ConfigError> {
        let start_line = self.line;
        self.pos += 1; // opening '\''
        let start = self.pos;
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'\'' => {
                    let s = self.src[start..self.pos].to_string();
                    self.pos += 1;
                    return Ok(s);
                }
                b'\n' | b'\r' => {
                    return Err(ConfigError::new(
                        start_line,
                        "unterminated single-quoted string literal",
                    ));
                }
                _ => self.pos += 1,
            }
        }
        Err(ConfigError::new(
            start_line,
            "unterminated single-quoted string literal",
        ))
    }

    fn parse_string_array(&mut self) -> Result<Vec<(usize, String)>, ConfigError> {
        let open_line = self.line;
        self.pos += 1; // consume '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            let item_line = self.line;
            match self.peek() {
                None => {
                    return Err(ConfigError::new(
                        open_line,
                        "unterminated array (expected ']')",
                    ));
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(items);
                }
                Some(b'"') => items.push((item_line, self.parse_basic_string()?)),
                Some(b'\'') => items.push((item_line, self.parse_literal_string()?)),
                Some(other) => {
                    return Err(ConfigError::new(
                        self.line,
                        format!(
                            "expected string element in array, found '{}'",
                            other as char
                        ),
                    ));
                }
            }
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(items);
                }
                None => {
                    return Err(ConfigError::new(
                        open_line,
                        "unterminated array (expected ']')",
                    ));
                }
                Some(other) => {
                    return Err(ConfigError::new(
                        self.line,
                        format!("expected ',' or ']' in array, found '{}'", other as char),
                    ));
                }
            }
        }
    }

    fn parse_bool(&mut self) -> Result<bool, ConfigError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphabetic() {
                self.pos += 1;
            } else {
                break;
            }
        }
        match &self.src[start..self.pos] {
            "true" => Ok(true),
            "false" => Ok(false),
            other => Err(ConfigError::new(
                self.line,
                format!("invalid boolean value '{other}' (expected true or false)"),
            )),
        }
    }

    fn parse_usize(&mut self) -> Result<usize, ConfigError> {
        let start = self.pos;
        if matches!(self.peek(), Some(b'+') | Some(b'-')) {
            self.pos += 1;
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let raw = &self.src[start..self.pos];
        if raw.starts_with('-') {
            return Err(ConfigError::new(
                self.line,
                format!("invalid negative integer '{raw}' (expected non-negative integer)"),
            ));
        }
        let cleaned = raw.trim_start_matches('+').replace('_', "");
        if cleaned.is_empty() || raw.starts_with('_') || raw.ends_with('_') || raw.contains("__") {
            return Err(ConfigError::new(
                self.line,
                format!("invalid integer '{raw}'"),
            ));
        }
        cleaned
            .parse::<usize>()
            .map_err(|_| ConfigError::new(self.line, format!("invalid integer '{raw}'")))
    }

    fn apply_root_entry(
        &self,
        cfg: &mut PolicyConfig,
        raw_target: &mut Option<(usize, String)>,
        key: &str,
        value: Value,
        key_line: usize,
        val_line: usize,
    ) -> Result<(), ConfigError> {
        match key {
            "target" => match value {
                Value::Str(s) => {
                    if s.trim().is_empty() {
                        return Err(ConfigError::new(
                            val_line,
                            "key 'target' cannot be an empty string",
                        ));
                    }
                    *raw_target = Some((val_line, s));
                    Ok(())
                }
                _ => Err(ConfigError::new(
                    val_line,
                    "key 'target' expects a profile string (e.g. \"x86-64-v2\")",
                )),
            },
            "allow" => match value {
                Value::Array(items) => {
                    for (item_line, item) in items {
                        let parsed = parse_feature_list(&item)
                            .map_err(|e| ConfigError::new(item_line, e))?;
                        cfg.allow.extend(parsed);
                    }
                    Ok(())
                }
                _ => Err(ConfigError::new(
                    val_line,
                    "key 'allow' expects an array of ISA feature strings",
                )),
            },
            "forbid" => match value {
                Value::Array(items) => {
                    for (item_line, item) in items {
                        let parsed = parse_feature_list(&item)
                            .map_err(|e| ConfigError::new(item_line, e))?;
                        cfg.forbid.extend(parsed);
                    }
                    Ok(())
                }
                _ => Err(ConfigError::new(
                    val_line,
                    "key 'forbid' expects an array of ISA feature strings",
                )),
            },
            "section" => match value {
                Value::Str(s) => {
                    if s.trim().is_empty() {
                        return Err(ConfigError::new(
                            val_line,
                            "key 'section' cannot be an empty string",
                        ));
                    }
                    cfg.section = Some(s);
                    Ok(())
                }
                _ => Err(ConfigError::new(
                    val_line,
                    "key 'section' expects a section name string (e.g. \".text\")",
                )),
            },
            "max_findings" => match value {
                Value::Int(n) => {
                    cfg.max_findings = Some(n);
                    Ok(())
                }
                _ => Err(ConfigError::new(
                    val_line,
                    "key 'max_findings' expects a non-negative integer",
                )),
            },
            "exclude" => match value {
                Value::Array(items) => {
                    for (item_line, item) in items {
                        if item.trim().is_empty() {
                            return Err(ConfigError::new(
                                item_line,
                                "key 'exclude' entries cannot be empty strings",
                            ));
                        }
                        cfg.exclude.push(item);
                    }
                    Ok(())
                }
                _ => Err(ConfigError::new(
                    val_line,
                    "key 'exclude' expects an array of glob strings",
                )),
            },
            "ignore_ifunc" => match value {
                Value::Bool(b) => {
                    cfg.ignore_ifunc = Some(b);
                    Ok(())
                }
                _ => Err(ConfigError::new(
                    val_line,
                    "key 'ignore_ifunc' expects a boolean (true or false)",
                )),
            },
            "baseline" => match value {
                Value::Str(s) => {
                    if s.trim().is_empty() {
                        return Err(ConfigError::new(
                            val_line,
                            "key 'baseline' cannot be an empty string",
                        ));
                    }
                    cfg.baseline = Some(s);
                    Ok(())
                }
                _ => Err(ConfigError::new(
                    val_line,
                    "key 'baseline' expects a JSON snapshot path string (e.g. \"baseline.json\")",
                )),
            },
            other => Err(ConfigError::new(
                key_line,
                format!(
                    "unknown config key '{other}' (expected target, allow, forbid, section, max_findings, exclude, ignore_ifunc, or baseline)"
                ),
            )),
        }
    }
}

fn apply_profile_entry(
    prof_name: &str,
    raw: &mut RawCustomProfile,
    key: &str,
    value: Value,
    key_line: usize,
    val_line: usize,
) -> Result<(), ConfigError> {
    match key {
        "extends" => match value {
            Value::Str(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return Err(ConfigError::new(
                        val_line,
                        format!("key 'extends' in [profiles.{prof_name}] cannot be empty"),
                    ));
                }
                raw.extends = Some((val_line, trimmed.to_string()));
                Ok(())
            }
            _ => Err(ConfigError::new(
                val_line,
                format!("key 'extends' in [profiles.{prof_name}] expects a profile name string"),
            )),
        },
        "arch" => match value {
            Value::Str(s) => {
                let arch = TargetArch::from_str(&s).map_err(|e| ConfigError::new(val_line, e))?;
                raw.arch = Some((val_line, arch));
                Ok(())
            }
            _ => Err(ConfigError::new(
                val_line,
                format!(
                    "key 'arch' in [profiles.{prof_name}] expects an architecture string (x86-64, aarch64, or riscv64)"
                ),
            )),
        },
        "description" => match value {
            Value::Str(s) => {
                raw.description = Some(s);
                Ok(())
            }
            _ => Err(ConfigError::new(
                val_line,
                format!("key 'description' in [profiles.{prof_name}] expects a string"),
            )),
        },
        "allow" => match value {
            Value::Array(items) => {
                for (item_line, item) in items {
                    let parsed =
                        parse_feature_list(&item).map_err(|e| ConfigError::new(item_line, e))?;
                    for feat in parsed {
                        raw.allow.push((item_line, feat));
                    }
                }
                Ok(())
            }
            _ => Err(ConfigError::new(
                val_line,
                format!(
                    "key 'allow' in [profiles.{prof_name}] expects an array of ISA feature strings"
                ),
            )),
        },
        "forbid" => match value {
            Value::Array(items) => {
                for (item_line, item) in items {
                    let parsed =
                        parse_feature_list(&item).map_err(|e| ConfigError::new(item_line, e))?;
                    for feat in parsed {
                        raw.forbid.push((item_line, feat));
                    }
                }
                Ok(())
            }
            _ => Err(ConfigError::new(
                val_line,
                format!(
                    "key 'forbid' in [profiles.{prof_name}] expects an array of ISA feature strings"
                ),
            )),
        },
        other => Err(ConfigError::new(
            key_line,
            format!(
                "unknown key '{other}' in [profiles.{prof_name}] (expected extends, arch, allow, forbid, or description)"
            ),
        )),
    }
}

fn resolve_one_profile(
    name: &str,
    raw_map: &BTreeMap<String, RawCustomProfile>,
    resolved: &mut BTreeMap<String, CustomProfile>,
    visiting: &mut Vec<String>,
) -> Result<(), ConfigError> {
    if resolved.contains_key(name) {
        return Ok(());
    }
    let raw = &raw_map[name];
    if let Some(cycle_pos) = visiting.iter().position(|n| n == name) {
        let mut chain: Vec<&str> = visiting[cycle_pos..].iter().map(String::as_str).collect();
        chain.push(name);
        return Err(ConfigError::new(
            raw.extends
                .as_ref()
                .map_or(raw.header_line, |(line, _)| *line),
            format!(
                "cyclic profile inheritance in [profiles.{name}]: {}",
                chain.join(" -> ")
            ),
        ));
    }

    visiting.push(name.to_string());

    let (arch, mut allowed_features, extends_canonical) = match &raw.extends {
        Some((ext_line, parent_raw)) => {
            if let Ok(builtin) = TargetProfile::from_str(parent_raw) {
                (
                    builtin.arch(),
                    builtin.allowed_features(),
                    Some(builtin.id().to_string()),
                )
            } else {
                let parent_norm = parent_raw.to_ascii_lowercase();
                if !raw_map.contains_key(&parent_norm) {
                    return Err(ConfigError::new(
                        *ext_line,
                        format!("unknown parent profile '{parent_raw}' in [profiles.{name}]"),
                    ));
                }
                resolve_one_profile(&parent_norm, raw_map, resolved, visiting)?;
                let parent = &resolved[&parent_norm];
                (
                    parent.arch,
                    parent.allowed_features.clone(),
                    Some(parent.name.clone()),
                )
            }
        }
        None => match raw.arch {
            Some((_, explicit_arch)) => (
                explicit_arch,
                BTreeSet::from([explicit_arch.baseline_feature()]),
                None,
            ),
            None => {
                return Err(ConfigError::new(
                    raw.header_line,
                    format!(
                        "custom profile [profiles.{name}] must specify either 'extends' or 'arch'"
                    ),
                ));
            }
        },
    };

    if let Some((arch_line, explicit_arch)) = raw.arch {
        if explicit_arch != arch {
            return Err(ConfigError::new(
                arch_line,
                format!(
                    "architecture mismatch in [profiles.{name}]: arch '{explicit_arch}' conflicts with parent profile architecture '{arch}'"
                ),
            ));
        }
    }

    let mut allow_set = BTreeSet::new();
    for &(line, feat) in &raw.allow {
        if feat.arch() != arch {
            return Err(ConfigError::new(
                line,
                format!(
                    "architecture mismatch in [profiles.{name}] allow: feature '{}' belongs to {}, but profile targets {arch}",
                    feat.id(),
                    feat.arch()
                ),
            ));
        }
        allow_set.insert(feat);
        allowed_features.insert(feat);
    }

    let mut forbid_set = BTreeSet::new();
    for &(line, feat) in &raw.forbid {
        if feat.arch() != arch {
            return Err(ConfigError::new(
                line,
                format!(
                    "architecture mismatch in [profiles.{name}] forbid: feature '{}' belongs to {}, but profile targets {arch}",
                    feat.id(),
                    feat.arch()
                ),
            ));
        }
        if feat.is_baseline() {
            return Err(ConfigError::new(
                line,
                format!(
                    "custom profile [profiles.{name}] cannot forbid mandatory baseline feature '{}'",
                    feat.id()
                ),
            ));
        }
        forbid_set.insert(feat);
        allowed_features.remove(&feat);
    }

    let description = match &raw.description {
        Some(desc) if !desc.trim().is_empty() => desc.clone(),
        _ => match &extends_canonical {
            Some(parent) => format!("Custom {arch} profile extending {parent}"),
            None => format!("Custom {arch} profile"),
        },
    };

    visiting.pop();
    resolved.insert(
        name.to_string(),
        CustomProfile {
            name: name.to_string(),
            arch,
            extends: extends_canonical,
            description,
            allow: allow_set,
            forbid: forbid_set,
            allowed_features,
        },
    );
    Ok(())
}

fn resolve_custom_profiles(
    raw_map: &BTreeMap<String, RawCustomProfile>,
) -> Result<BTreeMap<String, CustomProfile>, ConfigError> {
    let mut resolved = BTreeMap::new();
    let mut visiting = Vec::new();
    for name in raw_map.keys() {
        resolve_one_profile(name, raw_map, &mut resolved, &mut visiting)?;
    }
    Ok(resolved)
}

fn parse_symbol_rule_value(
    pattern: String,
    value: Value,
    val_line: usize,
) -> Result<SymbolAllowRule, ConfigError> {
    match value {
        Value::Str(s) => {
            if s.trim() == "*" {
                Ok(SymbolAllowRule {
                    pattern,
                    features: None,
                })
            } else {
                Err(ConfigError::new(
                    val_line,
                    format!(
                        "invalid value '{s}' for [allow_symbols] pattern '{pattern}' (expected \"*\" or an array of ISA feature names)"
                    ),
                ))
            }
        }
        Value::Array(items) => {
            if items.is_empty() {
                return Err(ConfigError::new(
                    val_line,
                    format!(
                        "[allow_symbols] pattern '{pattern}' cannot have an empty feature array"
                    ),
                ));
            }
            if items.len() == 1 && items[0].1.trim() == "*" {
                return Ok(SymbolAllowRule {
                    pattern,
                    features: None,
                });
            }
            let mut features = BTreeSet::new();
            for (item_line, item) in items {
                if item.trim() == "*" {
                    return Err(ConfigError::new(
                        item_line,
                        format!(
                            "[allow_symbols] pattern '{pattern}' cannot mix \"*\" with specific features"
                        ),
                    ));
                }
                let parsed =
                    parse_feature_list(&item).map_err(|e| ConfigError::new(item_line, e))?;
                features.extend(parsed);
            }
            Ok(SymbolAllowRule {
                pattern,
                features: Some(features),
            })
        }
        _ => Err(ConfigError::new(
            val_line,
            format!(
                "[allow_symbols] pattern '{pattern}' expects \"*\" or an array of ISA feature names"
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_policy_config_with_comments_multiline_arrays_and_allow_symbols() {
        let src = "\u{feff}# Project-wide x86-64 ISA policy\r\n\
target = \"x86-64-v2\" # baseline server fleet\r\n\
allow = [\"aes\", 'pclmulqdq']\r\n\
forbid = [\r\n\
    \"avx512f\", # never emit 512-bit code\r\n\
    \"fma3\",\r\n\
]\r\n\
section = \".text\"\r\n\
max_findings = 1_000\r\n\
exclude = [\"*.debug\", 'tests/*']\r\n\
ignore_ifunc = true # allow IFUNC dispatch resolvers\r\n\
\r\n\
[allow_symbols]\r\n\
\"*_avx2\" = [\"avx\", \"avx2\", \"fma3\"]\r\n\
\"dispatch_*\" = \"*\"\r\n\
my_avx512_kernel = [\"*\"]\r\n";

        let cfg = PolicyConfig::parse(src).expect("valid isa-audit.toml must parse");
        assert_eq!(cfg.target, Some(TargetProfile::X86_64V2));
        assert_eq!(
            cfg.allow,
            BTreeSet::from([IsaFeature::Aes, IsaFeature::Pclmulqdq])
        );
        assert_eq!(
            cfg.forbid,
            BTreeSet::from([IsaFeature::Avx512F, IsaFeature::Fma3])
        );
        assert_eq!(cfg.section.as_deref(), Some(".text"));
        assert_eq!(cfg.max_findings, Some(1000));
        assert_eq!(cfg.exclude, vec!["*.debug", "tests/*"]);
        assert_eq!(cfg.ignore_ifunc, Some(true));
        assert_eq!(cfg.allow_symbols.len(), 3);
        assert_eq!(
            cfg.allow_symbols[0],
            SymbolAllowRule {
                pattern: "*_avx2".to_string(),
                features: Some(BTreeSet::from([
                    IsaFeature::Avx,
                    IsaFeature::Avx2,
                    IsaFeature::Fma3,
                ])),
            }
        );
        assert_eq!(
            cfg.allow_symbols[1],
            SymbolAllowRule {
                pattern: "dispatch_*".to_string(),
                features: None,
            }
        );
        assert_eq!(
            cfg.allow_symbols[2],
            SymbolAllowRule {
                pattern: "my_avx512_kernel".to_string(),
                features: None,
            }
        );
    }

    #[test]
    fn parses_empty_or_comment_only_config_as_default() {
        let cfg = PolicyConfig::parse("# only comments\n\n   # more comments\n").unwrap();
        assert_eq!(cfg, PolicyConfig::default());
    }

    #[test]
    fn reports_exact_one_based_line_numbers_for_config_errors() {
        // Unknown top-level key on line 3
        let err = PolicyConfig::parse("# hdr\ntarget = \"x86-64-v2\"\nbogus = 1\n").unwrap_err();
        assert_eq!(err.line, 3);
        assert!(err.to_string().contains("line 3:"));
        assert!(err.message.contains("unknown config key 'bogus'"));

        // Unknown table header on line 2
        let err = PolicyConfig::parse("target = \"x86-64-v2\"\n[other]\n").unwrap_err();
        assert_eq!(err.line, 2);
        assert!(err.message.contains("unknown table '[other]'"));

        // Invalid profile name on line 1
        let err = PolicyConfig::parse("target = \"pentium4\"\n").unwrap_err();
        assert_eq!(err.line, 1);

        // Invalid feature inside allow on line 2
        let err = PolicyConfig::parse("target = \"x86-64-v2\"\nallow = [\"nope\"]\n").unwrap_err();
        assert_eq!(err.line, 2);

        // Wrong types
        let err = PolicyConfig::parse("ignore_ifunc = \"true\"\n").unwrap_err();
        assert_eq!(err.line, 1);
        let err = PolicyConfig::parse("max_findings = -5\n").unwrap_err();
        assert_eq!(err.line, 1);
        let err = PolicyConfig::parse("allow = \"avx2\"\n").unwrap_err();
        assert_eq!(err.line, 1);

        // Syntax errors: missing '=', unterminated string, unterminated array, trailing garbage
        let err = PolicyConfig::parse("\ntarget \"x86-64-v2\"\n").unwrap_err();
        assert_eq!(err.line, 2);
        let err = PolicyConfig::parse("section = \".text\n").unwrap_err();
        assert_eq!(err.line, 1);
        let err = PolicyConfig::parse("exclude = [\n  \"*.debug\"\n").unwrap_err();
        assert_eq!(err.line, 1);
        let err = PolicyConfig::parse("ignore_ifunc = true extra\n").unwrap_err();
        assert_eq!(err.line, 1);

        // Duplicate key and invalid [allow_symbols] values
        let err =
            PolicyConfig::parse("target = \"x86-64-v2\"\ntarget = \"x86-64-v3\"\n").unwrap_err();
        assert_eq!(err.line, 2);
        let err = PolicyConfig::parse("[allow_symbols]\n\"*_avx2\" = \"avx2\"\n").unwrap_err();
        assert_eq!(err.line, 2);
        let err = PolicyConfig::parse("[allow_symbols]\n\"*_avx2\" = []\n").unwrap_err();
        assert_eq!(err.line, 2);
        let err = PolicyConfig::parse("[allow_symbols]\n\"*_avx2\" = [\"notreal\"]\n").unwrap_err();
        assert_eq!(err.line, 2);
    }

    #[test]
    fn parses_baseline_key_and_resolves_relative_to_config_dir() {
        let cfg = PolicyConfig::parse("target = \"x86-64-v2\"\nbaseline = \"ci/baseline.json\"\n")
            .expect("parse baseline key");
        assert_eq!(cfg.baseline.as_deref(), Some("ci/baseline.json"));
        assert_eq!(
            cfg.resolve_baseline_path(Path::new("/repo/configs/isa-audit.toml")),
            Some(PathBuf::from("/repo/configs/ci/baseline.json"))
        );
        assert_eq!(
            cfg.resolve_baseline_path(Path::new("isa-audit.toml")),
            Some(PathBuf::from("./ci/baseline.json"))
        );

        let abs = PolicyConfig::parse("baseline = \"/var/baselines/app.json\"\n").unwrap();
        assert_eq!(
            abs.resolve_baseline_path(Path::new("/repo/configs/isa-audit.toml")),
            Some(PathBuf::from("/var/baselines/app.json"))
        );

        let err = PolicyConfig::parse("baseline = \"   \"\n").unwrap_err();
        assert_eq!(err.line, 1);
        let err = PolicyConfig::parse("baseline = true\n").unwrap_err();
        assert_eq!(err.line, 1);
    }
}

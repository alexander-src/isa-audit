use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::Path;
use std::str::FromStr;

use crate::analyzer::SymbolAllowRule;
use crate::isa::{parse_feature_list, IsaFeature, TargetProfile};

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

/// Policy configuration parsed from an `isa-audit.toml` file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyConfig {
    /// Optional target microarchitecture profile (`target = "x86-64-v2"`).
    pub target: Option<TargetProfile>,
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
    /// Scoped per-symbol allowlist rules from `[allow_symbols]`.
    pub allow_symbols: Vec<SymbolAllowRule>,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Root,
    AllowSymbols,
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

        loop {
            self.skip_ws_and_comments();
            let Some(b) = self.peek() else {
                break;
            };

            let key_line = self.line;
            if b == b'[' {
                section = self.parse_table_header(&mut seen_allow_symbols_table)?;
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

            match section {
                Section::Root => {
                    if !seen_root_keys.insert(key.clone()) {
                        return Err(ConfigError::new(
                            key_line,
                            format!("duplicate top-level key '{key}'"),
                        ));
                    }
                    self.apply_root_entry(&mut cfg, &key, value, key_line, val_line)?;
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
            }
        }

        Ok(cfg)
    }

    fn parse_table_header(
        &mut self,
        seen_allow_symbols_table: &mut bool,
    ) -> Result<Section, ConfigError> {
        let start_line = self.line;
        self.pos += 1; // consume '['
        self.skip_hws();
        let name = self.parse_key()?;
        self.skip_hws();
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
            other => Err(ConfigError::new(
                start_line,
                format!("unknown table '[{other}]' (only [allow_symbols] is supported)"),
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
        key: &str,
        value: Value,
        key_line: usize,
        val_line: usize,
    ) -> Result<(), ConfigError> {
        match key {
            "target" => match value {
                Value::Str(s) => {
                    let profile = TargetProfile::from_str(&s)
                        .map_err(|e| ConfigError::new(val_line, e))?;
                    cfg.target = Some(profile);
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
            other => Err(ConfigError::new(
                key_line,
                format!(
                    "unknown config key '{other}' (expected target, allow, forbid, section, max_findings, exclude, or ignore_ifunc)"
                ),
            )),
        }
    }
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
}

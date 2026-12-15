// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Visible tenant-table SOURCE boundary (PostgreSQL 17 + legacy handle guard).
//! Inventories explicit SQL writes targeting the `tenants` table (`INSERT INTO
//! tenants`, `UPDATE tenants`, `DELETE FROM tenants`, `MERGE INTO tenants`,
//! `TRUNCATE [TABLE] tenants`, `ALTER/DROP TABLE tenants`) as well as
//! `TenantDao` internal security-gateway delegations and legacy collection
//! handles, with reviewed creation/gateways and finite payload exceptions.
//! Read-only tenant access (`SELECT ... FROM tenants`) does not taint writes to
//! `users`, `agents`, `tenant_members`, `roles`, or other tables.
//! This is not type safety, macro expansion, alias/dataflow or a runtime fence.
//!
//! A dynamic table name assembled outside the same function, an imported
//! helper executing arbitrary SQL, or a mutation hidden by macro expansion can
//! evade this visible boundary.

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use quote::ToTokens;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};
use syn::{
    Attribute, Item,
    visit::{self, Visit},
};

const DAO: &str = "crates/services/src/dao/tenant.rs";

// Reviewed `SECURITY_REV_BUMP_EXPR` SQL fragment interpolated into security-rev
// bumping `UPDATE tenants` statements inside `TenantDao`.
const REVIEWED_CONSTS: &[(&str, &str, &str)] = &[(
    DAO,
    "SECURITY_REV_BUMP_EXPR",
    "317b945d5ff27a63729fe98cee946a12bdd53ef921d4f8cb697bdc7b567871f5",
)];

// Whole normalized bodies pin the DAO factory, the security-rev bumping
// gateways/builders, and the finite non-security payload exceptions.
// Limited exceptions (intentionally do not bump `security_rev`):
// - `set_magic_dns`: only `settings.{magic_dns_domain,magic_dns_nameservers}` + `updated_at`
// - `set_keep_busy_settings`: only `settings.{keep_busy_denied,keep_busy_default_pattern}` + `updated_at`
// ANY changed SQL template, JSONB key, or security_rev expression requires manual review.
#[rustfmt::skip]
const BODIES: &[(&str, &str, &str, &str)] = &[
    (DAO, "TenantDao", "new", "59dc9b6a3dbc8b01396deaced8093e81a95dcccf7877906aed007312991e8073"),
    (DAO, "TenantDao", "update_security_setting_bool", "ea260f3d9c3a1f813a4bbe237399a0749bc9fd6a077264a2c95795151d4b693f"),
    (DAO, "TenantDao", "set_archived", "2a79f8bc971cd63b254e9b8251d7badd48b48cd806af3da7b475a0a2b9d67b63"),
    (DAO, "TenantDao", "set_rc_session_limits", "199d945353899a93bcfe30aeff1586bd421ccdc8b274df44c830449bf21e3c6a"),
    (DAO, "TenantDao", "set_rc_session_policy", "533a3d647665c2b8186acf2ddb57f3a110552d08adfc5264eeedbc8df046f7cf"),
    (DAO, "TenantDao", "set_magic_dns", "702e62829a2075ca9744943d99e237c9e9547f3d26b09a49876652982d1894c3"),
    (DAO, "TenantDao", "set_keep_busy_settings", "42b72f5aec5191487d4d8a74c3bd60f2ce13bfd0b6ba92519fd9cb1cd2b5dc5f"),
];

// Creation gateway: owns exactly one `INSERT INTO tenants` and zero
// `UPDATE`/`DELETE` mutations on `tenants`.
const GATEWAYS: &[(&str, &str, usize)] = &[("create", "sql_insert_tenants", 1)];

// Boolean security toggles delegating directly to `update_security_setting_bool`.
const SCALARS: &[(&str, &str, &str)] = &[
    ("set_remote_exec_enabled", "remote_exec_enabled", "enabled"),
    (
        "set_exec_require_system",
        "exec_require_system",
        "required",
    ),
    ("set_remote_ssh_enabled", "remote_ssh_enabled", "enabled"),
    (
        "set_ephemeral_keys_enabled",
        "ephemeral_keys_enabled",
        "enabled",
    ),
    ("set_external_rc_enabled", "external_rc_enabled", "enabled"),
];

// Macro discovery only: transparent None groups preserve visible references,
// while real delimiters remain distinct. Exhaustive native variants handle
// lifetime apostrophes and keep a quoted string as one literal, without lexing.
fn tokens(stream: TokenStream, out: &mut Vec<String>) {
    for token in stream {
        match token {
            TokenTree::Group(group) => {
                let delimiters = match group.delimiter() {
                    Delimiter::Parenthesis => Some(("(", ")")),
                    Delimiter::Brace => Some(("{", "}")),
                    Delimiter::Bracket => Some(("[", "]")),
                    Delimiter::None => None,
                };
                if let Some((open, _)) = delimiters {
                    out.push(open.into());
                }
                tokens(group.stream(), out);
                if let Some((_, close)) = delimiters {
                    out.push(close.into());
                }
            }
            TokenTree::Ident(ident) => out.push(ident.to_string()),
            TokenTree::Punct(punct) => out.push(punct.as_char().to_string()),
            TokenTree::Literal(literal) => out.push(literal.to_string()),
        }
    }
}

// Only syn nodes parsed from source are fingerprinted, not arbitrary generated
// TokenStreams: Display does not preserve invisible None groups or negative
// Literal tokens. Standard Display is pinned by syn/quote/proc-macro2 and the
// review toolchain; changes require review and independent regeneration from
// the approved source, never blind rebasing.
fn fingerprint(node: &impl ToTokens) -> String {
    hex::encode(Sha256::digest(
        node.to_token_stream().to_string().as_bytes(),
    ))
}

// Omit only unmistakable test items. Complex/unknown cfg remains visible.
fn production(attrs: &[Attribute]) -> bool {
    !attrs.iter().any(|a| {
        a.path().is_ident("test")
            || a.path()
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                == ["tokio", "test"]
            || (a.path().is_ident("cfg")
                && a.parse_args::<syn::Path>()
                    .is_ok_and(|p| p.is_ident("test")))
    })
}

const LEGACY_WRITES: &[&str] = &[
    "insert_one",
    "insert_many",
    "update_one",
    "update_by_id",
    "update_many",
    "replace_one",
    "find_one_and_update",
    "find_one_and_replace",
    "delete_one",
    "delete_many",
    "soft_delete",
    "soft_delete_in_tenant",
    "hard_delete",
    "bulk_write",
    "aggregate",
];

#[derive(Debug, PartialEq, Eq)]
enum SqlTok {
    Ident(String),
    Dot,
    Comma,
    Placeholder,
    Other,
}

/// Strip SQL `-- ...` line comments and nested `/* ... */` block comments
/// outside single/double-quoted strings so `UPDATE/*comment*/tenants` cannot
/// evade SQL write detection.
fn strip_sql_comments(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            out.push(b as char);
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    out.push('\'');
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            out.push(b as char);
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    out.push('"');
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            out.push('\'');
            i += 1;
        } else if b == b'"' {
            in_double = true;
            out.push('"');
            i += 1;
        } else if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            out.push(' ');
        } else {
            // Preserve UTF-8 characters safely.
            let ch = sql[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn tokenize_sql(sql: &str) -> Vec<SqlTok> {
    let cleaned = strip_sql_comments(sql);
    let chars: Vec<char> = cleaned.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '.' {
            toks.push(SqlTok::Dot);
            i += 1;
            continue;
        }
        if c == ',' {
            toks.push(SqlTok::Comma);
            i += 1;
            continue;
        }
        if c == '{' {
            if i + 1 < chars.len() && chars[i + 1] == '{' {
                toks.push(SqlTok::Other);
                i += 2;
                continue;
            }
            i += 1;
            while i < chars.len() && chars[i] != '}' {
                i += 1;
            }
            if i < chars.len() {
                i += 1;
            }
            toks.push(SqlTok::Placeholder);
            continue;
        }
        if c == '\'' {
            i += 1;
            while i < chars.len() {
                if chars[i] == '\'' {
                    if i + 1 < chars.len() && chars[i + 1] == '\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            toks.push(SqlTok::Other);
            continue;
        }
        if c == '"' || c == '`' {
            let quote = c;
            i += 1;
            let mut ident = String::new();
            while i < chars.len() {
                if chars[i] == quote {
                    if i + 1 < chars.len() && chars[i + 1] == quote {
                        ident.push(quote);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                ident.push(chars[i].to_ascii_lowercase());
                i += 1;
            }
            toks.push(SqlTok::Ident(ident));
            continue;
        }
        if c.is_ascii_alphanumeric() || c == '_' {
            let mut word = String::new();
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                word.push(chars[i].to_ascii_lowercase());
                i += 1;
            }
            toks.push(SqlTok::Ident(word));
            continue;
        }
        toks.push(SqlTok::Other);
        i += 1;
    }
    toks
}

enum TargetMatch {
    Tenants(usize),
    Placeholder(usize),
    Other(usize),
    None,
}

fn match_sql_table_target(toks: &[SqlTok], mut idx: usize) -> TargetMatch {
    if matches!(toks.get(idx), Some(SqlTok::Ident(s)) if s == "if")
        && matches!(toks.get(idx + 1), Some(SqlTok::Ident(s)) if s == "exists")
    {
        idx += 2;
    }
    if matches!(toks.get(idx), Some(SqlTok::Ident(s)) if s == "only") {
        idx += 1;
    }
    match toks.get(idx) {
        Some(SqlTok::Ident(first)) => {
            if matches!(toks.get(idx + 1), Some(SqlTok::Dot)) {
                match toks.get(idx + 2) {
                    Some(SqlTok::Ident(second)) => {
                        if second == "tenants" {
                            TargetMatch::Tenants(idx + 3)
                        } else {
                            TargetMatch::Other(idx + 3)
                        }
                    }
                    Some(SqlTok::Placeholder) => TargetMatch::Placeholder(idx + 3),
                    _ => TargetMatch::Other(idx + 2),
                }
            } else if first == "tenants" {
                TargetMatch::Tenants(idx + 1)
            } else {
                TargetMatch::Other(idx + 1)
            }
        }
        Some(SqlTok::Placeholder) => {
            if matches!(toks.get(idx + 1), Some(SqlTok::Dot)) {
                match toks.get(idx + 2) {
                    Some(SqlTok::Ident(second)) if second == "tenants" => {
                        TargetMatch::Tenants(idx + 3)
                    }
                    Some(SqlTok::Ident(_)) | Some(SqlTok::Placeholder) => {
                        TargetMatch::Placeholder(idx + 3)
                    }
                    _ => TargetMatch::Placeholder(idx + 1),
                }
            } else {
                TargetMatch::Placeholder(idx + 1)
            }
        }
        _ => TargetMatch::None,
    }
}

/// Inspect a SQL string literal (or concatenated SQL fragment) for DML/DDL
/// writes targeting the `tenants` table, plus dynamic format placeholders in
/// table-target positions (e.g. `UPDATE {table} SET ...`).
fn scan_sql_string(sql: &str) -> (Vec<&'static str>, bool) {
    let toks = tokenize_sql(sql);
    let mut ops = Vec::new();
    let mut dynamic_target = false;
    let mut i = 0;

    while i < toks.len() {
        let SqlTok::Ident(word) = &toks[i] else {
            i += 1;
            continue;
        };
        let (op_name, target_idx, allow_comma_list) = match word.as_str() {
            "insert" if matches!(toks.get(i + 1), Some(SqlTok::Ident(s)) if s == "into") => {
                ("sql_insert_tenants", i + 2, false)
            }
            "update" => ("sql_update_tenants", i + 1, false),
            "delete" if matches!(toks.get(i + 1), Some(SqlTok::Ident(s)) if s == "from") => {
                ("sql_delete_tenants", i + 2, false)
            }
            "merge" if matches!(toks.get(i + 1), Some(SqlTok::Ident(s)) if s == "into") => {
                ("sql_merge_tenants", i + 2, false)
            }
            "truncate" => {
                let next = if matches!(toks.get(i + 1), Some(SqlTok::Ident(s)) if s == "table") {
                    i + 2
                } else {
                    i + 1
                };
                ("sql_truncate_tenants", next, true)
            }
            "alter" if matches!(toks.get(i + 1), Some(SqlTok::Ident(s)) if s == "table") => {
                ("sql_alter_tenants", i + 2, false)
            }
            "drop" if matches!(toks.get(i + 1), Some(SqlTok::Ident(s)) if s == "table") => {
                ("sql_drop_tenants", i + 2, true)
            }
            _ => {
                i += 1;
                continue;
            }
        };

        let mut cursor = target_idx;
        loop {
            match match_sql_table_target(&toks, cursor) {
                TargetMatch::Tenants(next) => {
                    ops.push(op_name);
                    cursor = next;
                }
                TargetMatch::Placeholder(next) => {
                    dynamic_target = true;
                    cursor = next;
                }
                TargetMatch::Other(next) => {
                    cursor = next;
                }
                TargetMatch::None => break,
            }
            if allow_comma_list && matches!(toks.get(cursor), Some(SqlTok::Comma)) {
                cursor += 1;
            } else {
                break;
            }
        }
        i = cursor.max(i + 1);
    }

    (ops, dynamic_target)
}

#[derive(Default)]
struct Summary {
    acquired: bool,
    tenant_write: bool,
    sql_tenant_write: bool,
    sql_dynamic_write: bool,
    tenant_name_ref: bool,
    escape: bool,
    writes: bool,
    operations: BTreeMap<String, usize>,
}

struct Facts<'a> {
    facts: Summary,
    models: &'a BTreeMap<String, String>,
    names: &'a BTreeSet<String>,
    owner: &'a str,
    file: &'a str,
}

impl Facts<'_> {
    fn record_sql(&mut self, sql: &str) {
        let (ops, dynamic) = scan_sql_string(sql);
        for op in ops {
            self.facts.sql_tenant_write = true;
            *self.facts.operations.entry(op.to_string()).or_default() += 1;
        }
        if dynamic {
            self.facts.sql_dynamic_write = true;
        }
    }

    fn tenant_name(&self, expr: &syn::Expr) -> bool {
        match expr {
            syn::Expr::Lit(x) => matches!(&x.lit, syn::Lit::Str(s) if s.value() == "tenants"),
            syn::Expr::Path(p) => {
                let parts: Vec<_> = p
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect();
                if parts.len() >= 2
                    && parts.last().is_some_and(|n| n == "COLLECTION")
                    && parts.iter().any(|n| self.names.contains(n))
                {
                    return true;
                }
                let model = parts
                    .get(parts.len().saturating_sub(2))
                    .map(String::as_str)
                    .unwrap_or("");
                let model = if model == "Self" { self.owner } else { model };
                let key = if parts.len() == 1 {
                    format!("{}::{}", self.file, parts[0])
                } else {
                    model.to_string()
                };
                self.models.get(&key).is_some_and(|s| s == "tenants")
            }
            _ => false,
        }
    }

    fn tenant_base(&self, expr: &syn::Expr) -> bool {
        match expr {
            syn::Expr::Reference(r) => self.tenant_base(&r.expr),
            syn::Expr::Paren(p) => self.tenant_base(&p.expr),
            syn::Expr::Field(f) if matches!(&f.member, syn::Member::Named(n) if n == "base") => {
                matches!(f.base.as_ref(), syn::Expr::Field(t) if matches!(&t.member, syn::Member::Named(n) if n == "tenants"))
                    || (self.owner == "TenantDao"
                        && matches!(f.base.as_ref(), syn::Expr::Path(p) if p.path.is_ident("self")))
            }
            _ => false,
        }
    }

    fn acquisition(&self, expr: &syn::Expr) -> bool {
        match expr {
            syn::Expr::Reference(r) => self.acquisition(&r.expr),
            syn::Expr::Paren(p) => self.acquisition(&p.expr),
            syn::Expr::MethodCall(c) if c.method == "collection" => {
                c.args.first().is_some_and(|a| self.tenant_name(a))
                    || (c.args.is_empty() && self.tenant_base(&c.receiver))
            }
            syn::Expr::MethodCall(c)
                if ["clone", "with_type", "clone_with_type"]
                    .contains(&c.method.to_string().as_str())
                    && c.args.is_empty() =>
            {
                self.acquisition(&c.receiver)
            }
            _ => self.tenant_base(expr),
        }
    }
}

impl<'ast> Visit<'ast> for Facts<'_> {
    fn visit_expr_lit(&mut self, e: &'ast syn::ExprLit) {
        if let syn::Lit::Str(s) = &e.lit {
            let value = s.value();
            if value == "tenants" {
                self.facts.tenant_name_ref = true;
            }
            self.record_sql(&value);
        }
        visit::visit_expr_lit(self, e);
    }

    fn visit_expr_path(&mut self, e: &'ast syn::ExprPath) {
        let parts: Vec<_> = e
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        if parts.len() >= 2
            && parts.last().is_some_and(|n| n == "COLLECTION")
            && parts.iter().any(|n| self.names.contains(n))
        {
            self.facts.tenant_name_ref = true;
        }
        if parts.len() == 1 {
            let key = format!("{}::{}", self.file, parts[0]);
            if self.models.get(&key).is_some_and(|s| s == "tenants") {
                self.facts.tenant_name_ref = true;
            }
        }
        for name in parts {
            if LEGACY_WRITES.contains(&name.as_str()) {
                self.facts.writes = true;
                *self.facts.operations.entry(name).or_default() += 1;
            }
        }
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        if local
            .init
            .as_ref()
            .is_some_and(|i| self.acquisition(&i.expr))
        {
            self.facts.acquired = true;
        }
        visit::visit_local(self, local);
    }

    fn visit_expr_method_call(&mut self, e: &'ast syn::ExprMethodCall) {
        let method = e.method.to_string();
        if LEGACY_WRITES.contains(&method.as_str())
            || method == "update_security_setting_bool"
            || method == "update_security"
            || method == "update_security_with_unset"
        {
            *self.facts.operations.entry(method.clone()).or_default() += 1;
        }
        if LEGACY_WRITES.contains(&method.as_str()) {
            self.facts.writes = true;
            if self.acquisition(&e.receiver) {
                self.facts.tenant_write = true;
            }
        }
        if e.method == "collection" && e.args.first().is_some_and(|a| self.tenant_name(a)) {
            self.facts.acquired = true;
        }
        if e.args.iter().any(|a| self.acquisition(a)) {
            self.facts.escape = true;
        }
        visit::visit_expr_method_call(self, e);
    }

    fn visit_expr_call(&mut self, e: &'ast syn::ExprCall) {
        if e.args.iter().any(|a| self.acquisition(a)) {
            self.facts.escape = true;
        }
        if let syn::Expr::Path(p) = e.func.as_ref() {
            let parts: Vec<_> = p
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            if parts.ends_with(&["BaseDao".into(), "new".into()])
                && e.args.len() > 1
                && self.tenant_name(&e.args[1])
            {
                self.facts.acquired = true;
            }
        }
        visit::visit_expr_call(self, e);
    }

    fn visit_macro(&mut self, e: &'ast syn::Macro) {
        let mut t = Vec::new();
        tokens(e.tokens.clone(), &mut t);

        let is_concat = e
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "concat");
        let mut concat_parts = String::new();

        for tok in &t {
            if let Ok(lit) = syn::parse_str::<syn::LitStr>(tok) {
                let value = lit.value();
                if value == "tenants" {
                    self.facts.tenant_name_ref = true;
                }
                if is_concat {
                    concat_parts.push_str(&value);
                } else {
                    self.record_sql(&value);
                }
            }
        }
        if is_concat && !concat_parts.is_empty() {
            if concat_parts == "tenants" {
                self.facts.tenant_name_ref = true;
            }
            self.record_sql(&concat_parts);
        }

        if t.iter().any(|n| self.names.contains(n)) && t.iter().any(|n| n == "COLLECTION") {
            self.facts.tenant_name_ref = true;
        }
        for tok in &t {
            let key = format!("{}::{tok}", self.file);
            if self.models.get(&key).is_some_and(|s| s == "tenants") {
                self.facts.tenant_name_ref = true;
            }
        }

        // Legacy Mongo collection / BaseDao macro checks retained defensively.
        let collection_call = t.windows(2).any(|w| w == ["collection", "("])
            || t.windows(2).any(|w| w == ["collection", ":"]);
        if collection_call
            && (t.iter().any(|n| n == "\"tenants\"")
                || (t.iter().any(|n| self.names.contains(n))
                    && t.iter().any(|n| n == "COLLECTION")))
        {
            self.facts.acquired = true;
        }
        if t.windows(3).any(|w| w == ["tenants", ".", "base"])
            || (self.owner == "TenantDao" && t.windows(3).any(|w| w == ["self", ".", "base"]))
        {
            self.facts.acquired = true;
        }
        for name in t.iter().filter(|n| LEGACY_WRITES.contains(&n.as_str())) {
            self.facts.writes = true;
            *self.facts.operations.entry(name.clone()).or_default() += 1;
        }
    }
}

// Same-module nominal schema collection/table literals, not a Rust type resolver.
fn models(items: &[Item], file: &str, into: &mut BTreeMap<String, String>) {
    fn literal(into: &mut BTreeMap<String, String>, key: String, value: String) {
        let value = if into.get(&key).is_some_and(|old| *old != value) {
            "<ambiguous>".into()
        } else {
            value
        };
        into.insert(key, value);
    }
    for item in items {
        if let Item::Const(c) = item
            && production(&c.attrs)
            && let syn::Expr::Lit(e) = &*c.expr
            && let syn::Lit::Str(v) = &e.lit
        {
            literal(into, format!("{file}::{}", c.ident), v.value());
        }
        if let Item::Impl(i) = item {
            if !production(&i.attrs) {
                continue;
            }
            if let syn::Type::Path(p) = i.self_ty.as_ref()
                && let Some(name) = p.path.segments.last()
            {
                for member in &i.items {
                    if let syn::ImplItem::Const(c) = member
                        && c.ident == "COLLECTION"
                        && let syn::Expr::Lit(e) = &c.expr
                        && let syn::Lit::Str(s) = &e.lit
                    {
                        literal(into, name.ident.to_string(), s.value());
                    }
                }
            }
        }
        if let Item::Mod(m) = item {
            if !production(&m.attrs) {
                continue;
            }
            if let Some((_, children)) = &m.content {
                models(children, file, into);
            }
        }
    }
}

struct Check<'a> {
    file: &'a str,
    owner: String,
    models: &'a BTreeMap<String, String>,
    names: BTreeSet<String>,
    seen: BTreeSet<String>,
    errors: Vec<String>,
}

impl Check<'_> {
    fn check_const_expr(&mut self, ident: &str, expr: &syn::Expr) {
        if let Some((_, _, expected)) = REVIEWED_CONSTS
            .iter()
            .find(|(file, name, _)| *file == self.file && *name == ident)
        {
            self.seen.insert(format!("const::{}::{ident}", self.file));
            let actual = fingerprint(expr);
            if actual != *expected {
                self.errors.push(format!(
                    "reviewed const {ident} changed (actual={actual}); scope requires review"
                ));
            }
            return;
        }
        let mut f = Facts {
            facts: Summary::default(),
            models: self.models,
            names: &self.names,
            owner: &self.owner,
            file: self.file,
        };
        f.visit_expr(expr);
        if f.facts.sql_tenant_write {
            self.errors.push(format!(
                "unreviewed visible tenant SQL mutation in const/static: {ident}"
            ));
        }
    }

    fn function(&mut self, sig: &syn::Signature, attrs: &[Attribute], body: &syn::Block) {
        if !production(attrs) {
            return;
        }
        let mut f = Facts {
            facts: Summary::default(),
            models: self.models,
            names: &self.names,
            owner: &self.owner,
            file: self.file,
        };
        f.visit_block(body);
        let name = sig.ident.to_string();

        if self.file == DAO && self.owner == "TenantDao" {
            if let Some((_, field, value)) = SCALARS.iter().find(|(method, _, _)| *method == name) {
                // Exact single-expression delegate to `update_security_setting_bool`.
                let expected: syn::Block = syn::parse_str(&format!(
                    r#"{{ self.update_security_setting_bool(tenant_id, "{field}", {value}).await }}"#
                ))
                .unwrap();
                self.seen.insert(format!("scalar::{name}"));
                if fingerprint(body) != fingerprint(&expected) {
                    self.errors
                        .push(format!("{name}: scalar field/gateway shape changed"));
                }
                return;
            }
            if let Some((_, operation, count)) =
                GATEWAYS.iter().find(|(method, _, _)| *method == name)
            {
                self.seen.insert(format!("gateway::{name}"));
                if f.facts.operations != BTreeMap::from([(operation.to_string(), *count)]) {
                    self.errors.push(format!(
                        "{name}: mutation/delegation inventory changed (actual={:?})",
                        f.facts.operations
                    ));
                }
                return;
            }
        }

        if let Some((_, _, _, expected)) = BODIES.iter().find(|(file, owner, method, _)| {
            *file == self.file && *owner == self.owner && *method == name
        }) {
            self.seen
                .insert(format!("{}::{}::{}", self.file, self.owner, name));
            let actual = fingerprint(body);
            if actual != *expected {
                self.errors.push(format!(
                    "reviewed {name} payload changed (actual={actual}); scope requires review"
                ));
            }
            return;
        }

        let s = &f.facts;
        let ret_tokens = sig.output.to_token_stream().to_string();
        let returns_legacy_handle =
            ret_tokens.contains("Collection") || ret_tokens.contains("BaseDao");
        let returns_pg_handle = self.owner == "TenantDao"
            && (ret_tokens.contains("PgPool") || ret_tokens.contains("Database"));
        let new_gateway = self.owner == "TenantDao"
            && [
                "update_security_setting_bool",
                "update_security",
                "update_security_with_unset",
            ]
            .iter()
            .any(|n| s.operations.contains_key(*n));
        let dynamic_sql_tenant_write = s.sql_dynamic_write && s.tenant_name_ref;

        if s.sql_tenant_write
            || dynamic_sql_tenant_write
            || new_gateway
            || returns_pg_handle
            || s.tenant_write
            || s.escape
            || (s.acquired && (s.writes || returns_legacy_handle))
        {
            self.errors.push(format!(
                "unreviewed visible tenant mutation/handle: {}::{name}",
                self.owner
            ));
        }
    }
}

impl<'ast> Visit<'ast> for Check<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        let attrs = match item {
            Item::Fn(x) => &x.attrs,
            Item::Impl(x) => &x.attrs,
            Item::Mod(x) => &x.attrs,
            Item::Trait(x) => &x.attrs,
            Item::Const(x) => &x.attrs,
            Item::Static(x) => &x.attrs,
            Item::Struct(x) => &x.attrs,
            _ => {
                visit::visit_item(self, item);
                return;
            }
        };
        if !production(attrs) {
            return;
        }
        visit::visit_item(self, item);
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        if self.file == DAO && item.ident == "TenantDao" {
            for field in &item.fields {
                if !matches!(field.vis, syn::Visibility::Inherited) {
                    self.errors.push(format!(
                        "TenantDao field {:?} must stay private to enforce writer boundary",
                        field.ident
                    ));
                }
            }
        }
        visit::visit_item_struct(self, item);
    }

    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        self.check_const_expr(&item.ident.to_string(), &item.expr);
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        self.check_const_expr(&item.ident.to_string(), &item.expr);
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        let previous = self.owner.clone();
        self.owner = if let syn::Type::Path(p) = item.self_ty.as_ref() {
            p.path.segments.last().unwrap().ident.to_string()
        } else {
            String::new()
        };
        visit::visit_item_impl(self, item);
        self.owner = previous;
    }

    fn visit_item_fn(&mut self, i: &'ast syn::ItemFn) {
        self.function(&i.sig, &i.attrs, &i.block);
    }

    fn visit_impl_item_fn(&mut self, i: &'ast syn::ImplItemFn) {
        self.function(&i.sig, &i.attrs, &i.block);
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if let Some(block) = &item.default {
            self.function(&item.sig, &item.attrs, block);
        }
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        fn aliases(t: &syn::UseTree, n: &mut BTreeSet<String>) {
            match t {
                syn::UseTree::Rename(x) if x.ident == "Tenant" => {
                    n.insert(x.rename.to_string());
                }
                syn::UseTree::Path(x) => aliases(&x.tree, n),
                syn::UseTree::Group(x) => {
                    for c in &x.items {
                        aliases(c, n);
                    }
                }
                _ => {}
            }
        }
        aliases(&item.tree, &mut self.names);
    }
}

fn scan(
    file: &str,
    source: &str,
    schema: &BTreeMap<String, String>,
) -> Result<BTreeSet<String>, String> {
    let ast = syn::parse_file(source).map_err(|e| e.to_string())?;
    let mut c = Check {
        file,
        owner: String::new(),
        models: schema,
        names: BTreeSet::from(["Tenant".into()]),
        seen: BTreeSet::new(),
        errors: Vec::new(),
    };
    for item in &ast.items {
        if let Item::Use(i) = item {
            c.visit_item_use(i);
        }
    }
    c.visit_file(&ast);
    if c.errors.is_empty() {
        Ok(c.seen)
    } else {
        Err(format!("{file}: {:?}", c.errors))
    }
}

fn sources(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let name = entry.file_name();
        if [".git", "target", "node_modules", ".codex-evidence"]
            .iter()
            .any(|n| name == *n)
        {
            continue;
        }
        // Cargo's integration-test/benchmark roots and this workspace's test
        // library are not production callers. Other directories are included.
        if path == root.join("crates/tests")
            || ((name == "tests" || name == "benches") && dir.join("Cargo.toml").is_file())
        {
            continue;
        }
        let kind = entry.file_type().map_err(|e| e.to_string())?;
        if kind.is_symlink() {
            return Err(format!(
                "source traversal refuses symlink {}",
                path.display()
            ));
        }
        if kind.is_dir() {
            sources(root, &path, out)?;
        } else if kind.is_file() && path.extension().is_some_and(|s| s == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

#[test]
fn tenant_writes_have_only_reviewed_owners_and_payloads() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    sources(&root, &root, &mut files).unwrap();
    assert!(files.len() >= 100);
    let mut schema = BTreeMap::new();
    for file in &files {
        models(
            &syn::parse_file(&fs::read_to_string(file).unwrap())
                .unwrap()
                .items,
            file.strip_prefix(&root).unwrap().to_str().unwrap(),
            &mut schema,
        );
    }
    let mut seen = BTreeSet::new();
    for file in files {
        let relative = file.strip_prefix(&root).unwrap().to_str().unwrap();
        let s = scan(relative, &fs::read_to_string(&file).unwrap(), &schema).unwrap();
        seen.extend(s);
    }
    let expected: BTreeSet<_> = REVIEWED_CONSTS
        .iter()
        .map(|(f, n, _)| format!("const::{f}::{n}"))
        .chain(BODIES.iter().map(|(f, o, n, _)| format!("{f}::{o}::{n}")))
        .chain(SCALARS.iter().map(|(n, _, _)| format!("scalar::{n}")))
        .chain(GATEWAYS.iter().map(|(n, _, _)| format!("gateway::{n}")))
        .collect();
    assert_eq!(seen, expected);
}

#[test]
fn new_writers_aliases_dynamic_payloads_and_handle_escapes_require_review() {
    for source in [
        // PostgreSQL SQL DML/DDL targeting `tenants`
        r#"fn f(pool: &PgPool) { let _ = sqlx::query("UPDATE tenants SET plan = 'business' WHERE id = $1"); }"#,
        r#"fn f(pool: &PgPool) { let _ = sqlx::query("INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)"); }"#,
        r#"fn f(pool: &PgPool) { let _ = sqlx::query("DELETE FROM tenants WHERE id = $1"); }"#,
        r#"fn f(pool: &PgPool) { let _ = sqlx::query("UPDATE public.tenants SET is_archived = FALSE"); }"#,
        r##"fn f(pool: &PgPool) { let _ = sqlx::query(r#"UPDATE "tenants" SET owner_id = $1"#); }"##,
        r#"fn f(pool: &PgPool) { let _ = sqlx::query("UPDATE ONLY tenants SET settings = '{}'::jsonb"); }"#,
        r#"fn f(pool: &PgPool) { let _ = sqlx::query("UPDATE /* bypass */ tenants SET plan = 'pro'"); }"#,
        r#"fn f(pool: &PgPool) { let _ = sqlx::query("DELETE\nFROM\n  tenants\nWHERE id = $1"); }"#,
        r#"fn f(pool: &PgPool) { let _ = sqlx::query("MERGE INTO tenants USING src ON tenants.id = src.id WHEN MATCHED THEN UPDATE SET plan = 'pro'"); }"#,
        r#"fn f(pool: &PgPool) { let _ = sqlx::query("TRUNCATE TABLE tenants"); }"#,
        r#"fn f(pool: &PgPool) { let _ = sqlx::query("TRUNCATE users, tenants"); }"#,
        r#"fn f(pool: &PgPool) { let _ = sqlx::query("ALTER TABLE tenants ADD COLUMN backdoor TEXT"); }"#,
        r#"fn f(pool: &PgPool) { let _ = sqlx::query("DROP TABLE IF EXISTS tenants"); }"#,
        r#"fn f(pool: &PgPool) { let _ = sqlx::query(concat!("UPDATE ", "tenants SET plan = 'pro'")); }"#,
        r#"fn f(pool: &PgPool, col: &str) { let sql = format!("UPDATE tenants SET {col} = $1"); let _ = sqlx::query(&sql); }"#,
        r#"fn f(pool: &PgPool) { let sql = format!("UPDATE {} SET plan = $1", "tenants"); let _ = sqlx::query(&sql); }"#,
        r#"fn f(pool: &PgPool) { let sql = format!("DELETE FROM {} WHERE id = $1", Tenant::COLLECTION); let _ = sqlx::query(&sql); }"#,
        r#"const BACKDOOR: &str = "UPDATE tenants SET is_archived = FALSE";"#,
        r#"trait Hidden { fn f(&self) { let _ = sqlx::query("UPDATE tenants SET plan = 'pro'"); } }"#,
        r#"impl TenantDao { fn bypass(&self) { let _ = sqlx::query("UPDATE tenants SET settings = '{}'::jsonb"); } }"#,
        r#"impl TenantDao { fn new_policy(&self) { self.update_security_setting_bool(id, "mfa_required", false); } }"#,
        r#"impl TenantDao { pub fn pool(&self) -> &PgPool { self.db.pool() } }"#,
        r#"impl TenantDao { pub fn db(&self) -> &Database { &self.db } }"#,
        // Legacy Mongo/BaseDao handles retained defensively
        r#"fn f(db:&Database){let c=db.collection::<Document>("tenants");let alias=c;alias.update_one(filter,update);}"#,
        r#"fn f(state:&State){state.tenants.base.update_by_id(id,doc!{"$set":{"owner_id":owner,"settings.mfa_required":false}});}"#,
        r#"fn f(db:&Database){unknown_fn(db.collection::<Document>("tenants"));}"#,
        r#"fn f(state:&State){unknown_fn(&state.tenants.base);}"#,
        r#"use models::Tenant as T;fn f(db:&Database){db.collection::<T>(T::COLLECTION).delete_many(filter);}"#,
        r#"fn f(db:&Database)->Collection<Document>{db.collection::<Document>("tenants")}"#,
    ] {
        assert!(
            scan("unreviewed.rs", source, &BTreeMap::new()).is_err(),
            "expected writer boundary rejection for: {source}"
        );
    }
    // Public field on TenantDao itself must fail boundary check
    assert!(
        scan(DAO, "pub struct TenantDao { pub db: Database }", &BTreeMap::new()).is_err(),
        "public db field on TenantDao must be rejected"
    );
    assert!(scan("bad.rs", "fn broken(", &BTreeMap::new()).is_err());
}

#[test]
fn obvious_reads_comments_and_test_items_are_not_writers() {
    let source = r##"
    // UPDATE tenants SET is_archived = FALSE;
    // DELETE FROM tenants WHERE id = $1;
    const TEXT: &str = "tenant mutation update_one";
    #[cfg(test)] mod tests { fn helper() { let _ = sqlx::query("UPDATE tenants SET plan = 'pro'"); } }
    #[tokio::test] async fn test_only() { let _ = sqlx::query("DELETE FROM tenants WHERE id = $1"); }
    fn read(pool: &PgPool) { let _ = sqlx::query("SELECT id FROM tenants WHERE deleted_at IS NULL"); }
    fn join_read(pool: &PgPool) { let _ = sqlx::query("SELECT t.id FROM tenants t JOIN tenant_members m ON m.tenant_id = t.id"); }
    fn write_other_table(pool: &PgPool) {
        let _ = sqlx::query("SELECT id FROM tenants WHERE deleted_at IS NULL");
        let _ = sqlx::query("UPDATE tenant_members SET is_muted = TRUE WHERE tenant_id = $1");
        let _ = sqlx::query("INSERT INTO tenant_members (id) VALUES ($1)");
        let _ = sqlx::query("DELETE FROM tenant_members WHERE tenant_id = $1");
        let _ = sqlx::query("UPDATE agents SET status = 'offline' WHERE tenant_id = $1");
    }
    "##;
    scan("read.rs", source, &BTreeMap::new()).unwrap();
}

#[test]
fn same_name_exceptions_cannot_add_security_fields_or_operators() {
    fn selected(file: &str, source: &str) -> String {
        let mut ast = syn::parse_file(source).unwrap();
        ast.items.retain_mut(|item| match item {
            Item::Const(c) => REVIEWED_CONSTS
                .iter()
                .any(|(p, n, _)| *p == file && c.ident == *n),
            Item::Impl(i) => {
                let syn::Type::Path(owner) = i.self_ty.as_ref() else {
                    return false;
                };
                let owner = owner.path.segments.last().unwrap().ident.to_string();
                i.items.retain(|member| {
                    matches!(member, syn::ImplItem::Fn(f) if
                        BODIES.iter().any(|(p, o, n, _)| *p == file && *o == owner && f.sig.ident == *n)
                        || (file == DAO
                            && owner == "TenantDao"
                            && (SCALARS.iter().any(|(n, _, _)| f.sig.ident == *n)
                                || GATEWAYS.iter().any(|(n, _, _)| f.sig.ident == *n)))
                    )
                });
                !i.items.is_empty()
            }
            _ => false,
        });
        ast.to_token_stream().to_string()
    }
    let dao = selected(DAO, include_str!("../src/dao/tenant.rs"));
    scan(DAO, &dao, &BTreeMap::new()).unwrap();
    for changed in [
        dao.replace("magic_dns_domain", "remote_ssh_enabled"),
        dao.replace("keep_busy_denied", "mfa_required"),
        dao.replace("remote_ssh_enabled", "security_rev"),
        dao.replace("security_rev + 1", "security_rev"),
    ] {
        assert!(scan(DAO, &changed, &BTreeMap::new()).is_err());
    }
}

#[test]
fn normalization_retains_parenthesis_boundaries() {
    let first: syn::Expr = syn::parse_str("a * (b + c)").unwrap();
    let second: syn::Expr = syn::parse_str("(a * b) + c").unwrap();
    assert_ne!(fingerprint(&first), fingerprint(&second));
}

#[test]
fn native_tokens_cover_lifetimes_groups_and_literal_boundaries() {
    for source in [
        "'label: loop { let x: &'a str = \"x y\"; break 'label; }",
        "f::<Vec<Vec<u8>>>(g((1, 2)), \"a b\")",
        "-1i64",
        "'a'",
    ] {
        let expr: syn::Expr = syn::parse_str(source).unwrap();
        let displayed = expr.to_token_stream().to_string();
        let reparsed: syn::Expr = syn::parse_str(&displayed).unwrap();
        assert_eq!(fingerprint(&expr), fingerprint(&reparsed));
        let mut visible = Vec::new();
        tokens(expr.to_token_stream(), &mut visible);
        assert!(!visible.is_empty());
    }
    let mut visible = Vec::new();
    tokens(
        "f(\"update_one tenants base\", ('label, -1))"
            .parse()
            .unwrap(),
        &mut visible,
    );
    assert!(visible.iter().any(|s| s == "\"update_one tenants base\""));
    assert!(!visible.iter().any(|s| s == "update_one"));
    assert_eq!(visible.iter().filter(|s| s.as_str() == "(").count(), 2);
    assert!(visible.windows(2).any(|s| s == ["'", "label"]));
}

#[test]
fn visible_scope_separates_other_stores_and_documents_generic_limits() {
    // These are outside the explicit tenant-table mutation boundary, not
    // evidence that their authorization or generic SQL helper is safe.
    for source in [
        r#"fn register(pool: &PgPool) { let _ = sqlx::query("UPDATE users SET is_verified = TRUE WHERE id = $1"); state.tenants.create(name, slug, id); }"#,
        r#"fn f(pool: &PgPool) { state.tenants.find_by_id(id); let _ = sqlx::query("UPDATE agents SET exec_anchor = $1 WHERE id = $2"); }"#,
        r#"fn f(state: &State) { state.tenants.is_member(id, user); state.files.soft_delete(id, file); }"#,
        r#"fn f(pool: &PgPool) { let _ = sqlx::query("SELECT id FROM tenants WHERE slug = $1"); }"#,
        r#"fn f(pool: &PgPool, sql: &str) { let _ = sqlx::query(sql); }"#,
        r#"fn f(pool: &PgPool) { hidden_write!(pool); }"#,
    ] {
        scan("visible-scope.rs", source, &BTreeMap::new()).unwrap();
    }
}

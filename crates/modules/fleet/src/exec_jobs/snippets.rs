// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Typed snippet validation, parameter binding (`Argv`, `ShellTyped`,
//! `RawShellTemplate`), strict secret redaction (`{"$secret_ref":"<name>"}`),
//! and runtime hydration from short-lived decrypted `exec_attempt_secrets`.

use std::collections::{BTreeMap, BTreeSet};

use meshharbor_remote_control::models::{ExecPolicy, OsKind};
use meshharbor_services::dao::exec_jobs::{
    DecryptedSecretParams, ExecExecutionMode, ExecJobsError, ExecSnippetRow, SnippetParamSpec,
    SnippetParamType, is_valid_env_ident,
};
use serde::{Deserialize, Serialize};

/// Frozen execution specification persisted in `exec_jobs.frozen_spec_json`.
///
/// INVARIANT: Plaintext secret parameter values NEVER appear inside
/// [`FrozenExecSpec`], `exec_jobs.public_params_json`, `command_display`,
/// `exec_pending`, `exec_audit`, or notifications.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrozenExecSpec {
    pub execution_mode: ExecExecutionMode,
    #[serde(default)]
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub shell: String,
    #[serde(default)]
    pub script: String,
    /// Validated non-secret environment bindings (for `shell_typed` / `argv`).
    #[serde(default)]
    pub public_env: BTreeMap<String, String>,
    /// Maps secret parameter name -> validated env variable name (values live
    /// strictly inside AES-256-GCM encrypted `exec_attempt_secrets`).
    #[serde(default)]
    pub secret_env_bindings: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
}

/// Output of binding a snippet or ad-hoc job request before database persistence.
#[derive(Debug, Clone)]
pub struct BoundExecSubmission {
    pub frozen_spec: FrozenExecSpec,
    pub public_params_json: serde_json::Value,
    pub command_display: String,
    pub secret_params: BTreeMap<String, String>,
    pub shell: String,
}

/// Transient hydrated execution payload constructed strictly in memory right
/// before dispatch or Windows SYSTEM claim, after verifying non-expired secrets.
#[derive(Debug, Clone)]
pub struct ResolvedRuntimePayload {
    pub shell: String,
    pub command: String,
    pub argv_program: Option<String>,
    pub argv_args: Option<Vec<String>>,
    pub env_bindings: BTreeMap<String, String>,
    pub secret_values: Vec<String>,
    pub cwd: Option<String>,
}

/// Default validated env variable name for a typed snippet parameter.
pub fn default_param_env_name(param_name: &str) -> String {
    let mut out = String::from("MH_PARAM_");
    for ch in param_name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
    if out.len() > 64 {
        out.truncate(64);
    }
    out
}

/// Bind a saved typed [`ExecSnippetRow`] against caller-supplied public and
/// secret parameters, validating types and strictly redacting all secrets.
pub fn bind_snippet_submission(
    snippet: &ExecSnippetRow,
    public_inputs: &BTreeMap<String, serde_json::Value>,
    secret_inputs: &BTreeMap<String, String>,
    cwd: Option<String>,
    shell_override: Option<&str>,
) -> Result<BoundExecSubmission, ExecJobsError> {
    let mut public_strings: BTreeMap<String, String> = BTreeMap::new();
    let mut public_json_map = serde_json::Map::new();
    let mut secret_params: BTreeMap<String, String> = BTreeMap::new();
    let mut secret_names: BTreeSet<String> = BTreeSet::new();
    let mut declared_names: BTreeSet<String> = BTreeSet::new();
    let mut env_name_by_param: BTreeMap<String, String> = BTreeMap::new();

    for spec in &snippet.params_schema {
        let name = spec.name.trim().to_string();
        declared_names.insert(name.clone());
        let env_var = spec
            .env_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| default_param_env_name(&name));
        if !is_valid_env_ident(&env_var) {
            return Err(ExecJobsError::InvalidInput(format!(
                "invalid env binding {env_var:?} for parameter {name:?}"
            )));
        }
        env_name_by_param.insert(name.clone(), env_var);

        match spec.param_type {
            SnippetParamType::Secret => {
                secret_names.insert(name.clone());
                let raw_secret = secret_inputs
                    .get(&name)
                    .cloned()
                    .or_else(|| {
                        public_inputs
                            .get(&name)
                            .and_then(|v| v.as_str())
                            .map(str::to_string)
                    });
                match raw_secret {
                    Some(val) if !val.is_empty() => {
                        if val.contains('\0') {
                            return Err(ExecJobsError::InvalidInput(format!(
                                "secret parameter {name:?} must not contain NUL bytes"
                            )));
                        }
                        secret_params.insert(name.clone(), val);
                        public_json_map.insert(
                            name.clone(),
                            serde_json::json!({ "$secret_ref": name }),
                        );
                    }
                    _ if spec.required => {
                        return Err(ExecJobsError::InvalidInput(format!(
                            "missing required secret parameter {name:?}"
                        )));
                    }
                    _ => {}
                }
            }
            _ => {
                let raw_val = public_inputs
                    .get(&name)
                    .cloned()
                    .or_else(|| spec.default_value.clone());
                match raw_val {
                    Some(val) => {
                        let rendered = validate_typed_param(spec, &val)?;
                        public_strings.insert(name.clone(), rendered);
                        public_json_map.insert(name, val);
                    }
                    None if spec.required => {
                        return Err(ExecJobsError::InvalidInput(format!(
                            "missing required parameter {name:?}"
                        )));
                    }
                    None => {}
                }
            }
        }
    }

    // Reject undeclared parameters so typos never silently vanish.
    for key in public_inputs.keys() {
        if !declared_names.contains(key) {
            return Err(ExecJobsError::InvalidInput(format!(
                "unknown snippet parameter {key:?}"
            )));
        }
    }
    for key in secret_inputs.keys() {
        if !declared_names.contains(key) {
            return Err(ExecJobsError::InvalidInput(format!(
                "unknown secret parameter {key:?}"
            )));
        }
        if !secret_names.contains(key) {
            return Err(ExecJobsError::InvalidInput(format!(
                "parameter {key:?} is not declared as type secret"
            )));
        }
    }

    let chosen_shell = shell_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(snippet.shell.trim())
        .to_string();

    let (frozen_spec, command_display) = match snippet.execution_mode {
        ExecExecutionMode::Argv => {
            if snippet.program.trim().is_empty() {
                return Err(ExecJobsError::InvalidInput(
                    "argv snippet requires a non-empty program".into(),
                ));
            }
            let mut frozen_args = Vec::with_capacity(snippet.args.len());
            let mut display_args = Vec::with_capacity(snippet.args.len());
            for arg_tpl in &snippet.args {
                // Substitute ONLY public params into frozen_spec; leave
                // `{{secret_name}}` placeholders intact for runtime hydration.
                let frozen = substitute_placeholders(arg_tpl, &public_strings, &secret_names, false);
                let display = substitute_placeholders(arg_tpl, &public_strings, &secret_names, true);
                if frozen.contains('\0') {
                    return Err(ExecJobsError::InvalidInput(
                        "resolved argv argument must not contain NUL bytes".into(),
                    ));
                }
                frozen_args.push(frozen);
                display_args.push(display);
            }
            let mut display = snippet.program.trim().to_string();
            for a in &display_args {
                display.push(' ');
                display.push_str(a);
            }
            (
                FrozenExecSpec {
                    execution_mode: ExecExecutionMode::Argv,
                    program: snippet.program.trim().to_string(),
                    args: frozen_args,
                    shell: String::new(),
                    script: String::new(),
                    public_env: BTreeMap::new(),
                    secret_env_bindings: BTreeMap::new(),
                    cwd,
                },
                display,
            )
        }
        ExecExecutionMode::ShellTyped => {
            // NEVER splice parameter values into `script`! Bind safely via
            // validated environment variables only.
            let mut public_env = BTreeMap::new();
            let mut secret_env_bindings = BTreeMap::new();
            for (name, val) in &public_strings {
                if let Some(env_name) = env_name_by_param.get(name) {
                    public_env.insert(env_name.clone(), val.clone());
                }
            }
            for name in secret_params.keys() {
                if let Some(env_name) = env_name_by_param.get(name) {
                    secret_env_bindings.insert(name.clone(), env_name.clone());
                }
            }
            let display = if chosen_shell.is_empty() {
                snippet.script.clone()
            } else {
                format!("[{}] {}", chosen_shell, snippet.script)
            };
            (
                FrozenExecSpec {
                    execution_mode: ExecExecutionMode::ShellTyped,
                    program: String::new(),
                    args: Vec::new(),
                    shell: chosen_shell.clone(),
                    script: snippet.script.clone(),
                    public_env,
                    secret_env_bindings,
                    cwd,
                },
                display,
            )
        }
        ExecExecutionMode::RawShellTemplate => {
            // Explicit advanced opt-in mode: substitute public params into
            // `frozen_spec.script`, keeping `{{secret}}` placeholders redacted
            // until runtime hydration after `exec_attempt_secrets` decryption.
            let frozen_script =
                substitute_placeholders(&snippet.script, &public_strings, &secret_names, false);
            let display =
                substitute_placeholders(&snippet.script, &public_strings, &secret_names, true);
            (
                FrozenExecSpec {
                    execution_mode: ExecExecutionMode::RawShellTemplate,
                    program: String::new(),
                    args: Vec::new(),
                    shell: chosen_shell.clone(),
                    script: frozen_script,
                    public_env: BTreeMap::new(),
                    secret_env_bindings: BTreeMap::new(),
                    cwd,
                },
                display,
            )
        }
    };

    Ok(BoundExecSubmission {
        frozen_spec,
        public_params_json: serde_json::Value::Object(public_json_map),
        command_display,
        secret_params,
        shell: chosen_shell,
    })
}

/// Bind an ad-hoc (non-snippet) fleet exec job submission.
#[allow(clippy::too_many_arguments)]
pub fn bind_adhoc_submission(
    execution_mode: ExecExecutionMode,
    program: Option<&str>,
    args: Vec<String>,
    shell: &str,
    script: Option<&str>,
    public_params: &BTreeMap<String, serde_json::Value>,
    secret_params: &BTreeMap<String, String>,
    cwd: Option<String>,
) -> Result<BoundExecSubmission, ExecJobsError> {
    let mut public_json_map = serde_json::Map::new();
    let mut public_strings = BTreeMap::new();
    let mut secret_names = BTreeSet::new();

    for (k, v) in public_params {
        if secret_params.contains_key(k) {
            continue;
        }
        let s = json_value_to_string(v)?;
        if s.contains('\0') {
            return Err(ExecJobsError::InvalidInput(format!(
                "parameter {k:?} must not contain NUL bytes"
            )));
        }
        public_strings.insert(k.clone(), s);
        public_json_map.insert(k.clone(), v.clone());
    }
    for (k, v) in secret_params {
        if v.contains('\0') {
            return Err(ExecJobsError::InvalidInput(format!(
                "secret parameter {k:?} must not contain NUL bytes"
            )));
        }
        secret_names.insert(k.clone());
        public_json_map.insert(k.clone(), serde_json::json!({ "$secret_ref": k }));
    }

    let trimmed_shell = shell.trim().to_string();
    let (frozen_spec, command_display) = match execution_mode {
        ExecExecutionMode::Argv => {
            let prog = program.map(str::trim).unwrap_or_default();
            if prog.is_empty() {
                return Err(ExecJobsError::InvalidInput(
                    "argv job requires a non-empty program".into(),
                ));
            }
            if prog.contains('\0') || args.iter().any(|a| a.contains('\0')) {
                return Err(ExecJobsError::InvalidInput(
                    "argv program/args must not contain NUL bytes".into(),
                ));
            }
            let frozen_args: Vec<String> = args
                .iter()
                .map(|a| substitute_placeholders(a, &public_strings, &secret_names, false))
                .collect();
            let display_args: Vec<String> = args
                .iter()
                .map(|a| substitute_placeholders(a, &public_strings, &secret_names, true))
                .collect();
            let mut display = prog.to_string();
            for a in &display_args {
                display.push(' ');
                display.push_str(a);
            }
            (
                FrozenExecSpec {
                    execution_mode: ExecExecutionMode::Argv,
                    program: prog.to_string(),
                    args: frozen_args,
                    shell: String::new(),
                    script: String::new(),
                    public_env: BTreeMap::new(),
                    secret_env_bindings: BTreeMap::new(),
                    cwd,
                },
                display,
            )
        }
        ExecExecutionMode::ShellTyped => {
            let body = script.unwrap_or_default();
            if body.trim().is_empty() {
                return Err(ExecJobsError::InvalidInput(
                    "shell_typed job requires a non-empty command/script".into(),
                ));
            }
            let mut public_env = BTreeMap::new();
            let mut secret_env_bindings = BTreeMap::new();
            for (k, v) in &public_strings {
                let env_name = default_param_env_name(k);
                public_env.insert(env_name, v.clone());
            }
            for k in &secret_names {
                let env_name = default_param_env_name(k);
                secret_env_bindings.insert(k.clone(), env_name);
            }
            (
                FrozenExecSpec {
                    execution_mode: ExecExecutionMode::ShellTyped,
                    program: String::new(),
                    args: Vec::new(),
                    shell: trimmed_shell.clone(),
                    script: body.to_string(),
                    public_env,
                    secret_env_bindings,
                    cwd,
                },
                body.to_string(),
            )
        }
        ExecExecutionMode::RawShellTemplate => {
            let body = script.unwrap_or_default();
            if body.trim().is_empty() {
                return Err(ExecJobsError::InvalidInput(
                    "raw_shell_template job requires a non-empty script".into(),
                ));
            }
            let frozen_script =
                substitute_placeholders(body, &public_strings, &secret_names, false);
            let display = substitute_placeholders(body, &public_strings, &secret_names, true);
            (
                FrozenExecSpec {
                    execution_mode: ExecExecutionMode::RawShellTemplate,
                    program: String::new(),
                    args: Vec::new(),
                    shell: trimmed_shell.clone(),
                    script: frozen_script,
                    public_env: BTreeMap::new(),
                    secret_env_bindings: BTreeMap::new(),
                    cwd,
                },
                display,
            )
        }
    };

    Ok(BoundExecSubmission {
        frozen_spec,
        public_params_json: serde_json::Value::Object(public_json_map),
        command_display,
        secret_params: secret_params.clone(),
        shell: trimmed_shell,
    })
}

/// Hydrate a [`FrozenExecSpec`] with transient decrypted [`DecryptedSecretParams`]
/// strictly in memory right before online RPC dispatch or Windows SYSTEM claim.
pub fn hydrate_runtime_payload(
    spec: &FrozenExecSpec,
    secrets: &DecryptedSecretParams,
    target_os: OsKind,
) -> Result<ResolvedRuntimePayload, ExecJobsError> {
    let secret_values = secrets.values_vec();
    match spec.execution_mode {
        ExecExecutionMode::Argv => {
            let resolved_args: Vec<String> = spec
                .args
                .iter()
                .map(|a| substitute_secrets_only(a, secrets))
                .collect();
            let command = if resolved_args.is_empty() {
                spec.program.clone()
            } else {
                format!("{} {}", spec.program, resolved_args.join(" "))
            };
            Ok(ResolvedRuntimePayload {
                shell: ExecPolicy::resolve_shell(&spec.shell, target_os),
                command,
                argv_program: Some(spec.program.clone()),
                argv_args: Some(resolved_args),
                env_bindings: spec.public_env.clone(),
                secret_values,
                cwd: spec.cwd.clone(),
            })
        }
        ExecExecutionMode::ShellTyped => {
            let mut env_bindings = spec.public_env.clone();
            for (secret_name, env_var) in &spec.secret_env_bindings {
                let val = secrets
                    .get(secret_name)
                    .ok_or(ExecJobsError::SecretExpired)?;
                env_bindings.insert(env_var.clone(), val.to_string());
            }
            Ok(ResolvedRuntimePayload {
                shell: ExecPolicy::resolve_shell(&spec.shell, target_os),
                command: spec.script.clone(),
                argv_program: None,
                argv_args: None,
                env_bindings,
                secret_values,
                cwd: spec.cwd.clone(),
            })
        }
        ExecExecutionMode::RawShellTemplate => {
            let command = substitute_secrets_only(&spec.script, secrets);
            Ok(ResolvedRuntimePayload {
                shell: ExecPolicy::resolve_shell(&spec.shell, target_os),
                command,
                argv_program: None,
                argv_args: None,
                env_bindings: spec.public_env.clone(),
                secret_values,
                cwd: spec.cwd.clone(),
            })
        }
    }
}

fn validate_typed_param(
    spec: &SnippetParamSpec,
    val: &serde_json::Value,
) -> Result<String, ExecJobsError> {
    let rendered = match spec.param_type {
        SnippetParamType::String => val
            .as_str()
            .ok_or_else(|| {
                ExecJobsError::InvalidInput(format!("parameter {:?} must be a string", spec.name))
            })?
            .to_string(),
        SnippetParamType::Int => {
            let n = val.as_i64().ok_or_else(|| {
                ExecJobsError::InvalidInput(format!("parameter {:?} must be an integer", spec.name))
            })?;
            n.to_string()
        }
        SnippetParamType::Bool => {
            let b = val.as_bool().ok_or_else(|| {
                ExecJobsError::InvalidInput(format!("parameter {:?} must be a boolean", spec.name))
            })?;
            if b { "true" } else { "false" }.to_string()
        }
        SnippetParamType::Enum => {
            let s = val.as_str().ok_or_else(|| {
                ExecJobsError::InvalidInput(format!(
                    "enum parameter {:?} must be a string",
                    spec.name
                ))
            })?;
            if !spec.enum_values.iter().any(|allowed| allowed == s) {
                return Err(ExecJobsError::InvalidInput(format!(
                    "parameter {:?} value {s:?} not in allowed enum {:?}",
                    spec.name, spec.enum_values
                )));
            }
            s.to_string()
        }
        SnippetParamType::Secret => {
            return Err(ExecJobsError::InvalidInput(format!(
                "secret parameter {:?} must be redacted",
                spec.name
            )));
        }
    };
    if rendered.contains('\0') {
        return Err(ExecJobsError::InvalidInput(format!(
            "parameter {:?} must not contain NUL bytes",
            spec.name
        )));
    }
    Ok(rendered)
}

fn json_value_to_string(v: &serde_json::Value) -> Result<String, ExecJobsError> {
    match v {
        serde_json::Value::String(s) => Ok(s.clone()),
        serde_json::Value::Number(n) => Ok(n.to_string()),
        serde_json::Value::Bool(b) => Ok(if *b { "true" } else { "false" }.to_string()),
        _ => Err(ExecJobsError::InvalidInput(
            "parameter values must be string, integer, or boolean".into(),
        )),
    }
}

fn substitute_placeholders(
    template: &str,
    public_values: &BTreeMap<String, String>,
    secret_names: &BTreeSet<String>,
    redact_secrets: bool,
) -> String {
    let mut out = template.to_string();
    for (k, v) in public_values {
        let token = format!("{{{{{k}}}}}");
        if out.contains(&token) {
            out = out.replace(&token, v);
        }
    }
    if redact_secrets {
        for k in secret_names {
            let token = format!("{{{{{k}}}}}");
            if out.contains(&token) {
                out = out.replace(&token, &format!("[secret_ref:{k}]"));
            }
        }
    }
    out
}

fn substitute_secrets_only(template: &str, secrets: &DecryptedSecretParams) -> String {
    let mut out = template.to_string();
    for (k, v) in secrets.iter() {
        let token = format!("{{{{{k}}}}}");
        if out.contains(&token) {
            out = out.replace(&token, v);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use meshharbor_id::ObjectId;
    use uuid::Uuid;

    fn sample_snippet(mode: ExecExecutionMode) -> ExecSnippetRow {
        ExecSnippetRow {
            snippet_id: Uuid::new_v4(),
            tenant_id: ObjectId::new(),
            owner_user_id: ObjectId::new(),
            name: "deploy-check".into(),
            snippet_version: 3,
            category: "ops".into(),
            description: "check deployment".into(),
            execution_mode: mode,
            program: "/usr/bin/systemctl".into(),
            args: vec!["status".into(), "{{service}}".into(), "--token={{api_key}}".into()],
            shell: "bash".into(),
            script: "systemctl status \"$MH_PARAM_SERVICE\"".into(),
            params_schema: vec![
                SnippetParamSpec {
                    name: "service".into(),
                    param_type: SnippetParamType::Enum,
                    required: true,
                    default_value: None,
                    enum_values: vec!["nginx".into(), "postgres".into()],
                    env_name: None,
                    description: "target service".into(),
                },
                SnippetParamSpec {
                    name: "api_key".into(),
                    param_type: SnippetParamType::Secret,
                    required: true,
                    default_value: None,
                    enum_values: Vec::new(),
                    env_name: Some("DEPLOY_API_KEY".into()),
                    description: "bearer token".into(),
                },
            ],
            default_targets: serde_json::json!({}),
            tags: vec!["ops".into()],
            os_filter: "linux".into(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn argv_snippet_binding_redacts_secrets_and_hydrates_at_runtime() {
        let snippet = sample_snippet(ExecExecutionMode::Argv);
        let mut pub_in = BTreeMap::new();
        pub_in.insert("service".into(), serde_json::json!("nginx"));
        let mut sec_in = BTreeMap::new();
        sec_in.insert("api_key".into(), "super-secret-token-42".into());

        let bound = bind_snippet_submission(&snippet, &pub_in, &sec_in, None, None)
            .expect("bind argv snippet");
        assert_eq!(
            bound.public_params_json,
            serde_json::json!({
                "service": "nginx",
                "api_key": { "$secret_ref": "api_key" }
            })
        );
        // Zero secret leakage in frozen spec or display command!
        let frozen_json = serde_json::to_string(&bound.frozen_spec).unwrap();
        assert!(!frozen_json.contains("super-secret-token-42"));
        assert!(!bound.command_display.contains("super-secret-token-42"));
        assert!(bound.command_display.contains("[secret_ref:api_key]"));

        // Hydrate strictly in memory with decrypted secrets.
        let decrypted = DecryptedSecretParams::new(bound.secret_params.clone());
        let hydrated = hydrate_runtime_payload(&bound.frozen_spec, &decrypted, OsKind::Linux)
            .expect("hydrate argv");
        assert_eq!(hydrated.argv_program.as_deref(), Some("/usr/bin/systemctl"));
        assert_eq!(
            hydrated.argv_args.as_deref(),
            Some(
                &[
                    "status".to_string(),
                    "nginx".to_string(),
                    "--token=super-secret-token-42".to_string()
                ][..]
            )
        );
        assert_eq!(hydrated.secret_values, vec!["super-secret-token-42"]);
    }

    #[test]
    fn shell_typed_snippet_binds_params_via_env_never_string_splice() {
        let snippet = sample_snippet(ExecExecutionMode::ShellTyped);
        let mut pub_in = BTreeMap::new();
        pub_in.insert("service".into(), serde_json::json!("postgres"));
        let mut sec_in = BTreeMap::new();
        sec_in.insert("api_key".into(), "top-secret-key-99".into());

        let bound = bind_snippet_submission(&snippet, &pub_in, &sec_in, None, None)
            .expect("bind shell_typed snippet");
        assert_eq!(
            bound.frozen_spec.public_env.get("MH_PARAM_SERVICE").map(String::as_str),
            Some("postgres")
        );
        assert_eq!(
            bound
                .frozen_spec
                .secret_env_bindings
                .get("api_key")
                .map(String::as_str),
            Some("DEPLOY_API_KEY")
        );
        assert!(!bound.frozen_spec.script.contains("postgres"));
        assert!(!bound.frozen_spec.script.contains("top-secret-key-99"));

        let decrypted = DecryptedSecretParams::new(bound.secret_params.clone());
        let hydrated = hydrate_runtime_payload(&bound.frozen_spec, &decrypted, OsKind::Linux)
            .expect("hydrate shell_typed");
        assert_eq!(
            hydrated.env_bindings.get("MH_PARAM_SERVICE").map(String::as_str),
            Some("postgres")
        );
        assert_eq!(
            hydrated.env_bindings.get("DEPLOY_API_KEY").map(String::as_str),
            Some("top-secret-key-99")
        );
        assert!(hydrated.argv_program.is_none());
    }

    #[test]
    fn enum_validation_rejects_disallowed_values() {
        let snippet = sample_snippet(ExecExecutionMode::ShellTyped);
        let mut pub_in = BTreeMap::new();
        pub_in.insert("service".into(), serde_json::json!("evil; rm -rf /"));
        let mut sec_in = BTreeMap::new();
        sec_in.insert("api_key".into(), "tok".into());

        assert!(bind_snippet_submission(&snippet, &pub_in, &sec_in, None, None).is_err());
    }
}

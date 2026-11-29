use crate::auth::mask_email;
use crate::brand;
use crate::domain::{AccountTier, AuthMethod, CapabilitiesDoc, ProviderKind};
use crate::telemetry::StatsSummary;
use serde::{Deserialize, Serialize};
use std::env;

pub const INSTALL_HOOK: &str =
    "curl -fsSL https://raw.githubusercontent.com/ricfulop/cbash/main/install.sh | sh";

const ANSI_BLUE: &str = "\x1b[38;2;37;99;235m";
const ANSI_RED: &str = "\x1b[38;2;200;16;46m";
const ANSI_DIM: &str = "\x1b[2m";
const ANSI_BOLD: &str = "\x1b[1m";
const ANSI_RESET: &str = "\x1b[0m";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceMode {
    Spicy,
    Quiet,
}

impl VoiceMode {
    pub fn from_flags(quiet: bool, json: bool) -> Self {
        let boring = env::var("CBASH_BORING")
            .map(|v| {
                let t = v.trim();
                !t.is_empty() && t != "0" && !t.eq_ignore_ascii_case("false")
            })
            .unwrap_or(false);
        if quiet || json || boring {
            VoiceMode::Quiet
        } else {
            VoiceMode::Spicy
        }
    }

    pub const fn is_spicy(self) -> bool {
        matches!(self, VoiceMode::Spicy)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RigArchetype {
    TokenWarlord,
    ClusterWrangler,
    VaultParanoid,
    FreeTierHustler,
    FlagSurvivor,
    FreshRecruit,
}

impl RigArchetype {
    pub fn classify(
        ai_cli_count: usize,
        compute_cli_count: usize,
        compute_profile_count: usize,
        free_ready: usize,
        vault_initialized: bool,
    ) -> Self {
        if compute_cli_count >= 2 || compute_profile_count > 0 {
            RigArchetype::ClusterWrangler
        } else if ai_cli_count >= 3 {
            RigArchetype::TokenWarlord
        } else if vault_initialized {
            RigArchetype::VaultParanoid
        } else if free_ready > 0 && ai_cli_count == 0 {
            RigArchetype::FreeTierHustler
        } else if ai_cli_count > 0 || compute_cli_count > 0 {
            RigArchetype::FlagSurvivor
        } else {
            RigArchetype::FreshRecruit
        }
    }

    pub const fn id(self) -> &'static str {
        match self {
            RigArchetype::TokenWarlord => "token-warlord",
            RigArchetype::ClusterWrangler => "cluster-wrangler",
            RigArchetype::VaultParanoid => "vault-paranoid",
            RigArchetype::FreeTierHustler => "free-tier-hustler",
            RigArchetype::FlagSurvivor => "flag-survivor",
            RigArchetype::FreshRecruit => "fresh-recruit",
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            RigArchetype::TokenWarlord => "Token Warlord",
            RigArchetype::ClusterWrangler => "Cluster Wrangler",
            RigArchetype::VaultParanoid => "Vault Paranoid",
            RigArchetype::FreeTierHustler => "Free-Tier Hustler",
            RigArchetype::FlagSurvivor => "Flag Survivor",
            RigArchetype::FreshRecruit => "Fresh Recruit",
        }
    }

    pub const fn tagline(self) -> &'static str {
        match self {
            RigArchetype::TokenWarlord => {
                "Three AI CLIs on PATH and zero desire to memorize four flag tables."
            }
            RigArchetype::ClusterWrangler => {
                "Ships prompts to models and jobs to GPUs without leaving the shell."
            }
            RigArchetype::VaultParanoid => {
                "Argon2id + XChaCha20-Poly1305 because plaintext keys in dotfiles are a cry for help."
            }
            RigArchetype::FreeTierHustler => {
                "Zero-dollar open weights routed through one strict POSIX contract."
            }
            RigArchetype::FlagSurvivor => {
                "Survived --print, exec, and -p long enough to standardize on cbash."
            }
            RigArchetype::FreshRecruit => {
                "Clean slate. Free endpoints are wired; run cbash login or install a CLI."
            }
        }
    }
}

pub fn setup_quip(ai_count: usize, compute_count: usize) -> &'static str {
    match (ai_count, compute_count) {
        (0, 0) => "No vendor CLIs on PATH yet, so we wired the free HTTP endpoints for you.",
        (_, c) if c >= 2 => {
            "Inference plus cluster CLIs detected. Your terminal just got promoted."
        }
        (a, _) if a >= 3 => {
            "Impressive CLI collection. One POSIX grammar so you can stop checking --help."
        }
        _ => "Detected your rig and isolated your profiles. No more crossing account wires.",
    }
}

pub fn doctor_quip(ai_count: usize, compute_count: usize, vault_initialized: bool) -> &'static str {
    if ai_count == 0 && compute_count == 0 {
        "Zero local CLIs on PATH. Good news: `cbash free` runs over plain HTTP."
    } else if !vault_initialized {
        "CLIs look alive. Your API keys are still floating in env vars; try `cbash vault init`."
    } else {
        "Stack checks out. Encrypted vault armed, one grammar across every tool."
    }
}

pub fn free_quip(ready_count: usize) -> &'static str {
    if ready_count == 0 {
        "Zero free tokens exported yet. Set HF_TOKEN or OPENROUTER_API_KEY, or run `cbash login huggingface`."
    } else {
        "Free open-weight endpoints armed. Your corporate card gets the afternoon off."
    }
}

pub fn login_quip(method: AuthMethod, tier: AccountTier) -> &'static str {
    match (method, tier) {
        (_, AccountTier::Edu) => {
            "Academic tier inferred from email. Use those .edu privileges wisely."
        }
        (AuthMethod::OAuthPkce, _) => {
            "Signed in with PKCE S256 without pasting a single token into shell history."
        }
        (AuthMethod::DeviceFlow, _) => {
            "Signed in via RFC 8628 device flow with zero client secret."
        }
        (AuthMethod::VendorCli, _) => {
            "Isolated vendor login complete. Your other profiles remain blissfully untouched."
        }
        (AuthMethod::EnvToken, _) => "Token wired via environment boundary.",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CardAccount {
    pub profile: String,
    pub provider: ProviderKind,
    pub account_tier: AccountTier,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    pub email_masked: bool,
    #[serde(skip)]
    raw_email: Option<String>,
}

impl CardAccount {
    fn display_email(&self, show_identity: bool) -> Option<String> {
        if show_identity {
            self.raw_email.clone().or_else(|| self.user_email.clone())
        } else {
            self.raw_email
                .as_deref()
                .map(mask_email)
                .or_else(|| self.user_email.clone())
        }
    }

    fn format_line(&self, show_identity: bool) -> String {
        let email = self.display_email(show_identity);
        let who = match (self.user_name.as_deref(), email.as_deref()) {
            (Some(name), Some(mail)) => format!("{name} <{mail}>"),
            (Some(name), None) => name.to_string(),
            (None, Some(mail)) => mail.to_string(),
            (None, None) => "signed in".to_string(),
        };
        format!("{} ({}) {}", self.profile, self.account_tier, who)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RigCard {
    pub spec_version: String,
    pub tool_version: String,
    pub platform: String,
    pub archetype_id: String,
    pub archetype: String,
    pub tagline: String,
    pub ai_clis: Vec<String>,
    pub compute_clis: Vec<String>,
    pub free_ready: usize,
    pub free_total: usize,
    pub profile_count: usize,
    pub compute_profile_count: usize,
    pub vault_initialized: bool,
    pub total_runs: u64,
    pub accounts: Vec<CardAccount>,
    pub install_hook: String,
}

fn is_local_ai_cli(kind: ProviderKind) -> bool {
    matches!(
        kind,
        ProviderKind::Claude
            | ProviderKind::Codex
            | ProviderKind::Grok
            | ProviderKind::Gemini
            | ProviderKind::Opencode
            | ProviderKind::Ollama
    )
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        text.to_string()
    } else if max_chars <= 3 {
        text.chars().take(max_chars).collect()
    } else {
        let mut out: String = text.chars().take(max_chars - 3).collect();
        out.push_str("...");
        out
    }
}

fn pad_box_line(visible_len: usize, rendered: &str, inner_width: usize, use_color: bool) -> String {
    let pad = inner_width.saturating_sub(visible_len);
    if use_color {
        format!(
            "{ANSI_BLUE}|{ANSI_RESET} {rendered}{} {ANSI_BLUE}|{ANSI_RESET}",
            " ".repeat(pad)
        )
    } else {
        format!("| {rendered}{} |", " ".repeat(pad))
    }
}

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

impl RigCard {
    pub fn from_state(cap: &CapabilitiesDoc, stats: &StatsSummary, show_identity: bool) -> Self {
        let ai_clis: Vec<String> = cap
            .providers
            .iter()
            .filter(|p| is_local_ai_cli(p.id) && p.installed)
            .map(|p| p.id.as_str().to_string())
            .collect();
        let compute_clis: Vec<String> = cap
            .compute_providers
            .iter()
            .filter(|c| c.installed)
            .map(|c| c.id.as_str().to_string())
            .collect();
        let free_ready = cap.free_models.iter().filter(|f| f.ready).count();
        let free_total = cap.free_models.len();

        let archetype = RigArchetype::classify(
            ai_clis.len(),
            compute_clis.len(),
            cap.compute_profiles.len(),
            free_ready,
            cap.vault.initialized,
        );

        let accounts: Vec<CardAccount> = cap
            .profiles
            .iter()
            .filter(|p| p.signed_in)
            .map(|p| {
                let raw = p.user_email.clone();
                let (user_email, email_masked) = match raw.as_deref() {
                    Some(mail) if show_identity => (Some(mail.to_string()), false),
                    Some(mail) => (Some(mask_email(mail)), true),
                    None => (None, false),
                };
                CardAccount {
                    profile: p.id.clone(),
                    provider: p.provider,
                    account_tier: p.account_tier,
                    user_name: p.user_name.clone(),
                    user_email,
                    email_masked,
                    raw_email: raw,
                }
            })
            .collect();

        Self {
            spec_version: cap.spec_version.clone(),
            tool_version: cap.tool.version.clone(),
            platform: format!("{}/{}", cap.platform.os, cap.platform.arch),
            archetype_id: archetype.id().to_string(),
            archetype: archetype.title().to_string(),
            tagline: archetype.tagline().to_string(),
            ai_clis,
            compute_clis,
            free_ready,
            free_total,
            profile_count: cap.profiles.len(),
            compute_profile_count: cap.compute_profiles.len(),
            vault_initialized: cap.vault.initialized,
            total_runs: stats.total_runs,
            accounts,
            install_hook: INSTALL_HOOK.to_string(),
        }
    }

    fn ai_summary(&self) -> String {
        if self.ai_clis.is_empty() {
            "0 (none on PATH)".to_string()
        } else {
            format!("{} ({})", self.ai_clis.len(), self.ai_clis.join(", "))
        }
    }

    fn compute_summary(&self) -> String {
        if self.compute_clis.is_empty() {
            "0 (none on PATH)".to_string()
        } else {
            format!(
                "{} ({})",
                self.compute_clis.len(),
                self.compute_clis.join(", ")
            )
        }
    }

    fn vault_summary(&self) -> &'static str {
        if self.vault_initialized {
            "encrypted (Argon2id + XChaCha20-Poly1305)"
        } else {
            "not initialized (`cbash vault init`)"
        }
    }

    pub fn render_terminal(
        &self,
        use_color: bool,
        show_identity: bool,
        voice: VoiceMode,
    ) -> String {
        const INNER_W: usize = 82;
        let rule = "-".repeat(INNER_W + 2);
        let top = if use_color {
            format!("{ANSI_BLUE}+{rule}+{ANSI_RESET}")
        } else {
            format!("+{rule}+")
        };
        let divider = top.clone();

        let mut lines = Vec::new();
        lines.push(top);

        let header_plain = format!(
            "cbash v{}  RIG CARD  [{}]",
            self.tool_version, self.platform
        );
        let header_rendered = if use_color {
            format!(
                "{}{} v{}  {ANSI_RED}RIG CARD{ANSI_RESET}  {ANSI_DIM}[{}]{ANSI_RESET}",
                ANSI_BOLD,
                brand::styled_name(true),
                self.tool_version,
                self.platform
            )
        } else {
            header_plain.clone()
        };
        lines.push(pad_box_line(
            header_plain.chars().count(),
            &header_rendered,
            INNER_W,
            use_color,
        ));

        let arch_plain = format!("Archetype : {}", self.archetype);
        let arch_rendered = if use_color {
            format!(
                "{ANSI_DIM}Archetype :{ANSI_RESET} {ANSI_BOLD}{ANSI_RED}{}{ANSI_RESET}",
                self.archetype
            )
        } else {
            arch_plain.clone()
        };
        lines.push(pad_box_line(
            arch_plain.chars().count(),
            &arch_rendered,
            INNER_W,
            use_color,
        ));

        if voice.is_spicy() {
            let tag = truncate_chars(&self.tagline, INNER_W);
            let tag_rendered = if use_color {
                format!("{ANSI_DIM}{tag}{ANSI_RESET}")
            } else {
                tag.clone()
            };
            lines.push(pad_box_line(
                tag.chars().count(),
                &tag_rendered,
                INNER_W,
                use_color,
            ));
        }

        lines.push(divider.clone());

        let rows: Vec<(&str, String)> = vec![
            ("AI CLIs  ", self.ai_summary()),
            ("Compute  ", self.compute_summary()),
            (
                "Free APIs",
                format!("{}/{} ready", self.free_ready, self.free_total),
            ),
            (
                "Profiles ",
                format!(
                    "{} inference, {} compute",
                    self.profile_count, self.compute_profile_count
                ),
            ),
            ("Vault    ", self.vault_summary().to_string()),
        ];

        for (label, value) in rows {
            let max_val = INNER_W.saturating_sub(label.len() + 2);
            let val_fit = truncate_chars(&value, max_val);
            let plain = format!("{label}: {val_fit}");
            let rendered = if use_color {
                format!("{ANSI_BLUE}{label}:{ANSI_RESET} {val_fit}")
            } else {
                plain.clone()
            };
            lines.push(pad_box_line(
                plain.chars().count(),
                &rendered,
                INNER_W,
                use_color,
            ));
        }

        if self.total_runs > 0 {
            let runs_val = format!("{} logged local runs", self.total_runs);
            let plain = format!("Runs     : {runs_val}");
            let rendered = if use_color {
                format!("{ANSI_BLUE}Runs     :{ANSI_RESET} {runs_val}")
            } else {
                plain.clone()
            };
            lines.push(pad_box_line(
                plain.chars().count(),
                &rendered,
                INNER_W,
                use_color,
            ));
        }

        if !self.accounts.is_empty() {
            lines.push(divider.clone());
            for acc in &self.accounts {
                let text = truncate_chars(&acc.format_line(show_identity), INNER_W - 10);
                let plain = format!("Signed in: {text}");
                let rendered = if use_color {
                    format!("{ANSI_RED}Signed in:{ANSI_RESET} {text}")
                } else {
                    plain.clone()
                };
                lines.push(pad_box_line(
                    plain.chars().count(),
                    &rendered,
                    INNER_W,
                    use_color,
                ));
            }
        }

        lines.push(divider);
        let hook_plain = truncate_chars(&format!("$ {}", self.install_hook), INNER_W);
        let hook_rendered = if use_color {
            format!("{ANSI_DIM}{hook_plain}{ANSI_RESET}")
        } else {
            hook_plain.clone()
        };
        lines.push(pad_box_line(
            hook_plain.chars().count(),
            &hook_rendered,
            INNER_W,
            use_color,
        ));
        lines.push(if use_color {
            format!("{ANSI_BLUE}+{rule}+{ANSI_RESET}")
        } else {
            format!("+{rule}+")
        });

        lines.join("\n")
    }

    pub fn render_markdown(&self, show_identity: bool) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "### `cbash` v{} Rig Card - {}\n\n",
            self.tool_version, self.archetype
        ));
        out.push_str(&format!("> {}\n\n", self.tagline));
        out.push_str("| Surface | Status |\n| --- | --- |\n");
        out.push_str(&format!("| Platform | `{}` |\n", self.platform));
        out.push_str(&format!("| AI CLIs | {} |\n", self.ai_summary()));
        out.push_str(&format!("| Compute CLIs | {} |\n", self.compute_summary()));
        out.push_str(&format!(
            "| Free Inference | {}/{} ready |\n",
            self.free_ready, self.free_total
        ));
        out.push_str(&format!(
            "| Profiles | {} inference, {} compute |\n",
            self.profile_count, self.compute_profile_count
        ));
        out.push_str(&format!("| Vault | {} |\n", self.vault_summary()));
        if self.total_runs > 0 {
            out.push_str(&format!("| Logged Runs | {} |\n", self.total_runs));
        }
        if !self.accounts.is_empty() {
            let formatted: Vec<String> = self
                .accounts
                .iter()
                .map(|a| a.format_line(show_identity))
                .collect();
            out.push_str(&format!("| Signed In | {} |\n", formatted.join("; ")));
        }
        out.push_str("\n```bash\n");
        out.push_str(&self.install_hook);
        out.push_str("\n```\n");
        out
    }

    pub fn render_svg(&self, show_identity: bool) -> String {
        let mut rows: Vec<(String, String)> = vec![
            ("AI CLIs".to_string(), self.ai_summary()),
            ("Compute".to_string(), self.compute_summary()),
            (
                "Free APIs".to_string(),
                format!("{}/{} ready", self.free_ready, self.free_total),
            ),
            (
                "Profiles".to_string(),
                format!(
                    "{} inference / {} compute",
                    self.profile_count, self.compute_profile_count
                ),
            ),
            ("Vault".to_string(), self.vault_summary().to_string()),
        ];
        if self.total_runs > 0 {
            rows.push((
                "Runs".to_string(),
                format!("{} local runs", self.total_runs),
            ));
        }
        for acc in &self.accounts {
            rows.push(("Account".to_string(), acc.format_line(show_identity)));
        }

        let row_height = 26usize;
        let start_y = 132usize;
        let footer_y = start_y + rows.len() * row_height + 24;
        let total_height = footer_y + 40;

        let mut svg = String::new();
        svg.push_str(&format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="740" height="{total_height}" viewBox="0 0 740 {total_height}" role="img" aria-label="cbash rig card">
  <rect width="740" height="{total_height}" rx="14" fill="#0d1117"/>
  <rect x="14" y="14" width="712" height="{}" rx="10" fill="#161b22" stroke="#30363d" stroke-width="1.5"/>
  <text x="34" y="54" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="26" font-weight="800"><tspan fill="#2563eb">c</tspan><tspan fill="#c8102e">b</tspan><tspan fill="#2563eb">ash</tspan><tspan fill="#8b949e" font-size="14" font-weight="500">  v{}  {}</tspan></text>
  <rect x="34" y="68" width="210" height="24" rx="12" fill="#c8102e"/>
  <text x="48" y="84" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="12" font-weight="700" fill="#ffffff">{}</text>
  <text x="34" y="112" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="12" fill="#9da7b3">{}</text>
  <line x1="34" y1="120" x2="706" y2="120" stroke="#30363d" stroke-width="1"/>
"##,
            total_height - 28,
            escape_xml(&self.tool_version),
            escape_xml(&self.platform),
            escape_xml(&self.archetype),
            escape_xml(&truncate_chars(&self.tagline, 86)),
        ));

        for (idx, (label, value)) in rows.iter().enumerate() {
            let y = start_y + idx * row_height + 14;
            svg.push_str(&format!(
                r##"  <text x="34" y="{y}" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="13" font-weight="700" fill="#2563eb">{}</text>
  <text x="144" y="{y}" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="13" fill="#e6edf3">{}</text>
"##,
                escape_xml(label),
                escape_xml(&truncate_chars(value, 64)),
            ));
        }

        svg.push_str(&format!(
            r##"  <line x1="34" y1="{}" x2="706" y2="{}" stroke="#30363d" stroke-width="1"/>
  <text x="34" y="{}" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11" fill="#8b949e">$ {}</text>
  <text x="706" y="{}" text-anchor="end" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11" font-weight="700" fill="#2563eb">github.com/ricfulop/cbash</text>
</svg>
"##,
            footer_y - 12,
            footer_y - 12,
            footer_y + 10,
            escape_xml(&self.install_hook),
            footer_y + 26,
        ));

        svg
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        PlatformInfo, ProfileCapability, ProviderCapability, ProviderFeatures, ToolInfo,
        VaultCapability, SPEC_VERSION,
    };
    use std::collections::BTreeMap;

    fn sample_caps(signed_in: bool) -> CapabilitiesDoc {
        CapabilitiesDoc {
            spec_version: SPEC_VERSION.to_string(),
            tool: ToolInfo {
                name: "cbash".to_string(),
                version: "0.3.0".to_string(),
            },
            platform: PlatformInfo {
                os: "macos".to_string(),
                arch: "aarch64".to_string(),
            },
            default_profile: Some("gemini-default".to_string()),
            default_compute: None,
            profiles: vec![ProfileCapability {
                id: "gemini-default".to_string(),
                provider: ProviderKind::Gemini,
                account_tier: AccountTier::Edu,
                model: None,
                available: true,
                signed_in,
                user_name: signed_in.then(|| "Ric Fulop".to_string()),
                user_email: signed_in.then(|| "ricfulop@mit.edu".to_string()),
            }],
            providers: vec![
                ProviderCapability {
                    id: ProviderKind::Claude,
                    binary: "claude".to_string(),
                    installed: true,
                    isolation_env: Some("CLAUDE_CONFIG_DIR".to_string()),
                    features: ProviderFeatures {
                        streaming: true,
                        sessions: true,
                        system_prompt: true,
                        permission_modes: true,
                        multi_account: true,
                    },
                },
                ProviderCapability {
                    id: ProviderKind::Codex,
                    binary: "codex".to_string(),
                    installed: true,
                    isolation_env: Some("CODEX_HOME".to_string()),
                    features: ProviderFeatures {
                        streaming: true,
                        sessions: true,
                        system_prompt: false,
                        permission_modes: true,
                        multi_account: true,
                    },
                },
                ProviderCapability {
                    id: ProviderKind::Gemini,
                    binary: "gemini".to_string(),
                    installed: true,
                    isolation_env: Some("GEMINI_CLI_HOME".to_string()),
                    features: ProviderFeatures {
                        streaming: true,
                        sessions: true,
                        system_prompt: false,
                        permission_modes: true,
                        multi_account: true,
                    },
                },
            ],
            free_models: vec![],
            compute_profiles: vec![],
            compute_providers: vec![],
            vault: VaultCapability {
                initialized: false,
                cipher: "xchacha20-poly1305".to_string(),
                kdf: "argon2id".to_string(),
            },
        }
    }

    fn empty_stats() -> StatsSummary {
        StatsSummary {
            total_runs: 0,
            succeeded: 0,
            failed: 0,
            rate_limited: 0,
            avg_duration_ms: 0,
            by_provider: BTreeMap::new(),
            by_tier: BTreeMap::new(),
            by_exit_code: BTreeMap::new(),
            remote_enabled: false,
        }
    }

    #[test]
    fn rig_card_masks_email_by_default_and_reveals_with_flag() {
        let caps = sample_caps(true);
        let stats = empty_stats();
        let card = RigCard::from_state(&caps, &stats, false);
        assert_eq!(card.archetype, "Token Warlord");
        assert_eq!(card.accounts[0].user_email.as_deref(), Some("r***@mit.edu"));
        assert!(card.accounts[0].email_masked);

        let term_masked = card.render_terminal(false, false, VoiceMode::Spicy);
        assert!(!term_masked.contains('\x1b'));
        assert!(term_masked.contains("r***@mit.edu"));
        assert!(!term_masked.contains("ricfulop@mit.edu"));
        assert!(term_masked.contains(&format!("| $ {INSTALL_HOOK} |")));

        let term_revealed = card.render_terminal(false, true, VoiceMode::Quiet);
        assert!(term_revealed.contains("ricfulop@mit.edu"));
        assert!(!term_revealed.contains(&card.tagline));

        let md = card.render_markdown(false);
        assert!(md.contains(INSTALL_HOOK));

        let svg = card.render_svg(false);
        assert!(svg.starts_with("<svg"));
        assert!(svg.contains("#2563eb"));
        assert!(svg.contains("#c8102e"));
        assert!(svg.contains("r***@mit.edu"));
        assert!(!svg.contains("ricfulop@mit.edu"));
        assert!(svg.contains(&format!("$ {INSTALL_HOOK}")));
    }

    #[test]
    fn archetypes_are_deterministic_across_profiles() {
        assert_eq!(
            RigArchetype::classify(0, 2, 0, 0, false),
            RigArchetype::ClusterWrangler
        );
        assert_eq!(
            RigArchetype::classify(3, 0, 0, 0, false),
            RigArchetype::TokenWarlord
        );
        assert_eq!(
            RigArchetype::classify(1, 0, 0, 0, true),
            RigArchetype::VaultParanoid
        );
        assert_eq!(
            RigArchetype::classify(0, 0, 0, 2, false),
            RigArchetype::FreeTierHustler
        );
        assert_eq!(
            RigArchetype::classify(1, 0, 0, 0, false),
            RigArchetype::FlagSurvivor
        );
        assert_eq!(
            RigArchetype::classify(0, 0, 0, 0, false),
            RigArchetype::FreshRecruit
        );
    }
}

use crate::auth::mask_email;
use crate::brand;
use crate::domain::{AccountTier, AuthMethod, CapabilitiesDoc, ProviderKind};
use crate::telemetry::StatsSummary;
use serde::{Deserialize, Serialize};
use std::env;

pub const INSTALL_HOOK: &str = "curl -fsSL https://cbash.ai/install.sh | sh";
const INSTALL_URL: &str = "https://cbash.ai/install.sh";
const CARD_RULE_WIDTH: usize = 64;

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
            "0  none on PATH".to_string()
        } else {
            format!("{}  {}", self.ai_clis.len(), self.ai_clis.join(", "))
        }
    }

    fn compute_summary(&self) -> String {
        if self.compute_clis.is_empty() {
            "0  none on PATH".to_string()
        } else {
            format!(
                "{}  {}",
                self.compute_clis.len(),
                self.compute_clis.join(", ")
            )
        }
    }

    fn vault_summary(&self) -> &'static str {
        if self.vault_initialized {
            "encrypted (Argon2id + XChaCha20-Poly1305)"
        } else {
            "not initialized (cbash vault init)"
        }
    }

    fn format_install_terminal(&self, use_color: bool) -> String {
        if !use_color {
            return format!("> {}", self.install_hook);
        }
        let prompt = brand::amber(">", true);
        if let Some((before, after)) = self.install_hook.split_once(INSTALL_URL) {
            format!(
                "{prompt} {before}{}{after}",
                brand::green(INSTALL_URL, true)
            )
        } else {
            format!("{prompt} {}", self.install_hook)
        }
    }

    fn format_install_svg(&self) -> String {
        if let Some((before, after)) = self.install_hook.split_once(INSTALL_URL) {
            format!(
                r##"<tspan fill="#ffb000">&gt;</tspan> {}<tspan fill="#00e676">{}</tspan>{}"##,
                escape_xml(before),
                escape_xml(INSTALL_URL),
                escape_xml(after),
            )
        } else {
            format!(
                r##"<tspan fill="#ffb000">&gt;</tspan> {}"##,
                escape_xml(&self.install_hook)
            )
        }
    }

    pub fn render_terminal(
        &self,
        use_color: bool,
        show_identity: bool,
        voice: VoiceMode,
    ) -> String {
        let rule = brand::hairline(CARD_RULE_WIDTH, use_color);
        let mut lines = Vec::new();
        lines.push(rule.clone());

        let meta = format!("v{}   {}", self.tool_version, self.platform);
        let left_plain = format!("● CBASH {meta}");
        let right_plain = "CBASH.AI";
        let gap = CARD_RULE_WIDTH
            .saturating_sub(left_plain.chars().count() + right_plain.chars().count())
            .max(2);
        let header = if use_color {
            format!(
                "{} {} {}{}{}",
                brand::green("●", true),
                brand::bold("CBASH", true),
                brand::muted(&meta, true),
                " ".repeat(gap),
                brand::amber(right_plain, true),
            )
        } else {
            format!("{left_plain}{}{right_plain}", " ".repeat(gap))
        };
        lines.push(header);

        let archetype_upper = self.archetype.to_ascii_uppercase();
        lines.push(brand::amber(&archetype_upper, use_color));

        if voice.is_spicy() {
            lines.push(brand::muted(&self.tagline, use_color));
        }

        lines.push(rule.clone());

        let mut rows: Vec<(&str, String, bool)> = vec![
            ("ai clis", self.ai_summary(), self.ai_clis.is_empty()),
            (
                "compute",
                self.compute_summary(),
                self.compute_clis.is_empty(),
            ),
            (
                "free apis",
                format!("{}/{} ready", self.free_ready, self.free_total),
                self.free_ready == 0,
            ),
            (
                "profiles",
                format!(
                    "{} inference / {} compute",
                    self.profile_count, self.compute_profile_count
                ),
                false,
            ),
        ];

        if self.total_runs > 0 {
            rows.push(("runs", format!("{} local runs", self.total_runs), false));
        }

        for (idx, acc) in self.accounts.iter().enumerate() {
            let label = if idx == 0 { "accounts" } else { "" };
            rows.push((label, acc.format_line(show_identity), false));
        }

        rows.push((
            "vault",
            self.vault_summary().to_string(),
            !self.vault_initialized,
        ));

        for (label, value, is_muted) in rows {
            let padded_label = format!("{label:<12}");
            let styled_label = if label.is_empty() {
                padded_label
            } else {
                brand::green(&padded_label, use_color)
            };
            let styled_value = if is_muted {
                brand::muted(&value, use_color)
            } else {
                value
            };
            lines.push(format!("{styled_label}{styled_value}"));
        }

        lines.push(rule.clone());
        lines.push(self.format_install_terminal(use_color));
        lines.push(rule);

        lines.join("\n")
    }

    pub fn render_markdown(&self, show_identity: bool) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "### `cbash` v{} Rig Card — {}\n\n",
            self.tool_version, self.archetype
        ));
        out.push_str(&format!("> {}\n\n", self.tagline));
        out.push_str("| Surface | Status |\n| --- | --- |\n");
        out.push_str(&format!("| Platform | `{}` |\n", self.platform));
        out.push_str(&format!("| AI CLIs | {} |\n", self.ai_summary()));
        out.push_str(&format!("| Compute CLIs | {} |\n", self.compute_summary()));
        out.push_str(&format!(
            "| Free APIs | {}/{} ready |\n",
            self.free_ready, self.free_total
        ));
        out.push_str(&format!(
            "| Profiles | {} inference / {} compute |\n",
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
            out.push_str(&format!("| Accounts | {} |\n", formatted.join("; ")));
        }
        out.push_str("\n```sh\n");
        out.push_str(&self.install_hook);
        out.push_str("\n```\n");
        out
    }

    pub fn render_svg(&self, show_identity: bool) -> String {
        let mut rows: Vec<(String, String, bool)> = vec![
            (
                "ai clis".to_string(),
                self.ai_summary(),
                self.ai_clis.is_empty(),
            ),
            (
                "compute".to_string(),
                self.compute_summary(),
                self.compute_clis.is_empty(),
            ),
            (
                "free apis".to_string(),
                format!("{}/{} ready", self.free_ready, self.free_total),
                self.free_ready == 0,
            ),
            (
                "profiles".to_string(),
                format!(
                    "{} inference / {} compute",
                    self.profile_count, self.compute_profile_count
                ),
                false,
            ),
        ];
        if self.total_runs > 0 {
            rows.push((
                "runs".to_string(),
                format!("{} local runs", self.total_runs),
                false,
            ));
        }
        for (idx, acc) in self.accounts.iter().enumerate() {
            let label = if idx == 0 { "accounts" } else { "" };
            rows.push((label.to_string(), acc.format_line(show_identity), false));
        }
        rows.push((
            "vault".to_string(),
            self.vault_summary().to_string(),
            !self.vault_initialized,
        ));

        let row_height = 26usize;
        let start_y = 200usize;
        let slab_y = start_y + rows.len() * row_height + 14;
        let slab_height = 36usize;
        let total_height = slab_y + slab_height + 32;
        let inner_height = total_height - 12;

        let archetype_upper = self.archetype.to_ascii_uppercase();
        let pill_width = (archetype_upper.chars().count() * 8 + 24).max(120);
        let pill_center_x = 30 + pill_width / 2;
        let mono = "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace";

        let mut svg = String::new();
        svg.push_str(&format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="740" height="{total_height}" viewBox="0 0 740 {total_height}" role="img" aria-label="CBASH rig card">
  <rect width="740" height="{total_height}" rx="8" fill="#000000"/>
  <rect x="6" y="6" width="728" height="{inner_height}" rx="6" fill="#000000" stroke="#222222" stroke-width="1.5"/>
  <circle cx="32" cy="30" r="4.5" fill="#00e676"/>
  <text x="46" y="34" font-family="{mono}" font-size="11" letter-spacing="1.2" fill="#737373">v{} / {}</text>
  <text x="708" y="34" text-anchor="end" font-family="{mono}" font-size="11" font-weight="600" letter-spacing="1.2" fill="#ffb000">CBASH.AI</text>
  <g transform="translate(30 50) scale(0.145)">
    <path fill="#ffffff" fill-rule="evenodd" d="{}"/>
  </g>
  <rect x="30" y="116" width="{pill_width}" height="24" rx="4" fill="#ffb000"/>
  <text x="{pill_center_x}" y="132" text-anchor="middle" font-family="{mono}" font-size="11" font-weight="700" letter-spacing="1.1" fill="#000000">{}</text>
  <text x="30" y="160" font-family="{mono}" font-size="12" fill="#a3a3a3">{}</text>
  <line x1="30" y1="176" x2="710" y2="176" stroke="#222222" stroke-width="1"/>
"##,
            escape_xml(&self.tool_version),
            escape_xml(&self.platform),
            brand::LOGO_SVG_PATH,
            escape_xml(&archetype_upper),
            escape_xml(&truncate_chars(&self.tagline, 86)),
        ));

        for (idx, (label, value, is_muted)) in rows.iter().enumerate() {
            let y = start_y + idx * row_height + 4;
            let value_fill = if *is_muted { "#737373" } else { "#f5f5f5" };
            if !label.is_empty() {
                svg.push_str(&format!(
                    r##"  <text x="30" y="{y}" font-family="{mono}" font-size="12" font-weight="600" fill="#00e676">{}</text>
"##,
                    escape_xml(label),
                ));
            }
            svg.push_str(&format!(
                r##"  <text x="140" y="{y}" font-family="{mono}" font-size="12" fill="{value_fill}">{}</text>
"##,
                escape_xml(&truncate_chars(value, 68)),
            ));
        }

        svg.push_str(&format!(
            r##"  <rect x="30" y="{slab_y}" width="680" height="{slab_height}" rx="4" fill="#080808" stroke="#262626" stroke-width="1"/>
  <text x="44" y="{}" font-family="{mono}" font-size="13" font-weight="600" fill="#f5f5f5">{}</text>
</svg>
"##,
            slab_y + 22,
            self.format_install_svg(),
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
        assert!(term_masked.contains("CBASH.AI"));
        assert!(term_masked.contains("TOKEN WARLORD"));
        assert!(term_masked.contains("r***@mit.edu"));
        assert!(!term_masked.contains("ricfulop@mit.edu"));
        assert!(term_masked.contains(&format!("> {INSTALL_HOOK}")));

        let term_colored = card.render_terminal(true, false, VoiceMode::Spicy);
        assert!(term_colored.contains("38;2;0;230;118m"));
        assert!(term_colored.contains("38;2;255;176;0m"));
        assert!(!term_colored.contains("37;99;235"));
        assert!(!term_colored.contains("200;16;46"));

        let term_revealed = card.render_terminal(false, true, VoiceMode::Quiet);
        assert!(term_revealed.contains("ricfulop@mit.edu"));
        assert!(!term_revealed.contains(&card.tagline));

        let md = card.render_markdown(false);
        assert!(md.contains(INSTALL_HOOK));

        let svg = card.render_svg(false);
        assert!(svg.starts_with("<svg"));
        assert!(svg.contains("#000000"));
        assert!(svg.contains("#00e676"));
        assert!(svg.contains("#ffb000"));
        assert!(svg.contains("CBASH.AI"));
        assert!(svg.contains(brand::LOGO_SVG_PATH));
        assert!(svg.contains("https://cbash.ai/install.sh"));
        assert!(!svg.contains("#2563eb"));
        assert!(!svg.contains("#c8102e"));
        assert!(!svg.contains("#0d1117"));
        assert!(!svg.contains("#161b22"));
        assert!(svg.contains("r***@mit.edu"));
        assert!(!svg.contains("ricfulop@mit.edu"));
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

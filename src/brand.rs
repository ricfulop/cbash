use std::env;
use std::io::IsTerminal;

pub const GREEN: &str = "\x1b[38;2;0;230;118m";
pub const AMBER: &str = "\x1b[38;2;255;176;0m";
pub const WHITE_BOLD: &str = "\x1b[1;38;2;255;255;255m";
pub const MUTED: &str = "\x1b[38;2;163;163;163m";
pub const HAIRLINE: &str = "\x1b[38;2;64;64;64m";
pub const RESET: &str = "\x1b[0m";

pub const LOGO_SVG_PATH: &str = "M51 0 L0 52 L0 296 L52 348 L177 348 L227 297 L227 245 L177 245 L176 273 L153 297 L76 296 L51 270 L51 78 L77 52 L153 52 L176 76 L176 104 L227 104 L227 51 L177 0 Z M263 0 L263 348 L444 348 L495 296 L495 205 L466 176 L495 146 L495 50 L446 0 Z M313 53 L418 52 L443 77 L443 120 L419 145 L314 145 Z M313 200 L418 199 L443 224 L443 271 L419 296 L314 296 Z M625 0 L625 23 L535 114 L535 348 L585 348 L586 247 L714 247 L714 347 L764 348 L765 113 L675 23 L675 0 Z M585 136 L650 70 L715 136 L715 195 L586 196 Z M854 0 L802 53 L802 144 L854 197 L953 197 L977 221 L977 272 L953 297 L878 297 L854 273 L853 245 L803 245 L803 296 L854 348 L976 348 L1027 296 L1027 197 L976 145 L878 145 L854 121 L854 76 L877 52 L953 52 L977 76 L977 104 L1027 104 L1027 52 L976 0 Z M1063 0 L1063 348 L1113 347 L1114 197 L1252 197 L1253 348 L1302 348 L1302 0 L1253 0 L1252 146 L1114 145 L1113 1 Z";

fn no_color_set() -> bool {
    env::var_os("NO_COLOR")
        .map(|value| !value.is_empty())
        .unwrap_or(false)
}

pub fn color_enabled_stdout() -> bool {
    !no_color_set() && std::io::stdout().is_terminal()
}

pub fn color_enabled_stderr() -> bool {
    !no_color_set() && std::io::stderr().is_terminal()
}

pub fn styled_name(use_color: bool) -> String {
    if use_color {
        format!("\x1b[1m{GREEN}cbash{RESET}")
    } else {
        "cbash".to_string()
    }
}

pub fn green(text: &str, use_color: bool) -> String {
    if use_color {
        format!("{GREEN}{text}{RESET}")
    } else {
        text.to_string()
    }
}

pub fn amber(text: &str, use_color: bool) -> String {
    if use_color {
        format!("{AMBER}{text}{RESET}")
    } else {
        text.to_string()
    }
}

pub fn bold(text: &str, use_color: bool) -> String {
    if use_color {
        format!("{WHITE_BOLD}{text}{RESET}")
    } else {
        text.to_string()
    }
}

pub fn muted(text: &str, use_color: bool) -> String {
    if use_color {
        format!("{MUTED}{text}{RESET}")
    } else {
        text.to_string()
    }
}

pub fn hairline(width: usize, use_color: bool) -> String {
    let rule = "─".repeat(width);
    if use_color {
        format!("{HAIRLINE}{rule}{RESET}")
    } else {
        rule
    }
}

pub fn name_for_stdout() -> String {
    styled_name(color_enabled_stdout())
}

pub fn name_for_stderr() -> String {
    styled_name(color_enabled_stderr())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_helpers_emit_no_ansi() {
        for rendered in [
            styled_name(false),
            green("ok", false),
            amber("CBASH.AI", false),
            bold("CBASH", false),
            muted("v0.3.3", false),
            hairline(8, false),
        ] {
            assert!(
                !rendered.contains('\x1b'),
                "unexpected ANSI in {rendered:?}"
            );
        }
        assert_eq!(styled_name(false), "cbash");
        assert_eq!(hairline(4, false), "────");
    }

    #[test]
    fn colored_helpers_use_cbash_green_and_amber_only() {
        let name = styled_name(true);
        let ok = green("[ok]", true);
        let tag = amber("CBASH.AI", true);
        let line = hairline(12, true);

        assert!(name.contains("38;2;0;230;118m"));
        assert!(name.ends_with(RESET));
        assert!(ok.contains("38;2;0;230;118m"));
        assert!(tag.contains("38;2;255;176;0m"));
        assert!(line.contains("38;2;64;64;64m"));

        for rendered in [name, ok, tag, line, bold("CBASH", true), muted("x", true)] {
            assert!(!rendered.contains("37;99;235"), "found legacy blue");
            assert!(!rendered.contains("200;16;46"), "found legacy red");
        }
    }
}

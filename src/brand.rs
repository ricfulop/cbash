use std::env;
use std::io::IsTerminal;

const BLUE: &str = "\x1b[38;2;37;99;235m";
const RED: &str = "\x1b[38;2;200;16;46m";
const RESET: &str = "\x1b[0m";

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
        format!("{BLUE}c{RED}b{BLUE}ash{RESET}")
    } else {
        "cbash".to_string()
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
    fn plain_name_has_no_ansi() {
        let name = styled_name(false);
        assert_eq!(name, "cbash");
        assert!(!name.contains('\x1b'));
    }

    #[test]
    fn colored_name_uses_mit_cba_rgb() {
        let name = styled_name(true);
        assert!(name.contains("38;2;37;99;235m"));
        assert!(name.contains("38;2;200;16;46m"));
        assert!(name.ends_with(RESET));
    }
}

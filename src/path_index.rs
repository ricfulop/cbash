use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Clone)]
pub struct PathIndex {
    dirs: Vec<PathBuf>,
    #[cfg(windows)]
    pathext: Vec<String>,
    cache: RefCell<HashMap<String, Option<PathBuf>>>,
}

#[cfg(unix)]
pub fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match fs::metadata(path) {
        Ok(meta) => meta.is_file() && (meta.permissions().mode() & 0o111 != 0),
        Err(_) => false,
    }
}

#[cfg(not(unix))]
pub fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).map(|m| m.is_file()).unwrap_or(false)
}

#[cfg(windows)]
fn windows_pathext() -> Vec<String> {
    let raw = env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
    raw.split(';')
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(|e| e.to_ascii_lowercase())
        .collect()
}

#[cfg(windows)]
fn resolve_with_pathext(candidate: &Path, pathext: &[String]) -> Option<PathBuf> {
    if is_executable_file(candidate) {
        return Some(candidate.to_path_buf());
    }
    if candidate.extension().is_some() {
        return None;
    }
    for ext in pathext {
        let mut os = candidate.as_os_str().to_os_string();
        os.push(ext);
        let with_ext = PathBuf::from(os);
        if is_executable_file(&with_ext) {
            return Some(with_ext);
        }
    }
    None
}

impl PathIndex {
    pub fn from_dirs(dirs: Vec<PathBuf>) -> Self {
        Self {
            dirs,
            #[cfg(windows)]
            pathext: windows_pathext(),
            cache: RefCell::new(HashMap::new()),
        }
    }

    pub fn from_env() -> Self {
        let mut dirs = Vec::new();
        if let Some(path_var) = env::var_os("PATH") {
            let mut seen_dirs: HashSet<PathBuf> = HashSet::new();
            for dir in env::split_paths(&path_var) {
                if !dir.as_os_str().is_empty() && seen_dirs.insert(dir.clone()) {
                    dirs.push(dir);
                }
            }
        }

        Self::from_dirs(dirs)
    }

    pub fn resolve(&self, binary: &str) -> Option<PathBuf> {
        let trimmed = binary.trim();
        if trimmed.is_empty() {
            return None;
        }

        let candidate = Path::new(trimmed);
        if trimmed.contains('/') || trimmed.contains('\\') || candidate.is_absolute() {
            #[cfg(windows)]
            {
                let pathext = if self.pathext.is_empty() {
                    windows_pathext()
                } else {
                    self.pathext.clone()
                };
                return resolve_with_pathext(candidate, &pathext);
            }
            #[cfg(not(windows))]
            {
                return if is_executable_file(candidate) {
                    Some(candidate.to_path_buf())
                } else {
                    None
                };
            }
        }

        #[cfg(windows)]
        let cache_key = trimmed.to_ascii_lowercase();
        #[cfg(not(windows))]
        let cache_key = trimmed.to_string();

        if let Some(hit) = self.cache.borrow().get(&cache_key) {
            return hit.clone();
        }

        let mut found = None;
        for dir in &self.dirs {
            let joined = dir.join(trimmed);
            #[cfg(windows)]
            {
                if let Some(resolved) = resolve_with_pathext(&joined, &self.pathext) {
                    found = Some(resolved);
                    break;
                }
            }
            #[cfg(not(windows))]
            {
                if is_executable_file(&joined) {
                    found = Some(joined);
                    break;
                }
            }
        }

        self.cache.borrow_mut().insert(cache_key, found.clone());
        found
    }

    pub fn contains(&self, binary: &str) -> bool {
        self.resolve(binary).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn explicit_path_resolution_respects_executable_bit() {
        let tmp = TempDir::new().unwrap();
        let script = tmp.path().join("demo-bin");
        fs::write(&script, "#!/bin/sh\necho hi\n").unwrap();

        let index = PathIndex::default();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert!(!index.contains(script.to_str().unwrap()));
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }

        assert!(index.contains(script.to_str().unwrap()));
        assert_eq!(index.resolve(script.to_str().unwrap()), Some(script));
    }

    #[test]
    fn from_env_finds_nonexistent_false() {
        let index = PathIndex::from_env();
        assert!(!index.contains("definitely-nonexistent-cbash-binary-xyz-999"));
        assert!(!index.contains(""));
    }

    #[test]
    fn repeated_lookups_hit_cache() {
        let index = PathIndex::from_env();
        let first = index.resolve("definitely-nonexistent-cbash-binary-xyz-999");
        let second = index.resolve("definitely-nonexistent-cbash-binary-xyz-999");
        assert_eq!(first, None);
        assert_eq!(second, None);
        assert!(index
            .cache
            .borrow()
            .contains_key("definitely-nonexistent-cbash-binary-xyz-999"));
    }
}

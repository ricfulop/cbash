use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Clone)]
pub struct PathIndex {
    entries: HashMap<String, PathBuf>,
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
fn resolve_explicit_windows(candidate: &Path) -> Option<PathBuf> {
    if is_executable_file(candidate) {
        return Some(candidate.to_path_buf());
    }
    if candidate.extension().is_some() {
        return None;
    }
    for ext in windows_pathext() {
        let mut os = candidate.as_os_str().to_os_string();
        os.push(&ext);
        let with_ext = PathBuf::from(os);
        if is_executable_file(&with_ext) {
            return Some(with_ext);
        }
    }
    None
}

impl PathIndex {
    pub fn from_env() -> Self {
        let mut entries: HashMap<String, PathBuf> = HashMap::new();
        let Some(path_var) = env::var_os("PATH") else {
            return Self { entries };
        };

        #[cfg(windows)]
        let pathext = windows_pathext();

        let mut seen_dirs: HashSet<PathBuf> = HashSet::new();
        for dir in env::split_paths(&path_var) {
            if dir.as_os_str().is_empty() || !seen_dirs.insert(dir.clone()) {
                continue;
            }
            let Ok(read_dir) = fs::read_dir(&dir) else {
                continue;
            };

            #[cfg(windows)]
            let mut dir_stems: HashMap<String, (usize, PathBuf)> = HashMap::new();

            for entry in read_dir.flatten() {
                if let Ok(ft) = entry.file_type() {
                    if ft.is_dir() {
                        continue;
                    }
                }
                let path = entry.path();
                if !is_executable_file(&path) {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();

                #[cfg(windows)]
                {
                    let lower = name.to_ascii_lowercase();
                    entries.entry(lower.clone()).or_insert_with(|| path.clone());
                    for (rank, ext) in pathext.iter().enumerate() {
                        if let Some(stem) = lower.strip_suffix(ext.as_str()) {
                            if !stem.is_empty() {
                                let replace = dir_stems
                                    .get(stem)
                                    .map(|(best_rank, _)| rank < *best_rank)
                                    .unwrap_or(true);
                                if replace {
                                    dir_stems.insert(stem.to_string(), (rank, path.clone()));
                                }
                            }
                            break;
                        }
                    }
                }

                #[cfg(not(windows))]
                {
                    entries.entry(name).or_insert(path);
                }
            }

            #[cfg(windows)]
            {
                for (stem, (_, path)) in dir_stems {
                    entries.entry(stem).or_insert(path);
                }
            }
        }

        Self { entries }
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
                return resolve_explicit_windows(candidate);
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
        {
            self.entries.get(&trimmed.to_ascii_lowercase()).cloned()
        }
        #[cfg(not(windows))]
        {
            self.entries.get(trimmed).cloned()
        }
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
}

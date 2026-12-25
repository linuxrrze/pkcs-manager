//! The few settings kept between runs.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    /// The module used last, loaded again at the next start.
    #[serde(default)]
    pub last_module: String,
    /// Modules the user chose by hand, most recent first.
    #[serde(default)]
    pub recent_modules: Vec<String>,
}

fn path() -> Option<PathBuf> {
    Some(dirs::config_dir()?.join("pkcs11-manager").join("config.json"))
}

impl Config {
    pub fn load() -> Config {
        path().and_then(|p| std::fs::read_to_string(p).ok()).and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default()
    }

    pub fn save(&self) {
        let Some(path) = path() else { return };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(text) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(path, text);
        }
    }

    pub fn remember_module(&mut self, module: &str) {
        self.last_module = module.to_string();
        self.recent_modules.retain(|m| m != module);
        self.recent_modules.insert(0, module.to_string());
        self.recent_modules.truncate(8);
        self.save();
    }
}

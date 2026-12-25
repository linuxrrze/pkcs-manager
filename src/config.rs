//! The few settings kept between runs.

use std::collections::BTreeMap;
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
    /// Modules the user switched on or off.
    #[serde(default)]
    pub switched: BTreeMap<String, bool>,
    /// Modules that crashed or hung, and are left alone until their file changes.
    #[serde(default)]
    pub broken: BTreeMap<String, Broken>,
    /// Download missing issuers without being asked. The issuer's server learns of it.
    #[serde(default)]
    pub fetch_issuers: bool,
    /// Leave readers without a token and tokens that are not initialised out of the list.
    #[serde(default)]
    pub hide_empty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Broken {
    /// It did not answer in time; otherwise it crashed.
    pub hung: bool,
    /// The file as it was then: its size, and when it was changed.
    pub size: u64,
    pub changed: u64,
}

impl Broken {
    pub fn now(path: &str, hung: bool) -> Broken {
        let data = std::fs::metadata(path).ok();
        let changed = data.as_ref().and_then(|d| d.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
        Broken { hung, size: data.map(|d| d.len()).unwrap_or_default(), changed: changed.map(|t| t.as_secs()).unwrap_or_default() }
    }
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

    pub fn is_on(&self, module: &str) -> bool {
        self.switched.get(module).copied().unwrap_or_else(|| crate::modules::on_by_default(module))
    }

    /// How a module failed, if its file is still the one that did.
    pub fn broken(&self, module: &str) -> Option<&Broken> {
        self.broken.get(module).filter(|b| **b == Broken::now(module, b.hung))
    }

    pub fn remember_module(&mut self, module: &str) {
        self.last_module = module.to_string();
        self.recent_modules.retain(|m| m != module);
        self.recent_modules.insert(0, module.to_string());
        self.recent_modules.truncate(8);
        self.save();
    }
}

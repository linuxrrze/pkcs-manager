//! Stands in for Windows' certificate store in tests and in `examples/shots.rs`.

use std::sync::{Arc, Mutex};

use pkcs11_manager::p12;
use pkcs11_manager::personal::{Certificate, Key, Place, Store};

pub const KEEPER: &str = "Microsoft Software Key Storage Provider";

#[derive(Default)]
pub struct Content {
    pub exists: bool,
    pub own: Vec<Certificate>,
    pub intermediates: Vec<Vec<u8>>,
    /// The names of the keys, and the certificates they are for.
    pub keys: Vec<(String, Vec<u8>)>,
}

/// Its clones share their content.
#[derive(Clone, Default)]
pub struct StandIn(pub Arc<Mutex<Content>>);

impl Store for StandIn {
    fn exists(&self) -> bool {
        self.0.lock().unwrap().exists
    }

    fn read(&self) -> Vec<Certificate> {
        self.0.lock().unwrap().own.clone()
    }

    fn intermediates(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().intermediates.clone()
    }

    fn add_with_keys(&self, file: &[u8], password: &str, chosen: &[Vec<u8>]) -> Result<(), String> {
        for identity in p12::read(file, password)?.identities.iter().filter(|i| chosen.contains(&i.certificate)) {
            let container = format!("key-{}", identity.name);
            self.0.lock().unwrap().keys.push((container, identity.certificate.clone()));
            self.add(&identity.certificate, Place::Personal)?;
        }
        Ok(())
    }

    fn add(&self, der: &[u8], place: Place) -> Result<(), String> {
        let mut content = self.0.lock().unwrap();
        if place == Place::Intermediate {
            content.intermediates.push(der.to_vec());
            return Ok(());
        }
        let key = content.keys.iter().find(|(_, d)| d == der).map(|(name, _)| Key { provider: KEEPER.into(), container: name.clone() });
        content.own.retain(|c| c.der != der);
        content.own.push(Certificate { der: der.to_vec(), name: String::new(), key });
        Ok(())
    }

    fn rename(&self, der: &[u8], name: &str) -> Result<(), String> {
        self.0.lock().unwrap().own.iter_mut().find(|c| c.der == der).ok_or("gone")?.name = name.into();
        Ok(())
    }

    fn delete(&self, der: &[u8], with_key: bool) -> Result<(), String> {
        let mut content = self.0.lock().unwrap();
        content.own.retain(|c| c.der != der);
        if with_key {
            content.keys.retain(|(_, d)| d != der);
        }
        Ok(())
    }
}

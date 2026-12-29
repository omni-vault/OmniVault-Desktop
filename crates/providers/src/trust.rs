//! Things that are remembered on first use and must not change unnoticed: which programs are started and with whose keys
//! shared entries are encrypted. The app decides (see its `trust` module); without it nothing is checked (tests).

use std::path::Path;
use std::sync::OnceLock;

use crate::Result;

/// A person who gets to read an entry, with the key the server names for them.
pub struct Reader {
    pub id: String,
    pub name: String,
    pub fingerprint: String,
}

pub trait Trust: Send + Sync {
    /// Called before a program is started; `name` is what was looked for (`gpg`, `op`, …).
    fn program(&self, name: &str, path: &Path) -> Result<()>;
    /// `scope` names the account. `new`: the readers are only now getting access.
    fn readers(&self, scope: &str, readers: &[Reader], new: bool) -> Result<()>;
}

static TRUST: OnceLock<Box<dyn Trust>> = OnceLock::new();

pub fn set(t: Box<dyn Trust>) {
    let _ = TRUST.set(t);
}

pub(crate) fn program(path: &Path) -> Result<()> {
    let name = path.file_stem().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    TRUST.get().map_or(Ok(()), |t| t.program(&name, path))
}

pub(crate) fn readers(scope: &str, readers: &[Reader], new: bool) -> Result<()> {
    if readers.is_empty() { Ok(()) } else { TRUST.get().map_or(Ok(()), |t| t.readers(scope, readers, new)) }
}

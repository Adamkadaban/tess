//! Process hardening. tessd holds typed PINs and passwords for a moment, and the keys of face templates.

use nix::sys::mman::{MlockAllFlags, mlockall};
use nix::sys::prctl;
use nix::sys::resource::{Resource, setrlimit};

pub fn apply() {
    if let Err(e) = setrlimit(Resource::RLIMIT_CORE, 0, 0) {
        eprintln!("tessd: warning: could not disable core dumps: {e}");
    }
    // Non-dumpable also blocks same-uid ptrace and /proc/<pid>/mem access from non-root.
    if let Err(e) = prctl::set_dumpable(false) {
        eprintln!("tessd: warning: could not clear dumpable: {e}");
    }
    if let Err(e) = mlockall(MlockAllFlags::MCL_CURRENT | MlockAllFlags::MCL_FUTURE) {
        eprintln!("tessd: warning: mlockall failed ({e}); secrets may reach swap");
    }
}

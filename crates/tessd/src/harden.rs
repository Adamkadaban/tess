//! Process hardening. tessd holds typed PINs and passwords for a moment, and the keys of face templates.

use nix::sys::mman::{MlockAllFlags, mlockall};
use nix::sys::prctl;
use nix::sys::resource::{Resource, setrlimit};

pub fn apply() -> nix::Result<()> {
    setrlimit(Resource::RLIMIT_CORE, 0, 0)?;
    // Non-dumpable also blocks same-uid ptrace and /proc/<pid>/mem access from non-root.
    prctl::set_dumpable(false)?;
    mlockall(MlockAllFlags::MCL_CURRENT | MlockAllFlags::MCL_FUTURE)
}

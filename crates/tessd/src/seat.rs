//! Who is sitting at the computer. logind gives the camera only to them, and so does tessd.

use std::path::Path;

/// Whether `uid` owns the session in front at any seat. logind writes these files itself, and
/// `sd_seat_get_active()` reads the same ones.
pub fn is_active(uid: u32) -> bool {
    active_in(Path::new("/run/systemd/seats"), uid)
}

fn active_in(seats: &Path, uid: u32) -> bool {
    let line = format!("ACTIVE_UID={uid}");
    std::fs::read_dir(seats)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|seat| std::fs::read_to_string(seat.path()).ok())
        .any(|text| text.lines().any(|l| l == line))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_session_in_front_counts() {
        let dir = std::env::temp_dir().join(format!("tess-seats-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("seat0"),
            "IS_SEAT0=1\nACTIVE=2\nACTIVE_UID=1000\nUIDS=1000 1001\n",
        )
        .unwrap();
        assert!(active_in(&dir, 1000));
        assert!(!active_in(&dir, 1001) && !active_in(&dir, 100));
        std::fs::remove_dir_all(dir).unwrap();
    }
}

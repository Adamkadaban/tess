//! Which physical camera a stream comes from, read from sysfs for the opened device node.
//!
//! Without this, unplugging the enrolled camera and plugging in a USB device that plays back an
//! infrared recording would be trusted (the attack on Windows Hello in CVE-2021-34466). A USB serial
//! can be cloned by someone who has learned it, so this raises the cost rather than proving identity.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CameraId {
    Usb {
        vendor: String,
        product: String,
        /// `serial ...`, or `port ...` with where the camera is plugged in if it has none. The word in front
        /// keeps a serial number that looks like a port from passing for one.
        unit: String,
    },
    Mock,
}

fn read(dir: &Path, name: &str) -> Option<String> {
    let s = fs::read_to_string(dir.join(name)).ok()?.trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// Identify the video node `major:minor`. Anything that is not a USB camera on the kernel's
/// `uvcvideo` driver is refused, which rules out virtual cameras such as v4l2loopback.
pub fn identify(sysfs: &Path, major: u64, minor: u64) -> Result<CameraId> {
    let err = |m: &str| Error::Camera(format!("video device {major}:{minor}: {m}"));
    let interface = fs::canonicalize(sysfs.join(format!("dev/char/{major}:{minor}/device")))
        .map_err(|_| err("not a hardware camera"))?;
    let driver = fs::canonicalize(interface.join("driver")).ok();
    if driver.as_deref().and_then(Path::file_name) != Some("uvcvideo".as_ref()) {
        return Err(err("not a USB camera"));
    }
    let device: PathBuf = interface
        .ancestors()
        .find(|d| d.join("idVendor").exists())
        .ok_or_else(|| err("no USB device behind it"))?
        .into();
    let port = device
        .file_name()
        .map(|n| format!("port {}", n.to_string_lossy()));
    Ok(CameraId::Usb {
        vendor: read(&device, "idVendor").ok_or_else(|| err("no USB vendor"))?,
        product: read(&device, "idProduct").ok_or_else(|| err("no USB product"))?,
        unit: read(&device, "serial")
            .map(|s| format!("serial {s}"))
            .or(port)
            .ok_or_else(|| err("no USB serial or port"))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct Sysfs(PathBuf);

    impl Sysfs {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!("tess-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("dev/char/81:2")).unwrap();
            fs::create_dir_all(root.join("drivers/uvcvideo")).unwrap();
            fs::create_dir_all(root.join("drivers/v4l2loopback")).unwrap();
            Self(root)
        }

        fn plug(&self, driver: &str, files: &[(&str, &str)]) {
            let device = self.0.join("devices/usb4/4-1");
            let interface = device.join("4-1:1.2");
            fs::create_dir_all(&interface).unwrap();
            for (name, value) in files {
                fs::write(device.join(name), format!("{value}\n")).unwrap();
            }
            symlink(
                self.0.join("drivers").join(driver),
                interface.join("driver"),
            )
            .unwrap();
            symlink(&interface, self.0.join("dev/char/81:2/device")).unwrap();
        }
    }

    impl Drop for Sysfs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn usb(unit: &str) -> CameraId {
        CameraId::Usb {
            vendor: "046d".into(),
            product: "085e".into(),
            unit: unit.into(),
        }
    }

    const BRIO: [(&str, &str); 2] = [("idVendor", "046d"), ("idProduct", "085e")];

    #[test]
    fn usb_camera_is_identified_by_serial_or_else_port() {
        let s = Sysfs::new("serial");
        s.plug("uvcvideo", &[BRIO[0], BRIO[1], ("serial", "ABC123")]);
        assert_eq!(identify(&s.0, 81, 2).unwrap(), usb("serial ABC123"));

        let s = Sysfs::new("lookalike");
        s.plug("uvcvideo", &[BRIO[0], BRIO[1], ("serial", "port 4-1")]);
        assert_ne!(identify(&s.0, 81, 2).unwrap(), usb("port 4-1"));

        let s = Sysfs::new("port");
        s.plug("uvcvideo", &BRIO);
        assert_eq!(identify(&s.0, 81, 2).unwrap(), usb("port 4-1"));
    }

    #[test]
    fn virtual_cameras_are_refused() {
        let s = Sysfs::new("loopback");
        s.plug("v4l2loopback", &BRIO);
        assert!(identify(&s.0, 81, 2).is_err());
        assert!(identify(&s.0, 81, 9).is_err());
    }
}

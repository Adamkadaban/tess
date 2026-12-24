# AGENTS.md

Read `CONTRIBUTING.md` first. Its rules are not optional.

- Never run anything that touches a TPM, PAM, a keyring or a camera on the developer's computer. Use the test VM
  (`deploy/azure`), and deallocate it when you are done.
- `tools/camera-test.sh` is for people. To test it, point `TESS_CAMERA_CONFIG` at a config with a `mock:` camera.
- Do not copy code from GPL projects.
- Text for users is short and plain, without em dashes or emojis.

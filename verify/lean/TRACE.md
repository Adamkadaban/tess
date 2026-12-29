# Logs for `tracecheck`

```sh
.lake/build/bin/tracecheck [--old] [--without SWITCH]... FILE...
```

It prints `allowed` or the first line that the model does not allow, and ends with 0 or 1. `--old` reintroduces the
historical decisions in `Code.old`. `--without` leaves out one of those fixes.

A log has one JSON object per line, in the order in which things happened. **Write the lines for requests and answers while
holding the engine lock**, or two of them can be in the wrong order. Never log real secrets: use this only with made-up
users.

## The start

```json
{"ev":"start","users":{"ann":{"uid":1000,"password":"correct horse","pin":"4829","face":true}},"tpm":{"fails":0,"max":32},"seat":"ann","services":["gdm-tess-face"]}
```

| Field | Meaning | If left out |
| --- | --- | --- |
| `users.*.uid`, `.password` | the user's number and login password | needed |
| `users.*.status` | `usable`, `locked`, `elsewhere` or `missing` | `usable` |
| `users.*.pin` | the PIN that is set up | none |
| `users.*.face`, `.always_turn` | a face is set up, and always needs a head turn | `false` |
| `users.*.password_known` | the password opens the user's key | `true` |
| `tpm.fails`, `.max` | wrong tries so far and the limit (zero refuses every try) | 0 and 32 |
| `tpm.interval_ms` | awake time to forget one wrong PIN; zero means no timed recovery | 1000000 |
| `seat` | whose session is in front | nobody |
| `services` | the ones in `face.toml` | `gdm-tess-face` |
| `mock_camera` | allows test-only service names; hardware allows only `gdm-tess-face` | `false` |
| `reauth_after_secs` | a limit above 259200 disables face; zero disables face sign-in | 259200 |

## What happens around tessd

| Line | Meaning |
| --- | --- |
| `{"ev":"pass","ms":1000,"asleep":false}` | time passes; with `asleep`, the computer sleeps |
| `{"ev":"account","user":"ann","status":"locked","password":"..."}` | the user's line in `/etc/shadow` is now this |
| `{"ev":"tpm","fails":1,"max":32}` | the counter changed, but not through tessd |
| `{"ev":"seat","user":"ann"}` | another session is in front; `null` for none |
| `{"ev":"restart"}` | tessd or the computer starts again |
| `{"ev":"face_ready"}` | `enable_face` ran; also needed after the start and each restart |

They may come between a request and its answer. The log need not say how far the request was.

## Requests and answers

A request has the fields of `tess_proto::Request`, a number `id` of your choice, and the caller's user ID:

```json
{"ev":"request","id":1,"peer":0,"op":"authenticate","user":"ann","token":"4829","service":"gdm-password"}
{"ev":"answer","id":1,"result":"authenticated","method":"pin"}
```

An answer has the fields of `tess_proto::Response`. `message` and unknown fields are ignored. When the camera starts, write
one more answer, and the real one after `finish_face`:

```json
{"ev":"request","id":2,"peer":0,"op":"face","user":"ann","service":"gdm-tess-face"}
{"ev":"answer","id":2,"result":"started"}
{"ev":"answer","id":2,"result":"authenticated","method":"face"}
```

## What it cannot tell

- It tries every way in which the TPM, the disk and the camera can fail, so an `error` is nearly always allowed.
- If saving the key for the password fails, tessd only writes that to its own log. The checker takes it as saved.
- The fields of a `status` answer are not compared.
- `state_unreadable` is not in the model, so it is not allowed.

For the Rust fake, `from_engine.py` carries the actual PAM service, time spent checking, original job ID, and camera
result into the log. A `job` line checks the still-open request, its owner, kind and cancellation state. A camera answer
with `seen` must use that observation, not whichever observation could explain the answer. `observe` compares the
global counter and each user's enrollment, turn setting, wrong PIN count, face failures and live/retired jobs.
An observation filters possible states. It never assigns any of these fields. Fake TPM recovery uses the awake clock.

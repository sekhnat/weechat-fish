# Optimization and hardening spec (items 3–9)

This document specifies the implementation of items 3–9 of the improvement
review for `fish.py`. It is written to be implementable as a series of small
pull requests, each independently testable.

Baseline at the time of writing:

- `fish.py` is a single 2087-line file, no runtime dependencies beyond the
  Python standard library and WeeChat's Python plugin.
- WeeChat **4.1** or newer (minimum version checked at startup).
- The suite has 249 tests, all passing: `tests/test_crypto.py` has the crypto
  vectors and `tests/e2e/` runs 30 tests in `weechat-headless` against
  `fake_ircd.py`. `make lint` (`ruff`) is clean.
- Python syntax target is 3.8 (`pyproject.toml`: `target-version = "py38"`),
  line length 100, ruff rules `F`, `E9`, `E722`.

## Scope

Items covered by this spec:

| # | Item |
| --- | --- |
| 3 | Reduce key exposure in the UI |
| 4 | Close two fail-closed gaps (overlong `TOPIC`, multi-target messages) |
| 5 | Distinguish a locked key from a malformed/invalid key |
| 6 | Centralize key state (introduce `KeyStore`) |
| 7 | Add fast unit tests for logic without WeeChat |
| 8 | Add CI |
| 9 | Docs and behavior drift (`README`, config reload, `/blowkey doctor`) |

Out of scope (items 1–2 of the review):

- Rate-limiting unsolicited DH1080, expiring pending exchange contexts, and
  not auto-creating buffers for unsolicited notices.
- Changing the default of `fish.secure.dh1080_accept`, adding SAS/fingerprint
  verification to DH1080 alerts, or other key-exchange changes.

Item 3 does define a reusable `fish_key_fingerprint()` helper; item 2 can build
on it later. Nothing in this spec changes the FiSH wire format (ECB/CBC
ciphertext, `+OK`/`mcps`, DH1080 messages) or the `fish_secure_name()` naming
scheme.

## Global constraints

1. `fish.py` stays a single file with no new runtime dependencies.
2. All new/changed code must run on Python 3.8 and pass `make lint`.
3. Keep the fail-closed property: if a target has a key (including a locked or
   invalid one), nothing is sent in plaintext and the user gets an alert.
4. All output that can contain keys, key material, or derived fingerprints
   must be printed with the existing `no_log` tags (`fish_print` default), and
   must never appear in WeeChat log files.
5. Preserve the `fish.conf` format and the automatic 0.13 → 0.14+ migration:
   secured-data references `${sec.data.fish_…}`, legacy raw lines, and
   `legacy_undecrypted` lines written back unchanged.
6. Existing e2e behavior stays intact unless a behavior is explicitly changed
   below (masked `/blowkey list`, new `/blowkey doctor`, topic/multi-target
   refusal, `FiSH:invalid` status, reload refresh). Update affected tests.
7. No new configuration options are required. If one becomes unavoidable,
   document it in the README options table and in `/help blowkey`.

---

## Item 3 — Reduce key exposure in the UI

### Problem

- `fish_set_key()` prints `set key for <server>/<target> to <key>` back to the
  buffer (`fish_cmd_blowkey`, `set` branch). The key is on screen even though
  `no_log` keeps it out of log files.
- `/blowkey list` prints every key in full (`fish_list_keys`,
  `\t<target>(<server>): <key>`).
- `/blowkey show` intentionally reveals a key, but there is no stable,
  human-comparable identifier for a key that does not reveal it.
- A key typed in `/blowkey set …` necessarily passes through WeeChat's input
  handling. This spec cannot remove that, but it must stop echoing the key and
  document the limitation.

### Design

#### 3.1 Fingerprint helper

Add a pure helper next to `fish_secure_name()`:

```python
def fish_key_fingerprint(key):
    """Short identifier of a key for human comparison (not a secret)."""
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:8]
```

- Computed over the exact stored user-visible key string, including a leading
  `cbc:` prefix (so `key` and `cbc:key` have different fingerprints).
- 8 lowercase hex characters (32 bits). This is a UI/verification aid, not an
  authentication primitive; say so in the docstring and README.
- No fingerprint is shown for a key that is locked in secured data (the value
  is unknown) or otherwise unreadable.

#### 3.2 `/blowkey set`

- Do not print the key. Keep the existing sentence prefix so existing waits
  and user habits still work:

  ```text
  set key for test/#test (fingerprint 1a2b3c4d)
  ```

  i.e. in `fish_cmd_blowkey`:

  ```python
  fish_print(buffer, "set key for %s (fingerprint %s)" % (
      full_target, fish_key_fingerprint(key)))
  ```

- `fish_set_key()` itself stays silent about the key value (it already is; its
  only output is the "could not save … in secured data" alert).
- The `set` return status is unchanged.

#### 3.3 `/blowkey list`

- Default output is **masked**:
  - Existing columns/notes stay: `\t<target>(<server>): ...` plus
    `[not saved]` / `[not migrated]` notes.
  - Instead of the key, print:
    `(hidden, fingerprint <fp>)` when the key is available,
    `(locked in secured data)` when it is locked, and
    `(invalid, fingerprint <fp>)` when the value exists but `Blowfish(key)`
    raises `ValueError` (see item 5).
- Add an explicit reveal flag: `/blowkey list [-server <server>] [-show]`.
  - With `-show`, use the existing full-key format plus the fingerprint, e.g.
    `\t<target>(<server>): <key> (fingerprint <fp>)` and notes.
  - `-server` and `-show` may appear in either order after `list`. Unknown
    options or positional arguments after `list` produce
    `fish_error(buffer, "usage: /blowkey list [-server <server>] [-show]")`
    and return `WEECHAT_RC_ERROR`.
  - Parse the `list` arguments with a dedicated loop that accepts `-server
    <server>` and `-show` in either order and rejects anything else with the
    usage error above. (The existing `while` loop for the other subcommands
    only accepts options before positional arguments; do not rely on it for
    `list`.)
- Update `fish_list_keys(buffer, filterOnServer=None, show=False)`.
  - Legacy raw/undecrypted bookkeeping output stays as is (it prints no key
    material; the warning line mentions `fish.secure.key` only).
- Update `/help blowkey` and completion:
  - Usage: `list [-server <server>] [-show]`
  - Completion: `list -server %(irc_servers) || list -show || list`
  - Help text: `list: list keys (masked; -show reveals the keys)`

#### 3.4 `/blowkey show`

- Keep the existing reveal behavior and the exact existing key line for
  `/blowkey show` (scripts/tests parse it), but print a fingerprint line
  before it so the key remains the last word of the key line:

  ```text
  fingerprint for test/peer: 1a2b3c4d
  key for test/peer is <key>
  ```

- When the key is locked, keep the existing
  `key for <server>/<target> is (locked in secured data)` line and do not
  print a fingerprint line.
- When the key is invalid, print the fingerprint line and the key line with an
  `[invalid key]` suffix (since `show` is already an explicit reveal):

  ```text
  fingerprint for test/#test: 1a2b3c4d
  key for test/#test is cbc: [invalid key]
  ```

- `fish_cmd_blowkey` `show` still returns `WEECHAT_RC_ERROR` with
  `could not find key for …` when no key exists.

#### 3.5 Documentation of the limitation

Add to `/help blowkey` and the README Commands section:

- `/blowkey list` hides keys by default; use `-show` or `/blowkey show` to
  reveal one.
- A key passed directly to `/blowkey set` is visible in WeeChat's input line
  (and possibly its command history); it is never written to log files.

### Tests

Update/add tests:

- `tests/e2e/test_fish.py`
  - `keyed_channel` waits for `"set key for test/#test"`: unchanged, but add
    assertions that the key value is **not** in the line.
  - `test_keys_never_logged`: adapt to:
    1. `/blowkey list` → line contains `#test(test): (hidden, fingerprint …)`
       and does **not** contain `KEY`.
    2. `/blowkey list -show` → line contains `KEY` and `no_log` tag.
    3. `/blowkey show` → line contains `KEY` and `no_log` tag; log file does
       not contain `KEY`.
  - `shown_key()` helper: still works because the key line is unchanged.
  - New test: `/blowkey list -show` and `-server` in either order; unknown
    `-x` errors and returns an error (check message appears).
  - New test: set a `cbc:` key; fingerprint equals
    `fish.fish_key_fingerprint("cbc:key")` from the imported module.
- Unit tests (covered by item 7): `fish_key_fingerprint` stable, differs for
  `key` vs `cbc:key`, 8 lowercase hex chars.

### Acceptance criteria

- `/blowkey set` never prints the key material.
- Plain `/blowkey list` never prints key material; `-show` and `show` do.
- Every line containing a key or fingerprint carries `no_log`; logs stay clean.
- Help, completion, and README are consistent.

---

## Item 4 — Close two fail-closed gaps

### 4.1 Overlong outgoing `TOPIC`

#### Problem

`fish_modifier_out_cb` encrypts `TOPIC` text with `fish_splice(…, blowcrypt_pack(text, cipher))`
without checking the IRC line budget. A long topic is silently truncated by
the server into an undecryptable `+OK …` fragment. Messages have a full budget
calculation in `fish_encrypt_lines`; topics do not.

#### Design

- Factor the shared prefix-length logic out of `fish_encrypt_lines` into a
  helper, keeping the exact same calculation:

  ```python
  def fish_prefix_length(server):
      """Length of the ':nick!user@host ' prefix added by the server."""
      nick = weechat.info_get("irc_nick", server)
      return 1 + len(nick.encode("utf-8")) + 1 \
          + fish_server_int(server, "user_max_length", 10) + 1 \
          + fish_server_int(server, "host_max_length", 63) + 1
  ```

  `fish_encrypt_lines` should call it instead of recomputing `prefix`; its
  behavior and budget math must stay byte-identical.

- Add a helper to check a full outgoing line (without IRCv3 tags, which are
  excluded from the 512-byte limit in the same way the existing code excludes
  them):

  ```python
  def fish_line_fits(server, raw_without_tags):
      """True if prefix + raw line + CRLF fits in the server's line limit."""
      return (fish_prefix_length(server)
              + len(raw_without_tags.encode("utf-8")) + 2
              <= fish_max_line_length(server))
  ```

  Note `fish_max_line_length()` returns the limit with CRLF included (default
  512), so `+ 2` is required. Confirm this matches the e2e assertion in
  `test_long_message_is_split_to_fit` (`prefix + len(line) + 2 <= 512`).

- In `fish_modifier_out_cb`, for `command == "TOPIC"`:
  1. Encrypt as today: `payload = blowcrypt_pack(text, cipher)`.
  2. Build `encrypted = fish_splice(string, int(parsed["pos_text"]), payload)`.
  3. Compute the line without tags: split `encrypted` at the byte offset
     `parsed["pos_command"]` (same as `fish_encrypt_lines`): tags are
     `raw[:pos_command]`, the wire part is `raw[pos_command:]`. If the line
     does not start with `@`, `pos_command` is 0 and the whole line is wire
     part. Use `pos_command` from the parsed hashtable; fall back to 0 if it
     is missing.
  4. If `not fish_line_fits(server, wire_part)`, do **not** return the
     encrypted line. Alert and return `""` (fail closed):

     ```text
     Encrypted topic is too long for <server> (<N> bytes, limit <M>): topic NOT set
     ```

     with the alert color prefix like other `fish_alert` calls, `no_log`
     default. N is the relayed wire length including prefix and CRLF, M is
     `fish_max_line_length(server)`.
  5. Otherwise return `encrypted`.
- For a `TOPIC` query without text (`pos_text == -1`), keep returning the
  string untouched.
- Keep encryption inside the existing `try/except Exception` that returns `""`
  with the "Encryption failed, message NOT sent" alert.
- Do not attempt to split a topic (IRC has no multi-line `TOPIC`).

#### Tests

- Unit: `fish_line_fits` boundary cases at limit-1/limit/limit+1, with
  multibyte UTF-8 text and with/without leading `@tags`.
- Unit: `fish_prefix_length` equals the old formula for default and custom
  `user_max_length`/`host_max_length`; `fish_encrypt_lines` output unchanged
  by the refactor (compare exact strings for a known message).
- Unit with fake WeeChat: `fish_modifier_out_cb` on
  `TOPIC #test :<long text>` returns `""`, records an alert containing
  `Encrypted topic is too long` and does not call command/network.
- E2E `test_long_topic_refused`:
  - keyed channel, send `/topic <400-char text>` (ciphertext > budget).
  - assert no `TOPIC #test :+OK` line reaches `fake_ircd`.
  - assert an alert line containing `Encrypted topic is too long` and `NOT set`
    appears in the channel buffer.
  - assert `python_errors(wee) == []`.
- E2E existing `test_action_notice_and_topic` still passes (short topic fits).

### 4.2 Multi-target `PRIVMSG` / `NOTICE`

#### Problem

IRC allows `PRIVMSG #a,#b :text` (comma-separated targets). The code looks up
the key for the literal target `#a,#b`, finds none, and returns the string
unchanged. If `#a` has a key, the message — including the part meant for `#a`
— is sent in plaintext. This violates fail-closed.

#### Design

- Add a pure helper to split a raw target parameter:

  ```python
  def fish_split_targets(target):
      """Targets of a PRIVMSG/NOTICE target parameter ('#a,#b' -> ['#a', '#b'])."""
      return [t for t in target.split(",") if t]
  ```

  Commas are not valid in channel names or nicks under IRC rules, so splitting
  is safe.

- In `fish_modifier_out_cb`, for `command in ("PRIVMSG", "NOTICE")`:
  - Before the existing single-target lookup, handle the multi-target case.
  - `targets = fish_split_targets(target)`.
  - If `len(targets) > 1`:
    - For each token, strip STATUSMSG with `fish_strip_statusmsg(server, token)`
      and resolve whether a key exists with `fish_key_name(server, stripped)`
      (this catches normal, locked, and invalid keys — do not resolve/decrypt,
      just existence).
    - If **any** target has a key (name not `None`): refuse the whole send,
      return `""`, and alert:

      ```text
      Multi-target message NOT sent: <server>/<target-with-key> has a FiSH key; send to each target separately
      ```

      (one line; include the keyed token for orientation). Send the alert with
      `fish_alert` to the keyed target's existing buffer if there is one via
      `weechat.info_get("irc_buffer", "server,target")`; if none exists, fall
      back to the current command buffer rather than creating a query buffer
      for an arbitrary nick. Do not announce `unencrypted` for this message.
    - If none has a key: fall through to the existing no-key path, which
      returns `string` and (for `PRIVMSG`) announces unencrypted once. The
      existing single-target code then resolves `name` for the literal
      `#a,#b` (which is `None`) and returns `string`. To keep this explicit,
      handle `len(targets) > 1 and no keyed target` with the same
      `fish_announce_unencrypted` call and `return string`.
  - If `len(targets) <= 1`, behavior is unchanged.
  - `TOPIC` is not a multi-target command; no change.

- Incoming multi-target messages are **not** in scope and keep their current
  behavior (document in README that decryption expects one target per line).

#### Tests

- Unit with fake WeeChat (authoritative for the modifier boundary):
  - `PRIVMSG #a,#b :secret` with key on `#a`: returns `""`, alert contains
    `Multi-target message NOT sent` and `test/#a`.
  - `PRIVMSG #a,#b :secret` with key on `#b` and `@#a`/STATUSMSG variants:
    same result.
  - `PRIVMSG #a,#b :hello` with no keys for either: returns the line
    unchanged; announces unencrypted once.
  - `PRIVMSG #a :hello` with key on `#a`: still encrypts (regression check).
  - Locked/invalid key on one target: also refused (do not require resolving
    the cipher).
- E2E `test_multi_target_keyed_not_plaintext`:
  - keyed channel `#test` plus unkeyed `#other` (join both).
  - send `/msg #test,#other secret` (or the WeeChat syntax that emits a
    comma-separated target; if WeeChat splits the command into separate
    `PRIVMSG`s before the modifier, assert the `#test` message is encrypted
    and the `#other` message is plaintext — document that outcome in the test
    and keep the unit test as the guard for raw comma lines).
  - assert `"secret"` never appears unencrypted in a line addressed to
    `#test`; `python_errors(wee) == []`.

### Acceptance criteria

- A `TOPIC` whose encrypted form would exceed the server line limit is never
  sent; an alert explains why.
- A `PRIVMSG`/`NOTICE` to multiple targets where any target has a key is
  never sent in plaintext.
- Existing short-topic and single-target tests still pass.

---

## Item 5 — Distinguish locked keys from invalid keys

### Problem

`fish_cipher()` returns `(name, None)` for two different situations:

1. secured data is locked, so `${sec.data.…}` evaluates to `None`;
2. the key value exists but `Blowfish(key)` raises `ValueError` (empty key,
   `cbc:` with nothing after the prefix, etc.).

Callers treat `(name, None)` as "locked", so an invalid stored key produces
the misleading alert "The key … is in secured data that is still locked …
Run /secure decrypt" forever, and the status bar shows `FiSH:locked`.

### Design

Introduce an explicit key resolution result with four states. Keep the design
simple and Python-3.8-compatible; it will be absorbed by `KeyStore` in item 6.

```python
from collections import namedtuple

KEY_NONE = "none"
KEY_OK = "ok"
KEY_LOCKED = "locked"
KEY_INVALID = "invalid"

KeyInfo = namedtuple("KeyInfo", "name key cipher status")
```

Semantics:

| status | name | key | cipher | meaning |
| --- | --- | --- | --- | --- |
| `KEY_NONE` | `None` | `None` | `None` | no key for this server/target |
| `KEY_OK` | raw key name | user-visible key | `Blowfish` | usable key |
| `KEY_LOCKED` | raw key name | `None` | `None` | stored secured reference evaluates to empty (locked or missing secret) |
| `KEY_INVALID` | raw key name | stored value (string) | `None` | `Blowfish(key)` raised `ValueError` |

Add/replace:

```python
def fish_key_info(server, target):
    """Resolve a target's key: KeyInfo with status KEY_* (cached ciphers)."""
```

Behavior:

- `name = fish_key_name(server, target)`; if `None` → `KeyInfo(None, None, None, KEY_NONE)`.
- `key = fish_key_value(name)`; if `None` → `KeyInfo(name, None, None, KEY_LOCKED)`.
- Look up the cipher cache (`fish_cyphers[name] == (key, cipher)`); on hit
  return `KeyInfo(name, key, cipher, KEY_OK)`.
- On miss try `Blowfish(key)`:
  - success: cache `(key, cipher)`, return `KEY_OK`;
  - `ValueError`: do **not** cache, return `KeyInfo(name, key, None, KEY_INVALID)`.
- Replace the ambiguous `fish_cipher()` with `fish_key_info()` and migrate
  every call site; do not keep a `(name, cipher)` wrapper that loses the
  status. `fish_key_name()`/`fish_key_value()` may remain as wrappers around
  the store (item 6).

Update every call site:

1. `fish_buffer_state(buffer)`:
   - none → `""`
   - locked → `"locked"`
   - invalid → `"invalid"`
   - ok → `"cbc"`/`"ecb"`
2. `fish_update_buffer_ptr` unchanged logic (localvar gets the new `invalid`
   value too).
3. `fish_bar_item_cb`: show `FiSH:invalid` colored with the alert color
   (same as `locked`), `FiSH:locked` as today.
4. `fish_decrypt_text(server, target, text, announce=True)`:
   - `KEY_NONE`: `fish_announce_unencrypted`, return `(None, None)`.
   - `KEY_LOCKED`: `fish_announce_locked(server, target, sending=False)`.
   - `KEY_INVALID`: new `fish_announce_invalid_key(server, target, sending=False)`.
   - `KEY_OK`: existing decrypt path.
5. `fish_modifier_in_cb`, plaintext-topic warning:
   - warn when a key entry exists regardless of status (`info.name is not None`
     — same as current `[0] is not None` semantics).
6. `fish_refresh_topics`:
   - query only when the key is usable (`info.cipher is not None` / `status == KEY_OK`),
     so locked and invalid keys do not cause pointless `TOPIC` queries.
   - When the user fixes the key (set new key) or unlocks secured data, the
     existing refresh triggers run and decrypt the topic.
7. `fish_line_cb` own-message marker without `echo-message`:
   - `encrypted = info.cipher is not None` (only a usable key counts), matching
     current `[1] is not None`.
8. `fish_modifier_out_cb`:
   - `KEY_NONE`: existing unencrypted announcement, return string.
   - `KEY_LOCKED`: `fish_announce_locked(server, target, sending=True)`, return `""`.
   - `KEY_INVALID`: `fish_announce_invalid_key(server, target, sending=True)`, return `""`.
   - `KEY_OK`: encrypt as today.
9. `fish_dh1080_received` old-key lookup:
   - `name = fish_key_name(...)`; `old_key = fish_key_value(name) if name else None`
     stays fine (used only to decide whether the key changed; locked gives
     `None` and a warning may show — keep existing behavior).
10. `fish_cmd_blowkey show` and `list` (item 3): use `fish_key_info` so they
    can print `(invalid …)` notes; `show` prints the fingerprint + key line
    and marks invalid keys.
11. `fish_migrate` is unchanged except any uses of globals move to the store in
    item 6.

Alerts:

```python
def fish_announce_invalid_key(server, target, sending):
    fish_alert(fish_target_buffer(server, target),
               "%sThe key for %s/%s is invalid%s: %s. "
               "Remove it with /blowkey remove or set a new one with /blowkey set." % (
                   weechat.color(weechat.config_color(fish_config_option["alert"])),
                   server, target, weechat.color("chat"),
                   "message NOT sent" if sending else "message not decrypted"))
```

- Distinct wording from `fish_announce_locked` (which must keep saying
  `still locked` and `Run /secure decrypt`; existing e2e tests wait for
  `"still locked"` and `"message NOT sent"`).
- Both alerts go through `fish_alert` (`no_log`).
- `/blowkey set` of an invalid key: `fish_set_key` currently accepts any
  non-empty argument including `cbc:`. It stores it and the target becomes
  `invalid`; that is acceptable and now diagnosed. (Do not reject at set time
  unless you also update item 5 tests; the point is the runtime diagnosis.)

### Tests

- Unit (item 7): `fish_key_info` returns `KEY_NONE` for missing target,
  `KEY_LOCKED` when `fish_key_value` returns `None`, `KEY_INVALID` for `""`
  and `"cbc:"` (Blowfish raises `ValueError`), `KEY_OK` for a valid key, and
  caches only valid ciphers.
- Unit: `fish_buffer_state` returns `invalid`; bar item string `FiSH:invalid`.
- E2E `test_invalid_key_is_not_reported_as_locked`:
  - keyed channel or direct command: set key to `cbc:` (e.g.
    `/blowkey set -server test #test cbc:` in a channel buffer, or in buffer
    `/blowkey set cbc:`).
  - wait for `set key` confirmation (fingerprint of `cbc:` works).
  - send a message; assert alert contains `invalid`, `NOT sent`, and does
    **not** contain `still locked`; assert no `PRIVMSG` reached `fake_ircd`.
  - inspect buffer localvar/bar state: `fish=invalid`.
  - receive an encrypted message; assert it stays ciphertext and an alert
    says `invalid` / `not decrypted`.
  - `python_errors(wee) == []`.
- E2E existing `test_locked_secured_data_fails_closed` still expects
  `still locked`; keep pass.
- E2E `test_show_invalid_key`: `/blowkey list` shows
  `(invalid, fingerprint …)`; `/blowkey list -show` shows key `cbc:` with
  `[invalid]`; `/blowkey show` prints fingerprint + key + `[invalid key]`.

### Acceptance criteria

- Every place that resolves a key uses the four-state result.
- Invalid keys produce an "invalid" alert/status, never "locked in secured
  data" and never a `/secure decrypt` instruction.
- Locked keys still produce the existing locked behavior/messages.
- No plaintext is sent for either invalid or locked keys.

---

## Item 6 — Centralize key state (`KeyStore`)

### Problem

Key state is spread across module globals with implicit invariants:
`fish_keys`, `fish_unsaved`, `fish_legacy_raw`, `fish_legacy_undecrypted`,
`fish_cyphers`. `fish_set_key`, `fish_remove_key`, and `fish_migrate` each
poke several of them. `fish_key_name` linearly scans all keys and recomputes
the server CASEMAPPING fold every lookup. This makes unit testing difficult
and invites stale-cache bugs.

### Design

Keep `fish.py` a single file. Add a `KeyStore` class (no WeeChat calls inside
the class; evaluation of secured-data references is injected) and one module
instance `fish_store = KeyStore()`. Remove the five globals; update all uses.

```python
class KeyStore:
    def __init__(self):
        self.keys = {}              # raw "server/target" -> stored value
        self.unsaved = set()        # names whose key is only in memory
        self.legacy_raw = {}        # name -> (raw_name, raw_value)
        self.legacy_undecrypted = []  # [(raw_name, raw_value)]
        self.cyphers = {}           # name -> (key, Blowfish)
        self._fold_index = {}       # server.lower() -> (mapping, {folded: name})
```

#### 6.1 Invariants (assert/test these)

1. `keys` maps `"server/target"` to either a secured-data reference starting
   with `SECURED_DATA_PREFIX` or a plaintext key string.
2. `name in unsaved` ⇒ `keys[name]` is a plaintext key, not a secured ref.
3. `name in legacy_raw` ⇒ `name in keys` and `keys[name]` is the plaintext key
   while the original raw config line is kept for writing back.
4. `keys[name]` starting with `SECURED_DATA_PREFIX` and evaluating to empty ⇒
   `KEY_LOCKED` (not an invalid key).
5. `cyphers[name]` is valid only while it matches the current key value; any
   mutation of a name invalidates its cache entry.
6. `legacy_undecrypted` entries are not in `keys`.
7. A lookup returns at most one key name per folded `(server, target)`;
   duplicate config entries keep the first name in `keys` insertion order
   (preserving current behavior).

#### 6.2 Methods

Implement these (names may be adjusted for style, but the responsibilities and
call-site coverage are required):

- **Raw access for config callbacks**
  - `set_raw(name, value)`: `keys[name] = value`; used by
    `fish_config_keys_read_cb` during staged load.
  - `raw_items()`: `keys.items()` (read-only iteration for writers/lookups).
  - `names()`: sorted names for `list`.
- **Mutations**
  - `set(name, stored_value, saved)`: store value, `saved` true removes from
    `unsaved` and false adds it; drops `legacy_raw[name]`; pops `cyphers[name]`;
    invalidates the folded index.
  - `remove(name)`: removes from `keys`, `unsaved`, `legacy_raw`, `cyphers`,
    invalidates the folded index, and returns `True` if `name` was in `keys`
    (otherwise `False`).
  - `mark_legacy_raw(name, raw_name, raw_value)` and
    `pop_legacy_raw(name)`.
  - `set_legacy_undecrypted(list)` / `legacy_undecrypted` list access used by
    `fish_migrate`.
- **Value resolution**
  - `value(name, evaluate)`: if stored value starts with
    `SECURED_DATA_PREFIX`, return `evaluate(value)` (a callable wrapping
    `weechat.string_eval_expression`, returning `None` when empty); otherwise
    return the stored string.
- **Folded lookup**
  - `find_name(server, target)`:
    - compute `wanted = fish_folded_target(server, target)` (or the server's
      folded target);
    - cache per `server.lower()` the CASEMAPPING token (the ISUPPORT
      `CASEMAPPING` value, or `""` defaulting to rfc1459) and a dict
      `{folded_target: raw_name}` built from `keys` for that server in
      insertion order (first wins);
    - if the token differs from the cached one (server connected and announced
      a different CASEMAPPING, or default before connect), rebuild that
      server's dict before lookup;
    - mutations clear `_fold_index` (the key count is small; correctness over
      micro-optimization);
    - return the raw name or `None`.
  - Add `fish_casemapping(server)` helper returning the current mapping string
    (used both by `fish_casefold` and the index token) so a CASEMAPPING change
    is detected reliably.
- **Resolution**
  - `resolve(server, target, evaluate)` returns `KeyInfo` (item 5):
    find name → none if no name → value → locked if value is `None` → check
    cache → `Blowfish(key)` → ok or invalid. Uses the same cipher cache as
    before, keyed by `(key, cipher)`, and only caches valid ciphers.
  - `fish_key_name(server, target)` and `fish_key_value(name)` become thin
    module-level wrappers around `fish_store` (or are removed if every call
    site is migrated to `fish_key_info`); keep the public helper names if it
    reduces churn, but make them delegate to the store.

#### 6.3 Migration and config integration

Keep behavior identical, moving state access to `fish_store`:

- `fish_migrate(buffer="")`:
  - Keep the exact logic and messages: if `fish.secure.key` is configured but
    locked, move all non-secured values into `legacy_undecrypted` and remove
    them from `keys`, alert, return count.
  - Otherwise gather pending `(raw_name, raw_value)` from `legacy_undecrypted`,
    un-migrated plaintext `keys` (skipping secured refs and `unsaved`), using
    `legacy_raw` pairs where present; delete them from `keys`; decrypt with the
    legacy cipher when configured; on decrypt failure put back into
    `legacy_undecrypted` and `continue`; on success call `fish_store_secured`
    (script layer) and store ref via `store.set(name, ref, saved=True)`,
    incrementing the count; on locked failure use `store.set(name, key, saved=False)`,
    record `legacy_raw[name] = (raw_name, raw_value)`, append to failed list.
  - Clear `fish.secure.key` config option and write config exactly on the same
    conditions as today.
  - All key names in `legacy_raw`/`legacy_undecrypted` remain handled the same.
- `fish_config_keys_read_cb`: `fish_store.set_raw(option_name, value)`; return
  `WEECHAT_CONFIG_OPTION_SET_OK_CHANGED` unchanged.
- `fish_config_keys_write_cb`: reproduce the exact current output order and
  rules:
  1. write section line;
  2. write `fish_store.legacy_undecrypted` raw lines in order;
  3. for each `name, value` in `sorted(fish_store.keys.items())`: skip if
     `name in fish_store.unsaved`; if `name in fish_store.legacy_raw` write the
     raw pair; else write `name, value`.
- `fish_set_key` / `fish_remove_key`: use store methods; keep the secured-data
  command calls (`fish_command("/mute /secure set …")`, verification, alert,
  `fish_config_write()`, `fish_update_buffer`, `fish_refresh_topics`) exactly
  as today.
- `fish_cmd_blowkey list` and `show`: iterate `store.names()` and use
  `fish_key_info`/`store.value`.

Do not move `fish_DH1080ctx`, `fish_encryption_tracker`, or config option
objects into `KeyStore`; they are separate concerns and out of scope here.

### Tests

- Unit tests for `KeyStore` (item 7):
  - `set`/`remove` update `keys`/`unsaved`/cache/index correctly.
  - Cache invalidation: changing a key value makes `resolve` rebuild the
    cipher; removing a key clears cache; no stale cipher after `set`.
  - `find_name` honors `rfc1459` vs `ascii` folding; changing the fake
    server's CASEMAPPING changes the lookup result (the index-rebuild test).
  - Duplicate folded names resolve to the first inserted name; removal then
    reveals the next.
  - `resolve` statuses for none/ok/locked/invalid (shared with item 5 tests).
  - Staged config write/reload round-trip: build store with refs, unsaved,
    legacy_raw, legacy_undecrypted; run `fish_config_keys_write_cb` into a
    fake writer; simulate read callbacks and compare.
- Migration tests (fake WeeChat + fake secured data):
  - Plaintext legacy keys decrypt/move; locked secured data leaves file lines
    untouched and returns pending count; undecryptable line kept; unsaved key
    not written to config.
  - Compare alerts/messages with the current ones (existing e2e migration
    tests remain the integration check).
- Existing e2e tests must pass unchanged (except deliberate item 3/5 output
  changes).

### Acceptance criteria

- No key-state module globals remain; `fish_store` owns keys, unsaved state,
  legacy bookkeeping, cipher cache, and folded lookup.
- All behavior of `fish_migrate`, config write, and key commands is equivalent.
- `KeyStore` is testable without WeeChat.

---

## Item 7 — Fast unit tests for logic without WeeChat

### Problem

Only `tests/test_crypto.py` runs without WeeChat; all message/key/migration
logic is exercised through 30 slow headless e2e tests (15 s locally, skipped
when `weechat-headless` is absent). Pure logic has no direct tests, and
regressions in edge cases require a full WeeChat run to catch.

### Design

#### 7.1 Fake WeeChat module

Add `tests/fake_weechat.py` (not a `conftest.py`; see naming note below) with
a `FakeWeeChat` class implementing the minimum surface `fish.py` touches.
Tests install an instance as the module's `weechat` global.

State to provide:

- `printed`: list of dicts `{buffer, tags, message}`; `prnt_date_tags` records.
- `commands`: list of `(buffer, command, allowed_dict)`; `command_options`
  records and returns `WEECHAT_RC_OK`.
- `config`: dict option-name → value (or separate maps for strings, booleans,
  enums, colors). Provide the functions used by fish:
  `config_get`, `config_string`, `config_boolean`, `config_enum`,
  `config_color`, `config_option_is_null`, `config_option_set`,
  `config_write_line` (records `(config_file, name, value)` for config tests),
  `config_reload`/`config_read` callbacks testable via callable injection.
- `servers`: per-server data: `nick`, `isupport` (`CASEMAPPING`, `STATUSMSG`),
  `cap` (`echo-message`), `user_max_length`/`host_max_length`,
  `split_msg_max_length`, connected flag, channel pointers if needed.
  Implement `info_get` for:
  - `version_number`; `irc_nick`; `irc_buffer`; `irc_is_channel`;
    `irc_server_isupport_value`; `irc_server_cap`.
  - `info_get_hashtable("irc_message_parse", {message, server})`: a small
    parser sufficient for tests that returns `command`, `nick`, `param1`,
    `param2`, `text`, `pos_text`, `pos_command` as byte offsets. Test the
    offsets against multiline/tags/UTF-8 cases, or allow tests to monkeypatch
    `fish.fish_parse` when only modifier logic matters.
- `buffers`: dict buffer pointer/name → localvars; `buffer_get_string` for
  `plugin`, `localvar_type`, `localvar_server`, `localvar_channel`;
  `buffer_set` records localvars; `info_get("irc_buffer", "server,target")`
  maps to configured buffer names.
- `string_eval_expression`: resolves `${sec.data.NAME}` from a fake
  `secured` dict; empty/missing → `""` (matching WeeChat when locked/missing).
- `color(s)` returns `s` (or a fixed marker); `prefix(kind)` returns a marker.
- `hook_*`, `bar_item_new/update`, `hdata_*`: no-ops/minimal iterators for
  functions like `fish_update_all_buffers`/`fish_refresh_topics`; tests that
  call these can configure empty/one buffer. Unexpected attribute/method calls
  should raise `AssertionError` (use explicit methods, not a catch-all
  `__getattr__`) so tests catch new WeeChat coupling.
- Constants used: `WEECHAT_RC_OK`, `WEECHAT_RC_ERROR`, `WEECHAT_CONFIG_OPTION_SET_OK_CHANGED`.

#### 7.2 Loader / fixture pattern

Place unit test files directly under `tests/` (e.g. `tests/test_logic.py`,
`tests/test_key_store.py`, `tests/test_dh1080.py`) alongside
`tests/test_crypto.py`. **Do not add `tests/conftest.py`**: `tests/e2e/test_fish.py`
does `from conftest import FISH, load_fish, wait_until` and must keep resolving
`tests/e2e/conftest.py`. Import the fake explicitly (`from fake_weechat import
FakeWeeChat`) from a helper in `tests/` or load it by path using `HERE`, as
`test_crypto.py` does.

Loader helper (e.g. in `tests/fake_weechat.py`):

```python
def load_fish(fake):
    spec = importlib.util.spec_from_file_location("fish_under_test", FISH_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.weechat = fake
    mod.fish_store = mod.KeyStore()  # fresh state (item 6)
    return mod
```

- If real `weechat` is importable in the environment, module import sets
  `import_ok = True` but `fish_main()` is not called because the module name
  is not `__main__`; overwriting `mod.weechat` makes tests deterministic.
- Provide a pytest fixture (`fake`, `fish_mod`) in each unit test file or a
  shared helper function; no WeeChat binary, no subprocesses, no sleeps.

#### 7.3 Test coverage to add

Create focused tests for at least:

1. **Helpers/parsing**
   - `fish_secure_name`: ASCII alnum, `-`, `_`, `/`, Unicode, empty name;
     encoding is collision-free and matches existing examples.
   - `fish_key_fingerprint` (item 3).
   - `fish_split_targets`, `fish_strip_statusmsg` (with fake STATUSMSG),
     `fish_splice` with multibyte UTF-8 and byte offsets, `fish_add_tag` with
     and without existing `@` tags.
   - `fish_clean_plaintext`, `fish_is_ciphertext`, `decode_plaintext`
     (truncated UTF-8 vs latin-1).
2. **Framing/splitting**
   - `fish_split_plaintext`: exact byte limits, multibyte chars never split,
     space preference, no-space text, empty/short text.
   - `fish_encrypt_lines`: budget/refactor equivalence, `draft/multiline`
     continuation tag, ACTION wrapping, `split_msg_max_length` from fake
     config, long nick/user/host values, tags preservation.
   - TOPIC fit check (item 4.1).
3. **Keys/state (item 5/6)**
   - `KeyStore` invariants and CASEMAPPING-index rebuild; status resolution;
     cache invalidation; config write/read round-trip and staged reload.
   - `fish_migrate` scenarios with fake secured data/key configuration.
4. **Incoming/outgoing logic with fake WeeChat**
   - `fish_modifier_out_cb`: keyed/unkeyed, locked/invalid, CTCP excluded,
     multi-target refusal, overlong topic refusal, encryption exception
     returns `""` with alert.
   - `fish_decrypt_text`/`fish_modifier_in_cb`: decrypt ECB/CBC, wrong key
     type, broken ciphertext, malformed input, plaintext topic warning,
     locked/invalid alerts, no-key announcement, DH1080 routing.
   - `fish_dh1080_received` refusals (`always/new_only/refuse`) and
     simultaneous-exchange tie-break if feasible with the fake; pure DH helpers
     can be tested directly.
   - Adversarial inputs: invalid base64 chars, non-ASCII chars > 255 in DH1080
     payload (must raise `MalformedError`, never `IndexError` escaping),
     truncated ciphertext, huge inputs capped reasonably, NUL/CR/LF in
     decrypted text stripped, empty/whitespace topic, `\x01ACTION` edge cases.
5. **Doctor output (item 9)**: report lines for none/ok/locked/invalid/
   unsaved/legacy/pending exchange states.

#### 7.4 Makefile

Add a quick target without changing `make test` coverage:

```make
test-unit:
	python3 -m pytest tests/test_crypto.py tests/test_*.py
```

Root-level `tests/test_*.py` only (does not collect `tests/e2e`). `make test`
stays `python3 -m pytest tests` (unit + e2e). Unit suite should run in under
~2 seconds and require only pytest + Python stdlib.

### Acceptance criteria

- `make test-unit` passes with no `weechat`/`weechat-headless` installed.
- `make test` still runs all unit + crypto + e2e tests and passes.
- New unit tests cover items 3–6 plus adversarial malformed inputs.
- No `tests/conftest.py` added at root; e2e conftest import still works.

---

## Item 8 — Add CI

### Problem

There is no `.github/workflows`. Tests and lint run only locally, and the e2e
suite is skipped silently when `weechat-headless` is missing (`pytestmark =
pytest.mark.skipif(WEECHAT is None, …)`), so CI could appear green without
testing any WeeChat integration. Only 4.10.6 is exercised locally; the README
promises support down to 4.1.

### Design

#### 8.1 Dependencies

Add `requirements-dev.txt`:

```text
pytest
ruff
```

(or pin compatible ranges; keep `make test`/`make lint` usage documented in
README Development section: `python3 -m pip install -r requirements-dev.txt`).
Do not add runtime dependencies.

#### 8.2 Make e2e skip loud when required

In `tests/e2e/conftest.py`, after computing `WEECHAT = shutil.which("weechat-headless")`:

```python
if WEECHAT is None and os.environ.get("FISH_REQUIRE_E2E") == "1":
    raise pytest.UsageError("FISH_REQUIRE_E2E=1 but weechat-headless is not installed")
```

- CI sets `FISH_REQUIRE_E2E=1` for e2e jobs; collection fails with a clear
  message instead of silently skipping.
- Add an e2e test that the installed `weechat --version` is at least 4.1.0, so
  running the suite against an unsupported older build fails clearly.

#### 8.3 Workflow

Add `.github/workflows/ci.yml`:

- Triggers: `push` and `pull_request`.
- Permissions: `contents: read`.
- Concurrency group keyed by workflow/ref to cancel superseded runs (optional).
- Jobs:

1. **lint**
   - `ubuntu-latest` (e.g. Ubuntu 24.04), Python 3.12.
   - Checkout, setup-python, `pip install -r requirements-dev.txt`, `make lint`.

2. **unit**
   - Same runner; Python matrix:
     - `3.8` (minimum syntax/runtime supported; use a pytest version that
       supports 3.8, e.g. install `pytest>=7,<8.4` for this entry or let the
       resolver pick a compatible release),
     - `3.12` (representative current).
   - `make test-unit` (crypto + logic; no WeeChat needed).

3. **e2e**
   - Matrix of WeeChat versions: **minimum supported 4.1.x** and **current
     stable/latest** (e.g. 4.1.1 and 4.10.6; update the latest entry as
     releases happen). Both entries are required, so API drift on either end
     fails the PR.
   - Install an actual `weechat-headless` with a Python plugin:
     - For the minimum: use the Ubuntu 24.04 apt package if it provides 4.1.x
       (`sudo apt-get update && sudo apt-get install -y weechat-headless`), or a
       pinned container/package that does. Verify
       `weechat --version` reports the expected `4.1` line.
     - For latest: use WeeChat's official Debian/Ubuntu repository or build
       the pinned release tarball from source with cmake/ninja
       (`-DENABLE_HEADLESS=ON` and Python enabled). Cache the install/build
       keyed by version. Verify `weechat-headless --version`.
   - Run with `FISH_REQUIRE_E2E=1 make test` (all tests) or
     `python3 -m pytest tests` after the `FISH_REQUIRE_E2E` check; ensure
     pytest reports e2e tests collected and not skipped.
   - On failure, print/upload relevant WeeChat logs or pytest output for
     debugging (optional but useful; e2e tmp dirs are per-test, so at minimum
     rely on pytest failure output).

4. **all-green / required checks**
   - If branch protection expects a single status, add a final job that needs
     lint/unit/e2e and exits 0.

- Use actions with pinned major versions (`actions/checkout@v4`,
  `actions/setup-python@v5`, `actions/cache@v4` as needed).
- No secrets required; works for fork PRs.

### Tests / verification

- Open a PR and confirm:
  - lint, unit (3.8 + 3.12), e2e (4.1 + latest) are all green.
  - Temporarily simulating a missing WeeChat with `FISH_REQUIRE_E2E=1` fails
    collection (can be checked locally by running with the env var and
    `PATH` without weechat).
  - Existing README claims are consistent; optionally add a CI badge at the
    top of `README.md`.

### Acceptance criteria

- Every push/PR runs lint, unit tests, and e2e against at least WeeChat 4.1 and
  the current stable.
- A missing `weechat-headless` in CI fails rather than skips.
- `requirements-dev.txt` documents dev-only dependencies; runtime stays
  dependency-free.

---

## Item 9 — Docs and behavior drift

### 9.1 README and help text

Update `README.md`:

1. **Test count**: replace the hard-coded `234 automated tests` in the 0.14
   table with wording that cannot drift, e.g.
   `automated tests: crypto vectors, unit tests, and end-to-end runs in a headless WeeChat`.
   Do not replace it with another hard-coded number.
2. **Commands table**:
   - `list [-server <server>] [-show]` — List keys (keys are hidden by default;
     `-show` reveals them).
   - `show [-server <server>] [<target>]` — Show a key and its fingerprint.
   - Add `doctor [-server <server>] [<target>]` — Check key and configuration
     state (see 9.3).
3. **Key display / Commands text**:
   - Explain fingerprints and that they are short SHA-256 prefixes for human
     comparison, not authentication.
   - Note `/blowkey set` key is visible in WeeChat's input line and possibly
     command history, but lines showing keys are never logged.
   - Update `/help blowkey` (usage, help text, completion) to match item 3
     and the `doctor` subcommand.
4. **Display** section: add `FiSH:invalid` alongside `FiSH:ecb`, `FiSH:cbc`,
   `FiSH:locked`, and mention `fish` localvar value `invalid`.
5. **What gets encrypted / Limitations**:
   - Encrypted topics that would exceed the IRC line limit are refused with
     an alert (`topic NOT set`) rather than truncated by the server.
   - Multi-target messages (`/msg #a,#b`) are refused when any target has a
     key; send to each target separately. Incoming multi-target messages are
     not specially handled.
6. **Troubleshooting / Upgrading**:
   - Add an "invalid key" case: the key is stored but unusable; remove/re-set
     it; it is no longer reported as locked secured data.
   - Mention `/blowkey doctor` for diagnosing encryption state.
   - Config reload: after editing `fish.conf` and reloading, keys, caches,
     status bar, and topics refresh (see 9.2).
7. **Development** section:
   - Document `pip install -r requirements-dev.txt`, `make test-unit`,
     `make test`, `make lint`; describe `tests/fake_weechat.py` and that unit
     tests do not need WeeChat.
8. Update the "What's new" table/area if 0.15 is being prepared (test/display/
   fail-closed rows); do not bump `SCRIPT_VERSION` unless the release process
   calls for it.

### 9.2 Config reload refreshes state

#### Problem

`fish_config_reload_cb` only calls `weechat.config_reload(config_file)`.
Also, `fish_config_keys_read_cb` adds/overwrites entries in the key dict but
never removes entries absent from the reloaded file. Consequences:

- Editing `fish.conf` and reloading can leave removed keys active and changed
  keys stale in the cipher cache.
- Buffer local vars, bar item, and encrypted topics are not refreshed after a
  reload.
- Legacy keys introduced by an edited file are not migrated/reported until the
  next script load.

#### Design

Use a staged reload so key state is replaced atomically and failures restore
the previous state. Centralize in the script layer around `KeyStore`:

- Keep `fish_config_read()` for startup and a shared helper
  `fish_config_load(loader)`:
  1. Snapshot `backup` (copies of `keys`, `unsaved`, `legacy_raw`,
     `legacy_undecrypted`) for failure restore, and capture
     `unsaved_keys = {n: store.keys[n] for n in store.unsaved}`. Do not
     preserve `legacy_undecrypted` separately: those are ordinary lines in
     `fish.conf` that the read callback reloads and migration recomputes.
  2. `store.begin_load()`: clear `keys` (and legacy bookkeeping/caches),
     keeping staged collection via the read callback. Set a module flag
     `fish_config_loading = True`.
  3. Call the loader (`weechat.config_read` for startup,
     `weechat.config_reload` for reload).
  4. If the loader returns an error (non-zero WeeChat config read code):
     restore the snapshot, clear `fish_config_loading`, alert an error if
     appropriate, and return the loader's code. (Do not lose keys on a failed
     reload.)
  5. On success: drop any name present in the staged file from
     `unsaved_keys` (the saved file entry wins), reinsert the remaining
     `unsaved_keys` into `keys` and `unsaved`, clear `fish_config_loading`,
     and invalidate cipher and folded-index caches.
  6. Post-load refresh helper `fish_after_config_change()`:
     - `fish_migrate()` (so edited legacy keys migrate and messages appear)
     - `fish_update_all_buffers()`
     - `fish_refresh_topics()`
     (Startup `fish_main` can call the same helper once after config read,
     ensuring migration alerts are not duplicated.)
- `fish_config_keys_read_cb(data, config_file, section_name, option_name, value)`:
  populate `store.set_raw(option_name, value)`; return the same status
  constant. During loading, do not write config or update UI.
- `fish_config_reload_cb(data, config_file)`:
  return `fish_config_load(lambda: weechat.config_reload(config_file))`
  with the failure/restore/finalize behavior above.
  WeeChat invokes this callback on `/reload` (and any config reload path);
  keep its signature and return value compatible.
- `fish_config_read()` in `fish_main` uses
  `fish_config_load(lambda: weechat.config_read(fish_config_file))`, then runs
  `fish_after_config_change()` once. Remove the separate `fish_migrate()` call
  from `fish_main` so migration runs only from `fish_after_config_change()`.
  After initial read/reload:
  - keys added/changed/removed are reflected;
  - cipher cache and folded index are rebuilt;
  - bar item/localvar `fish` updates for all IRC buffers;
  - encrypted topics are queried again for buffers whose key is now usable
    (and no query when removed/plain).

#### Tests

- Unit with fake WeeChat/`KeyStore`:
  - staged load replacing keys: removed key disappears, changed value
    rebuilds cipher, added key appears, unsaved key survives, failure restores
    all state.
  - read callback populates store; write callback round-trips unchanged.
- E2E `test_config_reload_refreshes_keys`:
  - Start with a legacy/keyed config (e.g. `files={"fish.conf": ...}` with a
    0.13 `[keys]` section in config version 1, or a secured key set through
    WeeChat before editing).
  - After startup and migration, externally rewrite `fish.conf` to change or
    remove the key reference (preserving `[keys]` section), then trigger
    `/reload` (verify the WeeChat command that invokes `fish_config_reload_cb`;
    if `/reload` reloads all configs, select the fish config or use the
    script-config reload command).
  - Assert buffer localvar/bar state and `/blowkey list` reflect the new key
    (or removal); assert removed key no longer encrypts; assert encrypted
    topic is refreshed when relevant; `python_errors(wee) == []`.
  - If writing `fish.conf` while WeeChat is running is overwritten by WeeChat
    before reload, adjust the test to stop WeeChat, edit the home file, and
    start again + reload; the test must still exercise the reload path.

### 9.3 `/blowkey doctor`

Add a diagnostic subcommand that explains FiSH state without revealing keys.

- Syntax: `/blowkey doctor [-server <server>] [<target>]`
  - Target defaults to the current channel/private buffer target when
    available; `-server` defaults to the current buffer server (same logic as
    other subcommands; error when a target is needed but no server/target).
  - Without a target, print the global summary (plus the current buffer's
    target details if the current buffer has one).
- All output uses `fish_print` (no_log, never logs); never print key values;
  fingerprints may be printed.
- Report lines (exact substrings matter for tests):
  1. Version check: `WeeChat <version> (Fish requires >= 4.1)` and script
     version; if below minimum the script is inactive, but command still
     reports.
  2. Global key summary:
     `Keys: <N> total (<ecb> ecb, <cbc> cbc, <locked> locked, <invalid> invalid, <unsaved> not saved, <not migrated> not migrated)`
     (counts derived from `fish_store` and resolutions; modes counted only for
     usable keys; locked/invalid separately).
  3. Secured-data check: if any key's status is locked, print
     `<n> key(s) are in secured data that is not available (locked or missing): run /secure decrypt <passphrase>`
     (or `/secure decrypt` wording consistent with existing alerts).
  4. Legacy migration check:
     - if `legacy_raw`/not-yet-migrated plaintext keys exist:
       `<n> key(s) still use deprecated fish.secure.key storage; run /blowkey migrate`;
     - if `legacy_undecrypted` exists:
       `<n> key(s) still encrypted with fish.secure.key (locked): /secure decrypt, then /blowkey migrate`
       (reuse existing wording).
     - if `fish.secure.key` option is configured, report it (without value).
  5. Pending DH1080 exchanges: `Pending DH1080 exchange(s): <n>` (list
     `server/nick` names, plus mode CBC/ECB; no private/public material).
  6. Invalid keys: list each name with fingerprint and reason
     (`invalid key: ...`); suggest
     `Remove with /blowkey remove or set a new key with /blowkey set`.
  7. Target details (if target available/requested):
     - `Target <server>/<target>: <status>` where status is
       `no key`, `ecb`, `cbc`, `locked`, or `invalid`;
     - if a key exists: `fingerprint <fp>` and source (`secured data` vs
       `memory (not saved)` / `legacy (not migrated)`);
     - `CASEMAPPING <mapping>` used for matching; whether a folded duplicate
       exists (optional);
     - `Pending exchange: yes/no`;
     - if the target is a channel with a plaintext topic and a usable key:
       `Topic is plaintext (not encrypted)` (consistent with the display
       warning).
- Command result: `WEECHAT_RC_OK` for a successful report; `WEECHAT_RC_ERROR`
  with `fish_error` for missing target arguments/unknown options consistent
  with other subcommands.
- Add `doctor` to `/blowkey` usage/help/completion and README table.
- Tests:
  - Unit: build fake state for no keys, valid keys, locked, invalid,
    unsaved, legacy raw/undecrypted, pending exchanges, target details; assert
    substrings and that no key value appears.
  - E2E `test_blowkey_doctor`:
    - no keys: doctor output includes `Keys: 0 total` and target `no key`.
    - keyed target: shows `ecb`/`cbc` and fingerprint, not the key value.
    - invalid key: shows `invalid` and suggestion, not `locked`.
    - locked secured data: shows locked and `/secure decrypt`.
    - legacy pending/undecrypted: shows migration hint.
    - `python_errors(wee) == []`, logs contain no key values.

### 9.4 Other drift

- Update `README.md` "Updating"/"Development" instructions for
  `requirements-dev.txt` and `make test-unit` (from item 7/8).
- Check `SCRIPT_VERSION`/README "What's new" wording remains truthful; if a
  release is cut for these changes, add a short 0.15 section rather than
  editing historical 0.14 claims beyond the test-count drift.
- Keep `/help blowkey` aligned with the README commands tables, option names,
  and exact status names (`ecb`, `cbc`, `locked`, `invalid`).

### Acceptance criteria

- README and `/help blowkey` match the implemented commands/output and no
  longer claim a stale test count.
- `/reload` (and any config reload callback) reflects added/changed/removed
  keys, preserves unsaved runtime keys, refreshes caches/buffers/topics, and
  restores state on reload failure.
- `/blowkey doctor` reports actionable diagnostics without leaking key values
  and is covered by unit + e2e tests.

---

## Suggested implementation order

Each step should keep `make lint` and `make test` green. Split into PRs/commits
roughly as follows:

1. **Item 7 first (test harness)**: `tests/fake_weechat.py`, `make test-unit`,
   initial unit tests for existing pure logic. This gives a fast feedback loop
   for the remaining items and can be merged independently.
2. **Items 5 + 6 together**: introduce `KeyInfo`/key statuses and `KeyStore`
   in one refactor (item 5 depends on resolution status; item 6 owns the
   store). Migrate all call sites, update unit/e2e tests. This is the largest
   mechanical change.
3. **Item 3**: fingerprint helper, masked `list`, `set` confirmation,
   `show` fingerprint, help/README text.
4. **Item 4**: prefix/budget helper, TOPIC length refusal, multi-target
   refusal, tests.
5. **Item 9**: staged config reload + refresh, `/blowkey doctor`, README/help
   updates and remaining drift. (Doctor builds on item 5/6 statuses; reload
   needs `KeyStore`.)
6. **Item 8**: `requirements-dev.txt`, `FISH_REQUIRE_E2E` guard, GitHub
   Actions lint/unit/e2e matrix, badge/docs. Add the workflow once unit tests
   and the e2e guard exist.

## Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| Masking `/blowkey list` changes output users/scripts parse | Keep `/blowkey show` and add `list -show`; document prominently; keep `set` prefix stable; update tests/README. |
| `KeyStore` CASEMAPPING index stale when ISUPPORT arrives after connect | Cache per-server index with the mapping token; rebuild when token changes; unit test mapping change; mutations clear index. |
| Staged reload conflicts with WeeChat's read callback timing or reload error codes | Keep backup snapshot and restore on failure; test on WeeChat 4.1 and latest in CI; add e2e reload test; if `/reload` does not trigger the callback for script configs, use the exact WeeChat reload command verified in the test. |
| TOPIC budget is conservative because it uses maximum user/host lengths | Matches the documented behavior for messages (`fish_encrypt_lines`); alert explains limit; unit tests pin the calculation. |
| Multi-target behavior is stricter than before | Fails closed with an actionable alert; unkeyed multi-target sends remain unchanged; document in README. |
| Fake WeeChat drifts from real WeeChat API | Fake implements only explicit methods and raises on unexpected access; e2e suite remains the integration source of truth and runs in CI on min + latest. |
| Key-value leakage through new doctor/fingerprint output | All output via `fish_print` (`no_log`); never print key values in doctor; fingerprint is non-secret; tests assert key absent from lines/logs. |
| Python 3.8 compatibility | Keep code 3.8 syntax; unit CI matrix includes 3.8 (with compatible pytest); `target-version = "py38"` and ruff remain. |

## Definition of done (all items)

- [ ] Items 3–9 implemented per sections above.
- [ ] New/updated unit tests run without WeeChat (`make test-unit`), e2e tests
      updated/added; `make test` and `make lint` pass locally.
- [ ] CI workflow runs lint, unit tests, and e2e against WeeChat 4.1 and
      current stable; missing `weechat-headless` fails when required.
- [ ] No plaintext sent for locked, invalid, multi-target-keyed, or overlong
      encrypted-topic cases.
- [ ] Key values never printed by `set`, masked `list`, or `doctor`; every
      key/fingerprint line is `no_log`; logs remain key-free.
- [ ] `README.md`, `/help blowkey`, completion, and `OPTIMIZATIONS.md` are
      consistent with the implementation.
- [ ] Manual QA on WeeChat 4.1.x and 4.10.x: set/show/list/-show/doctor,
      DH1080 exchange, locked secured data, invalid key, config edit +
      reload, long topic, multi-target message, migration from 0.13.

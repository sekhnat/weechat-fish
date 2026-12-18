# weechat-fish

[![CI](https://github.com/sekhnat/weechat-fish/actions/workflows/ci.yml/badge.svg)](https://github.com/sekhnat/weechat-fish/actions/workflows/ci.yml)

FiSH encryption for [WeeChat](https://weechat.org/): Blowfish-encrypted channels
and private messages, with DH1080 key exchange.

It speaks the classic FiSH protocol (`+OK` / `mcps` messages, ECB and CBC modes,
`DH1080_INIT` / `DH1080_FINISH`), the one used by FiSH plugins for other IRC
clients.

- **Single file, no dependencies**: Blowfish is implemented in pure Python,
  with FiSH's 72-byte key support.
- **Keys in WeeChat secured data**, protected by your `/secure` passphrase.
- **Fails closed**: if a target has a key and a message can't be encrypted,
  it is not sent.
- **Built for WeeChat 4**: IRCv3 message tags, `draft/multiline`,
  `echo-message`, server `CASEMAPPING`, and long messages split to fit.

## What's new in 0.14 and 0.15

Compared with version 0.13 and earlier. Rows marked *(0.15)* are new in 0.15;
the rest came with 0.14.

| Area | 0.13 and earlier | 0.14 and 0.15 |
| --- | --- | --- |
| **Dependencies** | Compiled `blowfish.so` (C, via ctypes) plus PyCryptodome | A single pure-Python file; output is byte-identical to before |
| **Installation** | Manual build; `~/.weechat/python` | No build step; WeeChat's XDG data directory, with autoload link |
| **Multi-line messages** (`draft/multiline`) | Sent **in plain text** | Encrypted |
| **Unexpected messages** | Lines the script couldn't parse were sent as they were | Fails closed: never sent unencrypted to a target with a key |
| **Long messages** | Encrypted after WeeChat's split, then cut off by the server | Split so every encrypted line fits |
| **Long topics** | Cut off by the server, so they can't be decrypted | Refused with an alert *(0.15)* |
| **Messages to several targets** (`PRIVMSG #a,#b`) | Sent in plain text, also to a target with a key | Refused when a target has a key *(0.15)* |
| **Notices** to a target with a key | Sent in plain text | Encrypted |
| **Actions** (`/me`) | Whole CTCP encrypted | `ACTION +OK …`, the usual FiSH format; the old format is still decrypted |
| **Key storage** | `fish.conf`, in plain text or Blowfish-ECB with `fish.secure.key` | WeeChat secured data (AES-256), migrated automatically |
| **Keys in log files** | `/blowkey set`, `show` and `list` were logged | Never logged |
| **Keys on screen** | Shown by `/blowkey set` and `list` | Hidden; fingerprints shown instead, `list -show` and `show` reveal keys *(0.15)* |
| **Unusable keys** (e.g. `cbc:`) | Not told apart | Own alert and status `invalid`; nothing sent *(0.15)* |
| **Secured data locked at startup** | The script unloaded itself | Stays loaded; works after `/secure decrypt` |
| **DH1080 replacing a key** | Silent | Warning displayed; `fish.secure.dh1080_accept` can refuse it |
| **Nick and channel matching** | Python `lower()` | The server's `CASEMAPPING` |
| **Parsing** | Regular expressions on raw bytes (`irc_in_*`) | WeeChat's IRC parser on decoded text (`irc_in2_*`), IRCv3 tags kept |
| **Decrypted text** | Only `\n` removed | `\r`, `\n` and NUL removed, so decrypted text can't forge IRC lines |
| **Encrypted-message marker** | Added to your input, then stripped before sending (damaged split messages) | Added on display only |
| **Commands using nicks from the network** | Run as is | Run with an allow-list of commands |
| **CBC edge cases** | Keys under 4 bytes refused; some cut-off lines undecryptable | Both work |
| **Non-UTF-8 text** | Invalid bytes dropped | Shown as latin-1 |
| **`/blowkey` errors** | Silent | Explains what is missing |
| **Status display** | None | Bar item and buffer local variable `fish` |
| **Editing `fish.conf` by hand** | Removed keys stayed active until a restart | `/reload fish` applies added, changed and removed keys *(0.15)* |
| **Diagnostics** | None | `/blowkey doctor` explains the state of keys and targets *(0.15)* |
| **Configuration** | Unversioned; integer option with names | Versioned file, `enum` option (WeeChat ≥ 4.1) |
| **Tests** | None | Automated tests: crypto vectors, unit tests, and end-to-end runs in a headless WeeChat; CI on WeeChat 4.1 and the latest release *(0.15)* |

## Requirements

- WeeChat **4.1** or newer, with the Python plugin

## Installation

New to FiSH? Follow these steps. If you used version 0.13 or earlier of this
script, follow [Upgrading from 0.13 or earlier](#upgrading-from-013-or-earlier)
instead: your keys are carried over. If you already run this version, see
[Updating](#updating).

1. **Check your WeeChat version.** It must be 4.1 or newer:

   ```sh
   weechat --version
   ```

2. **Install the script.** From a clone of this repository:

   ```sh
   make install
   ```

   This copies `fish.py` to `~/.local/share/weechat/python/` and links it in
   `autoload/`, so it loads every time WeeChat starts. If your WeeChat uses
   another directory (`/debug dirs` shows it), give it explicitly:

   ```sh
   make install WEECHAT_DATA_DIR=/path/to/weechat/data
   ```

   Without `make`, copy `fish.py` to the `python/` directory of your WeeChat
   data directory, and optionally link it in `python/autoload/`.

3. **Load it** in WeeChat (only needed this once, autoload does it afterwards):

   ```
   /python load fish.py
   ```

   You should see `python: registered script "fish"`.

4. **Protect your keys with a passphrase**, if you don't have one for WeeChat
   secured data yet. Without it, keys are stored in plain text in `sec.conf`:

   ```
   /secure passphrase <a passphrase>
   ```

## Updating

To install newer commits of this repository over a version you already run
(0.14 or later). Your keys and settings are kept: they are in secured data and
`fish.conf`, which updating doesn't change.

1. **Get the new code** in your clone of this repository:

   ```sh
   git pull
   ```

2. **Install it**, with the same command as the first time (including
   `WEECHAT_DATA_DIR=…` if you gave one):

   ```sh
   make install
   ```

   Without `make`, copy `fish.py` over the one in the `python/` directory of
   your WeeChat data directory.

3. **Reload it** in WeeChat, so the running script is replaced by the new
   file:

   ```
   /python reload fish
   ```

   You should see `python: script "fish" unloaded`, then
   `python: registered script "fish"`.

The version number shown when the script loads doesn't change with every
commit; `git log -1 --oneline` in your clone shows which commit you
installed. A key exchange still in progress when you reload is lost: start it
again with `/blowkey exchange`.

## Upgrading from 0.13 or earlier

Versions before 0.14 kept keys in `fish.conf` and needed a compiled
`blowfish.so`. The new version moves the keys into WeeChat secured data the
first time it loads, without changing them. Nothing is deleted: a key that
can't be moved stays in `fish.conf` as it was.

1. **Check your WeeChat version** (`weechat --version`): it must be 4.1 or
   newer. On older versions the script doesn't start and leaves your files
   alone.

2. **Find your files.** In WeeChat, `/debug dirs` shows the config directory
   (usually `~/.config/weechat/`, or `~/.weechat/` on older setups) and the
   data directory, which holds the `python/` scripts.

3. **Back up `fish.conf` and `sec.conf`.** Once converted, `fish.conf` can't
   be read by the old script, so keep the original:

   ```sh
   cd ~/.config/weechat        # your config directory
   cp fish.conf fish.conf.bak
   cp sec.conf sec.conf.bak
   ```

4. **Set a passphrase for secured data**, unless you already use one. Do it
   now, so your keys are encrypted from the moment they are moved:

   ```
   /secure passphrase <a passphrase>
   ```

5. **Stop the old script**:

   ```
   /python unload fish
   ```

   If you are bringing `fish.conf` from another machine, copy it into the
   config directory now, after the unload (or while WeeChat isn't running):
   the old script writes `fish.conf` when it unloads and would overwrite it.

6. **Remove the old files** from the `python/` directory: `fish.py`,
   `blowfish.so`, and the `fish.py` link in `python/autoload/`. The
   PyCryptodome package is no longer needed either.

7. **Install and load the new script**:

   ```sh
   make install
   ```

   ```
   /python load fish.py
   ```

   WeeChat says that `fish.conf` was updated from version 1 to 2, then:

   ```
   O<  <n> FiSH key(s) moved from fish.conf to WeeChat secured data (see /secure)
   ```

8. **Check your keys**:

   ```
   /blowkey list
   ```

   Every key should be listed, none marked `[not migrated]`. These lines are
   never written to log files. You can also see them with `/secure` (press
   `Alt+v` to show the values).

9. **Send a test message** in an encrypted channel or query. You should see
   `Messages to/from … are encrypted`.

10. **Keep `fish.conf.bak`** somewhere safe: it is the only copy your old
    version can read.

### If something goes wrong

- **"FiSH keys are encrypted with fish.secure.key … still locked"**, or **"key(s)
  could not be moved to secured data (locked?)"**: secured data wasn't
  unlocked when the script loaded. Run `/secure decrypt <passphrase>`, then
  `/blowkey migrate`.
- **"could not decrypt a key of fish.conf with fish.secure.key"**: that line
  is left untouched in `fish.conf`. Check `fish.secure.key`, then run
  `/blowkey migrate` again.
- **"WeeChat >= 4.1.0 is required"**: upgrade WeeChat. Your files have not
  been changed.
- **Going back to the old version**: unload the script, restore
  `fish.conf.bak` (and `sec.conf.bak`), then reinstall the old script.

## Quick start

Set a key for the current channel or private buffer:

```
/blowkey set mysecretkey
```

Or exchange a key with someone using DH1080:

```
/blowkey exchange alice
```

From now on, messages to that channel or nick are encrypted, and encrypted
messages you receive are decrypted.

## Commands

| Command | Description |
| --- | --- |
| `/blowkey` or `/blowkey list [-server <server>] [-show]` | List keys (hidden by default; `-show` reveals them) |
| `/blowkey set [-server <server>] [<target>] <key>` | Set a key (`cbc:` prefix for CBC mode) |
| `/blowkey show [-server <server>] [<target>]` | Show a key and its fingerprint |
| `/blowkey remove [-server <server>] [<target>]` | Remove a key |
| `/blowkey exchange [-server <server>] [-ecb] [<nick>]` | DH1080 key exchange |
| `/blowkey migrate` | Move keys stored in `fish.conf` to secured data |
| `/blowkey doctor [-server <server>] [<target>]` | Explain the state of the keys and of a target, without showing keys |

`<target>` is a channel or a nick. It defaults to the current buffer, and
`-server` defaults to the current server. See `/help blowkey` for details.

### Keys on screen

- `/blowkey list` hides keys and shows a **fingerprint** for each: the first
  8 hex digits of the key's SHA-256 (including a `cbc:` prefix). Compare
  fingerprints with someone to check you have the same key without showing
  it. A fingerprint is a convenience, not a proof: it is too short to
  authenticate anything.
- `/blowkey list -show` and `/blowkey show` reveal keys. `/blowkey set`
  prints only the fingerprint.
- Lines that show keys or fingerprints are never written to log files.
- A key you type in `/blowkey set` is visible in WeeChat's input line, and may
  stay in its input history.

### ECB and CBC

A key prefixed with `cbc:` uses CBC mode, otherwise ECB:

```
/blowkey set -server libera #secret cbc:mysecretkey
```

`/blowkey exchange` negotiates a CBC key. Use `-ecb` for clients that only
support the old-style exchange. When a message arrives in the other mode than
the key's, it is still decrypted, and you are told about the mismatch.

### DH1080 key exchange

Key exchanges started by others are accepted automatically. If an exchange
replaces a key you already had, a warning is displayed.

DH1080 over IRC cannot tell who is really at the other end: anyone able to
impersonate a nick, or an IRC operator in the middle, could take part in the
exchange. For sensitive conversations, agree on a key through another channel
and set it with `/blowkey set`.

#### Accepting key exchanges

Since exchanges started by others are accepted automatically, anyone using a
nick can replace the key you have for it. The option
`fish.secure.dh1080_accept` chooses which of these exchanges are accepted:

```
/set fish.secure.dh1080_accept always      # all of them, also when they replace a key (default)
/set fish.secure.dh1080_accept new_only    # only for nicks you don't have a key for yet
/set fish.secure.dh1080_accept refuse      # none
```

When an exchange is refused:

- your key stays as it was;
- nothing is sent back to the other person, so a flood of exchange requests
  gets no replies and costs almost nothing;
- an alert says why, and suggests `/blowkey exchange -server <server> <nick>`
  to exchange a key yourself.

Whatever the option, these are always accepted:

- exchanges you start with `/blowkey exchange`, also when they replace a key;
- an exchange the other side starts while yours with them is still waiting
  for a reply. When both sides start one at the same time, one of the two
  goes on and both end with the same key.

## Key storage

Keys are stored in [WeeChat secured data](https://weechat.org/files/doc/weechat/stable/weechat_user.en.html#secured_data)
(`sec.conf`). `fish.conf` only holds references such as
`${sec.data.fish_libera_2F_23secret}`.

With a passphrase set, WeeChat asks for it at startup, or reads it from
`sec.crypt.passphrase_command` (e.g. a password manager). If secured data is
still locked, messages to encrypted targets are **not sent**, and an alert
says so, until you run:

```
/secure decrypt <passphrase>
```

### Keys from older versions

Keys found in `fish.conf` (stored in plain text, or encrypted with the old
`fish.secure.key` option) are moved to secured data automatically when the
script loads. See [Upgrading from 0.13 or earlier](#upgrading-from-013-or-earlier).

## Display

**Status bar.** The bar item `fish` shows the encryption of the current
buffer: `FiSH:ecb`, `FiSH:cbc`, `FiSH:locked` (the key is in secured data
that is still locked) or `FiSH:invalid` (the key is stored but unusable, e.g.
`cbc:` alone). To show it, add `[fish]` to a bar's items, for example with
`/fset weechat.bar.status.items`. The same value (`ecb`, `cbc`, `locked` or
`invalid`) is in the buffer local variable `fish`, for use in `buflist`
formats: `${buffer.local_variables.fish}`.

**Encrypted message marker.** To mark encrypted messages:

```
/set fish.look.mark_position end        # off, begin or end
/set fish.look.mark_encrypted "*"
```

The marker is display-only and is never sent.

### Options

| Option | Default | Description |
| --- | --- | --- |
| `fish.look.announce` | `on` | Announce when messages to/from a target switch between encrypted and plain |
| `fish.look.announce_clear_on_buffer_close` | `on` | Forget that state when the buffer is closed |
| `fish.look.announce_wrong_key_type` | `on` | Announce messages received in the other mode (ECB/CBC) than the key |
| `fish.look.mark_position` | `off` | Marker for encrypted messages: `off`, `begin`, `end` |
| `fish.look.mark_encrypted` | `*` | The marker |
| `fish.look.marker` | `O<` | Prefix of FiSH announcements |
| `fish.color.alert` | `lightblue` | Color of FiSH announcements |
| `fish.secure.dh1080_accept` | `always` | Key exchanges started by others: `always`, `new_only` (nicks without a key), `refuse` |

## What gets encrypted

- Messages to channels and nicks with a key, including multi-line messages
  (`draft/multiline`), `/me` actions, notices and topics.
- Long messages are split so that every encrypted line fits the IRC line
  limit (`irc.server.*.split_msg_max_length`), instead of being cut off by the
  server.
- An encrypted topic that would not fit the IRC line limit is **not set**,
  and an alert says so: the server would cut it, and a cut topic can't be
  decrypted. Shorten it.
- A message to several targets in one line (`PRIVMSG #a,#b`, e.g. with
  `/quote`) is **not sent** when one of them has a key: send to each target
  separately. (`/msg #a,#b` already sends one message per target, each
  encrypted or not.) Received messages are decrypted with the key of their
  single target.
- CTCP requests other than `/me` (VERSION, PING…) are sent as usual.
- Encrypted topics are decrypted as they arrive. A topic WeeChat still holds
  encrypted (received while fish.py was not loaded, while secured data was
  locked, or before the key was set) is asked again from the server when
  fish.py is loaded, when the key is set and after `/secure decrypt`.
- A plaintext topic on a channel with a key is shown as is, with a warning
  that the channel is encrypted but its topic is not (on join and when
  someone changes it).
- Nicks and channels are matched using the server's `CASEMAPPING`, so a key
  for `#Chan[1]` also applies to `#chan{1}` on servers using `rfc1459`.

## Troubleshooting

`/blowkey doctor` explains the state of the keys and of the current buffer's
target (or `/blowkey doctor -server <server> <target>`): which keys are
usable, locked, invalid, only in memory or not migrated, pending key
exchanges, and what to do about each. It never shows keys, only
fingerprints.

- **"The key for … is in secured data that is still locked"**: run
  `/secure decrypt <passphrase>`. Messages to that target are not sent until
  then.
- **"The key for … is invalid"** (`FiSH:invalid`): the stored key can't be
  used, for example `cbc:` with nothing after it. Nothing is sent to that
  target. Remove it with `/blowkey remove` or set a new one with
  `/blowkey set`.
- **Editing `fish.conf` by hand**: run `/reload fish` afterwards. Keys added,
  changed or removed in the file apply at once (keys from older versions are
  migrated), and the status bar and encrypted topics are refreshed. Keys only
  in memory (set while secured data was locked) are kept. If the file can't
  be read, the keys stay as they were.

## Development

```sh
python3 -m pip install -r requirements-dev.txt  # pytest and ruff (tests only)
make test-unit  # unit and crypto tests: no WeeChat needed, about a second
make test       # all tests, including end-to-end
make lint       # ruff
```

- `tests/test_crypto.py` checks Blowfish ECB/CBC and DH1080 against fixed
  vectors in `tests/vectors/`.
- The other `tests/test_*.py` files test the script's logic (keys, message
  handling, commands, migration, reload) against `tests/fake_weechat.py`, a
  small stand-in for WeeChat's Python API that raises on any function it
  doesn't implement.
- `tests/e2e/` runs the script in a real `weechat-headless` against a small
  fake IRC server (`fake_ircd.py`) and checks what reaches the network. These
  tests are skipped when `weechat-headless` isn't installed, unless
  `FISH_REQUIRE_E2E=1` is set: then the run fails instead.
- CI (`.github/workflows/ci.yml`) runs lint, the unit tests on Python 3.8 and
  3.12, and all tests against WeeChat 4.1 (Ubuntu 24.04's package) and the
  current stable release (WeeChat's own repository).

## License

GPL-3.0-or-later; see the header of `fish.py`. The Blowfish and DH1080 code is
under an ISC-style license, also described there.

## Credits

This project builds on the work of the FiSH for WeeChat script and its
maintainers:

- [freshprince/weechat-fish](https://github.com/freshprince/weechat-fish):
  the original script by David Flatz.
- [franklincm/weechat-fish](https://github.com/franklincm/weechat-fish):
  continued by Charles Franklin.
- [mawashii/weechat-fish](https://github.com/mawashii/weechat-fish): the
  version this project starts from, including CBC mode, IRCv3 support and
  handling of cut-off messages.
- [bioboy/FiSH-weechat](https://github.com/bioboy/FiSH-weechat): the Blowfish
  implementation with 72-byte keys that the pure-Python version reproduces.
- [predakanga/irccrypt](https://github.com/predakanga/irccrypt): the basis of
  the CBC mode support.

Blowfish and DH1080 code by Bjorn Edstrom. Thanks to everyone who
contributed: David Flatz, Charles Franklin, Markus Näsman, Marcin Kurczewski,
Ricardo Ferreira, mawashii, hrxcodes, mumixam and jotosmurf.

FiSH itself comes from [fish.secure.la](http://fish.secure.la/).

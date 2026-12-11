# weechat-fish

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

## Requirements

- WeeChat **4.1** or newer, with the Python plugin

## Installation

```sh
make install
```

This copies `fish.py` to `~/.local/share/weechat/python/` and links it in
`autoload/`, so it loads at every start. For another WeeChat directory:

```sh
make install WEECHAT_DATA_DIR=/path/to/weechat
```

Without `make`, copy `fish.py` to the `python/` directory of your WeeChat data
directory (see `/debug dirs`). Then, in WeeChat:

```
/python load fish.py
```

## Quick start

Protect your secured data first (otherwise `sec.conf` is stored as plain text):

```
/secure passphrase <a passphrase>
```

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
| `/blowkey` or `/blowkey list [-server <server>]` | List keys |
| `/blowkey set [-server <server>] [<target>] <key>` | Set a key (`cbc:` prefix for CBC mode) |
| `/blowkey show [-server <server>] [<target>]` | Show a key |
| `/blowkey remove [-server <server>] [<target>]` | Remove a key |
| `/blowkey exchange [-server <server>] [-ecb] [<nick>]` | DH1080 key exchange |
| `/blowkey migrate` | Move keys stored in `fish.conf` to secured data |

`<target>` is a channel or a nick. It defaults to the current buffer, and
`-server` defaults to the current server. Lines that show keys are never
written to log files. See `/help blowkey` for details.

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
script loads. If they can't be moved yet because secured data is locked, run
`/secure decrypt`, then `/blowkey migrate`.

The converted `fish.conf` can no longer be read by older versions of the
script. WeeChat displays a notice about this when it converts the file.

## Display

**Status bar.** The bar item `fish` shows the encryption of the current
buffer: `FiSH:ecb`, `FiSH:cbc` or `FiSH:locked`. To show it, add `[fish]` to a
bar's items, for example with `/fset weechat.bar.status.items`. The same value
is in the buffer local variable `fish`, for use in `buflist` formats:
`${buffer.local_variables.fish}`.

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

## What gets encrypted

- Messages to channels and nicks with a key, including multi-line messages
  (`draft/multiline`), `/me` actions, notices and topics.
- Long messages are split so that every encrypted line fits the IRC line
  limit (`irc.server.*.split_msg_max_length`), instead of being cut off by the
  server.
- CTCP requests other than `/me` (VERSION, PING…) are sent as usual.
- Nicks and channels are matched using the server's `CASEMAPPING`, so a key
  for `#Chan[1]` also applies to `#chan{1}` on servers using `rfc1459`.

## Development

```sh
make test    # pytest
make lint    # ruff
```

- `tests/test_crypto.py` checks Blowfish ECB/CBC and DH1080 against fixed
  vectors in `tests/vectors/`.
- `tests/e2e/` runs the script in a real `weechat-headless` against a small
  fake IRC server (`fake_ircd.py`) and checks what reaches the network. These
  tests are skipped when `weechat-headless` isn't installed.

## License

GPL-3.0-or-later; see the header of `fish.py`. The Blowfish and DH1080 code is
under an ISC-style license, also described there.

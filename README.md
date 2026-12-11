FiSH for weechat
================

This is a python script for [WeeChat][weechat]. It implements Blowfish
encryption and DH1080 key exchange and is compatible with FiSH from
http://fish.secure.la/ and [flakes/mirc_fish_10][flakes-fish10].

Keys of up to 72 bytes are supported, like the original FiSH. Blowfish is
implemented in pure Python: `fish.py` is a single file without dependencies.

Requirements
------------
- WeeChat ≥ 4.1 with the Python plugin

Install
-------
Copy `fish.py` to the `python` directory of WeeChat's data directory
(`~/.local/share/weechat/python` by default, see `/debug dirs`) and load it:
```
/python load fish.py
```

Or run `make install`: it installs `fish.py` and links it in `python/autoload`
so it is loaded at startup. Use `make install WEECHAT_DATA_DIR=/path` for a
non-default directory (`WEECHAT_HOME` is honoured too).

Usage
-----
```
/blowkey set -server libera #channel mykey     set a key (ECB)
/blowkey set cbc:mykey                         set a CBC key for the current buffer
/blowkey exchange nick                         DH1080 key exchange (CBC)
/blowkey exchange -ecb nick                    old-style DH1080 exchange (ECB)
/blowkey show                                  show the key of the current buffer
/blowkey remove                                remove it
/blowkey list                                  list all keys
```
See `/help blowkey`. Lines showing keys are never written to log files.

Received DH1080 key exchanges are accepted automatically. When one replaces an
existing key, a warning is displayed. Please read the note about DH1080 at the
top of `fish.py`: it does not protect against a man in the middle.

Key storage
-----------
Keys are stored in [WeeChat secured data][weechat-secure] (`sec.conf`);
`fish.conf` only contains references like `${sec.data.fish_libera_2F_23channel}`.
Set a passphrase to encrypt them:
```
/secure passphrase my-passphrase
```
Without a passphrase, `sec.conf` is plain text. With a passphrase, WeeChat asks
for it at startup (or reads it from `sec.crypt.passphrase_command`). If secured
data is still locked, messages to channels/nicks with a key are **not sent**
(and an alert is displayed) until you run `/secure decrypt`.

### Upgrading from FiSH 0.13 or older
Keys found in `fish.conf` (plain, or encrypted with `fish.secure.key`) are
moved to secured data when the script is loaded, then `fish.secure.key` is
cleared. If that key is itself in locked secured data, nothing is changed:
run `/secure decrypt`, then `/blowkey migrate`.

The new `fish.conf` cannot be read by older versions of the script (WeeChat
says so when it is converted).

CBC
---
This supports ECB and CBC modes for encryption. To indicate CBC mode you need to prefix a key with `cbc:`

The default for DH1080 key exchange is to indicate that CBC is supported. If you deal with people that have incompatible installations of DH1080 you can force the *old* style of DH1080 key exchange messages by providing the argument `-ecb` to the blowkey exchange command.

Status bar
----------
Bar item `fish` shows the encryption of the current buffer (`FiSH:ecb`,
`FiSH:cbc` or `FiSH:locked`): add `[fish]` to the items of a bar, for example
with `/fset weechat.bar.status.items`. The same value is in buffer local variable `fish`, e.g. for `buflist`:
`${buffer.local_variables.fish}`.

Messages and IRCv3
------------------
- Long messages are split so that each encrypted line fits in the IRC line
  limit (`irc.server.*.split_msg_max_length`), instead of being cut off by the
  server.
- Multi-line messages (capability `draft/multiline`), actions (`/me`), notices
  and topics are encrypted. CTCP requests other than actions are not.
- With capability `echo-message`, own messages are decrypted when echoed.
- Nicks and channels are compared with the server's `CASEMAPPING`.
- Option `fish.look.mark_position` (`off`, `begin`, `end`) adds
  `fish.look.mark_encrypted` to encrypted messages, on display only.

Tests
-----
```
make test     # needs pytest; the end-to-end tests also need weechat-headless
```
`tests/test_crypto.py` checks the encryption against vectors generated from
the former C/PyCryptodome implementation; `tests/e2e` runs the script in a
headless WeeChat against a fake IRC server.

[weechat]: https://weechat.org/
[weechat-secure]: https://weechat.org/files/doc/weechat/stable/weechat_user.en.html#secured_data
[flakes-fish10]: https://github.com/flakes/mirc_fish_10

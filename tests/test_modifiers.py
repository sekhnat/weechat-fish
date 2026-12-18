"""Unit tests for the irc_in2/irc_out modifiers and DH1080 handling."""

import pytest

from fake_weechat import FakeWeeChat, load_fish

KEY = "sekrit-key"
CHAN = "buf:test/#test"


@pytest.fixture
def fake():
    fake = FakeWeeChat()
    fake.add_server("test")
    fake.add_channel("test", "#test")
    fake.add_channel("test", "#other")
    return fake


@pytest.fixture
def fish(fake):
    return load_fish(fake)


def out(fish, line, command="privmsg"):
    return fish.fish_modifier_out_cb("", "irc_out_%s" % command, "test", line)


def inc(fish, line, command="privmsg"):
    return fish.fish_modifier_in_cb("", "irc_in2_%s" % command, "test", line)


def decrypt(fish, text, key=KEY):
    return fish.blowcrypt_unpack(text, fish.Blowfish(key))[0]


def encrypt(fish, text, key=KEY):
    return fish.blowcrypt_pack(text, fish.Blowfish(key))


def alerts(fake, buffer=None):
    return [m for m in fake.lines(buffer) if m.startswith("O<\t")]


@pytest.fixture
def keyed(fish):
    fish.fish_set_key(CHAN, "test", "#test", KEY)
    return fish


# -- outgoing -------------------------------------------------------------------

def test_out_encrypts_with_key(keyed, fake):
    sent = out(keyed, "PRIVMSG #test :hello")
    assert sent.startswith("PRIVMSG #test :+OK ")
    assert decrypt(keyed, sent.split(" :", 1)[1]) == "hello"
    assert any("are encrypted" in m for m in alerts(fake, CHAN))


def test_out_without_key_untouched_and_announced_once(fish, fake):
    assert out(fish, "PRIVMSG #test :hello") == "PRIVMSG #test :hello"
    assert out(fish, "PRIVMSG #test :again") == "PRIVMSG #test :again"
    assert len([m for m in alerts(fake) if "*not*" in m]) == 1


def test_out_ctcp_and_dh1080_not_encrypted(keyed):
    assert out(keyed, "PRIVMSG #test :\x01VERSION\x01") == "PRIVMSG #test :\x01VERSION\x01"
    line = "NOTICE #test :DH1080_INIT abc"
    assert out(keyed, line, "notice") == line


def test_out_statusmsg_uses_channel_key(keyed):
    sent = out(keyed, "PRIVMSG @#test :ops")
    assert sent.startswith("PRIVMSG @#test :+OK ")


def test_out_topic_query_untouched(keyed):
    assert out(keyed, "TOPIC #test", "topic") == "TOPIC #test"


def test_out_locked_fails_closed(keyed, fake):
    fake.secure_locked = True
    assert out(keyed, "PRIVMSG #test :secret") == ""
    alert = alerts(fake, CHAN)[-1]
    assert "still locked" in alert and "NOT sent" in alert and "/secure decrypt" in alert


@pytest.mark.parametrize("bad_key", ["cbc:"])
def test_out_invalid_key_fails_closed(fish, fake, bad_key):
    fish.fish_set_key(CHAN, "test", "#test", bad_key)
    assert out(fish, "PRIVMSG #test :secret") == ""
    assert out(fish, "TOPIC #test :secret", "topic") == ""
    alert = alerts(fake, CHAN)[-1]
    assert "invalid" in alert and "NOT sent" in alert
    assert not any("still locked" in m or "/secure decrypt" in m for m in fake.lines())


def test_out_encryption_error_fails_closed(keyed, fake, monkeypatch):
    def boom(*args):
        raise RuntimeError("boom")
    monkeypatch.setattr(keyed, "fish_encrypt_lines", boom)
    assert out(keyed, "PRIVMSG #test :secret") == ""
    assert any("Encryption failed, message NOT sent" in m for m in alerts(fake, CHAN))


# -- incoming --------------------------------------------------------------------

def test_in_decrypts_ecb_and_cbc(keyed, fake):
    got = inc(keyed, ":peer!p@h PRIVMSG #test :" + encrypt(keyed, "hi"))
    assert got == "@fish=ecb :peer!p@h PRIVMSG #test :hi"
    keyed.fish_set_key(CHAN, "test", "#test", "cbc:" + KEY)
    got = inc(keyed, ":peer!p@h PRIVMSG #test :" + encrypt(keyed, "hi", "cbc:" + KEY))
    assert got == "@fish=cbc :peer!p@h PRIVMSG #test :hi"


def test_in_strips_protocol_chars(keyed):
    got = inc(keyed, ":peer!p@h PRIVMSG #test :" + encrypt(keyed, "a\rb\nc"))
    assert got.endswith(" :abc")


def test_in_action(keyed):
    got = inc(keyed, ":peer!p@h PRIVMSG #test :\x01ACTION %s\x01" % encrypt(keyed, "waves"))
    assert got.endswith(" :\x01ACTION waves\x01")


def test_in_wrong_key_type_announced(keyed, fake):
    got = inc(keyed, ":peer!p@h PRIVMSG #test :" + encrypt(keyed, "x", "cbc:" + KEY))
    assert got.endswith(" :x")
    assert any("does not match the key type" in m for m in alerts(fake, CHAN))


def test_in_broken_ciphertext(keyed, fake):
    line = ":peer!p@h PRIVMSG #test :+OK abc"
    assert inc(keyed, line) == line
    assert any("Could not decrypt a message" in m for m in alerts(fake, CHAN))


def test_in_without_key(fish, fake):
    line = ":peer!p@h PRIVMSG #test :+OK notreallyencrypted"
    assert inc(fish, line) == line
    assert any("*not*" in m for m in alerts(fake, CHAN))


def test_in_locked(keyed, fake):
    fake.secure_locked = True
    line = ":peer!p@h PRIVMSG #test :" + encrypt(keyed, "hidden")
    assert inc(keyed, line) == line
    assert "message not decrypted" in alerts(fake, CHAN)[-1]
    assert "still locked" in alerts(fake, CHAN)[-1]


def test_in_invalid(fish, fake):
    fish.fish_set_key(CHAN, "test", "#test", "cbc:")
    line = ":peer!p@h PRIVMSG #test :" + encrypt(fish, "hidden")
    assert inc(fish, line) == line
    alert = alerts(fake, CHAN)[-1]
    assert "invalid" in alert and "not decrypted" in alert and "locked" not in alert


def test_in_topic(keyed, fake):
    got = inc(keyed, ":peer!p@h TOPIC #test :" + encrypt(keyed, "new topic"), "topic")
    assert got == ":peer!p@h TOPIC #test :new topic"
    got = inc(keyed, ":srv 332 me #test :" + encrypt(keyed, "old topic"), "332")
    assert got == ":srv 332 me #test :old topic"


@pytest.mark.parametrize("status", ["ok", "locked", "invalid"])
def test_in_plaintext_topic_warning(fish, fake, status):
    fish.fish_set_key(CHAN, "test", "#test", "cbc:" if status == "invalid" else KEY)
    fake.secure_locked = status == "locked"
    line = ":srv 332 me #test :plain topic"
    assert inc(fish, line, "332") == line
    assert any("its topic is plaintext" in m for m in alerts(fake, CHAN))


def test_in_empty_topic_no_warning(keyed, fake):
    before = len(fake.printed)
    inc(keyed, ":srv 332 me #test :  ", "332")
    assert len(fake.printed) == before


# -- DH1080 ----------------------------------------------------------------------

def peer_init(fish, cbc=True):
    peer = fish.DH1080Ctx(cbc=cbc)
    return peer, ":peer!p@h NOTICE me :" + fish.dh1080_pack(peer)


def test_dh1080_init_answered_and_key_set(fish, fake):
    fake.add_channel("test", "peer", private=True)
    peer, line = peer_init(fish)
    assert inc(fish, line, "notice") == ""
    notice = [c for _, c, _ in fake.commands if c.startswith("/mute notice")][-1]
    finish = notice.split(" ", 5)[5]
    fish.dh1080_unpack(finish, peer)
    assert fish.fish_key_info("test", "peer").key == fish.dh1080_secret(peer)


@pytest.mark.parametrize("accept, has_key, refused", [
    ("always", True, False), ("new_only", True, True), ("new_only", False, False),
    ("refuse", False, True),
])
def test_dh1080_accept_option(fish, fake, accept, has_key, refused):
    fake.options["fish.secure.dh1080_accept"]["value"] = accept
    if has_key:
        fish.fish_set_key("", "test", "peer", "oldkey")
    _, line = peer_init(fish)
    assert inc(fish, line, "notice") == ""
    assert any("refused" in m for m in alerts(fake)) is refused
    if refused:
        assert not any(c.startswith("/mute notice") for _, c, _ in fake.commands)


def test_dh1080_malformed_init(fish, fake):
    assert inc(fish, ":peer!p@h NOTICE me :DH1080_INIT Āā", "notice") == ""
    assert any("failed: invalid key" in m for m in alerts(fake))


# -- line budget ------------------------------------------------------------------

def test_prefix_length(fish, fake):
    assert fish.fish_prefix_length("test") == len(":me!%s@%s " % ("u" * 10, "h" * 63))
    fake.servers["test"]["nick"] = "nïck"
    fake.servers["test"]["user_max_length"] = 20
    fake.servers["test"]["host_max_length"] = 100
    assert fish.fish_prefix_length("test") == len(":n\xc3\xafck!%s@%s " % ("u" * 20, "h" * 100))


def test_line_fits_boundaries(fish, fake):
    room = 512 - fish.fish_prefix_length("test") - 2
    assert fish.fish_line_fits("test", "x" * (room - 1))
    assert fish.fish_line_fits("test", "x" * room)
    assert not fish.fish_line_fits("test", "x" * (room + 1))
    assert fish.fish_line_fits("test", "é" * (room // 2))
    assert not fish.fish_line_fits("test", "é" * (room // 2 + 1))
    fake.set_option("irc.server.test.split_msg_max_length", "1024", "integer")
    assert fish.fish_line_fits("test", "x" * (room + 512))


def topic_text_of_size(fish, fake, room):
    """Longest topic text whose encrypted line (ECB) is at most room bytes."""
    head = len("TOPIC #test :+OK ")
    blocks = (room - head) // 12
    return "t" * (blocks * 8)


def test_out_topic_too_long_refused(keyed, fake):
    commands = len(fake.commands)
    assert out(keyed, "TOPIC #test :" + "x" * 400, "topic") == ""
    alert = alerts(fake, CHAN)[-1]
    assert "Encrypted topic is too long for test" in alert and "topic NOT set" in alert
    assert "limit 512" in alert
    assert len(fake.commands) == commands


def test_out_topic_at_limit(keyed, fake):
    room = 512 - keyed.fish_prefix_length("test") - 2
    text = topic_text_of_size(keyed, fake, room)
    sent = out(keyed, "TOPIC #test :" + text, "topic")
    assert sent and len(sent) <= room
    assert out(keyed, "TOPIC #test :" + text + "t" * 8, "topic") == ""
    # IRCv3 tags don't count
    tagged = out(keyed, "@label=" + "a" * 300 + " TOPIC #test :" + text, "topic")
    assert tagged.startswith("@label=")


# -- multiple targets -------------------------------------------------------------

@pytest.mark.parametrize("line", [
    "PRIVMSG #test,#other :secret",
    "PRIVMSG #other,#test :secret",
    "PRIVMSG #other,@#test :secret",
    "NOTICE #other,#TEST :secret",
    "PRIVMSG #test,peer :\x01ACTION secret\x01",
])
def test_out_multi_target_with_key_refused(keyed, fake, line):
    assert out(keyed, line, line.split()[0].lower()) == ""
    alert = alerts(fake, CHAN)[-1]
    assert "Multi-target message NOT sent" in alert and "test/#test" in alert.lower()
    assert not any("*not*" in m for m in fake.lines())


def test_out_multi_target_alert_without_buffer(fish, fake):
    fish.fish_set_key("", "test", "peer", KEY)
    fake.current = "buf:test"
    assert out(fish, "PRIVMSG #other,peer :secret") == ""
    assert any("test/peer has a FiSH key" in m for m in alerts(fake, "buf:test"))
    assert not any(c.startswith("/mute query") for _, c, _ in fake.commands)


@pytest.mark.parametrize("state", ["locked", "invalid"])
def test_out_multi_target_unusable_key_refused(fish, fake, state):
    fish.fish_set_key(CHAN, "test", "#test", "cbc:" if state == "invalid" else KEY)
    fake.secure_locked = state == "locked"
    assert out(fish, "PRIVMSG #other,#test :secret") == ""
    assert "Multi-target message NOT sent" in alerts(fake, CHAN)[-1]


def test_out_multi_target_without_keys(fish, fake):
    line = "PRIVMSG #test,#other :hello"
    assert out(fish, line) == line
    assert out(fish, line) == line
    assert len([m for m in alerts(fake) if "*not*" in m]) == 1


def test_out_multi_target_ctcp_untouched(keyed):
    line = "PRIVMSG #test,#other :\x01VERSION\x01"
    assert out(keyed, line) == line


def test_out_single_target_still_encrypted(keyed):
    assert out(keyed, "PRIVMSG #test :hello").startswith("PRIVMSG #test :+OK ")
    # a trailing comma is not a second target, and not another target
    assert out(keyed, "PRIVMSG #test, :hello").startswith("PRIVMSG #test, :+OK ")
    assert out(keyed, "PRIVMSG ,#test :hello").startswith("PRIVMSG ,#test :+OK ")

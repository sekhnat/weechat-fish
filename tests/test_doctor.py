"""Unit tests for /blowkey doctor."""

import pytest

from fake_weechat import FakeWeeChat, load_fish

KEY = "sekrit-key"
CHAN = "buf:test/#test"


@pytest.fixture
def fake():
    fake = FakeWeeChat()
    fake.add_server("test")
    fake.add_channel("test", "#test")
    return fake


@pytest.fixture
def fish(fake):
    return load_fish(fake)


def doctor(fish, fake, args="", buffer=CHAN):
    start = len(fake.printed)
    rc = fish.fish_cmd_blowkey("", buffer, ("doctor " + args).strip())
    lines = fake.printed[start:]
    assert all("no_log" in p["tags"] for p in lines)
    return rc, "\n".join(p["message"] for p in lines)


def test_no_keys(fish, fake):
    rc, text = doctor(fish, fake)
    assert rc == fake.WEECHAT_RC_OK
    assert "WeeChat 4.10.6 (FiSH requires >= 4.1)" in text
    assert "Keys: 0 total (0 ecb, 0 cbc, 0 locked, 0 invalid, 0 not saved, 0 not migrated)" \
        in text
    assert "No problems found" in text
    assert "Target test/#test: no key" in text
    assert "CASEMAPPING rfc1459" in text
    assert "Pending exchange: no" in text


def test_core_buffer_has_no_target(fish, fake):
    rc, text = doctor(fish, fake, buffer="")
    assert rc == fake.WEECHAT_RC_OK and "Target" not in text


def test_valid_keys(fish, fake):
    fish.fish_set_key("", "test", "#test", KEY)
    fish.fish_set_key("", "test", "peer", "cbc:" + KEY)
    rc, text = doctor(fish, fake)
    assert "Keys: 2 total (1 ecb, 1 cbc, 0 locked, 0 invalid" in text
    assert "Target test/#test: ecb" in text
    assert "fingerprint %s, in secured data" % fish.fish_key_fingerprint(KEY) in text
    assert KEY not in text
    rc, text = doctor(fish, fake, "-server test PEER")
    assert "Target test/PEER: cbc" in text and "set for test/peer" in text
    assert KEY not in text


def test_locked(fish, fake):
    fish.fish_set_key("", "test", "#test", KEY)
    fake.secure_locked = True
    rc, text = doctor(fish, fake)
    assert "1 locked" in text and "/secure decrypt" in text
    assert "Target test/#test: locked" in text
    assert "fingerprint" not in text and "No problems" not in text


def test_invalid(fish, fake):
    fish.fish_set_key("", "test", "#test", "cbc:")
    rc, text = doctor(fish, fake)
    assert "1 invalid" in text
    assert "invalid key: test/#test (fingerprint %s)" % fish.fish_key_fingerprint("cbc:") \
        in text
    assert "/blowkey remove" in text and "/blowkey set" in text
    assert "Target test/#test: invalid" in text
    assert "/secure decrypt" not in text and "0 locked" in text


def test_unsaved_and_legacy(fish, fake):
    fake.secure_locked = True
    fish.fish_set_key("", "test", "#mem", "mem-key")
    fake.files["fish"] = [("keys", "test/#old", "old-key")]
    fish.fish_config_read()
    fish.fish_migrate()
    fish.fish_store.legacy_undecrypted = [("+OK a", "+OK b")]
    rc, text = doctor(fish, fake, "#mem")
    assert "1 not saved, 1 not migrated" in text
    assert "only in memory" in text
    assert "1 key(s) not migrated to secured data yet" in text
    assert "1 key(s) still encrypted with fish.secure.key" in text
    assert "Target test/#mem: ecb" in text and "in memory only (not saved)" in text
    assert "mem-key" not in text and "old-key" not in text


def test_secure_key_option_reported(fish, fake):
    fake.options["fish.secure.key"]["value"] = "legacy-secret"
    rc, text = doctor(fish, fake)
    assert "fish.secure.key is set" in text and "legacy-secret" not in text


def test_pending_exchange(fish, fake):
    fish.fish_cmd_blowkey("", CHAN, "exchange -server test Peer")
    rc, text = doctor(fish, fake, "peer")
    assert "Pending DH1080 exchange(s): 1" in text
    assert "  test/peer (CBC)" in text
    assert "Pending exchange: yes" in text
    assert "DH1080_INIT" not in text


def test_plaintext_topic(fish, fake):
    fake.servers["test"]["channels"][0]["topic"] = "plain topic"
    fish.fish_set_key("", "test", "#test", KEY)
    rc, text = doctor(fish, fake)
    assert "Topic is plaintext (not encrypted)" in text


@pytest.mark.parametrize("args", ["a b", "-ecb"])
def test_usage_errors(fish, fake, args):
    rc, text = doctor(fish, fake, args)
    assert rc == fake.WEECHAT_RC_ERROR and "usage: /blowkey doctor" in text


def test_target_without_server(fish, fake):
    rc, text = doctor(fish, fake, "#test", buffer="")
    assert rc == fake.WEECHAT_RC_ERROR and "no server" in text

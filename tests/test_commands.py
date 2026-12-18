"""Unit tests for /blowkey output: fingerprints and hidden keys."""

import re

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


def blowkey(fish, args, buffer=CHAN):
    return fish.fish_cmd_blowkey("", buffer, args)


def printed_since(fake, start):
    return fake.printed[start:]


def test_fingerprint(fish):
    fp = fish.fish_key_fingerprint(KEY)
    assert re.fullmatch(r"[0-9a-f]{8}", fp)
    assert fp == fish.fish_key_fingerprint(KEY)
    assert fp != fish.fish_key_fingerprint("cbc:" + KEY)


def test_set_prints_fingerprint_not_key(fish, fake):
    assert blowkey(fish, "set " + KEY) == fake.WEECHAT_RC_OK
    line = fake.printed[-1]
    assert line["message"] == "set key for test/#test (fingerprint %s)" % \
        fish.fish_key_fingerprint(KEY)
    assert KEY not in "\n".join(fake.lines())


def test_list_hides_keys(fish, fake):
    blowkey(fish, "set " + KEY)
    blowkey(fish, "set -server test peer cbc:")
    start = len(fake.printed)
    assert blowkey(fish, "list") == fake.WEECHAT_RC_OK
    lines = printed_since(fake, start)
    text = "\n".join(p["message"] for p in lines)
    assert "\t#test(test): (hidden, fingerprint %s)" % fish.fish_key_fingerprint(KEY) in text
    assert "\tpeer(test): (invalid, fingerprint %s)" % fish.fish_key_fingerprint("cbc:") in text
    assert KEY not in text
    assert all("no_log" in p["tags"] for p in lines)


def test_no_arguments_lists_hidden(fish, fake):
    blowkey(fish, "set " + KEY)
    start = len(fake.printed)
    blowkey(fish, "")
    assert KEY not in "\n".join(p["message"] for p in printed_since(fake, start))


@pytest.mark.parametrize("args", ["list -show", "list -show -server test",
                                  "list -server test -show"])
def test_list_show_reveals(fish, fake, args):
    blowkey(fish, "set " + KEY)
    blowkey(fish, "set -server test peer cbc:")
    start = len(fake.printed)
    assert blowkey(fish, args) == fake.WEECHAT_RC_OK
    lines = printed_since(fake, start)
    text = "\n".join(p["message"] for p in lines)
    assert "\t#test(test): %s (fingerprint %s)" % (KEY, fish.fish_key_fingerprint(KEY)) in text
    assert "\tpeer(test): cbc: (fingerprint %s) [invalid]" % \
        fish.fish_key_fingerprint("cbc:") in text
    assert all("no_log" in p["tags"] for p in lines)


def test_list_filters_server(fish, fake):
    fake.add_server("other")
    blowkey(fish, "set " + KEY)
    blowkey(fish, "set -server other #x key2")
    start = len(fake.printed)
    blowkey(fish, "list -server other")
    text = "\n".join(p["message"] for p in printed_since(fake, start))
    assert "#x(other)" in text and "#test(test)" not in text


@pytest.mark.parametrize("args", ["list -x", "list -server", "list extra", "list -show -show x"])
def test_list_usage_errors(fish, fake, args):
    assert blowkey(fish, args) == fake.WEECHAT_RC_ERROR
    assert "usage: /blowkey list [-server <server>] [-show]" in fake.printed[-1]["message"]


def test_list_notes(fish, fake):
    fake.secure_locked = True
    blowkey(fish, "set " + KEY)
    start = len(fake.printed)
    blowkey(fish, "list")
    text = "\n".join(p["message"] for p in printed_since(fake, start))
    assert "#test(test): (hidden, fingerprint %s) [not saved]" % \
        fish.fish_key_fingerprint(KEY) in text


def test_list_locked(fish, fake):
    blowkey(fish, "set " + KEY)
    fake.secure_locked = True
    start = len(fake.printed)
    blowkey(fish, "list -show")
    text = "\n".join(p["message"] for p in printed_since(fake, start))
    assert "#test(test): (locked in secured data)" in text
    assert "fingerprint" not in text


def test_show(fish, fake):
    blowkey(fish, "set " + KEY)
    start = len(fake.printed)
    assert blowkey(fish, "show") == fake.WEECHAT_RC_OK
    lines = printed_since(fake, start)
    assert [p["message"] for p in lines] == [
        "fingerprint for test/#test: %s" % fish.fish_key_fingerprint(KEY),
        "key for test/#test is %s" % KEY]
    assert all("no_log" in p["tags"] for p in lines)


def test_show_invalid_and_locked(fish, fake):
    blowkey(fish, "set cbc:")
    start = len(fake.printed)
    blowkey(fish, "show")
    assert [p["message"] for p in printed_since(fake, start)] == [
        "fingerprint for test/#test: %s" % fish.fish_key_fingerprint("cbc:"),
        "key for test/#test is cbc: [invalid key]"]
    blowkey(fish, "set " + KEY)
    fake.secure_locked = True
    start = len(fake.printed)
    blowkey(fish, "show")
    assert [p["message"] for p in printed_since(fake, start)] == [
        "key for test/#test is (locked in secured data)"]


def test_show_missing_key(fish, fake):
    assert blowkey(fish, "show") == fake.WEECHAT_RC_ERROR
    assert "could not find key for test/#test" in fake.printed[-1]["message"]

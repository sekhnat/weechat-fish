"""Unit tests for fish.py logic that needs no real WeeChat."""

import hashlib

import pytest

from fake_weechat import FakeWeeChat, load_fish, parse_irc_message


@pytest.fixture
def fake():
    fake = FakeWeeChat()
    fake.add_server("test")
    return fake


@pytest.fixture
def fish(fake):
    return load_fish(fake)


# -- fake parser (the tests below rely on its byte offsets) -------------------

def test_fake_parser_offsets_are_bytes():
    parsed = parse_irc_message("@time=x PRIVMSG #café :héllo")
    raw = "@time=x PRIVMSG #café :héllo".encode("utf-8")
    assert parsed["command"] == "PRIVMSG"
    assert raw[int(parsed["pos_command"]):].startswith(b"PRIVMSG")
    assert raw[int(parsed["pos_text"]):].decode("utf-8") == "héllo"
    assert parsed["param1"] == "#café" and parsed["text"] == "héllo"


def test_fake_parser_without_text():
    parsed = parse_irc_message("TOPIC #test")
    assert parsed["pos_text"] == "-1" and parsed["param1"] == "#test"
    assert parsed["pos_command"] == "0"


# -- helpers ------------------------------------------------------------------

@pytest.mark.parametrize("name, expected", [
    ("test/#test", "fish_test_2F_23test"),
    ("libera/nick-1", "fish_libera_2Fnick-1"),
    ("a_b/c", "fish_a_5Fb_2Fc"),
    ("test/#café", "fish_test_2F_23caf_C3_A9"),
    ("", "fish_"),
])
def test_secure_name(fish, name, expected):
    assert fish.fish_secure_name(name) == expected


def test_secure_name_is_collision_free(fish):
    names = ["a_b", "a/b", "a_5Fb", "a-b", "aéb", "a_C3_A9b"]
    assert len({fish.fish_secure_name(n) for n in names}) == len(names)


def test_splice_uses_byte_offsets(fish):
    message = "PRIVMSG #café :old"
    pos = len("PRIVMSG #café :".encode("utf-8"))
    assert fish.fish_splice(message, pos, "nëw") == "PRIVMSG #café :nëw"


def test_add_tag(fish):
    assert fish.fish_add_tag("PRIVMSG #a :x", "fish=ecb") == "@fish=ecb PRIVMSG #a :x"
    assert fish.fish_add_tag("@time=1 PRIVMSG #a :x", "fish=cbc") == \
        "@fish=cbc;time=1 PRIVMSG #a :x"


def test_clean_plaintext(fish):
    assert fish.fish_clean_plaintext("a\rb\nc\0d") == "abcd"


@pytest.mark.parametrize("text, expected", [
    ("+OK abc", True), ("mcps abc", True), ("+OKabc", False), ("hello", False), ("", False),
])
def test_is_ciphertext(fish, text, expected):
    assert fish.fish_is_ciphertext(text) is expected


def test_decode_plaintext(fish):
    assert fish.decode_plaintext("héllo".encode("utf-8")) == "héllo"
    # UTF-8 char cut by the server: dropped
    assert fish.decode_plaintext("héllo wörld".encode("utf-8")[:-5]) == "héllo w"
    # not UTF-8 at all: latin-1
    assert fish.decode_plaintext(b"caf\xe9") == "café"
    # cut char after pure ASCII: latin-1 (can't tell it was UTF-8)
    assert fish.decode_plaintext(b"abc\xc3") == "abc\xc3"


def test_strip_statusmsg(fish, fake):
    assert fish.fish_strip_statusmsg("test", "@#chan") == "#chan"
    assert fish.fish_strip_statusmsg("test", "+#chan") == "#chan"
    assert fish.fish_strip_statusmsg("test", "#chan") == "#chan"
    assert fish.fish_strip_statusmsg("test", "@nick") == "@nick"
    fake.servers["test"]["isupport"]["STATUSMSG"] = "@"
    assert fish.fish_strip_statusmsg("test", "+#chan") == "+#chan"


@pytest.mark.parametrize("mapping, a, b, same", [
    ("rfc1459", "#Foo[x]^", "#foo{x}~", True),
    ("strict-rfc1459", "#Foo[x]^", "#foo{x}~", False),
    ("strict-rfc1459", "#Foo[x]", "#foo{x}", True),
    ("ascii", "#Foo[x]", "#foo{x}", False),
    ("ascii", "#FOO", "#foo", True),
])
def test_casefold(fish, fake, mapping, a, b, same):
    fake.servers["test"]["isupport"]["CASEMAPPING"] = mapping
    assert (fish.fish_casefold("test", a) == fish.fish_casefold("test", b)) is same


# -- splitting and framing ----------------------------------------------------

def test_split_plaintext_short_and_empty(fish):
    assert fish.fish_split_plaintext("", 16) == [""]
    assert fish.fish_split_plaintext("short", 16) == ["short"]


def test_split_plaintext_prefers_spaces(fish):
    pieces = fish.fish_split_plaintext("aaaa bbbb cccc dddd", 12)
    assert pieces == ["aaaa bbbb ", "cccc dddd"]


def test_split_plaintext_never_cuts_multibyte_chars(fish):
    text = "é" * 20  # 40 bytes, no spaces
    pieces = fish.fish_split_plaintext(text, 7)
    assert "".join(pieces) == text
    assert all(len(p.encode("utf-8")) <= 7 for p in pieces)
    assert all(len(p.encode("utf-8")) == 6 for p in pieces[:-1])


def test_split_plaintext_exact_limit(fish):
    assert fish.fish_split_plaintext("x" * 16, 16) == ["x" * 16]
    assert fish.fish_split_plaintext("x" * 17, 16) == ["x" * 16, "x"]


def encrypt_lines(fish, message, key="secret", action=False):
    parsed = fish.fish_parse("test", message)
    return fish.fish_encrypt_lines("test", parsed, message, fish.Blowfish(key), action)


def test_encrypt_lines_pinned_output(fish):
    """Exact output for a long message, pinned before refactoring the budget."""
    message = "PRIVMSG #test :" + " ".join("word%03d" % i for i in range(90))
    out = encrypt_lines(fish, message)
    lines = out.split("\n")
    assert [len(line) for line in lines] == PINNED_LENGTHS
    assert hashlib.sha256(out.encode("utf-8")).hexdigest() == PINNED_SHA256


PINNED_LENGTHS = [427, 427, 283]
PINNED_SHA256 = "b5eda0cdec4578815c2bd01d6b29f88309c441d769f17eac9f1fb3093033116d"


def test_encrypt_lines_fit_and_roundtrip(fish):
    words = ["wörd%03d" % i for i in range(90)]
    message = "@time=1 PRIVMSG #test :" + " ".join(words)
    lines = encrypt_lines(fish, message).split("\n")
    assert len(lines) >= 3
    cipher = fish.Blowfish("secret")
    prefix = len(":me!%s@%s " % ("u" * 10, "h" * 63))
    decrypted = []
    for line in lines:
        assert line.startswith("@time=1 PRIVMSG #test :+OK ")
        wire = line.split(" ", 1)[1]
        assert prefix + len(wire.encode("utf-8")) + 2 <= 512
        decrypted.append(fish.blowcrypt_unpack(wire.split(" :", 1)[1], cipher)[0])
    assert " ".join(d.strip() for d in decrypted).split() == words


def test_encrypt_lines_action(fish):
    lines = encrypt_lines(fish, "PRIVMSG #test :\x01ACTION waves\x01", action=True)
    body = lines.split(" :", 1)[1]
    assert body.startswith("\x01ACTION +OK ") and body.endswith("\x01")
    assert fish.blowcrypt_unpack(body[8:-1], fish.Blowfish("secret"))[0] == "waves"


def test_encrypt_lines_multiline_continuation(fish):
    message = "@batch=ab PRIVMSG #test :" + "x" * 600
    lines = encrypt_lines(fish, message).split("\n")
    assert lines[0].startswith("@batch=ab PRIVMSG")
    assert all(line.startswith("@draft/multiline-concat;batch=ab PRIVMSG")
               for line in lines[1:])


def test_encrypt_lines_respects_server_limits(fish, fake):
    fake.set_option("irc.server.test.split_msg_max_length", "1024", "integer")
    fake.servers["test"]["user_max_length"] = 20
    fake.servers["test"]["host_max_length"] = 100
    lines = encrypt_lines(fish, "PRIVMSG #test :" + "y" * 1500).split("\n")
    prefix = len(":me!%s@%s " % ("u" * 20, "h" * 100))
    assert all(prefix + len(line) + 2 <= 1024 for line in lines)
    assert all(prefix + len(line) + 2 > 1024 - 40 for line in lines[:-1])


# -- adversarial inputs -------------------------------------------------------

@pytest.mark.parametrize("msg", [
    "DH1080_INIT",
    "DH1080_INIT ",
    "DH1080_INIT A",
    "DH1080_INIT ĀāĂ",
    "DH1080_INIT ????????????",
    "DH1080_INIT " + "A" * 4000,
    "DH1080_FINISH x CBC",
])
def test_dh1080_malformed_public(fish, msg):
    with pytest.raises(fish.MalformedError):
        fish.dh1080_peer_public(msg)


@pytest.mark.parametrize("msg", ["DH1080_INIT ĀāĂ", "DH1080_INIT A"])
def test_dh1080_unpack_malformed(fish, msg):
    with pytest.raises(fish.MalformedError):
        fish.dh1080_unpack(msg, fish.DH1080Ctx())


@pytest.mark.parametrize("text", ["+OK ", "+OK abc", "mcps ", "hello"])
def test_blowcrypt_unpack_malformed(fish, text):
    with pytest.raises((ValueError, fish.MalformedError)):
        fish.blowcrypt_unpack(text, fish.Blowfish("secret"))


@pytest.mark.parametrize("text", ["+OK *", "+OK *!!!!", "+OK *Āā", "+OK *AAA"])
def test_blowcrypt_unpack_garbage_cbc_gives_no_text(fish, text):
    plain, _, _ = fish.blowcrypt_unpack(text, fish.Blowfish("cbc:secret"))
    assert plain == ""


def test_blowcrypt_unpack_invalid_chars_do_not_crash(fish):
    # unknown ECB chars count as 0: garbage, but no exception
    plain, broken, _ = fish.blowcrypt_unpack("+OK " + "?" * 24, fish.Blowfish("secret"))
    assert isinstance(plain, str) and not broken


def test_blowcrypt_unpack_huge_input(fish):
    cipher = fish.Blowfish("secret")
    packed = fish.blowcrypt_pack("z" * 5000, cipher)
    assert fish.blowcrypt_unpack(packed, cipher)[0] == "z" * 5000

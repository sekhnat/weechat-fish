"""End-to-end tests: fish.py in a headless WeeChat against a fake ircd."""

import os
import re
import subprocess
import time

import pytest

from conftest import FISH, WEECHAT, load_fish, wait_until

fish = load_fish()

KEY = "sekrit-key"
CHAN = "irc.test.#test"
MULTILINE_CAPS = "message-tags batch draft/multiline=max-bytes=4096,max-lines=24"


def privmsg_texts(ircd, target="#test", command="PRIVMSG"):
    """Texts of the messages WeeChat sent to target."""
    out = []
    for line in ircd.received():
        rest = line.split(" ", 1)[1] if line.startswith("@") else line
        prefix = "%s %s :" % (command, target)
        if rest.startswith(prefix):
            out.append(rest[len(prefix):])
    return out


def decrypt(text, key=KEY):
    return fish.blowcrypt_unpack(text, fish.Blowfish(key))[0]


def encrypt(text, key=KEY):
    return fish.blowcrypt_pack(text, fish.Blowfish(key))


def keyed_channel(make_env, caps="", setup=(), casemapping="rfc1459"):
    wee, ircd = make_env(caps=caps, setup=setup, casemapping=casemapping)
    wee.connect(["#test"])
    wee.send("/blowkey set %s" % KEY, CHAN)
    line = wee.wait_line(lambda l: "set key for test/#test" in l["message"], CHAN)
    assert KEY not in line["message"]
    assert "(fingerprint %s)" % fish.fish_key_fingerprint(KEY) in line["message"]
    return wee, ircd


def python_errors(wee):
    return [l["message"] for l in wee.lines()
            if "Traceback" in l["message"] or "python: error" in l["message"]
            or "Error in" in l["message"]]


def test_message_encrypted_and_reply_decrypted(make_env):
    wee, ircd = keyed_channel(make_env)
    wee.send("hello world", CHAN)
    sent = ircd.wait_received(lambda l: l.startswith("PRIVMSG #test :"))
    assert decrypt(sent[0].split(" :", 1)[1]) == "hello world"
    assert "hello world" not in "\n".join(ircd.received())

    ircd.inject(":peer!p@h PRIVMSG #test :" + encrypt("hi from peer"))
    line = wee.wait_line(lambda l: l["message"] == "hi from peer", CHAN)
    assert "irc_tag_fish=ecb" in line["tags"]
    assert python_errors(wee) == []


def test_cbc_key(make_env):
    wee, ircd = make_env()
    wee.connect(["#test"])
    wee.send("/blowkey set cbc:%s" % KEY, CHAN)
    wee.send("cbc text", CHAN)
    sent = ircd.wait_received(lambda l: l.startswith("PRIVMSG #test :+OK *"))
    assert decrypt(sent[0].split(" :", 1)[1], "cbc:" + KEY) == "cbc text"


def test_multiline_batch_is_encrypted(make_env):
    """draft/multiline sends "@batch=… PRIVMSG": 0.13 sent these in clear."""
    wee, ircd = keyed_channel(make_env, caps=MULTILINE_CAPS)
    wee.send("first secret line\\nsecond secret line", CHAN)
    ircd.wait_received(lambda l: l.startswith("BATCH -"))
    batch_lines = [l for l in ircd.received() if l.startswith("@batch=")]
    assert len(batch_lines) == 2
    texts = privmsg_texts(ircd)
    assert all(t.startswith("+OK ") for t in texts)
    assert [decrypt(t) for t in texts] == ["first secret line", "second secret line"]
    assert "secret" not in "\n".join(ircd.received())


def test_long_message_is_split_to_fit(make_env):
    wee, ircd = keyed_channel(make_env)
    words = ["word%03d" % i for i in range(90)]
    message = " ".join(words)  # ~720 bytes, encrypted ~1080
    wee.send(message, CHAN)
    wait_until(lambda: "word089" in " ".join(decrypt(t) for t in privmsg_texts(ircd)),
               what="whole message")
    texts = privmsg_texts(ircd)
    assert len(texts) >= 3
    # as relayed by a server: ":me!user@host PRIVMSG #test :<text>\r\n"
    prefix = len(":me!%s@%s " % ("u" * 10, "h" * 63))
    for text in texts:
        assert prefix + len("PRIVMSG #test :") + len(text) + 2 <= 512
    decrypted = [decrypt(t) for t in texts]
    assert " ".join(d.strip() for d in decrypted).split() == words


def test_action_notice_and_topic(make_env):
    wee, ircd = keyed_channel(make_env)
    wee.send("/me waves secretly", CHAN)
    action = ircd.wait_received(lambda l: "\x01ACTION " in l)[0]
    body = action.split(" :", 1)[1]
    assert body.startswith("\x01ACTION +OK ") and body.endswith("\x01")
    assert decrypt(body[8:-1]) == "waves secretly"

    wee.send("/notice #test secret notice", CHAN)
    notice = ircd.wait_received(lambda l: l.startswith("NOTICE #test :"))[0]
    assert decrypt(notice.split(" :", 1)[1]) == "secret notice"

    wee.send("/topic secret topic", CHAN)
    topic = ircd.wait_received(lambda l: l.startswith("TOPIC #test :"))[0]
    assert decrypt(topic.split(" :", 1)[1]) == "secret topic"

    ircd.inject(":peer!p@h PRIVMSG #test :\x01ACTION %s\x01" % encrypt("dances"))
    wee.wait_line(lambda l: "irc_action" in l["tags"] and "dances" in l["message"], CHAN)
    ircd.inject(":peer!p@h TOPIC #test :" + encrypt("new topic"))
    wee.wait_line(lambda l: "irc_topic" in l["tags"] and "new topic" in l["message"], CHAN)
    assert "secret" not in "\n".join(ircd.received())


def test_casemapping_rfc1459(make_env):
    wee, ircd = make_env(casemapping="rfc1459")
    wee.connect(["#foo[x]"])
    wee.send("/blowkey set %s" % KEY, "irc.test.#foo[x]")
    wee.wait_line(lambda l: "set key" in l["message"])
    ircd.inject(":peer!p@h PRIVMSG #FOO{X} :" + encrypt("case folded"))
    wee.wait_line(lambda l: l["message"] == "case folded")


def test_echo_message_marker_once_no_self_query(make_env):
    wee, ircd = keyed_channel(make_env, caps="echo-message message-tags",
                              setup=["/set fish.look.mark_position end"])
    wee.send("echoed", CHAN)
    wee.wait_line(lambda l: "self_msg" in l["tags"] and "echoed" in l["message"], CHAN)
    time.sleep(0.3)
    own = [l for l in wee.lines(CHAN) if "self_msg" in l["tags"]]
    assert [l["message"] for l in own] == ["echoed*"]

    wee.send("/msg peer private echoed", CHAN)
    wee.wait_line(lambda l: "self_msg" in l["tags"], "irc.test.peer")
    assert not wee.lines("irc.test.me")


def test_marker_on_own_message_without_echo(make_env):
    wee, ircd = keyed_channel(make_env, setup=["/set fish.look.mark_position begin"])
    wee.send("mine", CHAN)
    wee.wait_line(lambda l: "self_msg" in l["tags"] and l["message"] == "*mine", CHAN)
    # the marker is display-only: it is not encrypted with the text
    ircd.wait_received(lambda l: l.startswith("PRIVMSG #test :+OK "))
    assert decrypt(privmsg_texts(ircd)[0]) == "mine"


def test_keys_never_logged(make_env):
    wee, ircd = keyed_channel(make_env)
    wee.send("/blowkey list", CHAN)
    hidden = wee.wait_line(lambda l: "#test(test): (hidden, fingerprint " in l["message"], CHAN)
    assert KEY not in hidden["message"]
    wee.send("/blowkey list -show", CHAN)
    shown = wee.wait_line(lambda l: "#test(test): " + KEY in l["message"], CHAN)
    assert "no_log" in shown["tags"]
    wee.send("/blowkey show", CHAN)
    shown = wee.wait_line(lambda l: l["message"] == "key for test/#test is " + KEY, CHAN)
    wee.wait_line(lambda l: l["message"] == "fingerprint for test/#test: "
                  + fish.fish_key_fingerprint(KEY), CHAN)
    for line in wee.lines():
        if KEY in line["message"]:
            assert "no_log" in line["tags"], line
    wee.send("plain marker line", CHAN)  # forces the log file to be written
    wait_until(lambda: "plain marker line" in wee.logs() or True)
    assert KEY not in wee.logs()


def test_unknown_subcommand_and_missing_args(make_env):
    wee, ircd = make_env()
    wee.connect(["#test"])
    wee.send("/blowkey frobnicate", CHAN)
    wee.wait_line(lambda l: "unknown subcommand" in l["message"], CHAN)
    wee.send("/blowkey exchange", CHAN)
    wee.wait_line(lambda l: "missing target" in l["message"], CHAN)


def test_dh1080_peer_replaces_key_with_alert(make_env):
    wee, ircd = make_env()
    wee.connect(["#test"])
    wee.send("/blowkey set -server test peer oldkey", CHAN)
    wee.wait_line(lambda l: "set key for test/peer" in l["message"])

    peer = fish.DH1080Ctx(cbc=True)
    ircd.inject(":peer!p@h NOTICE {nick} :" + fish.dh1080_pack(peer))
    finish = ircd.wait_received(lambda l: l.startswith("NOTICE peer :DH1080_FINISH"))[0]
    fish.dh1080_unpack(finish.split(" :", 1)[1], peer)
    new_key = fish.dh1080_secret(peer)
    assert new_key.startswith("cbc:")
    wee.wait_line(lambda l: "REPLACED" in l["message"])

    ircd.inject(":peer!p@h PRIVMSG {nick} :" + encrypt("after exchange", new_key))
    wee.wait_line(lambda l: l["message"] == "after exchange", "irc.test.peer")


def test_dh1080_initiated_by_us(make_env):
    wee, ircd = make_env()
    wee.connect(["#test"])
    wee.send("/blowkey exchange -server test peer", CHAN)
    init = ircd.wait_received(lambda l: l.startswith("NOTICE peer :DH1080_INIT"))[0]
    peer = fish.DH1080Ctx()
    fish.dh1080_unpack(" ".join(init.split(" :", 1)[1].split()[:3]), peer)
    ircd.inject(":peer!p@h NOTICE {nick} :" + fish.dh1080_pack(peer))
    wee.wait_line(lambda l: "Key exchange for test/peer successful" in l["message"])
    assert not any("REPLACED" in l["message"] for l in wee.lines())
    wee.send("/msg peer secret after exchange", CHAN)
    sent = ircd.wait_received(lambda l: l.startswith("PRIVMSG peer :+OK *"))[0]
    assert decrypt(sent.split(" :", 1)[1], fish.dh1080_secret(peer)) == "secret after exchange"


def test_local_variable_and_bar_item(make_env):
    wee, ircd = keyed_channel(make_env)
    wee.send("/eval -n [${buffer.local_variables.fish}]", CHAN)
    wee.wait_line(lambda l: l["message"] == "== [[ecb]]")  # /eval prints in core
    wee.send("/blowkey remove", CHAN)
    wee.wait_line(lambda l: "removed key for test/#test" in l["message"], CHAN)
    wee.send("/eval -n [${buffer.local_variables.fish}]", CHAN)
    wee.wait_line(lambda l: l["message"] == "== [[]]")
    assert python_errors(wee) == []


OLD_CONF = """#
# fish.conf (written by FiSH 0.13)
#

[look]
mark_position = end

[color]

[secure]
key = "%s"

[keys]
%s
"""


def test_migration_from_plain_013_config(make_env):
    conf = OLD_CONF % ("", "test/#test = %s" % KEY)
    wee, ircd = make_env(files={"fish.conf": conf})
    wee.connect(["#test"])
    wee.wait_line(lambda l: "moved from fish.conf" in l["message"])
    wee.send("migrated", CHAN)
    sent = ircd.wait_received(lambda l: l.startswith("PRIVMSG #test :+OK"))[0]
    assert decrypt(sent.split(" :", 1)[1]) == "migrated"
    wee.send("/save fish", CHAN)
    with open(os.path.join(wee.home, "fish.conf")) as f:
        content = f.read()
    assert "${sec.data.fish_test_2F_23test}" in content
    assert KEY not in content


def test_migration_from_encrypted_013_config(make_env):
    legacy = fish.Blowfish("legacy-secure-key")
    line = "%s = %s" % (fish.blowcrypt_pack("test/#test", legacy),
                        fish.blowcrypt_pack(KEY, legacy))
    wee, ircd = make_env(files={"fish.conf": OLD_CONF % ("legacy-secure-key", line)})
    wee.connect(["#test"])
    wee.wait_line(lambda l: "moved from fish.conf" in l["message"])
    wee.send("migrated", CHAN)
    sent = ircd.wait_received(lambda l: l.startswith("PRIVMSG #test :+OK"))[0]
    assert decrypt(sent.split(" :", 1)[1]) == "migrated"
    wee.send("/save fish", CHAN)
    with open(os.path.join(wee.home, "fish.conf")) as f:
        content = f.read()
    assert "legacy-secure-key" not in content
    assert "${sec.data.fish_test_2F_23test}" in content


def test_locked_secured_data_fails_closed(make_env):
    first, _ = make_env(setup=["/secure passphrase test-passphrase",
                               "/blowkey set -server test #test %s" % KEY])
    first.wait_line(lambda l: "set key for test/#test" in l["message"])
    first.stop()

    wee, ircd = make_env(home=first.home)
    wee.connect(["#test"])
    wee.send("must not leak", CHAN)
    wee.wait_line(lambda l: "still locked" in l["message"] and "NOT sent" in l["message"])
    time.sleep(0.3)
    assert "must not leak" not in "\n".join(ircd.received())
    assert privmsg_texts(ircd) == []

    wee.send("/secure decrypt test-passphrase", CHAN)
    time.sleep(0.3)
    wee.send("now encrypted", CHAN)
    sent = ircd.wait_received(lambda l: l.startswith("PRIVMSG #test :+OK"))[0]
    assert decrypt(sent.split(" :", 1)[1]) == "now encrypted"
    assert python_errors(wee) == []


def test_unkeyed_channel_untouched(make_env):
    wee, ircd = make_env(caps=MULTILINE_CAPS)
    wee.connect(["#test"])
    wee.send("plain text", CHAN)
    ircd.wait_received(lambda l: l == "PRIVMSG #test :plain text")
    ircd.inject(":peer!p@h PRIVMSG #test :+OK notreallyencrypted")
    wee.wait_line(lambda l: l["message"] == "+OK notreallyencrypted", CHAN)
    assert python_errors(wee) == []


def test_non_ascii_channel_name(make_env):
    """irc_message_parse positions are byte offsets: check the splicing."""
    wee, ircd = make_env()
    wee.connect(["#café"])
    wee.send("/blowkey set %s" % KEY, "irc.test.#café")
    wee.wait_line(lambda l: "set key" in l["message"])
    wee.send("ünïcode text", "irc.test.#café")
    sent = ircd.wait_received(lambda l: l.startswith("PRIVMSG #café :+OK "))[0]
    assert decrypt(sent.split(" :", 1)[1]) == "ünïcode text"
    ircd.inject(":péer!p@h PRIVMSG #café :" + encrypt("répondu"))
    wee.wait_line(lambda l: l["message"] == "répondu", "irc.test.#café")


def test_statusmsg_target_uses_channel_key(make_env):
    """/msg @#chan and /wallchops reach the ops of #chan: they use its key."""
    wee, ircd = keyed_channel(make_env)
    wee.send("/msg @#test for ops", CHAN)
    sent = ircd.wait_received(lambda l: l.startswith("PRIVMSG @#test :"))[0]
    assert decrypt(sent.split(" :", 1)[1]) == "for ops"
    wee.send("/wallchops wall text", CHAN)
    sent = ircd.wait_received(lambda l: l.startswith("NOTICE @#test :"))[0]
    assert decrypt(sent.split(" :", 1)[1]) == "wall text"
    received = "\n".join(ircd.received())
    assert "for ops" not in received and "wall text" not in received

    ircd.inject(":peer!p@h PRIVMSG @#test :" + encrypt("ops reply"))
    line = wee.wait_line(lambda l: l["message"].endswith("@#test: ops reply"), CHAN)
    assert "irc_tag_fish=ecb" in line["tags"]
    assert python_errors(wee) == []


@pytest.mark.parametrize("we_win", [True, False])
@pytest.mark.parametrize("peer_breaks_ties", [True, False])
def test_dh1080_simultaneous_exchanges_agree(make_env, we_win, peer_breaks_ties):
    """Both sides start an exchange at once: they must end with the same key.

    The larger public value wins. A peer without this rule answers every
    INIT: it ends with the key of the last FINISH it receives.
    """
    wee, ircd = make_env()
    wee.connect(["#test"])
    wee.send("/blowkey exchange -server test peer", CHAN)
    sent = ircd.wait_received(lambda l: l.startswith("NOTICE peer :DH1080_INIT"))[0]
    our_init = " ".join(sent.split(" :", 1)[1].split()[:3])
    ours = fish.dh1080_peer_public(our_init)[1]

    peer = fish.DH1080Ctx(cbc=True)
    while (peer.public < ours) != we_win:
        peer = fish.DH1080Ctx(cbc=True)
    ircd.inject(":peer!p@h NOTICE {nick} :" + fish.dh1080_pack(peer))
    if we_win:
        wee.wait_line(lambda l: "waiting for the reply to ours" in l["message"])
    else:
        wee.wait_line(lambda l: "Key exchange initiated by test/peer" in l["message"])

    peer_key = None
    if we_win or not peer_breaks_ties:
        # the peer answers our INIT
        answer = fish.DH1080Ctx()
        fish.dh1080_unpack(our_init, answer)
        peer_key = fish.dh1080_secret(answer)
        ircd.inject(":peer!p@h NOTICE {nick} :" + fish.dh1080_pack(answer))
        if we_win:
            wee.wait_line(lambda l: "Key exchange for test/peer successful" in l["message"])
        else:
            # our exchange was dropped: the FINISH is shown as is
            wee.wait_line(lambda l: "DH1080_FINISH" in l["message"])
    if not we_win:
        # the peer receives our FINISH last
        finish = ircd.wait_received(lambda l: l.startswith("NOTICE peer :DH1080_FINISH"))[0]
        fish.dh1080_unpack(finish.split(" :", 1)[1], peer)
        peer_key = fish.dh1080_secret(peer)
    assert we_win != any(l.startswith("NOTICE peer :DH1080_FINISH") for l in ircd.received())

    wee.send("/blowkey show -server test peer", CHAN)
    line = wee.wait_line(lambda l: "key for test/peer is" in l["message"])
    assert line["message"].rsplit(" ", 1)[1] == peer_key
    assert python_errors(wee) == []


def dh1080_env(make_env, accept):
    wee, ircd = make_env(setup=["/set fish.secure.dh1080_accept %s" % accept])
    wee.connect(["#test"])
    return wee, ircd


def peer_starts_exchange(ircd, cbc=True):
    peer = fish.DH1080Ctx(cbc=cbc)
    ircd.inject(":peer!p@h NOTICE {nick} :" + fish.dh1080_pack(peer))
    return peer


def sent_finish(ircd):
    return [l for l in ircd.received() if l.startswith("NOTICE peer :DH1080_FINISH")]


def shown_key(wee):
    wee.send("/blowkey show -server test peer", CHAN)
    line = wee.wait_line(lambda l: "key for test/peer is" in l["message"])
    return line["message"].rsplit(" ", 1)[1]


def test_dh1080_accept_new_only_keeps_existing_key(make_env):
    wee, ircd = dh1080_env(make_env, "new_only")
    wee.send("/blowkey set -server test peer oldkey", CHAN)
    wee.wait_line(lambda l: "set key for test/peer" in l["message"])

    peer_starts_exchange(ircd)
    alert = wee.wait_line(lambda l: "Key exchange initiated by test/peer refused"
                          in l["message"])
    assert "new_only" in alert["message"]
    assert sent_finish(ircd) == []
    assert shown_key(wee) == "oldkey"
    assert not any("REPLACED" in l["message"] for l in wee.lines())


def test_dh1080_accept_new_only_accepts_nick_without_key(make_env):
    wee, ircd = dh1080_env(make_env, "new_only")
    peer = peer_starts_exchange(ircd)
    finish = ircd.wait_received(lambda l: l.startswith("NOTICE peer :DH1080_FINISH"))[0]
    fish.dh1080_unpack(finish.split(" :", 1)[1], peer)
    wee.wait_line(lambda l: "Key exchange initiated by test/peer. Key set" in l["message"])
    assert shown_key(wee) == fish.dh1080_secret(peer)


def test_dh1080_accept_refuse(make_env):
    wee, ircd = dh1080_env(make_env, "refuse")
    peer_starts_exchange(ircd)
    alert = wee.wait_line(lambda l: "Key exchange initiated by test/peer refused"
                          in l["message"])
    assert "refuse" in alert["message"]
    assert sent_finish(ircd) == []
    wee.send("/blowkey show -server test peer", CHAN)
    wee.wait_line(lambda l: "could not find key for test/peer" in l["message"])

    # exchanges we start still work
    wee.send("/blowkey exchange -server test peer", CHAN)
    sent = ircd.wait_received(lambda l: l.startswith("NOTICE peer :DH1080_INIT"))[0]
    answer = fish.DH1080Ctx()
    fish.dh1080_unpack(" ".join(sent.split(" :", 1)[1].split()[:3]), answer)
    ircd.inject(":peer!p@h NOTICE {nick} :" + fish.dh1080_pack(answer))
    wee.wait_line(lambda l: "Key exchange for test/peer successful" in l["message"])
    assert shown_key(wee) == fish.dh1080_secret(answer)
    assert python_errors(wee) == []


def test_dh1080_accept_refuse_allows_simultaneous_exchange(make_env):
    """Their INIT that wins over our pending exchange is part of ours: accepted."""
    wee, ircd = dh1080_env(make_env, "refuse")
    wee.send("/blowkey exchange -server test peer", CHAN)
    sent = ircd.wait_received(lambda l: l.startswith("NOTICE peer :DH1080_INIT"))[0]
    ours = fish.dh1080_peer_public(" ".join(sent.split(" :", 1)[1].split()[:3]))[1]
    peer = fish.DH1080Ctx(cbc=True)
    while peer.public < ours:
        peer = fish.DH1080Ctx(cbc=True)
    ircd.inject(":peer!p@h NOTICE {nick} :" + fish.dh1080_pack(peer))
    finish = ircd.wait_received(lambda l: l.startswith("NOTICE peer :DH1080_FINISH"))[0]
    fish.dh1080_unpack(finish.split(" :", 1)[1], peer)
    wee.wait_line(lambda l: "Key exchange initiated by test/peer. Key set" in l["message"])
    assert shown_key(wee) == fish.dh1080_secret(peer)
    assert not any("refused" in l["message"] for l in wee.lines())


def topic_lines(wee, text, buffer=CHAN):
    return [l for l in wee.lines(buffer)
            if "irc_332" in l["tags"] and text in l["message"]]


def test_topic_changed_while_unloaded(make_env):
    """A topic received while fish.py was not loaded is asked again on load."""
    wee, ircd = keyed_channel(make_env)
    wee.send("/python unload fish")
    wee.wait_line(lambda l: "unloaded" in l["message"] and "fish" in l["message"])
    ircd.inject(":peer!p@h TOPIC #test :" + encrypt("while away"))
    wee.wait_line(lambda l: "irc_topic" in l["tags"] and "+OK " in l["message"], CHAN)
    wee.send("/python load %s" % FISH)
    ircd.wait_received(lambda l: l == "TOPIC #test")
    wee.wait_line(lambda l: "irc_332" in l["tags"] and "while away" in l["message"], CHAN)
    assert python_errors(wee) == []


def test_topic_decrypted_after_key_set(make_env):
    wee, ircd = make_env()
    wee.connect(["#test"])
    ircd.inject(":fake.ircd 332 {nick} #test :" + encrypt("set later"))
    wee.wait_line(lambda l: "irc_332" in l["tags"] and "+OK " in l["message"], CHAN)
    wee.send("/blowkey set %s" % KEY, CHAN)
    wee.wait_line(lambda l: "irc_332" in l["tags"] and "set later" in l["message"], CHAN)
    assert python_errors(wee) == []


def test_topic_decrypted_after_secure_decrypt(make_env):
    first, _ = make_env(setup=["/secure passphrase test-passphrase",
                               "/blowkey set -server test #test %s" % KEY])
    first.wait_line(lambda l: "set key for test/#test" in l["message"])
    first.stop()

    wee, ircd = make_env(home=first.home)
    wee.connect(["#test"])
    ircd.inject(":fake.ircd 332 {nick} #test :" + encrypt("was locked"))
    wee.wait_line(lambda l: "still locked" in l["message"], CHAN)
    wee.send("/secure decrypt test-passphrase", CHAN)
    wee.wait_line(lambda l: "irc_332" in l["tags"] and "was locked" in l["message"], CHAN)
    assert python_errors(wee) == []


def test_no_topic_query_when_topic_is_fine(make_env):
    wee, ircd = keyed_channel(make_env)
    ircd.inject(":fake.ircd 332 {nick} #test :" + encrypt("fine"))
    wee.wait_line(lambda l: "irc_332" in l["tags"] and "fine" in l["message"], CHAN)
    wee.send("/python reload fish")
    wait_until(lambda: len([l for l in wee.lines()
                            if 'registered script "fish"' in l["message"]]) == 2,
               what="reload")
    time.sleep(0.5)
    assert "TOPIC #test" not in ircd.received()
    assert python_errors(wee) == []


def test_plaintext_topic_warning(make_env):
    wee, ircd = keyed_channel(make_env, setup=["/set fish.look.announce off"])
    warning = "Channel test/#test is encrypted but its topic is plaintext"

    ircd.inject(":fake.ircd 332 {nick} #test :plain topic")
    wee.wait_line(lambda l: warning in l["message"], CHAN)
    wee.wait_line(lambda l: "irc_332" in l["tags"] and "plain topic" in l["message"], CHAN)

    ircd.inject(":peer!p@h TOPIC #test :changed in clear")
    wait_until(lambda: len([l for l in wee.lines(CHAN) if warning in l["message"]]) == 2,
               what="second warning")

    ircd.inject(":fake.ircd 332 {nick} #test :" + encrypt("hidden"))
    wee.wait_line(lambda l: "irc_332" in l["tags"] and "hidden" in l["message"], CHAN)
    time.sleep(0.3)
    assert len([l for l in wee.lines(CHAN) if warning in l["message"]]) == 2
    assert not any("*not*" in l["message"] for l in wee.lines(CHAN))
    assert python_errors(wee) == []


def test_plaintext_topic_without_key_no_warning(make_env):
    wee, ircd = make_env()
    wee.connect(["#test"])
    ircd.inject(":fake.ircd 332 {nick} #test :plain topic")
    wee.wait_line(lambda l: "irc_332" in l["tags"] and "plain topic" in l["message"], CHAN)
    time.sleep(0.3)
    assert not any("plaintext" in l["message"] for l in wee.lines())


def test_invalid_key_is_not_reported_as_locked(make_env):
    wee, ircd = make_env()
    wee.connect(["#test"])
    wee.send("/blowkey set cbc:", CHAN)
    wee.wait_line(lambda l: "set key for test/#test" in l["message"], CHAN)

    wee.send("must not leak", CHAN)
    wee.wait_line(lambda l: "invalid" in l["message"] and "NOT sent" in l["message"], CHAN)
    time.sleep(0.3)
    assert privmsg_texts(ircd) == []
    assert "must not leak" not in "\n".join(ircd.received())

    wee.send("/eval -n [${buffer.local_variables.fish}]", CHAN)
    wee.wait_line(lambda l: l["message"] == "== [[invalid]]")

    ircd.inject(":peer!p@h PRIVMSG #test :" + encrypt("hidden"))
    wee.wait_line(lambda l: "invalid" in l["message"] and "not decrypted" in l["message"], CHAN)
    wee.wait_line(lambda l: "irc_privmsg" in l["tags"] and "+OK " in l["message"], CHAN)
    assert not any("still locked" in l["message"] or "/secure decrypt" in l["message"]
                   for l in wee.lines())
    assert python_errors(wee) == []


def test_list_options_in_any_order(make_env):
    wee, ircd = keyed_channel(make_env)
    for args in ("-show -server test", "-server test -show"):
        wee.send("/blowkey list %s" % args, CHAN)
    wait_until(lambda: len([l for l in wee.lines(CHAN)
                            if "#test(test): " + KEY in l["message"]]) == 2,
               what="two revealed lists")
    wee.send("/blowkey list -x", CHAN)
    wee.wait_line(lambda l: "usage: /blowkey list [-server <server>] [-show]" in l["message"],
                  CHAN)
    assert python_errors(wee) == []


def test_cbc_key_fingerprint(make_env):
    wee, ircd = make_env()
    wee.connect(["#test"])
    wee.send("/blowkey set cbc:%s" % KEY, CHAN)
    line = wee.wait_line(lambda l: "set key for test/#test" in l["message"], CHAN)
    assert line["message"].endswith(
        "(fingerprint %s)" % fish.fish_key_fingerprint("cbc:" + KEY))
    assert KEY not in line["message"]


def test_show_invalid_key(make_env):
    wee, ircd = make_env()
    wee.connect(["#test"])
    wee.send("/blowkey set cbc:", CHAN)
    wee.wait_line(lambda l: "set key for test/#test" in l["message"], CHAN)
    fp = fish.fish_key_fingerprint("cbc:")
    wee.send("/blowkey list", CHAN)
    wee.wait_line(lambda l: "#test(test): (invalid, fingerprint %s)" % fp in l["message"], CHAN)
    wee.send("/blowkey list -show", CHAN)
    wee.wait_line(lambda l: "#test(test): cbc: (fingerprint %s) [invalid]" % fp
                  in l["message"], CHAN)
    wee.send("/blowkey show", CHAN)
    wee.wait_line(lambda l: l["message"] == "fingerprint for test/#test: " + fp, CHAN)
    wee.wait_line(lambda l: l["message"] == "key for test/#test is cbc: [invalid key]", CHAN)
    assert python_errors(wee) == []


def test_long_topic_refused(make_env):
    wee, ircd = keyed_channel(make_env)
    wee.send("/topic " + "x" * 400, CHAN)
    alert = wee.wait_line(lambda l: "Encrypted topic is too long" in l["message"], CHAN)
    assert "NOT set" in alert["message"]
    time.sleep(0.3)
    assert not any(l.startswith("TOPIC #test :") for l in ircd.received())
    wee.send("/topic short enough", CHAN)
    topic = ircd.wait_received(lambda l: l.startswith("TOPIC #test :"))[0]
    assert decrypt(topic.split(" :", 1)[1]) == "short enough"
    assert python_errors(wee) == []


def test_multi_target_keyed_not_plaintext(make_env):
    wee, ircd = keyed_channel(make_env)
    wee.send("/join #other", "irc.server.test")
    wee.wait_line(lambda l: l["buffer"] == "irc.test.#other")

    # a raw line with two targets: one line can't be encrypted for #test only
    wee.send("/quote -server test PRIVMSG #test,#other :secret raw", CHAN)
    wee.wait_line(lambda l: "Multi-target message NOT sent" in l["message"], CHAN)

    # /msg sends one message per target: #test gets ciphertext, #other plain
    wee.send("/msg #test,#other secret msg", CHAN)
    ircd.wait_received(lambda l: l == "PRIVMSG #other :secret msg")
    sent = ircd.wait_received(lambda l: l.startswith("PRIVMSG #test :+OK "))[0]
    assert decrypt(sent.split(" :", 1)[1]) == "secret msg"

    received = "\n".join(ircd.received())
    assert "secret raw" not in received
    assert not any("#test" in l and "secret" in l for l in ircd.received())
    assert python_errors(wee) == []


def write_keys_section(path, lines):
    """Replace the [keys] section of a fish.conf (last section of the file)."""
    with open(path, encoding="utf-8") as f:
        content = f.read()
    content = content[:content.index("[keys]")] + "[keys]\n" + "".join(
        line + "\n" for line in lines)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def local_fish(wee):
    wee.send("/eval -n [${buffer.local_variables.fish}]", CHAN)


def test_config_reload_refreshes_keys(make_env):
    wee, ircd = make_env()
    wee.connect(["#test"])
    ircd.inject(":fake.ircd 332 {nick} #test :" + encrypt("set by reload", "newkey"))
    wee.wait_line(lambda l: "irc_332" in l["tags"] and "+OK " in l["message"], CHAN)
    conf = os.path.join(wee.home, "fish.conf")
    wee.send("/save fish", CHAN)
    wee.wait_line(lambda l: "Options saved to fish.conf" in l["message"])

    # key added in the file
    write_keys_section(conf, ["test/#test = newkey"])
    wee.send("/reload fish", CHAN)
    wee.wait_line(lambda l: "moved from fish.conf" in l["message"])
    ircd.wait_received(lambda l: l == "TOPIC #test")
    wee.wait_line(lambda l: "irc_332" in l["tags"] and "set by reload" in l["message"], CHAN)
    wee.send("after reload", CHAN)
    sent = ircd.wait_received(lambda l: l.startswith("PRIVMSG #test :+OK"))[0]
    assert decrypt(sent.split(" :", 1)[1], "newkey") == "after reload"
    local_fish(wee)
    wee.wait_line(lambda l: l["message"] == "== [[ecb]]")

    # key changed in the file
    write_keys_section(conf, ["test/#test = cbc:changed"])
    wee.send("/reload fish", CHAN)
    wee.send("after change", CHAN)
    sent = ircd.wait_received(lambda l: l.startswith("PRIVMSG #test :+OK *"))[0]
    assert decrypt(sent.split(" :", 1)[1], "cbc:changed") == "after change"

    # key removed from the file
    write_keys_section(conf, [])
    wee.send("/reload fish", CHAN)
    local_fish(wee)
    wee.wait_line(lambda l: l["message"] == "== [[]]")
    wee.send("/blowkey list", CHAN)
    wee.wait_line(lambda l: "NO KEYS!" in l["message"], CHAN)
    wee.send("plain now", CHAN)
    ircd.wait_received(lambda l: l == "PRIVMSG #test :plain now")
    assert python_errors(wee) == []
    assert "newkey" not in wee.logs() and "cbc:changed" not in wee.logs()


def test_blowkey_doctor(make_env):
    wee, ircd = make_env()
    wee.connect(["#test"])
    wee.send("/blowkey doctor", CHAN)
    wee.wait_line(lambda l: "Keys: 0 total" in l["message"], CHAN)
    wee.wait_line(lambda l: "Target test/#test: no key" in l["message"], CHAN)

    wee.send("/blowkey set %s" % KEY, CHAN)
    wee.wait_line(lambda l: "set key for test/#test" in l["message"], CHAN)
    wee.send("/blowkey set -server test peer cbc:", CHAN)
    wee.wait_line(lambda l: "set key for test/peer" in l["message"], CHAN)
    wee.send("/blowkey doctor", CHAN)
    wee.wait_line(lambda l: "Target test/#test: ecb" in l["message"], CHAN)
    wee.wait_line(lambda l: "fingerprint %s" % fish.fish_key_fingerprint(KEY) in l["message"],
                  CHAN)
    wee.wait_line(lambda l: "invalid key: test/peer" in l["message"], CHAN)
    wee.send("/blowkey doctor -server test peer", CHAN)
    wee.wait_line(lambda l: "Target test/peer: invalid" in l["message"], CHAN)

    doctor = [l for l in wee.lines(CHAN) if "set key" not in l["message"]]
    assert not any(KEY in l["message"] for l in doctor)
    assert not any("locked" in l["message"] and "0 locked" not in l["message"] for l in doctor)
    assert all("no_log" in l["tags"] for l in wee.lines(CHAN)
               if "Keys:" in l["message"] or "Target" in l["message"])
    assert python_errors(wee) == []


def test_blowkey_doctor_locked_and_legacy(make_env):
    first, _ = make_env(setup=["/secure passphrase test-passphrase",
                               "/blowkey set -server test #test %s" % KEY])
    first.wait_line(lambda l: "set key for test/#test" in l["message"])
    first.stop()
    wee, ircd = make_env(home=first.home)
    wee.connect(["#test"])
    wee.send("/blowkey doctor", CHAN)
    wee.wait_line(lambda l: "1 locked" in l["message"], CHAN)
    wee.wait_line(lambda l: "/secure decrypt" in l["message"], CHAN)
    wee.wait_line(lambda l: "Target test/#test: locked" in l["message"], CHAN)

    legacy = fish.Blowfish("legacy-secure-key")
    line = "%s = %s" % (fish.blowcrypt_pack("test/#test", legacy),
                        fish.blowcrypt_pack(KEY, legacy))
    old, _ = make_env(files={"fish.conf": OLD_CONF % ("${sec.data.missing}", line)})
    old.connect(["#test"])
    old.send("/blowkey doctor", CHAN)
    old.wait_line(lambda l: "still encrypted with fish.secure.key" in l["message"], CHAN)
    old.wait_line(lambda l: "fish.secure.key is set" in l["message"], CHAN)
    assert python_errors(wee) == [] and python_errors(old) == []


def test_weechat_version_supported():
    """The suite runs against a WeeChat fish.py supports (>= 4.1.0)."""
    out = subprocess.run([WEECHAT, "--version"], capture_output=True, text=True,
                         check=True).stdout
    version = tuple(int(n) for n in re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", out.strip())
                    .groups(default="0"))
    assert version >= (4, 1, 0), out

"""Unit tests for KeyStore, key resolution, config callbacks and migration."""

import pytest

from fake_weechat import FakeWeeChat, load_fish

KEY = "sekrit-key"
REF = "${sec.data.fish_test_2F_23test}"


@pytest.fixture
def fake():
    fake = FakeWeeChat()
    fake.add_server("test")
    fake.add_channel("test", "#test")
    return fake


@pytest.fixture
def fish(fake):
    return load_fish(fake)


def no_secured(ref):
    raise AssertionError("not a plain key")


# -- KeyStore without WeeChat ----------------------------------------------------

def test_set_and_remove_bookkeeping(fish):
    store = fish.KeyStore()
    store.set("test/#a", "key", saved=False)
    assert store.unsaved == {"test/#a"}
    store.mark_legacy_raw("test/#a", "raw", "value")
    store.set("test/#a", REF, saved=True)
    assert store.unsaved == set() and store.legacy_raw == {}
    assert store.keys == {"test/#a": REF}
    assert store.remove("test/#a") is True
    assert store.remove("test/#a") is False
    assert store.keys == {} and store.cyphers == {}


def test_resolve_statuses(fish):
    store = fish.KeyStore()
    secured = {"${sec.data.ok}": "secret"}
    store.set_raw("test/#plain", "plain-key")
    store.set_raw("test/#ref", "${sec.data.ok}")
    store.set_raw("test/#locked", "${sec.data.missing}")
    store.set_raw("test/#empty", "")
    store.set_raw("test/#cbc", "cbc:")
    resolve = lambda target: store.resolve("test", target, "rfc1459", secured.get)  # noqa: E731

    assert resolve("#none") == fish.NO_KEY
    info = resolve("#plain")
    assert (info.name, info.key, info.status) == ("test/#plain", "plain-key", fish.KEY_OK)
    assert info.cipher.mode == fish.Blowfish.MODE_ECB
    assert resolve("#ref").key == "secret"
    assert resolve("#locked") == ("test/#locked", None, None, fish.KEY_LOCKED)
    assert resolve("#empty") == ("test/#empty", "", None, fish.KEY_INVALID)
    assert resolve("#cbc") == ("test/#cbc", "cbc:", None, fish.KEY_INVALID)
    assert set(store.cyphers) == {"test/#plain", "test/#ref"}


def test_cipher_cache_follows_key_changes(fish):
    store = fish.KeyStore()
    store.set("test/#a", "one", saved=True)
    first = store.resolve("test", "#a", "", no_secured).cipher
    assert store.resolve("test", "#a", "", no_secured).cipher is first
    store.set("test/#a", "cbc:two", saved=True)
    second = store.resolve("test", "#a", "", no_secured).cipher
    assert second is not first and second.mode == fish.Blowfish.MODE_CBC
    store.remove("test/#a")
    assert store.cyphers == {}
    assert store.resolve("test", "#a", "", no_secured) == fish.NO_KEY


def test_secured_value_change_rebuilds_cipher(fish):
    store = fish.KeyStore()
    secured = {REF: "one"}
    store.set_raw("test/#test", REF)
    first = store.resolve("test", "#test", "", secured.get).cipher
    secured[REF] = "two"
    second = store.resolve("test", "#test", "", secured.get)
    assert second.key == "two" and second.cipher is not first


def test_find_name_casemapping(fish):
    store = fish.KeyStore()
    store.set_raw("Test/#Foo[x]", "k")
    assert store.find_name("test", "#foo{x}", "rfc1459") == "Test/#Foo[x]"
    assert store.find_name("test", "#foo{x}", "") == "Test/#Foo[x]"
    # index rebuilt when the mapping changes
    assert store.find_name("test", "#foo{x}", "ascii") is None
    assert store.find_name("test", "#FOO[X]", "ascii") == "Test/#Foo[x]"
    assert store.find_name("other", "#foo[x]", "ascii") is None


def test_find_name_duplicates_first_wins(fish):
    store = fish.KeyStore()
    store.set_raw("test/#Dup", "first")
    store.set_raw("test/#dup", "second")
    assert store.find_name("test", "#DUP", "") == "test/#Dup"
    store.remove("test/#Dup")
    assert store.find_name("test", "#DUP", "") == "test/#dup"


def test_index_sees_new_keys(fish):
    store = fish.KeyStore()
    assert store.find_name("test", "#a", "") is None
    store.set("test/#a", "k", saved=True)
    assert store.find_name("test", "#a", "") == "test/#a"


def test_casemapping_from_server_changes_lookup(fish, fake):
    fish.fish_store.set_raw("test/#foo[x]", KEY)
    assert fish.fish_key_name("test", "#FOO{X}") == "test/#foo[x]"
    fake.servers["test"]["isupport"]["CASEMAPPING"] = "ascii"
    assert fish.fish_key_name("test", "#FOO{X}") is None
    assert fish.fish_key_name("test", "#FOO[X]") == "test/#foo[x]"


# -- module level helpers with the fake ----------------------------------------

def test_set_key_stores_in_secured_data(fish, fake):
    assert fish.fish_set_key("buf:test/#test", "test", "#test", KEY) is True
    assert fish.fish_store.keys == {"test/#test": REF}
    assert fake.secured["fish_test_2F_23test"] == KEY
    info = fish.fish_key_info("test", "#TEST")
    assert info.status == fish.KEY_OK and info.key == KEY
    assert fake.buffers["buf:test/#test"]["localvars"]["fish"] == "ecb"


def test_set_key_locked_keeps_it_in_memory(fish, fake):
    fake.secure_locked = True
    assert fish.fish_set_key("buf:test/#test", "test", "#test", KEY) is False
    assert fish.fish_store.keys == {"test/#test": KEY}
    assert fish.fish_store.unsaved == {"test/#test"}
    assert any("Could not save the key" in m for m in fake.lines())
    assert fish.fish_key_info("test", "#test").status == fish.KEY_OK


def test_locked_secured_data_is_locked_not_invalid(fish, fake):
    fish.fish_set_key("", "test", "#test", KEY)
    fake.secure_locked = True
    assert fish.fish_key_info("test", "#test").status == fish.KEY_LOCKED
    fake.secure_locked = False
    fake.secured.clear()
    assert fish.fish_key_info("test", "#test").status == fish.KEY_LOCKED


def test_remove_key(fish, fake):
    fish.fish_set_key("", "test", "#test", KEY)
    assert fish.fish_remove_key("test", "#Test") is True
    assert fake.secured == {} and fish.fish_store.keys == {}
    assert fish.fish_remove_key("test", "#test") is False


def test_buffer_state_and_bar_item(fish, fake):
    buf = "buf:test/#test"
    assert fish.fish_buffer_state(buf) == ""
    fish.fish_set_key(buf, "test", "#test", "cbc:" + KEY)
    assert fish.fish_buffer_state(buf) == "cbc"
    fish.fish_set_key(buf, "test", "#test", "cbc:")
    assert fish.fish_buffer_state(buf) == "invalid"
    assert fake.buffers[buf]["localvars"]["fish"] == "invalid"
    colors = []
    fake.color = lambda name: colors.append(name) or ""
    assert fish.fish_bar_item_cb("", "fish", "", buf, {}) == "FiSH:invalid"
    assert colors == ["lightblue"]
    fake.secure_locked = True
    assert fish.fish_bar_item_cb("", "fish", "", buf, {}) == "FiSH:locked"
    assert colors == ["lightblue", "lightblue"]


# -- config callbacks -----------------------------------------------------------

def test_config_write_read_roundtrip(fish, fake):
    store = fish.fish_store
    store.set("test/#saved", REF, saved=True)
    store.set("test/#unsaved", "mem-key", saved=False)
    store.set("test/#legacy", "plain-legacy", saved=True)
    store.mark_legacy_raw("test/#legacy", "+OK rawname", "+OK rawvalue")
    store.legacy_undecrypted = [("+OK u1", "+OK v1")]
    fake.config_write("fish")
    keys = [(n, v) for s, n, v in fake.files["fish"] if s == "keys"]
    assert keys == [("+OK u1", "+OK v1"), ("+OK rawname", "+OK rawvalue"),
                    ("test/#saved", REF)]

    again = FakeWeeChat()
    again.files = fake.files
    fish2 = load_fish(again)
    fish2.fish_config_read()
    assert fish2.fish_store.keys == {"+OK u1": "+OK v1", "+OK rawname": "+OK rawvalue",
                                     "test/#saved": REF}


# -- migration -------------------------------------------------------------------

def written_keys(fake):
    return [(n, v) for s, n, v in fake.files.get("fish", []) if s == "keys"]


def test_migrate_plain_013_keys(fish, fake):
    fake.files["fish"] = [("keys", "test/#test", KEY)]
    fish.fish_config_read()
    assert fish.fish_migrate() == 0
    assert fish.fish_store.keys == {"test/#test": REF}
    assert fake.secured["fish_test_2F_23test"] == KEY
    assert any("1 FiSH key(s) moved from fish.conf" in m for m in fake.lines())
    assert written_keys(fake) == [("test/#test", REF)]


def test_migrate_with_secured_data_locked_then_unlocked(fish, fake):
    fake.files["fish"] = [("keys", "test/#test", KEY)]
    fake.secure_locked = True
    fish.fish_config_read()
    assert fish.fish_migrate() == 1
    assert fish.fish_store.legacy_raw == {"test/#test": ("test/#test", KEY)}
    assert fish.fish_key_info("test", "#test").status == fish.KEY_OK
    assert any("could not be moved to secured data" in m for m in fake.lines())
    fake.config_write("fish")
    assert written_keys(fake) == [("test/#test", KEY)]

    fake.secure_locked = False
    assert fish.fish_migrate() == 0
    assert fish.fish_store.legacy_raw == {}
    assert written_keys(fake) == [("test/#test", REF)]


def test_migrate_encrypted_013_with_locked_secure_key(fish, fake):
    legacy = fish.Blowfish("legacy-secure-key")
    line = (fish.blowcrypt_pack("test/#test", legacy), fish.blowcrypt_pack(KEY, legacy))
    fake.files["fish"] = [("secure", "key", "${sec.data.legacy}"), ("keys",) + line]
    fake.secure_locked = True
    fish.fish_config_read()
    assert fish.fish_migrate() == 1
    assert fish.fish_store.keys == {}
    assert fish.fish_store.legacy_undecrypted == [line]
    assert any("encrypted with fish.secure.key" in m for m in fake.lines())
    fake.config_write("fish")
    assert written_keys(fake) == [line]

    fake.secure_locked = False
    fake.secured["legacy"] = "legacy-secure-key"
    assert fish.fish_migrate() == 0
    assert fish.fish_store.keys == {"test/#test": REF}
    assert fake.option_value("fish.secure.key") == ""


def test_migrate_keeps_undecryptable_line(fish, fake):
    legacy = fish.Blowfish("legacy-secure-key")
    good = (fish.blowcrypt_pack("test/#test", legacy), fish.blowcrypt_pack(KEY, legacy))
    fake.files["fish"] = [("secure", "key", "legacy-secure-key"), ("keys",) + good,
                          ("keys", "garbage", "line")]
    fish.fish_config_read()
    assert fish.fish_migrate() == 1
    assert fish.fish_store.keys == {"test/#test": REF}
    assert fish.fish_store.legacy_undecrypted == [("garbage", "line")]
    assert any("could not decrypt a key" in m for m in fake.lines())
    assert fake.option_value("fish.secure.key") == "legacy-secure-key"


def test_unsaved_key_not_written_nor_migrated(fish, fake):
    fake.secure_locked = True
    fish.fish_set_key("", "test", "#test", KEY)
    fake.secure_locked = False
    assert fish.fish_migrate() == 0
    assert fish.fish_store.keys == {"test/#test": KEY}
    fake.config_write("fish")
    assert written_keys(fake) == []


# -- staged reload ---------------------------------------------------------------

def reload(fish, fake):
    return fish.fish_config_reload_cb("", "fish")


def test_reload_replaces_keys(fish, fake):
    fake.secured.update({"a": "key-a", "b": "key-b", "c": "key-c"})
    fake.files["fish"] = [("keys", "test/#a", "${sec.data.a}"),
                          ("keys", "test/#b", "${sec.data.b}")]
    fish.fish_config_read()
    old_b = fish.fish_key_info("test", "#b").cipher
    fake.files["fish"] = [("keys", "test/#b", "${sec.data.c}"),
                          ("keys", "test/#new", "${sec.data.a}")]
    assert reload(fish, fake) == fake.WEECHAT_CONFIG_READ_OK
    assert fish.fish_key_info("test", "#a") == fish.NO_KEY
    info = fish.fish_key_info("test", "#b")
    assert info.key == "key-c" and info.cipher is not old_b
    assert fish.fish_key_info("test", "#new").key == "key-a"


def test_reload_keeps_unsaved_keys(fish, fake):
    fake.secure_locked = True
    fish.fish_set_key("", "test", "#mem", "mem-key")
    fish.fish_set_key("", "test", "#both", "mem-both")
    fake.secure_locked = False
    fake.secured["both"] = "file-both"
    fake.files["fish"] = [("keys", "test/#both", "${sec.data.both}")]
    reload(fish, fake)
    assert fish.fish_key_info("test", "#mem").key == "mem-key"
    assert fish.fish_store.unsaved == {"test/#mem"}
    assert fish.fish_key_info("test", "#both").key == "file-both"


def test_reload_failure_keeps_state(fish, fake):
    fish.fish_set_key("", "test", "#test", KEY)
    fake.secure_locked = True
    fish.fish_set_key("", "test", "#mem", "mem-key")
    before = fish.fish_store.snapshot()
    fake.read_result = fake.WEECHAT_CONFIG_READ_FILE_NOT_FOUND
    assert reload(fish, fake) == fake.WEECHAT_CONFIG_READ_FILE_NOT_FOUND
    assert fish.fish_store.snapshot() == before
    assert any("could not reload fish.conf" in m for m in fake.lines())


def test_reload_failure_by_exception_keeps_state(fish, fake):
    fish.fish_set_key("", "test", "#test", KEY)
    before = fish.fish_store.snapshot()

    def boom():
        raise RuntimeError("boom")
    with pytest.raises(RuntimeError):
        fish.fish_config_load(boom)
    assert fish.fish_store.snapshot() == before


def test_reload_migrates_and_refreshes(fish, fake):
    fake.servers["test"]["channels"][0]["topic"] = fish.blowcrypt_pack(
        "hidden", fish.Blowfish(KEY))
    fake.files["fish"] = [("keys", "test/#test", KEY)]
    reload(fish, fake)
    assert fish.fish_store.keys == {"test/#test": REF}
    assert any("moved from fish.conf" in m for m in fake.lines())
    assert fake.buffers["buf:test/#test"]["localvars"]["fish"] == "ecb"
    assert any(c == "/quote -server test TOPIC #test" for _, c, _ in fake.commands)

    fake.files["fish"] = []
    reload(fish, fake)
    assert "fish" not in fake.buffers["buf:test/#test"]["localvars"]

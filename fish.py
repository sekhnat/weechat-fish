# -*- coding: utf-8 -*-
#
# Copyright (C) 2017 Marcin Kurczewski <rr-@sakuya.pl>
# Copyright (C) 2017 Ricardo Ferreira <ricardo.sff@goatse.cx>
# Copyright (C) 2014 Charles Franklin <jakhead@gmail.com>
# Copyright (C) 2012 Markus Näsman <markus@botten.org>
# Copyright (C) 2011 David Flatz <david@upcs.at>
# Copyright (C) 2009 Bjorn Edstrom <be@bjrn.se>
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
#

#
# NOTE: Blowfish and DH1080 implementation is licenced under a different
# license:
#
# Copyright (c) 2009, Bjorn Edstrom <be@bjrn.se>
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#

#
# Suggestions, Bugs, ...?
# https://github.com/sekhnat/weechat-fish

#
# NOTE ABOUT DH1080:
# =================
#
# Diffie-Hellman key exchange assumes that you already have
# authenticated channels between Alice and Bob.  Which means that Alice
# has to be sure that she is really talking to Bob and not to any man in
# the middle.  But since the whole idea of FiSH is that you want to
# encrypt your communication on the IRC server whose operators you do
# not trust, there is no reliable way for Alice to tell if she really is
# talking to Bob.  It could also be some rogue IRC admin impersonating
# Bob with a fake hostname and ident or even doing a MITM attack on
# DH1080.  This means you can consider using DH1080 key exchange over
# IRC utterly broken in terms of security.
#

#
# This script has been adapted to use the original FiSH cipher
# that supports 72byte keys, instead of the incompatible pycrypto
# implementation.
#

SCRIPT_NAME = "fish"
SCRIPT_AUTHOR = "David Flatz <david@upcs.at>"
SCRIPT_VERSION = "0.15"
SCRIPT_LICENSE = "GPL3"
SCRIPT_DESC = "FiSH for weechat"
CONFIG_FILE_NAME = SCRIPT_NAME

import base64
import hashlib
import re
import struct
from collections import namedtuple
from os import urandom

try:
    import weechat
    import_ok = True
except ImportError:
    print("This script must be run under WeeChat.")
    print("Get WeeChat now at: https://weechat.org/")
    import_ok = False

#
# GLOBALS
#

# WeeChat 4.1.0: option type "enum"; 4.0.0: config_set_version
MIN_WEECHAT_VERSION = 0x04010000
CONFIG_VERSION = 2
SECURED_DATA_PREFIX = "${sec.data."

fish_config_file = None
fish_config_section = {}
fish_config_option = {}

# folded "server/nick" -> DH1080Ctx
fish_DH1080ctx = {}

# True if we have already announced that messages are encrypted
# False if user switched from encrypted to unencrypted
# {folded "server/target": True|False}
fish_encryption_tracker = {}

#
# HELPERS
#

class MalformedError(RuntimeError):
    pass

#
# CONFIG
#

def fish_config_reload_cb(data, config_file):
    """/reload fish: keys removed, changed or added in fish.conf apply."""
    rc = fish_config_load(lambda: weechat.config_reload(config_file))
    if rc == weechat.WEECHAT_CONFIG_READ_OK:
        fish_after_config_change()
    else:
        fish_error("", "could not reload %s.conf: keys are unchanged" % CONFIG_FILE_NAME)
    return rc


def fish_config_update_cb(data, config_file, version_read, data_read):
    # Nothing to convert in the file itself: 0.13 files (version 1) are read
    # as is and their keys are migrated to secured data after reading (see
    # fish_migrate). Version 2 stops older versions from reading the file:
    # they would use "${sec.data.…}" itself as key.
    # (Returning {} would set the value to NULL with WeeChat 4.10.)
    return data_read


def fish_config_keys_read_cb(data, config_file, section_name, option_name,
        value):
    fish_store.set_raw(option_name, value)
    return weechat.WEECHAT_CONFIG_OPTION_SET_OK_CHANGED


def fish_config_keys_write_cb(data, config_file, section_name):
    weechat.config_write_line(config_file, section_name, "")
    for raw_name, raw_value in fish_store.legacy_undecrypted:
        weechat.config_write_line(config_file, raw_name, raw_value)
    for name, value in sorted(fish_store.keys.items()):
        if name in fish_store.unsaved:
            continue
        if name in fish_store.legacy_raw:
            weechat.config_write_line(config_file, *fish_store.legacy_raw[name])
        else:
            weechat.config_write_line(config_file, name, value)

    return weechat.WEECHAT_RC_OK


def fish_config_init():
    global fish_config_file

    fish_config_file = weechat.config_new(CONFIG_FILE_NAME,
            "fish_config_reload_cb", "")
    if not fish_config_file:
        return False
    weechat.config_set_version(fish_config_file, CONFIG_VERSION,
                               "fish_config_update_cb", "")

    # look
    fish_config_section["look"] = weechat.config_new_section(fish_config_file,
        "look", 0, 0, "", "", "", "", "", "", "", "", "", "")
    if not fish_config_section["look"]:
        weechat.config_free(fish_config_file)
        return False

    fish_config_option["announce"] = weechat.config_new_option(
        fish_config_file, fish_config_section["look"], "announce",
        "boolean", "announce if messages are being encrypted or not", "", 0,
        0, "on", "on", 0, "", "", "", "", "", "")

    fish_config_option["announce_clear_on_buffer_close"] = weechat.config_new_option(
        fish_config_file, fish_config_section["look"], "announce_clear_on_buffer_close",
        "boolean", "clear encryption tracker on buffer close", "", 0,
        0, "on", "on", 0, "", "", "", "", "", "")

    fish_config_option["announce_wrong_key_type"] = weechat.config_new_option(
        fish_config_file, fish_config_section["look"], "announce_wrong_key_type",
        "boolean", "announce when messages are received with the wrong key type", "", 0,
        0, "on", "on", 0, "", "", "", "", "", "")

    fish_config_option["marker"] = weechat.config_new_option(
        fish_config_file, fish_config_section["look"], "marker",
        "string", "marker for important FiSH messages", "", 0, 0,
        "O<", "O<", 0, "", "", "", "", "", "")

    fish_config_option["mark_position"] = weechat.config_new_option(
        fish_config_file, fish_config_section["look"], "mark_position",
        "enum", "put marker for encrypted messages at start or end",
        "off|begin|end",
        0, 0, "off", "off", 0, "", "", "", "", "", "")

    fish_config_option["mark_encrypted"] = weechat.config_new_option(
        fish_config_file, fish_config_section["look"], "mark_encrypted",
        "string", "marker for encrypted messages", "", 0, 0,
        "*", "*", 0, "", "", "", "", "", "")

    # color
    fish_config_section["color"] = weechat.config_new_section(fish_config_file,
            "color", 0, 0, "", "", "", "", "", "", "", "", "", "")
    if not fish_config_section["color"]:
        weechat.config_free(fish_config_file)
        return False

    fish_config_option["alert"] = weechat.config_new_option(
        fish_config_file, fish_config_section["color"], "alert",
        "color", "color for important FiSH message markers", "", 0, 0,
        "lightblue", "lightblue", 0, "", "", "", "", "", "")

    # secure
    fish_config_section["secure"] = weechat.config_new_section(fish_config_file,
            "secure", 0, 0, "", "", "", "", "", "", "", "", "", "")
    if not fish_config_section["secure"]:
        weechat.config_free(fish_config_file)
        return False

    fish_config_option["key"] = weechat.config_new_option(
        fish_config_file, fish_config_section["secure"], "key",
        "string", "deprecated: key that encrypted the [keys] section of fish.conf "
        "before version 0.14, only used to migrate them to WeeChat secured data "
        "(see /blowkey migrate); it is cleared once the keys are migrated",
        "", 0, 0, "", "", 0, "", "", "", "", "", "")

    fish_config_option["dh1080_accept"] = weechat.config_new_option(
        fish_config_file, fish_config_section["secure"], "dh1080_accept",
        "enum", "DH1080 key exchanges started by others: always = accept them, "
        "also when they replace a key; new_only = only for nicks without a "
        "key; refuse = never (exchanges you start with /blowkey exchange "
        "always work)",
        "always|new_only|refuse",
        0, 0, "always", "always", 0, "", "", "", "", "", "")

    # keys
    fish_config_section["keys"] = weechat.config_new_section(fish_config_file,
        "keys", 0, 0,
        "fish_config_keys_read_cb", "",
        "fish_config_keys_write_cb", "", "",
        "", "", "", "", "")
    if not fish_config_section["keys"]:
        weechat.config_free(fish_config_file)
        return False

    return True


def fish_config_load(loader):
    """Read fish.conf with loader(), replacing the keys in fish_store.

    Keys only in memory (not saved, secured data was locked) are kept unless
    the file has a key with the same name. If loader() fails, the keys stay
    as they were.
    """
    store = fish_store
    backup = store.snapshot()
    unsaved = {name: store.keys[name] for name in store.unsaved}
    store.begin_load()
    try:
        rc = loader()
    except Exception:
        store.restore(backup)
        raise
    if rc != weechat.WEECHAT_CONFIG_READ_OK:
        store.restore(backup)
        return rc
    for name, key in unsaved.items():
        if name not in store.keys:
            store.set(name, key, saved=False)
    return rc


def fish_config_read():
    return fish_config_load(lambda: weechat.config_read(fish_config_file))


def fish_config_write():
    return weechat.config_write(fish_config_file)


##
## Blowfish and DH1080 Code:
##
#
# BLOWFISH
#
# Pure-Python Blowfish with the FiSH key schedule: keys of 1 to 72 bytes are
# accepted (the specification stops at 56 bytes; FiSH uses the whole P-array).
# This replaces the former blowfish.so (ctypes) and PyCryptodome, so the
# script is a single file without dependencies.
#

# Blowfish initial P-array and S-boxes (digits of pi), as in FiSH's blowfish.c
_BF_P = (
    0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344, 0xa4093822, 0x299f31d0,
    0x082efa98, 0xec4e6c89, 0x452821e6, 0x38d01377, 0xbe5466cf, 0x34e90c6c,
    0xc0ac29b7, 0xc97c50dd, 0x3f84d5b5, 0xb5470917, 0x9216d5d9, 0x8979fb1b,
)
_BF_S = (
    (
        0xd1310ba6, 0x98dfb5ac, 0x2ffd72db, 0xd01adfb7, 0xb8e1afed, 0x6a267e96,
        0xba7c9045, 0xf12c7f99, 0x24a19947, 0xb3916cf7, 0x0801f2e2, 0x858efc16,
        0x636920d8, 0x71574e69, 0xa458fea3, 0xf4933d7e, 0x0d95748f, 0x728eb658,
        0x718bcd58, 0x82154aee, 0x7b54a41d, 0xc25a59b5, 0x9c30d539, 0x2af26013,
        0xc5d1b023, 0x286085f0, 0xca417918, 0xb8db38ef, 0x8e79dcb0, 0x603a180e,
        0x6c9e0e8b, 0xb01e8a3e, 0xd71577c1, 0xbd314b27, 0x78af2fda, 0x55605c60,
        0xe65525f3, 0xaa55ab94, 0x57489862, 0x63e81440, 0x55ca396a, 0x2aab10b6,
        0xb4cc5c34, 0x1141e8ce, 0xa15486af, 0x7c72e993, 0xb3ee1411, 0x636fbc2a,
        0x2ba9c55d, 0x741831f6, 0xce5c3e16, 0x9b87931e, 0xafd6ba33, 0x6c24cf5c,
        0x7a325381, 0x28958677, 0x3b8f4898, 0x6b4bb9af, 0xc4bfe81b, 0x66282193,
        0x61d809cc, 0xfb21a991, 0x487cac60, 0x5dec8032, 0xef845d5d, 0xe98575b1,
        0xdc262302, 0xeb651b88, 0x23893e81, 0xd396acc5, 0x0f6d6ff3, 0x83f44239,
        0x2e0b4482, 0xa4842004, 0x69c8f04a, 0x9e1f9b5e, 0x21c66842, 0xf6e96c9a,
        0x670c9c61, 0xabd388f0, 0x6a51a0d2, 0xd8542f68, 0x960fa728, 0xab5133a3,
        0x6eef0b6c, 0x137a3be4, 0xba3bf050, 0x7efb2a98, 0xa1f1651d, 0x39af0176,
        0x66ca593e, 0x82430e88, 0x8cee8619, 0x456f9fb4, 0x7d84a5c3, 0x3b8b5ebe,
        0xe06f75d8, 0x85c12073, 0x401a449f, 0x56c16aa6, 0x4ed3aa62, 0x363f7706,
        0x1bfedf72, 0x429b023d, 0x37d0d724, 0xd00a1248, 0xdb0fead3, 0x49f1c09b,
        0x075372c9, 0x80991b7b, 0x25d479d8, 0xf6e8def7, 0xe3fe501a, 0xb6794c3b,
        0x976ce0bd, 0x04c006ba, 0xc1a94fb6, 0x409f60c4, 0x5e5c9ec2, 0x196a2463,
        0x68fb6faf, 0x3e6c53b5, 0x1339b2eb, 0x3b52ec6f, 0x6dfc511f, 0x9b30952c,
        0xcc814544, 0xaf5ebd09, 0xbee3d004, 0xde334afd, 0x660f2807, 0x192e4bb3,
        0xc0cba857, 0x45c8740f, 0xd20b5f39, 0xb9d3fbdb, 0x5579c0bd, 0x1a60320a,
        0xd6a100c6, 0x402c7279, 0x679f25fe, 0xfb1fa3cc, 0x8ea5e9f8, 0xdb3222f8,
        0x3c7516df, 0xfd616b15, 0x2f501ec8, 0xad0552ab, 0x323db5fa, 0xfd238760,
        0x53317b48, 0x3e00df82, 0x9e5c57bb, 0xca6f8ca0, 0x1a87562e, 0xdf1769db,
        0xd542a8f6, 0x287effc3, 0xac6732c6, 0x8c4f5573, 0x695b27b0, 0xbbca58c8,
        0xe1ffa35d, 0xb8f011a0, 0x10fa3d98, 0xfd2183b8, 0x4afcb56c, 0x2dd1d35b,
        0x9a53e479, 0xb6f84565, 0xd28e49bc, 0x4bfb9790, 0xe1ddf2da, 0xa4cb7e33,
        0x62fb1341, 0xcee4c6e8, 0xef20cada, 0x36774c01, 0xd07e9efe, 0x2bf11fb4,
        0x95dbda4d, 0xae909198, 0xeaad8e71, 0x6b93d5a0, 0xd08ed1d0, 0xafc725e0,
        0x8e3c5b2f, 0x8e7594b7, 0x8ff6e2fb, 0xf2122b64, 0x8888b812, 0x900df01c,
        0x4fad5ea0, 0x688fc31c, 0xd1cff191, 0xb3a8c1ad, 0x2f2f2218, 0xbe0e1777,
        0xea752dfe, 0x8b021fa1, 0xe5a0cc0f, 0xb56f74e8, 0x18acf3d6, 0xce89e299,
        0xb4a84fe0, 0xfd13e0b7, 0x7cc43b81, 0xd2ada8d9, 0x165fa266, 0x80957705,
        0x93cc7314, 0x211a1477, 0xe6ad2065, 0x77b5fa86, 0xc75442f5, 0xfb9d35cf,
        0xebcdaf0c, 0x7b3e89a0, 0xd6411bd3, 0xae1e7e49, 0x00250e2d, 0x2071b35e,
        0x226800bb, 0x57b8e0af, 0x2464369b, 0xf009b91e, 0x5563911d, 0x59dfa6aa,
        0x78c14389, 0xd95a537f, 0x207d5ba2, 0x02e5b9c5, 0x83260376, 0x6295cfa9,
        0x11c81968, 0x4e734a41, 0xb3472dca, 0x7b14a94a, 0x1b510052, 0x9a532915,
        0xd60f573f, 0xbc9bc6e4, 0x2b60a476, 0x81e67400, 0x08ba6fb5, 0x571be91f,
        0xf296ec6b, 0x2a0dd915, 0xb6636521, 0xe7b9f9b6, 0xff34052e, 0xc5855664,
        0x53b02d5d, 0xa99f8fa1, 0x08ba4799, 0x6e85076a,
    ),
    (
        0x4b7a70e9, 0xb5b32944, 0xdb75092e, 0xc4192623, 0xad6ea6b0, 0x49a7df7d,
        0x9cee60b8, 0x8fedb266, 0xecaa8c71, 0x699a17ff, 0x5664526c, 0xc2b19ee1,
        0x193602a5, 0x75094c29, 0xa0591340, 0xe4183a3e, 0x3f54989a, 0x5b429d65,
        0x6b8fe4d6, 0x99f73fd6, 0xa1d29c07, 0xefe830f5, 0x4d2d38e6, 0xf0255dc1,
        0x4cdd2086, 0x8470eb26, 0x6382e9c6, 0x021ecc5e, 0x09686b3f, 0x3ebaefc9,
        0x3c971814, 0x6b6a70a1, 0x687f3584, 0x52a0e286, 0xb79c5305, 0xaa500737,
        0x3e07841c, 0x7fdeae5c, 0x8e7d44ec, 0x5716f2b8, 0xb03ada37, 0xf0500c0d,
        0xf01c1f04, 0x0200b3ff, 0xae0cf51a, 0x3cb574b2, 0x25837a58, 0xdc0921bd,
        0xd19113f9, 0x7ca92ff6, 0x94324773, 0x22f54701, 0x3ae5e581, 0x37c2dadc,
        0xc8b57634, 0x9af3dda7, 0xa9446146, 0x0fd0030e, 0xecc8c73e, 0xa4751e41,
        0xe238cd99, 0x3bea0e2f, 0x3280bba1, 0x183eb331, 0x4e548b38, 0x4f6db908,
        0x6f420d03, 0xf60a04bf, 0x2cb81290, 0x24977c79, 0x5679b072, 0xbcaf89af,
        0xde9a771f, 0xd9930810, 0xb38bae12, 0xdccf3f2e, 0x5512721f, 0x2e6b7124,
        0x501adde6, 0x9f84cd87, 0x7a584718, 0x7408da17, 0xbc9f9abc, 0xe94b7d8c,
        0xec7aec3a, 0xdb851dfa, 0x63094366, 0xc464c3d2, 0xef1c1847, 0x3215d908,
        0xdd433b37, 0x24c2ba16, 0x12a14d43, 0x2a65c451, 0x50940002, 0x133ae4dd,
        0x71dff89e, 0x10314e55, 0x81ac77d6, 0x5f11199b, 0x043556f1, 0xd7a3c76b,
        0x3c11183b, 0x5924a509, 0xf28fe6ed, 0x97f1fbfa, 0x9ebabf2c, 0x1e153c6e,
        0x86e34570, 0xeae96fb1, 0x860e5e0a, 0x5a3e2ab3, 0x771fe71c, 0x4e3d06fa,
        0x2965dcb9, 0x99e71d0f, 0x803e89d6, 0x5266c825, 0x2e4cc978, 0x9c10b36a,
        0xc6150eba, 0x94e2ea78, 0xa5fc3c53, 0x1e0a2df4, 0xf2f74ea7, 0x361d2b3d,
        0x1939260f, 0x19c27960, 0x5223a708, 0xf71312b6, 0xebadfe6e, 0xeac31f66,
        0xe3bc4595, 0xa67bc883, 0xb17f37d1, 0x018cff28, 0xc332ddef, 0xbe6c5aa5,
        0x65582185, 0x68ab9802, 0xeecea50f, 0xdb2f953b, 0x2aef7dad, 0x5b6e2f84,
        0x1521b628, 0x29076170, 0xecdd4775, 0x619f1510, 0x13cca830, 0xeb61bd96,
        0x0334fe1e, 0xaa0363cf, 0xb5735c90, 0x4c70a239, 0xd59e9e0b, 0xcbaade14,
        0xeecc86bc, 0x60622ca7, 0x9cab5cab, 0xb2f3846e, 0x648b1eaf, 0x19bdf0ca,
        0xa02369b9, 0x655abb50, 0x40685a32, 0x3c2ab4b3, 0x319ee9d5, 0xc021b8f7,
        0x9b540b19, 0x875fa099, 0x95f7997e, 0x623d7da8, 0xf837889a, 0x97e32d77,
        0x11ed935f, 0x16681281, 0x0e358829, 0xc7e61fd6, 0x96dedfa1, 0x7858ba99,
        0x57f584a5, 0x1b227263, 0x9b83c3ff, 0x1ac24696, 0xcdb30aeb, 0x532e3054,
        0x8fd948e4, 0x6dbc3128, 0x58ebf2ef, 0x34c6ffea, 0xfe28ed61, 0xee7c3c73,
        0x5d4a14d9, 0xe864b7e3, 0x42105d14, 0x203e13e0, 0x45eee2b6, 0xa3aaabea,
        0xdb6c4f15, 0xfacb4fd0, 0xc742f442, 0xef6abbb5, 0x654f3b1d, 0x41cd2105,
        0xd81e799e, 0x86854dc7, 0xe44b476a, 0x3d816250, 0xcf62a1f2, 0x5b8d2646,
        0xfc8883a0, 0xc1c7b6a3, 0x7f1524c3, 0x69cb7492, 0x47848a0b, 0x5692b285,
        0x095bbf00, 0xad19489d, 0x1462b174, 0x23820e00, 0x58428d2a, 0x0c55f5ea,
        0x1dadf43e, 0x233f7061, 0x3372f092, 0x8d937e41, 0xd65fecf1, 0x6c223bdb,
        0x7cde3759, 0xcbee7460, 0x4085f2a7, 0xce77326e, 0xa6078084, 0x19f8509e,
        0xe8efd855, 0x61d99735, 0xa969a7aa, 0xc50c06c2, 0x5a04abfc, 0x800bcadc,
        0x9e447a2e, 0xc3453484, 0xfdd56705, 0x0e1e9ec9, 0xdb73dbd3, 0x105588cd,
        0x675fda79, 0xe3674340, 0xc5c43465, 0x713e38d8, 0x3d28f89e, 0xf16dff20,
        0x153e21e7, 0x8fb03d4a, 0xe6e39f2b, 0xdb83adf7,
    ),
    (
        0xe93d5a68, 0x948140f7, 0xf64c261c, 0x94692934, 0x411520f7, 0x7602d4f7,
        0xbcf46b2e, 0xd4a20068, 0xd4082471, 0x3320f46a, 0x43b7d4b7, 0x500061af,
        0x1e39f62e, 0x97244546, 0x14214f74, 0xbf8b8840, 0x4d95fc1d, 0x96b591af,
        0x70f4ddd3, 0x66a02f45, 0xbfbc09ec, 0x03bd9785, 0x7fac6dd0, 0x31cb8504,
        0x96eb27b3, 0x55fd3941, 0xda2547e6, 0xabca0a9a, 0x28507825, 0x530429f4,
        0x0a2c86da, 0xe9b66dfb, 0x68dc1462, 0xd7486900, 0x680ec0a4, 0x27a18dee,
        0x4f3ffea2, 0xe887ad8c, 0xb58ce006, 0x7af4d6b6, 0xaace1e7c, 0xd3375fec,
        0xce78a399, 0x406b2a42, 0x20fe9e35, 0xd9f385b9, 0xee39d7ab, 0x3b124e8b,
        0x1dc9faf7, 0x4b6d1856, 0x26a36631, 0xeae397b2, 0x3a6efa74, 0xdd5b4332,
        0x6841e7f7, 0xca7820fb, 0xfb0af54e, 0xd8feb397, 0x454056ac, 0xba489527,
        0x55533a3a, 0x20838d87, 0xfe6ba9b7, 0xd096954b, 0x55a867bc, 0xa1159a58,
        0xcca92963, 0x99e1db33, 0xa62a4a56, 0x3f3125f9, 0x5ef47e1c, 0x9029317c,
        0xfdf8e802, 0x04272f70, 0x80bb155c, 0x05282ce3, 0x95c11548, 0xe4c66d22,
        0x48c1133f, 0xc70f86dc, 0x07f9c9ee, 0x41041f0f, 0x404779a4, 0x5d886e17,
        0x325f51eb, 0xd59bc0d1, 0xf2bcc18f, 0x41113564, 0x257b7834, 0x602a9c60,
        0xdff8e8a3, 0x1f636c1b, 0x0e12b4c2, 0x02e1329e, 0xaf664fd1, 0xcad18115,
        0x6b2395e0, 0x333e92e1, 0x3b240b62, 0xeebeb922, 0x85b2a20e, 0xe6ba0d99,
        0xde720c8c, 0x2da2f728, 0xd0127845, 0x95b794fd, 0x647d0862, 0xe7ccf5f0,
        0x5449a36f, 0x877d48fa, 0xc39dfd27, 0xf33e8d1e, 0x0a476341, 0x992eff74,
        0x3a6f6eab, 0xf4f8fd37, 0xa812dc60, 0xa1ebddf8, 0x991be14c, 0xdb6e6b0d,
        0xc67b5510, 0x6d672c37, 0x2765d43b, 0xdcd0e804, 0xf1290dc7, 0xcc00ffa3,
        0xb5390f92, 0x690fed0b, 0x667b9ffb, 0xcedb7d9c, 0xa091cf0b, 0xd9155ea3,
        0xbb132f88, 0x515bad24, 0x7b9479bf, 0x763bd6eb, 0x37392eb3, 0xcc115979,
        0x8026e297, 0xf42e312d, 0x6842ada7, 0xc66a2b3b, 0x12754ccc, 0x782ef11c,
        0x6a124237, 0xb79251e7, 0x06a1bbe6, 0x4bfb6350, 0x1a6b1018, 0x11caedfa,
        0x3d25bdd8, 0xe2e1c3c9, 0x44421659, 0x0a121386, 0xd90cec6e, 0xd5abea2a,
        0x64af674e, 0xda86a85f, 0xbebfe988, 0x64e4c3fe, 0x9dbc8057, 0xf0f7c086,
        0x60787bf8, 0x6003604d, 0xd1fd8346, 0xf6381fb0, 0x7745ae04, 0xd736fccc,
        0x83426b33, 0xf01eab71, 0xb0804187, 0x3c005e5f, 0x77a057be, 0xbde8ae24,
        0x55464299, 0xbf582e61, 0x4e58f48f, 0xf2ddfda2, 0xf474ef38, 0x8789bdc2,
        0x5366f9c3, 0xc8b38e74, 0xb475f255, 0x46fcd9b9, 0x7aeb2661, 0x8b1ddf84,
        0x846a0e79, 0x915f95e2, 0x466e598e, 0x20b45770, 0x8cd55591, 0xc902de4c,
        0xb90bace1, 0xbb8205d0, 0x11a86248, 0x7574a99e, 0xb77f19b6, 0xe0a9dc09,
        0x662d09a1, 0xc4324633, 0xe85a1f02, 0x09f0be8c, 0x4a99a025, 0x1d6efe10,
        0x1ab93d1d, 0x0ba5a4df, 0xa186f20f, 0x2868f169, 0xdcb7da83, 0x573906fe,
        0xa1e2ce9b, 0x4fcd7f52, 0x50115e01, 0xa70683fa, 0xa002b5c4, 0x0de6d027,
        0x9af88c27, 0x773f8641, 0xc3604c06, 0x61a806b5, 0xf0177a28, 0xc0f586e0,
        0x006058aa, 0x30dc7d62, 0x11e69ed7, 0x2338ea63, 0x53c2dd94, 0xc2c21634,
        0xbbcbee56, 0x90bcb6de, 0xebfc7da1, 0xce591d76, 0x6f05e409, 0x4b7c0188,
        0x39720a3d, 0x7c927c24, 0x86e3725f, 0x724d9db9, 0x1ac15bb4, 0xd39eb8fc,
        0xed545578, 0x08fca5b5, 0xd83d7cd3, 0x4dad0fc4, 0x1e50ef5e, 0xb161e6f8,
        0xa28514d9, 0x6c51133c, 0x6fd5c7e7, 0x56e14ec4, 0x362abfce, 0xddc6c837,
        0xd79a3234, 0x92638212, 0x670efa8e, 0x406000e0,
    ),
    (
        0x3a39ce37, 0xd3faf5cf, 0xabc27737, 0x5ac52d1b, 0x5cb0679e, 0x4fa33742,
        0xd3822740, 0x99bc9bbe, 0xd5118e9d, 0xbf0f7315, 0xd62d1c7e, 0xc700c47b,
        0xb78c1b6b, 0x21a19045, 0xb26eb1be, 0x6a366eb4, 0x5748ab2f, 0xbc946e79,
        0xc6a376d2, 0x6549c2c8, 0x530ff8ee, 0x468dde7d, 0xd5730a1d, 0x4cd04dc6,
        0x2939bbdb, 0xa9ba4650, 0xac9526e8, 0xbe5ee304, 0xa1fad5f0, 0x6a2d519a,
        0x63ef8ce2, 0x9a86ee22, 0xc089c2b8, 0x43242ef6, 0xa51e03aa, 0x9cf2d0a4,
        0x83c061ba, 0x9be96a4d, 0x8fe51550, 0xba645bd6, 0x2826a2f9, 0xa73a3ae1,
        0x4ba99586, 0xef5562e9, 0xc72fefd3, 0xf752f7da, 0x3f046f69, 0x77fa0a59,
        0x80e4a915, 0x87b08601, 0x9b09e6ad, 0x3b3ee593, 0xe990fd5a, 0x9e34d797,
        0x2cf0b7d9, 0x022b8b51, 0x96d5ac3a, 0x017da67d, 0xd1cf3ed6, 0x7c7d2d28,
        0x1f9f25cf, 0xadf2b89b, 0x5ad6b472, 0x5a88f54c, 0xe029ac71, 0xe019a5e6,
        0x47b0acfd, 0xed93fa9b, 0xe8d3c48d, 0x283b57cc, 0xf8d56629, 0x79132e28,
        0x785f0191, 0xed756055, 0xf7960e44, 0xe3d35e8c, 0x15056dd4, 0x88f46dba,
        0x03a16125, 0x0564f0bd, 0xc3eb9e15, 0x3c9057a2, 0x97271aec, 0xa93a072a,
        0x1b3f6d9b, 0x1e6321f5, 0xf59c66fb, 0x26dcf319, 0x7533d928, 0xb155fdf5,
        0x03563482, 0x8aba3cbb, 0x28517711, 0xc20ad9f8, 0xabcc5167, 0xccad925f,
        0x4de81751, 0x3830dc8e, 0x379d5862, 0x9320f991, 0xea7a90c2, 0xfb3e7bce,
        0x5121ce64, 0x774fbe32, 0xa8b6e37e, 0xc3293d46, 0x48de5369, 0x6413e680,
        0xa2ae0810, 0xdd6db224, 0x69852dfd, 0x09072166, 0xb39a460a, 0x6445c0dd,
        0x586cdecf, 0x1c20c8ae, 0x5bbef7dd, 0x1b588d40, 0xccd2017f, 0x6bb4e3bb,
        0xdda26a7e, 0x3a59ff45, 0x3e350a44, 0xbcb4cdd5, 0x72eacea8, 0xfa6484bb,
        0x8d6612ae, 0xbf3c6f47, 0xd29be463, 0x542f5d9e, 0xaec2771b, 0xf64e6370,
        0x740e0d8d, 0xe75b1357, 0xf8721671, 0xaf537d5d, 0x4040cb08, 0x4eb4e2cc,
        0x34d2466a, 0x0115af84, 0xe1b00428, 0x95983a1d, 0x06b89fb4, 0xce6ea048,
        0x6f3f3b82, 0x3520ab82, 0x011a1d4b, 0x277227f8, 0x611560b1, 0xe7933fdc,
        0xbb3a792b, 0x344525bd, 0xa08839e1, 0x51ce794b, 0x2f32c9b7, 0xa01fbac9,
        0xe01cc87e, 0xbcc7d1f6, 0xcf0111c3, 0xa1e8aac7, 0x1a908749, 0xd44fbd9a,
        0xd0dadecb, 0xd50ada38, 0x0339c32a, 0xc6913667, 0x8df9317c, 0xe0b12b4f,
        0xf79e59b7, 0x43f5bb3a, 0xf2d519ff, 0x27d9459c, 0xbf97222c, 0x15e6fc2a,
        0x0f91fc71, 0x9b941525, 0xfae59361, 0xceb69ceb, 0xc2a86459, 0x12baa8d1,
        0xb6c1075e, 0xe3056a0c, 0x10d25065, 0xcb03a442, 0xe0ec6e0e, 0x1698db3b,
        0x4c98a0be, 0x3278e964, 0x9f1f9532, 0xe0d392df, 0xd3a0342b, 0x8971f21e,
        0x1b0a7441, 0x4ba3348c, 0xc5be7120, 0xc37632d8, 0xdf359f8d, 0x9b992f2e,
        0xe60b6f47, 0x0fe3f11d, 0xe54cda54, 0x1edad891, 0xce6279cf, 0xcd3e7e6f,
        0x1618b166, 0xfd2c1d05, 0x848fd2c5, 0xf6fb2299, 0xf523f357, 0xa6327623,
        0x93a83531, 0x56cccd02, 0xacf08162, 0x5a75ebb5, 0x6e163697, 0x88d273cc,
        0xde966292, 0x81b949d0, 0x4c50901b, 0x71c65614, 0xe6c6c7bd, 0x327a140a,
        0x45e1d006, 0xc3f27b9a, 0xc9aa53fd, 0x62a80f00, 0xbb25bfe2, 0x35bdd2f6,
        0x71126905, 0xb2040222, 0xb6cbcf7c, 0xcd769c2b, 0x53113ec0, 0x1640e3d3,
        0x38abbd60, 0x2547adf0, 0xba38209c, 0xf746ce76, 0x77afa1c5, 0x20756060,
        0x85cbfe4e, 0x8ae88dd8, 0x7aaaf9b0, 0x4cf9aa7e, 0x1948c25c, 0x02fb8a8c,
        0x01c36ae4, 0xd6ebe1f9, 0x90d4f869, 0xa65cdea0, 0x3f09252d, 0xc208e69f,
        0xb74e6132, 0xce77e25b, 0x578fdfe3, 0x3ac372e6,
    ),
)

_MASK32 = 0xFFFFFFFF


class _BlowfishCore:
    """Blowfish block cipher on (left, right) 32-bit halves."""

    __slots__ = ("p", "s0", "s1", "s2", "s3")

    def __init__(self, key):
        key = bytes(key[:72])
        if not key:
            raise ValueError("No key for encryption supplied.")
        p = list(_BF_P)
        n = len(key)
        j = 0
        for i in range(18):
            p[i] ^= (key[j] << 24 | key[(j + 1) % n] << 16
                     | key[(j + 2) % n] << 8 | key[(j + 3) % n])
            j = (j + 4) % n
        self.p = p
        self.s0, self.s1, self.s2, self.s3 = (list(s) for s in _BF_S)
        left = right = 0
        for i in range(0, 18, 2):
            left, right = self.encrypt(left, right)
            p[i], p[i + 1] = left, right
        for sbox in (self.s0, self.s1, self.s2, self.s3):
            for i in range(0, 256, 2):
                left, right = self.encrypt(left, right)
                sbox[i], sbox[i + 1] = left, right

    def encrypt(self, left, right):
        p, s0, s1, s2, s3 = self.p, self.s0, self.s1, self.s2, self.s3
        for i in range(0, 16, 2):
            left ^= p[i]
            right ^= p[i + 1] ^ ((((s0[left >> 24] + s1[(left >> 16) & 0xFF])
                                   & _MASK32) ^ s2[(left >> 8) & 0xFF])
                                 + s3[left & 0xFF]) & _MASK32
            left ^= ((((s0[right >> 24] + s1[(right >> 16) & 0xFF])
                       & _MASK32) ^ s2[(right >> 8) & 0xFF])
                     + s3[right & 0xFF]) & _MASK32
        left ^= p[16]
        right ^= p[17]
        return right, left

    def decrypt(self, left, right):
        p, s0, s1, s2, s3 = self.p, self.s0, self.s1, self.s2, self.s3
        for i in range(17, 1, -2):
            left ^= p[i]
            right ^= p[i - 1] ^ ((((s0[left >> 24] + s1[(left >> 16) & 0xFF])
                                   & _MASK32) ^ s2[(left >> 8) & 0xFF])
                                 + s3[left & 0xFF]) & _MASK32
            left ^= ((((s0[right >> 24] + s1[(right >> 16) & 0xFF])
                       & _MASK32) ^ s2[(right >> 8) & 0xFF])
                     + s3[right & 0xFF]) & _MASK32
        left ^= p[1]
        right ^= p[0]
        return right, left

    def encrypt_block(self, block):
        return struct.pack(">II", *self.encrypt(*struct.unpack(">II", block)))

    def decrypt_block(self, block):
        return struct.pack(">II", *self.decrypt(*struct.unpack(">II", block)))


_FISH_B64 = "./0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
_FISH_B64_INDEX = {c: i for i, c in enumerate(_FISH_B64)}


def decode_plaintext(raw):
    """Bytes of a decrypted message to str.

    Decrypted text never went through WeeChat's charset decoding, so text
    from clients not using UTF-8 falls back to latin-1 instead of being lost.
    A UTF-8 char cut at the end (message truncated by the server) is dropped
    when the rest of the text is UTF-8 with non-ASCII chars.
    """
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as err:
        if err.reason == "unexpected end of data":
            try:
                head = raw[:err.start].decode("utf-8")
                if not head.isascii():
                    return head
            except UnicodeDecodeError:
                pass
        return raw.decode("latin-1")


class Blowfish:
    MODE_ECB = 1
    MODE_CBC = 2

    def __init__(self, key):
        if not key:
            raise ValueError("No key for encryption supplied.")

        if key[0:4] == "cbc:":
            self.mode = Blowfish.MODE_CBC
            key = key[4:]
            keylimit = 56
        else:
            self.mode = Blowfish.MODE_ECB
            keylimit = 72

        # the user-visible key, without "cbc:" prefix (used to retry a
        # message with the other mode)
        self.key = key
        self.core = _BlowfishCore(key[:keylimit].encode("utf-8"))

    def decrypt(self, data):
        """
        Returns the ECB/CBC decrypted string, depending on the key type

        Expects the encrypted text (str, without "+OK " and for CBC without "*")
        Returns
            decrypted string
            boolean flag indicating whether the original ciphertext was broken or not
        """
        if self.mode == Blowfish.MODE_ECB:
            plaintext, broken = ecb_decrypt(self.core, data), False
        else:
            plaintext, broken = cbc_decrypt(self.core.decrypt_block,
                                            cbc_b64decode(data), 8)
        return decode_plaintext(plaintext), broken

    def encrypt(self, data):
        """
        Returns the ECB/CBC encrypted string, depending on the key type

        Expects bytes whose length is a multiple of 8 (see padto)
        """
        if self.mode == Blowfish.MODE_ECB:
            return ecb_encrypt(self.core, data)
        ciphertext = cbc_encrypt(self.core.encrypt_block, data, 8)
        return "*" + base64.b64encode(ciphertext).decode("ascii")


def blowcrypt_b64encode(s):
    """FiSH base64: 12 chars per 8 bytes, right half first, little-endian sextets."""
    res = []
    for i in range(0, len(s), 8):
        left, right = struct.unpack(">II", s[i:i + 8])
        for _ in range(6):
            res.append(_FISH_B64[right & 0x3F])
            right >>= 6
        for _ in range(6):
            res.append(_FISH_B64[left & 0x3F])
            left >>= 6
    return "".join(res)


def ecb_encrypt(core, data):
    """FiSH ECB, like encrypt_string() of FiSH's blowfish.c.

    Encryption stops at the first NUL byte; the last block is zero-padded.
    """
    data = data.split(b"\0", 1)[0]
    data = padto(data, 8)
    return blowcrypt_b64encode(b"".join(core.encrypt_block(data[i:i + 8])
                                        for i in range(0, len(data), 8)))


def ecb_decrypt(core, text):
    """FiSH ECB, like decrypt_string() of FiSH's blowfish.c.

    Groups of 12 chars; unknown chars count as 0, extra bits are dropped,
    the result ends at the first NUL byte.
    """
    out = []
    for i in range(0, len(text) - 11, 12):
        group = text[i:i + 12]
        right = left = 0
        for k in range(6):
            right |= _FISH_B64_INDEX.get(group[k], 0) << (k * 6)
            left |= _FISH_B64_INDEX.get(group[k + 6], 0) << (k * 6)
        left, right = core.decrypt(left & _MASK32, right & _MASK32)
        out.append(struct.pack(">II", left, right))
    return b"".join(out).split(b"\0", 1)[0]


def cbc_b64decode(s):
    """
        A padding-fixing base64-decode

        If incoming message was cut off, e.g. due to ircd message length limits
        this function will ensure it's padded to a valid length before performing
        the base64 decode that yields the raw ciphertext
    """
    if isinstance(s, str):
        s = s.encode("ascii", "ignore")
    s = s.rstrip(b"=")
    if len(s) % 4 == 1:
        # a single dangling char holds less than one byte: drop it
        s = s[:-1]
    return base64.b64decode(s + b"=" * (-len(s) % 4))


def padto(msg, length):
    """Pads 'msg' with zeroes until it's length is divisible by 'length'.
    If the length of msg is already a multiple of 'length', does nothing."""
    return msg + b"\x00" * (-len(msg) % length)


def xorstring(a, b, blocksize):
    """xor string a and b, both of length blocksize."""
    return bytes(x ^ y for x, y in zip(a[:blocksize], b[:blocksize]))


def cbc_encrypt(func, data, blocksize):
    """The CBC mode. The randomly generated IV is prefixed to the ciphertext.
    'func' is a function that encrypts data in ECB mode. 'data' is the
    plaintext. 'blocksize' is the block size of the cipher."""
    assert len(data) % blocksize == 0

    iv = urandom(blocksize)
    ciphertext = [iv]
    for i in range(0, len(data), blocksize):
        iv = func(xorstring(data[i:i + blocksize], iv, blocksize))
        ciphertext.append(iv)
    return b"".join(ciphertext)


def cbc_decrypt(func, data, blocksize):
    """See cbc_encrypt. Returns (plaintext, broken)."""
    broken = len(data) % blocksize != 0

    iv = data[0:blocksize]
    plaintext = []
    for i in range(blocksize, len(data) - blocksize + 1, blocksize):
        block = data[i:i + blocksize]
        plaintext.append(xorstring(func(block), iv, blocksize))
        iv = block
    return b"".join(plaintext), broken


def blowcrypt_pack(msg, cipher):
    """Encrypts msg (str or bytes) to "+OK <ciphertext>"."""
    if isinstance(msg, str):
        msg = msg.encode("utf-8")
    return '+OK ' + cipher.encrypt(padto(msg, 8))


def blowcrypt_unpack(msg, cipher, wrong_key_type=False):
    """
    Returns: str(message), bool(broken), bool(wrong_key_type)
    Returns
        decrypted string
        boolean flag indicating whether the original ciphertext was broken or not
        boolean flag returns True when a message prefix does not match the key type prefix
    """
    if not (msg.startswith('+OK ') or msg.startswith('mcps ')):
        raise ValueError
    _, rest = msg.split(' ', 1)
    if not rest:
        raise MalformedError

    if rest[0] == "*":
        if cipher.mode != Blowfish.MODE_CBC:
            return blowcrypt_unpack(msg, Blowfish("cbc:" + cipher.key),
                                    wrong_key_type=True)
        raw = rest[1:]
    else:
        if cipher.mode != Blowfish.MODE_ECB:
            return blowcrypt_unpack(msg, Blowfish(cipher.key),
                                    wrong_key_type=True)
        if len(rest) < 12:
            raise MalformedError
        raw = rest[:len(rest) - len(rest) % 12]

    try:
        plain, broken = cipher.decrypt(raw)
    except (ValueError, TypeError):
        raise MalformedError

    return plain.strip('\x00').replace('\n', ''), broken, wrong_key_type

#
# DH1080
#

g_dh1080 = 2
p_dh1080 = int('FBE1022E23D213E8ACFA9AE8B9DFAD'
               'A3EA6B7AC7A7B7E95AB5EB2DF85892'
               '1FEADE95E6AC7BE7DE6ADBAB8A783E'
               '7AF7A7FA6A2B7BEB1E72EAE2B72F9F'
               'A2BFB2A2EFBEFAC868BADB3E828FA8'
               'BADFADA3E4CC1BE7E8AFE85E9698A7'
               '83EB68FA07A77AB6AD7BEB618ACF9C'
               'A2897EB28A6189EFA07AB99A8A7FA9'
               'AE299EFA7BA66DEAFEFBEFBF0B7D8B', 16)
q_dh1080 = (p_dh1080 - 1) // 2


def dh1080_b64encode(s):
    """
    A non-standard base64-encode.

    Expects a bytestring as input
    Returns a utf-8 string as output
    """
    b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    d = [0] * len(s) * 2

    L = len(s) * 8
    m = 0x80
    i, j, k, t = 0, 0, 0, 0
    while i < L:
        if s[i >> 3] & m:
            t |= 1
        j += 1
        m >>= 1
        if not m:
            m = 0x80
        if not j % 6:
            d[k] = b64[t]
            t &= 0
            k += 1
        t <<= 1
        t %= 0x100
        #
        i += 1
    m = 5 - j % 6
    t <<= m
    t %= 0x100
    if m:
        d[k] = b64[t]
        k += 1
    d[k] = 0
    res = ''
    for q in d:
        if q == 0:
            break
        res += q
    return res


def dh1080_b64decode(s):
    """
    A non-standard base64-encode.

    Expects a utf-8 string as input
    Returns a bytestring as output
    """
    b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    buf = [0] * 256
    for i in range(64):
        buf[ord(b64[i])] = i

    L = len(s)
    if L < 2:
        raise ValueError
    for i in reversed(range(L - 1)):
        if buf[ord(s[i])] == 0:
            L -= 1
        else:
            break
    if L < 2:
        raise ValueError

    d = [0] * L
    i, k = 0, 0
    while True:
        i += 1
        if k + 1 < L:
            d[i - 1] = buf[ord(s[k])] << 2
            d[i - 1] %= 0x100
        else:
            break
        k += 1
        if k < L:
            d[i - 1] |= buf[ord(s[k])] >> 4
        else:
            break
        i += 1
        if k + 1 < L:
            d[i - 1] = buf[ord(s[k])] << 4
            d[i - 1] %= 0x100
        else:
            break
        k += 1
        if k < L:
            d[i - 1] |= buf[ord(s[k])] >> 2
        else:
            break
        i += 1
        if k + 1 < L:
            d[i - 1] = buf[ord(s[k])] << 6
            d[i - 1] %= 0x100
        else:
            break
        k += 1
        if k < L:
            d[i - 1] |= buf[ord(s[k])] % 0x100
        else:
            break
        k += 1
    return b''.join(map(bytearray, (d[0:i - 1],)))


def dh_validate_public(public, q, p):
    """See RFC 2631 section 2.1.5."""
    return 1 == pow(public, q, p)


class DH1080Ctx:
    """DH1080 context."""
    def __init__(self, cbc=False):
        self.public = 0
        self.private = 0
        self.secret = 0
        self.state = 0
        self.cbc = cbc

        bits = 1080
        while True:
            self.private = bytes2int(urandom(bits // 8))
            self.public = pow(g_dh1080, self.private, p_dh1080)
            if 2 <= self.public <= p_dh1080 - 1 and \
               dh_validate_public(self.public, q_dh1080, p_dh1080) == 1:
                break


def dh1080_pack(ctx):
    """."""
    cmd = None
    if ctx.state == 0:
        ctx.state = 1
        cmd = "DH1080_INIT "
    else:
        cmd = "DH1080_FINISH "
    reply = cmd + dh1080_b64encode(int2bytes(ctx.public))
    if ctx.cbc:
        reply += " CBC"
    return reply


def dh1080_parse(msg):
    cbc = False
    cmd, public_raw = msg.split(' ', 1)
    if ' ' in public_raw:
        raw_list = public_raw.split(' ')
        public_raw = raw_list[0]
        if raw_list[1] == "CBC":
            cbc = True
    return cmd, public_raw, cbc


def dh1080_peer_public(msg):
    """Returns (cmd, public, cbc) of a DH1080 message; MalformedError if invalid."""
    try:
        cmd, public_raw, cbc = dh1080_parse(msg)
        public = bytes2int(dh1080_b64decode(public_raw))
    except Exception:
        raise MalformedError
    if not 1 < public < p_dh1080:
        raise MalformedError
    # Not validated per RFC 2631 (see RFC 2785): no other DH1080
    # implementation checks it, so the key is used anyway.
    return cmd, public, cbc


def dh1080_unpack(msg, ctx):
    """."""
    if not msg.startswith("DH1080_"):
        raise ValueError

    if ctx.state == 0:
        if not msg.startswith("DH1080_INIT"):
            raise MalformedError
        ctx.state = 1
        cmd, public, cbc = dh1080_peer_public(msg)
        if cbc or cmd == "DH1080_INIT_CBC":
            ctx.cbc = True
    elif ctx.state == 1:
        if not msg.startswith("DH1080_FINISH "):
            raise MalformedError
        cmd, public, cbc = dh1080_peer_public(msg)
        ctx.cbc = cbc
    else:
        raise MalformedError

    ctx.secret = pow(public, ctx.private, p_dh1080)
    return True


def dh1080_secret(ctx):
    """."""
    if ctx.secret == 0:
        raise ValueError
    key = dh1080_b64encode(sha256(int2bytes(ctx.secret)))
    if ctx.cbc:
        key = "cbc:" + key
    return key


def bytes2int(b):
    """Variable length big endian to integer."""
    return int.from_bytes(b, "big")


def int2bytes(n):
    """Integer to variable length big endian."""
    return n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")


def sha256(s):
    """sha256"""
    return hashlib.sha256(s).digest()


##
##  END Blowfish and DH1080 Code
##
#
# OUTPUT
#

def fish_print(buffer, message, tags="no_log,notify_none"):
    """Print a line; by default it is never written to log files."""
    weechat.prnt_date_tags(buffer, 0, tags, message)


def fish_error(buffer, message):
    fish_print(buffer, "%s%s: %s" % (weechat.prefix("error"), SCRIPT_NAME, message))


def fish_alert(buffer, message):
    mark = "%s%s%s\t" % (
            weechat.color(weechat.config_color(fish_config_option["alert"])),
            weechat.config_string(fish_config_option["marker"]),
            weechat.color("chat"))

    fish_print(buffer, "%s%s" % (mark, message), "no_highlight,notify_none")


def fish_command(buffer, command, allowed):
    """Run a command, allowing only the commands listed (e.g. "mute,notice").

    Parts of these commands come from the network (nicks), so nothing else
    must be able to run.
    """
    return weechat.command_options(buffer, command, {"commands": allowed})

#
# IRC HELPERS
#

_CASEMAPPINGS = {
    "ascii": str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                           "abcdefghijklmnopqrstuvwxyz"),
    "strict-rfc1459": str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ[]\\",
                                    "abcdefghijklmnopqrstuvwxyz{}|"),
    "rfc1459": str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ[]\\^",
                             "abcdefghijklmnopqrstuvwxyz{}|~"),
}


def fish_fold(mapping, name):
    """Lower-case a nick/channel with a CASEMAPPING ("" means rfc1459).

    rfc1459 is the default of the IRC RFCs. Unknown mappings (e.g. rfc7613)
    use Unicode lower-casing.
    """
    table = _CASEMAPPINGS.get(mapping or "rfc1459")
    if table is None:
        return name.lower()
    return name.translate(table)


def fish_casemapping(server):
    """The server's CASEMAPPING (005), lower-case; "" if not known yet."""
    if not server:
        return ""
    return weechat.info_get("irc_server_isupport_value",
                            "%s,CASEMAPPING" % server).lower()


def fish_casefold(server, name):
    """Lower-case a nick/channel with the server's CASEMAPPING."""
    return fish_fold(fish_casemapping(server), name)


def fish_folded_target(server, target):
    return "%s/%s" % (server.lower(), fish_casefold(server, target))


def fish_is_self(server, nick):
    own = weechat.info_get("irc_nick", server)
    return bool(own) and fish_casefold(server, own) == fish_casefold(server, nick)


def fish_strip_statusmsg(server, target):
    """Channel of a STATUSMSG target ("@#chan" -> "#chan"), else target.

    Messages to "@#chan" are sent to the ops of #chan: they use its key.
    """
    prefixes = weechat.info_get("irc_server_isupport_value",
                                "%s,STATUSMSG" % server) or "@+"
    channel = target.lstrip(prefixes)
    if channel != target and channel and \
            weechat.info_get("irc_is_channel", "%s,%s" % (server, channel)) == "1":
        return channel
    return target


def fish_parse(server, message):
    """Parse an IRC message with WeeChat's parser (handles IRCv3 tags)."""
    return weechat.info_get_hashtable("irc_message_parse",
                                      {"message": message, "server": server})


def fish_param(parsed, index):
    return parsed.get("param%d" % index, "")


def fish_splice(message, pos, new_text):
    """Replace the text of an IRC message starting at byte offset pos."""
    raw = message.encode("utf-8")
    return (raw[:pos] + new_text.encode("utf-8")).decode("utf-8")


def fish_add_tag(message, tag):
    """Add an IRCv3 tag to a raw IRC message."""
    if message.startswith("@"):
        return "@%s;%s" % (tag, message[1:])
    return "@%s %s" % (tag, message)


def fish_is_ciphertext(text):
    """True if text is FiSH (+OK) or Mircryption (mcps) ciphertext."""
    return text.startswith("+OK ") or text.startswith("mcps ")


def fish_clean_plaintext(text):
    """Remove chars that would let decrypted text forge IRC protocol lines."""
    return text.replace("\r", "").replace("\n", "").replace("\0", "")

#
# KEYS
#

def fish_secure_name(name):
    """Name of the secured data holding the key of "server/target"."""
    out = []
    for char in name:
        if char.isascii() and (char.isalnum() or char == "-"):
            out.append(char)
        else:
            out.append("".join("_%02X" % b for b in char.encode("utf-8")))
    return "fish_" + "".join(out)


def fish_key_fingerprint(key):
    """Short identifier of a key, to compare keys without showing them.

    The first 8 hex digits of the SHA-256 of the key as stored (with its
    "cbc:" prefix). Not a secret, and too short to authenticate anything.
    """
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:8]


# status of a target's key (KeyInfo.status)
KEY_NONE = "none"          # no key
KEY_OK = "ok"              # usable key
KEY_LOCKED = "locked"      # in secured data that is locked (or missing)
KEY_INVALID = "invalid"    # stored, but not a usable key (e.g. "cbc:")

# name: name in KeyStore.keys; key: the key (None if locked);
# cipher: Blowfish (only for KEY_OK)
KeyInfo = namedtuple("KeyInfo", "name key cipher status")
NO_KEY = KeyInfo(None, None, None, KEY_NONE)


class KeyStore:
    """The FiSH keys and their bookkeeping (no WeeChat calls in here).

    keys: "server/target" (as written in fish.conf) -> stored value: a
        reference "${sec.data.fish_…}" or, for keys not saved yet or not
        migrated, the key itself.
    unsaved: names whose key is only in memory (secured data was locked).
    legacy_raw: names still stored the 0.13 way in fish.conf:
        name -> (raw name, raw value), written back as is.
    legacy_undecrypted: 0.13 lines that could not be decrypted at all
        (fish.secure.key locked): [(raw name, raw value)], not in keys.
    cyphers: name -> (key, Blowfish), only for valid keys, dropped when the
        name changes.
    """

    def __init__(self):
        self.keys = {}
        self.unsaved = set()
        self.legacy_raw = {}
        self.legacy_undecrypted = []
        self.cyphers = {}
        # server.lower() -> (casemapping, {folded target: name})
        self._fold_index = {}

    def _changed(self, name):
        self.cyphers.pop(name, None)
        self._fold_index.clear()

    def snapshot(self):
        """Copy of the state, for restore()."""
        return (dict(self.keys), set(self.unsaved), dict(self.legacy_raw),
                list(self.legacy_undecrypted))

    def restore(self, snapshot):
        keys, unsaved, legacy_raw, legacy_undecrypted = snapshot
        self.keys = dict(keys)
        self.unsaved = set(unsaved)
        self.legacy_raw = dict(legacy_raw)
        self.legacy_undecrypted = list(legacy_undecrypted)
        self.cyphers.clear()
        self._fold_index.clear()

    def begin_load(self):
        """Forget everything before fish.conf is read again."""
        self.restore(({}, set(), {}, []))

    def set_raw(self, name, value):
        """Store a value as read from fish.conf."""
        self.keys[name] = value
        self._changed(name)

    def names(self):
        return sorted(self.keys)

    def set(self, name, value, saved):
        """Store a key (reference or key); saved False: only in memory."""
        self.keys[name] = value
        if saved:
            self.unsaved.discard(name)
        else:
            self.unsaved.add(name)
        self.legacy_raw.pop(name, None)
        self._changed(name)

    def remove(self, name):
        """Remove a name; True if it had a key."""
        found = self.keys.pop(name, None) is not None
        self.unsaved.discard(name)
        self.legacy_raw.pop(name, None)
        self._changed(name)
        return found

    def mark_legacy_raw(self, name, raw_name, raw_value):
        """name keeps its 0.13 line in fish.conf (not migrated yet)."""
        self.legacy_raw[name] = (raw_name, raw_value)

    def is_secured(self, name):
        return self.keys[name].startswith(SECURED_DATA_PREFIX)

    def value(self, name, evaluate):
        """The key of a name, or None if it is in secured data not available.

        evaluate(reference) returns the secured data, or None/"".
        """
        value = self.keys[name]
        if value.startswith(SECURED_DATA_PREFIX):
            return evaluate(value) or None
        return value

    def find_name(self, server, target, mapping):
        """Name of the key for target on server, folded with mapping.

        Several names folding to the same target: the first one in keys
        wins. Stored targets are folded with the mapping of the server
        asked for, so the index of a server is rebuilt when its mapping
        changes (e.g. CASEMAPPING received after connecting).
        """
        server_key = server.lower()
        cached = self._fold_index.get(server_key)
        if cached is None or cached[0] != mapping:
            index = {}
            for name in self.keys:
                key_server, _, key_target = name.partition("/")
                if key_server.lower() == server_key:
                    index.setdefault(fish_fold(mapping, key_target), name)
            cached = (mapping, index)
            self._fold_index[server_key] = cached
        return cached[1].get(fish_fold(mapping, target))

    def resolve(self, server, target, mapping, evaluate):
        """KeyInfo of the key for target on server."""
        name = self.find_name(server, target, mapping)
        if name is None:
            return NO_KEY
        return self.resolve_name(name, evaluate)

    def resolve_name(self, name, evaluate):
        """KeyInfo of a name in keys."""
        key = self.value(name, evaluate)
        if key is None:
            return KeyInfo(name, None, None, KEY_LOCKED)
        cached = self.cyphers.get(name)
        if cached and cached[0] == key:
            return KeyInfo(name, key, cached[1], KEY_OK)
        try:
            cipher = Blowfish(key)
        except ValueError:
            return KeyInfo(name, key, None, KEY_INVALID)
        self.cyphers[name] = (key, cipher)
        return KeyInfo(name, key, cipher, KEY_OK)


fish_store = KeyStore()


def fish_eval_secured(reference):
    """Value of a "${sec.data.…}" reference, or None if not available."""
    return weechat.string_eval_expression(reference, {}, {}, {}) or None


def fish_key_name(server, target):
    """Name in fish_store of the key for target on server, or None."""
    return fish_store.find_name(server, target, fish_casemapping(server))


def fish_key_value(name):
    """The key of a name in fish_store, or None if secured data is locked."""
    return fish_store.value(name, fish_eval_secured)


def fish_key_info(server, target):
    """KeyInfo (status KEY_*) of the key for target on server."""
    return fish_store.resolve(server, target, fish_casemapping(server),
                              fish_eval_secured)


def fish_name_info(name):
    """KeyInfo (status KEY_*) of a name in fish_store."""
    return fish_store.resolve_name(name, fish_eval_secured)


def fish_store_secured(name, key):
    """Store a key in WeeChat secured data; returns the reference or None."""
    secname = fish_secure_name(name)
    fish_command("", "/mute /secure set %s %s" % (secname, key), "mute,secure")
    ref = "%s%s}" % (SECURED_DATA_PREFIX, secname)
    if weechat.string_eval_expression(ref, {}, {}, {}) != key:
        return None
    return ref


def fish_set_key(buffer, server, target, key):
    """Set the key for server/target. Returns False if it is only in memory."""
    name = fish_key_name(server, target) or "%s/%s" % (server, target)
    ref = fish_store_secured(name, key)
    fish_store.set(name, ref or key, saved=bool(ref))
    if not ref:
        fish_alert(buffer, "%sCould not save the key for %s/%s in secured "
                   "data%s: it is used until WeeChat quits. Unlock secured "
                   "data (/secure decrypt) and set it again to keep it." % (
                       weechat.color(weechat.config_color(fish_config_option["alert"])),
                       server, target, weechat.color("chat")))
    fish_config_write()
    fish_update_buffer(server, target)
    fish_refresh_topics(server, target)
    return bool(ref)


def fish_remove_key(server, target):
    name = fish_key_name(server, target)
    if name is None:
        return False
    if fish_store.is_secured(name):
        fish_command("", "/mute /secure del %s" % fish_secure_name(name),
                     "mute,secure")
    fish_store.remove(name)
    fish_config_write()
    fish_update_buffer(server, target)
    return True


def fish_legacy_cipher():
    """Cipher of the deprecated fish.secure.key: (configured, cipher or None)."""
    secure_key = weechat.config_string(fish_config_option["key"])
    if not secure_key:
        return False, None
    if secure_key.startswith("${"):
        secure_key = weechat.string_eval_expression(secure_key, {}, {}, {})
        if not secure_key:
            return True, None
    return True, Blowfish(secure_key)


def fish_migrate(buffer=""):
    """Move keys stored the 0.13 way (fish.conf) to WeeChat secured data.

    Returns the number of keys still waiting for migration.
    """
    store = fish_store
    configured, legacy = fish_legacy_cipher()
    if configured and legacy is None:
        # 0.13 encrypted fish.conf with a key from secured data that is
        # still locked: keep everything as is, untouched in fish.conf
        if not store.legacy_undecrypted:
            undecrypted = [(name, value) for name, value in store.keys.items()
                           if not value.startswith(SECURED_DATA_PREFIX)]
            for name, _ in undecrypted:
                store.remove(name)
            store.legacy_undecrypted = undecrypted
        fish_alert(buffer, "FiSH keys are encrypted with fish.secure.key, which "
                   "is in secured data that is still locked: run /secure decrypt, "
                   "then /blowkey migrate")
        return len(store.legacy_undecrypted)

    pending = list(store.legacy_undecrypted)
    store.legacy_undecrypted = []
    for name, value in list(store.keys.items()):
        if value.startswith(SECURED_DATA_PREFIX) or name in store.unsaved:
            continue
        pending.append(store.legacy_raw.get(name, (name, value)))
        store.remove(name)

    migrated = 0
    failed = []
    for raw_name, raw_value in pending:
        name, key = raw_name, raw_value
        if legacy is not None:
            try:
                name = blowcrypt_unpack(raw_name, legacy)[0]
                key = blowcrypt_unpack(raw_value, legacy)[0]
            except (ValueError, MalformedError):
                fish_error(buffer, "could not decrypt a key of fish.conf with "
                           "fish.secure.key, it is left as is")
                store.legacy_undecrypted.append((raw_name, raw_value))
                continue
        ref = fish_store_secured(name, key)
        if ref:
            store.set(name, ref, saved=True)
            migrated += 1
        else:
            # secured data locked: use the key now, keep the old line in
            # fish.conf (written instead of the key, see the write callback)
            store.set(name, key, saved=True)
            store.mark_legacy_raw(name, raw_name, raw_value)
            failed.append(name)

    remaining = len(failed) + len(store.legacy_undecrypted)
    if migrated:
        fish_alert(buffer, "%d FiSH key(s) moved from fish.conf to WeeChat secured "
                   "data (see /secure)" % migrated)
    if failed:
        fish_alert(buffer, "%d FiSH key(s) could not be moved to secured data "
                   "(locked?): run /secure decrypt, then /blowkey migrate" % len(failed))
    if remaining == 0 and configured:
        weechat.config_option_set(fish_config_option["key"], "", 1)
    if migrated or (remaining == 0 and configured):
        fish_config_write()
    return remaining

#
# BUFFERS AND BAR ITEM
#

def fish_buffer_target(buffer):
    """(server, target) of an IRC channel/private buffer, or (None, None)."""
    if weechat.buffer_get_string(buffer, "plugin") != "irc" or \
            weechat.buffer_get_string(buffer, "localvar_type") not in ("channel", "private"):
        return None, None
    return (weechat.buffer_get_string(buffer, "localvar_server"),
            weechat.buffer_get_string(buffer, "localvar_channel"))


def fish_buffer_state(buffer):
    """"ecb", "cbc", "locked", "invalid" or "" for a buffer."""
    server, target = fish_buffer_target(buffer)
    if not server:
        return ""
    info = fish_key_info(server, target)
    if info.status == KEY_NONE:
        return ""
    if info.status == KEY_OK:
        return "cbc" if info.cipher.mode == Blowfish.MODE_CBC else "ecb"
    return info.status


def fish_update_buffer_ptr(buffer):
    state = fish_buffer_state(buffer)
    if state:
        weechat.buffer_set(buffer, "localvar_set_fish", state)
    else:
        weechat.buffer_set(buffer, "localvar_del_fish", "")


def fish_update_buffer(server, target):
    buffer = weechat.info_get("irc_buffer", "%s,%s" % (server, target))
    if buffer:
        fish_update_buffer_ptr(buffer)
    weechat.bar_item_update("fish")


def fish_update_all_buffers():
    hdata = weechat.hdata_get("buffer")
    buffer = weechat.hdata_get_list(hdata, "gui_buffers")
    while buffer:
        if weechat.buffer_get_string(buffer, "plugin") == "irc":
            fish_update_buffer_ptr(buffer)
        buffer = weechat.hdata_move(hdata, buffer, 1)
    weechat.bar_item_update("fish")


def fish_refresh_topics(server=None, target=None):
    """Ask the server again for topics WeeChat holds still encrypted.

    Topics are decrypted only as they arrive: one received while fish.py was
    not loaded, while its key was locked in secured data or before the key
    was set stays "+OK ..." in WeeChat. The 332 reply to "TOPIC #chan" goes
    through fish_modifier_in_cb, which decrypts it.
    """
    hdata_server = weechat.hdata_get("irc_server")
    hdata_channel = weechat.hdata_get("irc_channel")
    folded = fish_folded_target(server, target) if server and target else None
    ptr_server = weechat.hdata_get_list(hdata_server, "irc_servers")
    while ptr_server:
        name = weechat.hdata_string(hdata_server, ptr_server, "name")
        if (server is None or name == server) and \
                weechat.hdata_integer(hdata_server, ptr_server, "is_connected"):
            ptr_channel = weechat.hdata_pointer(hdata_server, ptr_server, "channels")
            while ptr_channel:
                channel = weechat.hdata_string(hdata_channel, ptr_channel, "name")
                topic = weechat.hdata_string(hdata_channel, ptr_channel, "topic") or ""
                if weechat.hdata_integer(hdata_channel, ptr_channel, "type") == 0 \
                        and not weechat.hdata_integer(hdata_channel, ptr_channel, "part") \
                        and fish_is_ciphertext(topic) \
                        and (folded is None or fish_folded_target(name, channel) == folded) \
                        and fish_key_info(name, channel).status == KEY_OK:
                    fish_command("", "/quote -server %s TOPIC %s" % (name, channel),
                                 "quote")
                ptr_channel = weechat.hdata_move(hdata_channel, ptr_channel, 1)
        ptr_server = weechat.hdata_move(hdata_server, ptr_server, 1)


def fish_secure_decrypt_cb(data, buffer, command):
    # runs before /secure decrypt: look at the topics once it is done
    weechat.hook_timer(100, 0, 1, "fish_refresh_topics_timer_cb", "")
    return weechat.WEECHAT_RC_OK


def fish_refresh_topics_timer_cb(data, remaining_calls):
    fish_refresh_topics()
    return weechat.WEECHAT_RC_OK


def fish_bar_item_cb(data, item, window, buffer, extra_info):
    state = fish_buffer_state(buffer)
    if not state:
        return ""
    color = "default" if state in ("ecb", "cbc") else \
        weechat.config_color(fish_config_option["alert"])
    return "%sFiSH:%s" % (weechat.color(color), state)


def fish_buffer_opened_cb(data, signal, buffer):
    fish_update_buffer_ptr(buffer)
    return weechat.WEECHAT_RC_OK


def fish_bar_item_refresh_cb(data, signal, signal_data):
    weechat.bar_item_update("fish")
    return weechat.WEECHAT_RC_OK


def fish_buffer_closing_cb(data, signal, buffer):
    # ignore if announce or announce_clear_on_buffer_close is off
    if (not weechat.config_boolean(fish_config_option['announce']) or
        not weechat.config_boolean(fish_config_option['announce_clear_on_buffer_close'])):
        return weechat.WEECHAT_RC_OK

    server, target = fish_buffer_target(buffer)
    if server:
        fish_encryption_tracker.pop(fish_folded_target(server, target), None)

    return weechat.WEECHAT_RC_OK

#
# MARKER
#

def fish_mark(message):
    position = weechat.config_enum(fish_config_option["mark_position"])
    marker = weechat.config_string(fish_config_option["mark_encrypted"])
    if position == 1:
        return marker + message
    if position == 2:
        return message + marker
    return message


def fish_line_cb(data, line):
    """Add the marker to encrypted messages when they are displayed.

    Received messages were tagged by the irc_in2 modifiers (line tag
    irc_tag_fish=ecb|cbc). Own messages are displayed by WeeChat without
    going through the server, unless capability echo-message is enabled.
    """
    if weechat.config_enum(fish_config_option["mark_position"]) == 0:
        return {}
    tags = line.get("tags", "").split(",")
    encrypted = any(tag.startswith("irc_tag_fish=") for tag in tags)
    if not encrypted and "self_msg" in tags and \
            ("irc_privmsg" in tags or "irc_notice" in tags or "irc_action" in tags):
        server, target = fish_buffer_target(line.get("buffer", ""))
        if server and not weechat.info_get("irc_server_cap", "%s,echo-message" % server) == "1":
            encrypted = fish_key_info(server, target).cipher is not None
    if not encrypted:
        return {}
    return {"message": fish_mark(line.get("message", ""))}

#
# ANNOUNCEMENTS
#

def fish_get_target_buffer(buffer, server, nick):
    """
        Return current buffer or newly created one

        If we get a private message and there is no buffer yet, create one and
        jump back to the previous buffer
    """
    if buffer:
        return buffer
    if weechat.info_get("irc_is_nick", "%s,%s" % (server, nick)) == "1" \
            and not fish_is_self(server, nick):
        fish_command("", "/mute query -noswitch -server %s %s" % (server, nick),
                     "mute,query")
        buffer = weechat.info_get("irc_buffer", "%s,%s" % (server, nick))
    return buffer


def fish_target_buffer(server, target):
    buffer = weechat.info_get("irc_buffer", "%s,%s" % (server, target))
    return fish_get_target_buffer(buffer, server, target)


def fish_announce_encrypted(server, target):
    folded = fish_folded_target(server, target)
    if (not weechat.config_boolean(fish_config_option['announce']) or
        fish_encryption_tracker.get(folded, None) == True):
        return

    fish_alert(fish_target_buffer(server, target),
               "Messages to/from %s/%s are encrypted." % (server, target))

    fish_encryption_tracker[folded] = True


def fish_announce_unencrypted(server, target):
    folded = fish_folded_target(server, target)
    if (not weechat.config_boolean(fish_config_option['announce']) or
        fish_encryption_tracker.get(folded, None) == False):
        return

    fish_alert(fish_target_buffer(server, target),
               "Messages to/from %s/%s are %s*not*%s encrypted." % (
            server, target,
            weechat.color(weechat.config_color(fish_config_option["alert"])),
            weechat.color("chat")))

    fish_encryption_tracker[folded] = False


def fish_announce_broken(server, target):
    if not weechat.config_boolean(fish_config_option['announce']):
        return

    fish_alert(fish_target_buffer(server, target),
               "Message from %s/%s was not fully decrypted because it was cut off"
               % (server, target))


def fish_announce_wrong_key_type(server, target):
    if not weechat.config_boolean(fish_config_option['announce_wrong_key_type']):
        return

    fish_alert(fish_target_buffer(server, target),
               "Message from %s/%s does not match the key type set on this buffer"
               % (server, target))


def fish_announce_locked(server, target, sending):
    fish_alert(fish_target_buffer(server, target),
               "%sThe key for %s/%s is in secured data that is still locked%s: "
               "%s. Run /secure decrypt." % (
                   weechat.color(weechat.config_color(fish_config_option["alert"])),
                   server, target, weechat.color("chat"),
                   "message NOT sent" if sending else "message not decrypted"))


def fish_announce_invalid_key(server, target, sending):
    fish_alert(fish_target_buffer(server, target),
               "%sThe key for %s/%s is invalid%s: %s. Remove it with /blowkey "
               "remove or set a new one with /blowkey set." % (
                   weechat.color(weechat.config_color(fish_config_option["alert"])),
                   server, target, weechat.color("chat"),
                   "message NOT sent" if sending else "message not decrypted"))


def fish_announce_plaintext_topic(server, target):
    """Always shown: a plaintext topic on a channel with a key is a leak."""
    fish_alert(fish_target_buffer(server, target),
               "%sChannel %s/%s is encrypted but its topic is plaintext%s" % (
                   weechat.color(weechat.config_color(fish_config_option["alert"])),
                   server, target, weechat.color("chat")))

#
# INCOMING MESSAGES
#

def fish_decrypt_text(server, target, text, announce=True):
    """Decrypt a message text (+OK/mcps, optionally inside a CTCP ACTION).

    Returns (new_text, mode) or (None, None) if the text is left as is.
    """
    action = text.startswith("\x01ACTION ") and len(text) > 8
    body = text[8:].rstrip("\x01") if action else text
    if not fish_is_ciphertext(body):
        # plain notices and CTCP requests are not worth an announcement
        if announce and not (text.startswith("\x01") and not action):
            fish_announce_unencrypted(server, target)
        return None, None

    info = fish_key_info(server, target)
    if info.status == KEY_NONE:
        fish_announce_unencrypted(server, target)
        return None, None
    if info.status == KEY_LOCKED:
        fish_announce_locked(server, target, sending=False)
        return None, None
    if info.status == KEY_INVALID:
        fish_announce_invalid_key(server, target, sending=False)
        return None, None

    try:
        clean, broken, wrong_key_type = blowcrypt_unpack(body, info.cipher)
    except (ValueError, MalformedError):
        fish_alert(fish_target_buffer(server, target),
                   "Could not decrypt a message from %s/%s" % (server, target))
        return None, None
    clean = fish_clean_plaintext(clean)

    fish_announce_encrypted(server, target)
    if broken:
        fish_announce_broken(server, target)
    if wrong_key_type:
        fish_announce_wrong_key_type(server, target)

    mode = "cbc" if body.split(" ", 1)[1].startswith("*") else "ecb"
    if action:
        clean = "\x01ACTION %s\x01" % clean
    return clean, mode


def fish_dh1080_refusal(server, nick):
    """Why fish.secure.dh1080_accept refuses an exchange started by nick, or ""."""
    accept = weechat.config_enum(fish_config_option["dh1080_accept"])
    if accept == 2:
        return "fish.secure.dh1080_accept is refuse"
    if accept == 1 and fish_key_name(server, nick) is not None:
        return ("it would replace your key for this nick and "
                "fish.secure.dh1080_accept is new_only")
    return ""


def fish_dh1080_received(server, nick, text):
    """Handle a DH1080 key exchange notice from nick. Returns the new message."""
    target = "%s/%s" % (server, nick)
    folded = fish_folded_target(server, nick)
    buffer = fish_target_buffer(server, nick)

    if text.startswith("DH1080_FINISH ") and folded in fish_DH1080ctx:
        ctx = fish_DH1080ctx.pop(folded)
        try:
            dh1080_unpack(text, ctx)
            key = dh1080_secret(ctx)
        except (ValueError, MalformedError):
            fish_alert(buffer, "Key exchange with %s failed: invalid reply" % target)
            return ""
        msg = "Key exchange for %s successful" % target
        if ctx.cbc:
            msg += " (CBC mode)"
        fish_alert(buffer, msg)
        fish_set_key(buffer, server, nick, key)
        return ""

    if text.startswith("DH1080_INIT"):
        init = " ".join(text.split()[0:3])
        pending = fish_DH1080ctx.get(folded)
        if pending is not None:
            # Both sides started an exchange at the same time: answering
            # theirs and finishing ours would leave each side with another
            # key. The larger public value wins: its exchange goes on, the
            # other side drops its own and answers.
            try:
                theirs = dh1080_peer_public(init)[1]
            except MalformedError:
                fish_alert(buffer, "Key exchange initiated by %s failed: invalid key"
                           % target)
                return ""
            if pending.public > theirs:
                fish_alert(buffer, "Key exchange with %s: both sides started one, "
                           "waiting for the reply to ours" % target)
                return ""
            # their exchange replaces ours: accepted whatever dh1080_accept
            del fish_DH1080ctx[folded]
        else:
            refusal = fish_dh1080_refusal(server, nick)
            if refusal:
                fish_alert(buffer, "%sKey exchange initiated by %s refused%s: %s. "
                           "Run /blowkey exchange -server %s %s to exchange a key "
                           "yourself." % (
                               weechat.color(weechat.config_color(fish_config_option["alert"])),
                               target, weechat.color("chat"), refusal, server, nick))
                return ""

        ctx = DH1080Ctx()
        try:
            dh1080_unpack(init, ctx)
            key = dh1080_secret(ctx)
        except (ValueError, MalformedError):
            fish_alert(buffer, "Key exchange initiated by %s failed: invalid key" % target)
            return ""
        reply = dh1080_pack(ctx)

        name = fish_key_name(server, nick)
        old_key = fish_key_value(name) if name else None
        msg = "Key exchange initiated by %s. Key set." % target
        if ctx.cbc:
            msg += " (CBC mode)"
        fish_alert(buffer, msg)
        if name and old_key != key:
            fish_alert(buffer, "%sThe key for %s was REPLACED by this key exchange, "
                       "initiated by them%s" % (
                           weechat.color(weechat.config_color(fish_config_option["alert"])),
                           target, weechat.color("chat")))

        fish_command(buffer, "/mute notice -server %s %s %s" % (server, nick, reply),
                     "mute,notice")
        fish_set_key(buffer, server, nick, key)
        return ""

    return None


def fish_modifier_in_cb(data, modifier, server, string):
    """irc_in2_{privmsg,notice,topic,332}: decrypt received messages."""
    if not isinstance(string, str):
        return string
    parsed = fish_parse(server, string)
    command = parsed.get("command", "").upper()
    text = parsed.get("text", "")
    if parsed.get("pos_text", "-1") == "-1":
        return string

    if command in ("PRIVMSG", "NOTICE"):
        nick = parsed.get("nick", "")
        recipient = fish_param(parsed, 1)
        if fish_is_self(server, recipient):
            target = nick
            if command == "NOTICE" and text.startswith("DH1080_") and nick:
                new = fish_dh1080_received(server, nick, text)
                if new is not None:
                    return new
        else:
            # channel message, or own private message echoed by the server
            target = fish_strip_statusmsg(server, recipient)
    elif command == "TOPIC":
        target = fish_param(parsed, 1)
    elif command == "332":
        target = fish_param(parsed, 2)
    else:
        return string
    if not target:
        return string

    if text.startswith("DH1080_"):
        return string
    if command in ("TOPIC", "332"):
        if not text.strip():
            return string
        if not fish_is_ciphertext(text):
            if fish_key_name(server, target) is not None:
                fish_announce_plaintext_topic(server, target)
            return string
    clean, mode = fish_decrypt_text(server, target, text,
                                    announce=command != "NOTICE")
    if clean is None:
        return string

    if command in ("PRIVMSG", "NOTICE"):
        # the marker is added on display (fish_line_cb), from this tag
        return fish_add_tag(fish_splice(string, int(parsed["pos_text"]), clean),
                            "fish=%s" % mode)
    return fish_splice(string, int(parsed["pos_text"]), fish_mark(clean))

#
# OUTGOING MESSAGES
#

def fish_server_int(server, name, default):
    hdata = weechat.hdata_get("irc_server")
    ptr = weechat.hdata_get_list(hdata, "irc_servers")
    while ptr:
        if weechat.hdata_string(hdata, ptr, "name") == server:
            return weechat.hdata_integer(hdata, ptr, name) or default
        ptr = weechat.hdata_move(hdata, ptr, 1)
    return default


def fish_max_line_length(server):
    """Max length of a message without tags, CRLF included (default 512)."""
    option = weechat.config_get("irc.server.%s.split_msg_max_length" % server)
    if not option or weechat.config_option_is_null(option):
        option = weechat.config_get("irc.server_default.split_msg_max_length")
    length = weechat.config_integer(option) if option else 0
    return length if length > 0 else 512


def fish_prefix_length(server):
    """Length of the ":nick!user@host " prefix a server adds when relaying.

    The real user and host are not known: their maximum lengths are used.
    """
    nick = weechat.info_get("irc_nick", server)
    return 1 + len(nick.encode("utf-8")) + 1 \
        + fish_server_int(server, "user_max_length", 10) + 1 \
        + fish_server_int(server, "host_max_length", 63) + 1


def fish_relayed_length(server, raw_without_tags):
    """Length of a line (without IRCv3 tags) as relayed: prefix and CRLF."""
    return fish_prefix_length(server) + len(raw_without_tags.encode("utf-8")) + 2


def fish_line_fits(server, raw_without_tags):
    """True if a line (without IRCv3 tags) fits the server's line limit."""
    return fish_relayed_length(server, raw_without_tags) <= fish_max_line_length(server)


def fish_split_targets(target):
    """Targets of a PRIVMSG/NOTICE target parameter ("#a,#b" -> ["#a", "#b"]).

    Commas can't be part of a nick or a channel name.
    """
    return [t for t in target.split(",") if t]


def fish_ciphertext_length(cipher, size):
    """Length of the encrypted text (without "+OK ") for size plaintext bytes."""
    blocks = (size + 7) // 8
    if cipher.mode == Blowfish.MODE_ECB:
        return blocks * 12
    return 1 + 4 * ((8 + blocks * 8 + 2) // 3)


def fish_split_plaintext(text, max_bytes):
    """Split text in pieces of at most max_bytes UTF-8 bytes.

    Cuts preferably at a space in the second half of a piece, never inside a
    UTF-8 char.
    """
    pieces = []
    while len(text.encode("utf-8")) > max_bytes:
        size = 0
        cut = 0
        for i, char in enumerate(text):
            size += len(char.encode("utf-8"))
            if size > max_bytes:
                break
            cut = i + 1
        space = text.rfind(" ", 0, cut)
        if space > cut // 2:
            cut = space + 1
        pieces.append(text[:cut])
        text = text[cut:]
    pieces.append(text)
    return pieces


def fish_encrypt_lines(server, parsed, message, cipher, action):
    """Encrypt the text of an outgoing message into one or more raw lines."""
    # positions from irc_message_parse are byte offsets
    raw = message.encode("utf-8")
    pos_text = int(parsed["pos_text"])
    pos_command = max(0, int(parsed.get("pos_command", "0")))
    tags = raw[:pos_command].decode("utf-8")
    command_part = raw[pos_command:pos_text].decode("utf-8")
    if not command_part.endswith(":"):
        command_part += ":"
    text = parsed.get("text", "")
    body = text[8:].rstrip("\x01") if action else text

    budget = (fish_max_line_length(server) - 2 - fish_prefix_length(server)
              - len(command_part.encode("utf-8")) - len("+OK ")
              - (len("\x01ACTION \x01") if action else 0))
    max_bytes = max(8, budget // 12 * 8)
    while max_bytes > 8 and fish_ciphertext_length(cipher, max_bytes) > budget:
        max_bytes -= 8

    lines = []
    for i, piece in enumerate(fish_split_plaintext(body, max_bytes)):
        payload = blowcrypt_pack(piece, cipher)
        if action:
            payload = "\x01ACTION %s\x01" % payload
        line_tags = tags
        if i > 0 and "batch=" in tags:
            # inside a multiline batch: the piece continues the same line
            line_tags = "@draft/multiline-concat;" + tags[1:]
        lines.append(line_tags + command_part + payload)
    return "\n".join(lines)


def fish_multi_target_out(server, string, command, targets, clear_ok):
    """A PRIVMSG/NOTICE to several targets ("#a,#b"): refused if one has a key.

    One line can't be encrypted for some targets and not others; sending it
    in clear would leak it to the targets with a key.
    """
    for token in targets:
        target = fish_strip_statusmsg(server, token)
        if fish_key_name(server, target) is None:
            continue
        if clear_ok:
            return string
        # no query buffer is opened for a nick just to say this
        buffer = weechat.info_get("irc_buffer", "%s,%s" % (server, target)) \
            or weechat.current_buffer()
        fish_alert(buffer, "%sMulti-target message NOT sent%s: %s/%s has a FiSH key; "
                   "send to each target separately" % (
                       weechat.color(weechat.config_color(fish_config_option["alert"])),
                       weechat.color("chat"), server, target))
        return ""
    if command == "PRIVMSG":
        fish_announce_unencrypted(server, ",".join(targets))
    return string


def fish_modifier_out_cb(data, modifier, server, string):
    """irc_out_{privmsg,notice,topic}: encrypt sent messages.

    Called after WeeChat split the message (and wrapped multi-line messages
    in a BATCH: lines then start with "@batch=…"). The result may hold
    several lines separated by "\\n": WeeChat sends them separately.
    Fails closed: when a target has a key and the message can not be
    encrypted, nothing is sent.
    """
    if not isinstance(string, str):
        return string
    parsed = fish_parse(server, string)
    command = parsed.get("command", "").upper()
    target = fish_param(parsed, 1)
    if command not in ("PRIVMSG", "NOTICE", "TOPIC") or not target:
        return string
    if parsed.get("pos_text", "-1") == "-1":
        # TOPIC without text: just a query of the topic
        return string

    text = parsed.get("text", "")
    action = text.startswith("\x01ACTION ") and text.endswith("\x01")
    body = text[8:].rstrip("\x01") if action else text
    # sent as is also to a target with a key, like other FiSH clients do:
    # key exchanges, CTCP other than ACTION (VERSION, PING…), empty text
    clear_ok = (command == "NOTICE" and text.startswith("DH1080_")) or \
        (text.startswith("\x01") and not action) or not body

    if command != "TOPIC":
        targets = fish_split_targets(target)
        if len(targets) > 1:
            return fish_multi_target_out(server, string, command, targets, clear_ok)
        if targets:
            target = targets[0]  # "#chan," is "#chan"
        # the raw line keeps "@#chan" as recipient: only the text changes
        target = fish_strip_statusmsg(server, target)

    info = fish_key_info(server, target)
    if info.status == KEY_NONE:
        if command == "PRIVMSG":
            fish_announce_unencrypted(server, target)
        return string
    if clear_ok:
        return string

    if info.status == KEY_LOCKED:
        fish_announce_locked(server, target, sending=True)
        return ""
    if info.status == KEY_INVALID:
        fish_announce_invalid_key(server, target, sending=True)
        return ""
    cipher = info.cipher

    try:
        if command == "TOPIC":
            encrypted = fish_splice(string, int(parsed["pos_text"]),
                                    blowcrypt_pack(text, cipher))
        else:
            encrypted = fish_encrypt_lines(server, parsed, string, cipher, action)
    except Exception as err:
        fish_alert(fish_target_buffer(server, target),
                   "%sEncryption failed, message NOT sent%s (%s)" % (
                       weechat.color(weechat.config_color(fish_config_option["alert"])),
                       weechat.color("chat"), err))
        return ""

    if command == "TOPIC":
        # IRC has no multi-line topic: one cut by the server can't be decrypted
        pos_command = max(0, int(parsed.get("pos_command", "0")))
        wire = encrypted.encode("utf-8")[pos_command:].decode("utf-8")
        if not fish_line_fits(server, wire):
            fish_alert(fish_target_buffer(server, target),
                       "%sEncrypted topic is too long for %s%s (%d bytes, limit %d): "
                       "topic NOT set" % (
                           weechat.color(weechat.config_color(fish_config_option["alert"])),
                           server, weechat.color("chat"),
                           fish_relayed_length(server, wire), fish_max_line_length(server)))
            return ""

    fish_announce_encrypted(server, target)
    return encrypted

#
# COMMANDS
#

def fish_cmd_blowkey(data, buffer, args):
    tokens = [(m.group(0), m.start()) for m in re.finditer(r"\S+", args)]
    if not tokens:
        fish_list_keys(buffer)
        return weechat.WEECHAT_RC_OK

    subcommand = tokens[0][0]
    if subcommand == "list":
        return fish_cmd_list(buffer, [token for token, _ in tokens[1:]])

    server_name = None
    ecb = False
    i = 1
    while i < len(tokens) and tokens[i][0] in ("-server", "-ecb"):
        if tokens[i][0] == "-ecb":
            ecb = True
            i += 1
        elif i + 1 < len(tokens):
            server_name = tokens[i + 1][0]
            i += 2
        else:
            fish_error(buffer, "missing server name after -server")
            return weechat.WEECHAT_RC_ERROR
    positional = tokens[i:]

    if subcommand == "genkey":
        fish_print(buffer, "%s: genkey is deprecated: keys are now stored in "
                   "WeeChat secured data; protect them with /secure passphrase"
                   % SCRIPT_NAME)
        return weechat.WEECHAT_RC_OK

    if subcommand == "migrate":
        remaining = fish_migrate(buffer)
        if remaining == 0:
            fish_print(buffer, "%s: all keys are stored in secured data" % SCRIPT_NAME)
        return weechat.WEECHAT_RC_OK

    if subcommand == "doctor":
        return fish_cmd_doctor(buffer, server_name, ecb, positional)

    if subcommand not in ("set", "show", "remove", "exchange"):
        fish_error(buffer, "unknown subcommand \"%s\" (see /help blowkey)" % subcommand)
        return weechat.WEECHAT_RC_ERROR

    buffer_server, buffer_target = fish_buffer_target(buffer)
    if server_name is None:
        server_name = buffer_server or weechat.buffer_get_string(buffer, "localvar_server")
    if not server_name:
        fish_error(buffer, "no server: use -server <server> or run the command "
                   "in a buffer of the server")
        return weechat.WEECHAT_RC_ERROR

    buffer_type = weechat.buffer_get_string(buffer, "localvar_type")

    # target from the arguments, or the current channel/private buffer
    if subcommand == "set":
        if len(positional) == 1 and buffer_target:
            target, key = buffer_target, positional[0][0]
        elif len(positional) >= 2:
            target, key = positional[0][0], args[positional[1][1]:].strip()
        else:
            fish_error(buffer, "missing arguments: /blowkey set [-server <server>] "
                       "[<target>] <key>")
            return weechat.WEECHAT_RC_ERROR
    elif positional:
        target = positional[0][0]
    elif buffer_target and (subcommand != "exchange" or buffer_type == "private"):
        target = buffer_target
    else:
        fish_error(buffer, "missing target (%s)" % (
            "nick" if subcommand == "exchange" else "channel or nick"))
        return weechat.WEECHAT_RC_ERROR

    full_target = "%s/%s" % (server_name, target)

    if subcommand == "set":
        if fish_set_key(buffer, server_name, target, key):
            fish_print(buffer, "set key for %s (fingerprint %s)" % (
                full_target, fish_key_fingerprint(key)))
        return weechat.WEECHAT_RC_OK

    if subcommand == "show":
        name = fish_key_name(server_name, target)
        if name is None:
            fish_error(buffer, "could not find key for %s" % full_target)
            return weechat.WEECHAT_RC_ERROR
        info = fish_name_info(name)
        if info.status == KEY_LOCKED:
            fish_print(buffer, "key for %s is (locked in secured data)" % full_target)
            return weechat.WEECHAT_RC_OK
        # the key stays the last word of its line (scripts read it)
        fish_print(buffer, "fingerprint for %s: %s" % (
            full_target, fish_key_fingerprint(info.key)))
        fish_print(buffer, "key for %s is %s%s" % (
            full_target, info.key,
            " [invalid key]" if info.status == KEY_INVALID else ""))
        return weechat.WEECHAT_RC_OK

    if subcommand == "remove":
        if not fish_remove_key(server_name, target):
            fish_error(buffer, "could not find key for %s" % full_target)
            return weechat.WEECHAT_RC_ERROR
        fish_print(buffer, "removed key for %s" % full_target)
        return weechat.WEECHAT_RC_OK

    # exchange
    cbc_mode = not ecb
    fish_print(buffer, "Initiating %s DH1080 Exchange with %s" % (
        "CBC" if cbc_mode else "ECB", full_target))
    ctx = DH1080Ctx(cbc=cbc_mode)
    fish_DH1080ctx[fish_folded_target(server_name, target)] = ctx
    fish_command(buffer, "/mute -all notice -server %s %s %s" % (
        server_name, target, dh1080_pack(ctx)), "mute,notice")
    return weechat.WEECHAT_RC_OK


def fish_channel_topic(server, channel):
    """Topic WeeChat holds for a joined channel, or None."""
    hdata_server = weechat.hdata_get("irc_server")
    hdata_channel = weechat.hdata_get("irc_channel")
    folded = fish_folded_target(server, channel)
    ptr_server = weechat.hdata_get_list(hdata_server, "irc_servers")
    while ptr_server:
        name = weechat.hdata_string(hdata_server, ptr_server, "name")
        if name == server:
            ptr_channel = weechat.hdata_pointer(hdata_server, ptr_server, "channels")
            while ptr_channel:
                if weechat.hdata_integer(hdata_channel, ptr_channel, "type") == 0 and \
                        fish_folded_target(name, weechat.hdata_string(
                            hdata_channel, ptr_channel, "name")) == folded:
                    return weechat.hdata_string(hdata_channel, ptr_channel, "topic") or ""
                ptr_channel = weechat.hdata_move(hdata_channel, ptr_channel, 1)
        ptr_server = weechat.hdata_move(hdata_server, ptr_server, 1)
    return None


def fish_cmd_doctor(buffer, server_name, ecb, positional):
    """/blowkey doctor [-server <server>] [<target>]"""
    if ecb or len(positional) > 1:
        fish_error(buffer, "usage: /blowkey doctor [-server <server>] [<target>]")
        return weechat.WEECHAT_RC_ERROR
    buffer_server, buffer_target = fish_buffer_target(buffer)
    if server_name is None:
        server_name = buffer_server or weechat.buffer_get_string(buffer, "localvar_server")
    if positional:
        if not server_name:
            fish_error(buffer, "no server: use -server <server> or run the command "
                       "in a buffer of the server")
            return weechat.WEECHAT_RC_ERROR
        target = positional[0][0]
    elif buffer_target and server_name == buffer_server:
        target = buffer_target
    else:
        target = None
    fish_doctor(buffer, server_name, target)
    return weechat.WEECHAT_RC_OK


def fish_doctor(buffer, server=None, target=None):
    """Explain the state of the keys (and of a target), without the keys."""
    store = fish_store
    out = []
    out.append("\tFiSH %s doctor: WeeChat %s (FiSH requires >= 4.1)" % (
        SCRIPT_VERSION, weechat.info_get("version", "")))

    counts = {"ecb": 0, "cbc": 0, KEY_LOCKED: 0, KEY_INVALID: 0}
    invalid = []
    for name in store.names():
        info = fish_name_info(name)
        if info.status == KEY_OK:
            counts["cbc" if info.cipher.mode == Blowfish.MODE_CBC else "ecb"] += 1
        else:
            counts[info.status] += 1
            if info.status == KEY_INVALID:
                invalid.append(info)
    problems = 0
    out.append("Keys: %d total (%d ecb, %d cbc, %d locked, %d invalid, %d not saved, "
               "%d not migrated)" % (
                   len(store.keys), counts["ecb"], counts["cbc"], counts[KEY_LOCKED],
                   counts[KEY_INVALID], len(store.unsaved), len(store.legacy_raw)))
    if counts[KEY_LOCKED]:
        problems += 1
        out.append("%d key(s) are in secured data that is not available (locked or "
                   "missing): run /secure decrypt <passphrase>, or set the key again"
                   % counts[KEY_LOCKED])
    for info in invalid:
        problems += 1
        out.append("invalid key: %s (fingerprint %s): remove it with /blowkey remove "
                   "or set a new key with /blowkey set" % (
                       info.name, fish_key_fingerprint(info.key)))
    if store.unsaved:
        problems += 1
        out.append("%d key(s) only in memory, lost when WeeChat quits: unlock secured "
                   "data (/secure decrypt) and set them again" % len(store.unsaved))
    if store.legacy_raw:
        problems += 1
        out.append("%d key(s) not migrated to secured data yet: run /secure decrypt, "
                   "then /blowkey migrate" % len(store.legacy_raw))
    if store.legacy_undecrypted:
        problems += 1
        out.append("%d key(s) still encrypted with fish.secure.key (locked): /secure "
                   "decrypt, then /blowkey migrate" % len(store.legacy_undecrypted))
    if weechat.config_string(fish_config_option["key"]):
        out.append("fish.secure.key is set (deprecated): it is cleared once all keys "
                   "are migrated")
    out.append("Pending DH1080 exchange(s): %d" % len(fish_DH1080ctx))
    for folded, ctx in sorted(fish_DH1080ctx.items()):
        out.append("  %s (%s)" % (folded, "CBC" if ctx.cbc else "ECB"))
    if not problems:
        out.append("No problems found with the keys")

    if server and target:
        info = fish_key_info(server, target)
        if info.status == KEY_OK:
            status = "cbc" if info.cipher.mode == Blowfish.MODE_CBC else "ecb"
        else:
            status = "no key" if info.status == KEY_NONE else info.status
        out.append("Target %s/%s: %s" % (server, target, status))
        if info.name:
            details = []
            if info.key is not None:
                details.append("fingerprint %s" % fish_key_fingerprint(info.key))
            if info.name in store.unsaved:
                details.append("in memory only (not saved)")
            elif info.name in store.legacy_raw:
                details.append("in fish.conf (not migrated)")
            elif store.is_secured(info.name):
                details.append("in secured data")
            if info.name != "%s/%s" % (server, target):
                details.append("set for %s" % info.name)
            out.append("  " + ", ".join(details))
        out.append("  CASEMAPPING %s" % (fish_casemapping(server) or "rfc1459 (default)"))
        out.append("  Pending exchange: %s" % (
            "yes" if fish_folded_target(server, target) in fish_DH1080ctx else "no"))
        if info.status == KEY_OK:
            topic = fish_channel_topic(server, target)
            if topic and topic.strip() and not fish_is_ciphertext(topic):
                out.append("  Topic is plaintext (not encrypted)")

    for line in out:
        fish_print(buffer, line)


def fish_cmd_list(buffer, words):
    """/blowkey list [-server <server>] [-show], options in any order."""
    server_name = None
    show = False
    i = 0
    while i < len(words):
        if words[i] == "-show":
            show = True
            i += 1
        elif words[i] == "-server" and i + 1 < len(words):
            server_name = words[i + 1]
            i += 2
        else:
            fish_error(buffer, "usage: /blowkey list [-server <server>] [-show]")
            return weechat.WEECHAT_RC_ERROR
    fish_list_keys(buffer, server_name, show)
    return weechat.WEECHAT_RC_OK


def fish_list_keys(buffer, filterOnServer=None, show=False):
    """Print the keys: hidden (fingerprint only) unless show is True."""
    fish_print(buffer, "\tFiSH Keys: form target(server): key")

    names = [name for name in fish_store.names()
             if not filterOnServer or
             name.partition("/")[0].lower() == filterOnServer.lower()]
    if not names and not fish_store.legacy_undecrypted:
        fish_print(buffer, "NO KEYS!\n")
        return

    for name in names:
        server, _, nick = name.partition("/")
        info = fish_name_info(name)
        notes = []
        if info.status == KEY_LOCKED:
            shown = "(locked in secured data)"
        elif show:
            shown = "%s (fingerprint %s)" % (info.key, fish_key_fingerprint(info.key))
            if info.status == KEY_INVALID:
                notes.append("invalid")
        else:
            shown = "(%s, fingerprint %s)" % (
                "invalid" if info.status == KEY_INVALID else "hidden",
                fish_key_fingerprint(info.key))
        if name in fish_store.unsaved:
            notes.append("not saved")
        if name in fish_store.legacy_raw:
            notes.append("not migrated")
        fish_print(buffer, "\t%s(%s): %s%s" % (
            nick, server, shown, " [%s]" % ", ".join(notes) if notes else ""))
    if fish_store.legacy_undecrypted:
        fish_print(buffer, "\t%d key(s) still encrypted with fish.secure.key "
                   "(locked): /secure decrypt, then /blowkey migrate"
                   % len(fish_store.legacy_undecrypted))


def fish_after_config_change():
    """After fish.conf was read: migrate keys, refresh buffers and topics."""
    fish_migrate()
    fish_update_all_buffers()
    fish_refresh_topics()


def fish_unload_cb():
    fish_config_write()

    return weechat.WEECHAT_RC_OK

#
# MAIN
#

def fish_main():
    version = int(weechat.info_get("version_number", "") or 0)
    if version < MIN_WEECHAT_VERSION:
        weechat.prnt("", "%s%s: WeeChat >= 4.1.0 is required, the script is "
                     "not active" % (weechat.prefix("error"), SCRIPT_NAME))
        return

    if not fish_config_init():
        return
    fish_config_read()

    weechat.hook_command("blowkey", "Manage FiSH keys",
            "list [-server <server>] [-show]"
            " || set [-server <server>] [<target>] <key>"
            " || remove [-server <server>] [<target>]"
            " || show [-server <server>] [<target>]"
            " || exchange [-server <server>] [-ecb] [<nick>]"
            " || migrate"
            " || doctor [-server <server>] [<target>]",
            "    list: list keys, hidden (also without arguments); -show "
            "reveals them\n"
            "     set: set the key for a channel or nick; a key starting with "
            "\"cbc:\" uses CBC mode, otherwise ECB\n"
            "  remove: remove a key\n"
            "    show: show a key and its fingerprint\n"
            "exchange: DH1080 key exchange with <nick> (CBC mode, -ecb for the "
            "old ECB style)\n"
            " migrate: move keys still stored in fish.conf (FiSH < 0.14) to "
            "WeeChat secured data\n"
            "  doctor: explain the state of the keys and of a target (default: "
            "the current buffer), without showing keys\n"
            "  target: channel or nick; default is the current buffer\n"
            "\n"
            "Keys are stored in WeeChat secured data (see /help secure): set a "
            "passphrase with /secure passphrase, otherwise sec.conf is plain "
            "text. Lines displaying keys are never written in log files. A key "
            "typed in /blowkey set is visible in the input line (and may stay in "
            "the input history).\n"
            "\n"
            "A fingerprint (8 hex digits, the start of the key's SHA-256) tells "
            "keys apart without showing them; it is too short to prove anything "
            "about who holds the key.\n"
            "\n"
            "DH1080 key exchanges started by others are accepted automatically, "
            "also when they replace a key; to accept them only for nicks "
            "without a key, or never: /set fish.secure.dh1080_accept "
            "new_only|refuse. Please read the source for a note about the "
            "security of DH1080.\n"
            "\n"
            "Bar item \"fish\" shows the encryption of the current buffer "
            "(ecb, cbc, locked or invalid), also in buffer local variable "
            "\"fish\".\n"
            "\n"
            "Examples:\n"
            "  /blowkey set -server libera #blowfish key\n"
            "  /blowkey set cbc:key\n"
            "  /blowkey remove #blowfish\n"
            "  /blowkey show -server libera nick\n"
            "  /blowkey list -server libera -show\n"
            "  /blowkey exchange nick\n"
            "  /blowkey doctor",
            "list -server %(irc_servers) -show"
            " || list -show -server %(irc_servers)"
            " || set -server %(irc_servers) %(irc_channel)|%(nicks)"
            " || set %(irc_channel)|%(nicks)|-server"
            " || remove -server %(irc_servers) %(irc_channel)|%(nicks)"
            " || remove %(irc_channel)|%(nicks)|-server"
            " || show -server %(irc_servers) %(irc_channel)|%(nicks)"
            " || show %(irc_channel)|%(nicks)|-server"
            " || exchange -server %(irc_servers) -ecb|%(nicks)"
            " || exchange -ecb|%(nicks)|-server"
            " || migrate"
            " || doctor -server %(irc_servers) %(irc_channel)|%(nicks)"
            " || doctor %(irc_channel)|%(nicks)|-server",
            "fish_cmd_blowkey", "")

    for command in ("privmsg", "notice", "topic", "332"):
        weechat.hook_modifier("irc_in2_%s" % command, "fish_modifier_in_cb", "")
    for command in ("privmsg", "notice", "topic"):
        weechat.hook_modifier("irc_out_%s" % command, "fish_modifier_out_cb", "")
    weechat.hook_line("", "irc.*", "", "fish_line_cb", "")
    weechat.hook_signal("buffer_closing", "fish_buffer_closing_cb", "")
    weechat.hook_signal("buffer_opened", "fish_buffer_opened_cb", "")
    for signal in ("buffer_switch", "window_switch"):
        weechat.hook_signal(signal, "fish_bar_item_refresh_cb", "")
    weechat.bar_item_new("(extra)fish", "fish_bar_item_cb", "")
    weechat.hook_command_run("/secure decrypt*", "fish_secure_decrypt_cb", "")

    fish_after_config_change()


if (__name__ == "__main__" and import_ok and
        weechat.register(SCRIPT_NAME, SCRIPT_AUTHOR, SCRIPT_VERSION,
            SCRIPT_LICENSE, SCRIPT_DESC, "fish_unload_cb", "")):
    fish_main()

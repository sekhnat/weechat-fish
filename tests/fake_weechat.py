"""A small stand-in for WeeChat's Python API, to unit test fish.py.

Only the functions fish.py uses exist; anything else raises AttributeError,
so new WeeChat calls in fish.py show up as test failures until the fake
learns them. The end-to-end tests in tests/e2e/ remain the reference for
real WeeChat behavior.
"""

import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FISH_PATH = os.path.join(os.path.dirname(HERE), "fish.py")

_SECURED_RE = re.compile(r"^\$\{sec\.data\.([^}]*)\}$")


def parse_irc_message(message):
    """Parse a raw IRC line like WeeChat's irc_message_parse.

    Positions are byte offsets in the UTF-8 encoded line, as strings; "-1"
    when absent.
    """
    raw = message.encode("utf-8")
    out = {"tags": "", "nick": "", "user": "", "host": "", "command": "",
           "text": "", "pos_command": "-1", "pos_text": "-1", "num_params": "0"}
    pos = 0

    def skip_spaces(p):
        while p < len(raw) and raw[p:p + 1] == b" ":
            p += 1
        return p

    if raw.startswith(b"@"):
        end = raw.find(b" ")
        if end < 0:
            return out
        out["tags"] = raw[1:end].decode("utf-8")
        pos = skip_spaces(end)
    if raw[pos:pos + 1] == b":":
        end = raw.find(b" ", pos)
        if end < 0:
            return out
        prefix = raw[pos + 1:end].decode("utf-8")
        nick, _, rest = prefix.partition("!")
        user, _, host = rest.partition("@")
        out.update(nick=nick, user=user, host=host)
        pos = skip_spaces(end)
    if pos >= len(raw):
        return out
    out["pos_command"] = str(pos)
    end = raw.find(b" ", pos)
    if end < 0:
        end = len(raw)
    out["command"] = raw[pos:end].decode("utf-8")
    pos = end

    params = []
    while True:
        pos = skip_spaces(pos)
        if pos >= len(raw):
            break
        if raw[pos:pos + 1] == b":":
            out["pos_text"] = str(pos + 1)
            text = raw[pos + 1:].decode("utf-8")
            out["text"] = text
            params.append(text)
            break
        end = raw.find(b" ", pos)
        if end < 0:
            end = len(raw)
        params.append(raw[pos:end].decode("utf-8"))
        if end == len(raw) and len(params) > 1:
            # last middle parameter without ":" is the text too
            out["pos_text"] = str(pos)
            out["text"] = params[-1]
        pos = end
    out["num_params"] = str(len(params))
    for i, param in enumerate(params, 1):
        out["param%d" % i] = param
    return out


class FakeWeeChat:
    WEECHAT_RC_OK = 0
    WEECHAT_RC_OK_EAT = 1
    WEECHAT_RC_ERROR = -1
    WEECHAT_CONFIG_READ_OK = 0
    WEECHAT_CONFIG_READ_MEMORY_ERROR = -1
    WEECHAT_CONFIG_READ_FILE_NOT_FOUND = -2
    WEECHAT_CONFIG_WRITE_OK = 0
    WEECHAT_CONFIG_OPTION_SET_OK_CHANGED = 2
    WEECHAT_CONFIG_OPTION_SET_OK_SAME_VALUE = 1
    WEECHAT_CONFIG_OPTION_SET_ERROR = 0

    def __init__(self, version="4.10.6", version_number=0x040A0600):
        self.module = None
        self.version = version
        self.version_number = version_number
        self.printed = []          # {"buffer", "tags", "message"}
        self.commands = []         # (buffer, command, options)
        self.timers = []
        self.bar_updates = 0
        # options: full name -> {"type", "value", "default", "values", "null"}
        self.options = {
            "irc.server_default.split_msg_max_length": {
                "type": "integer", "value": "512", "default": "512",
                "values": [], "null": False},
        }
        self.config_files = {}     # name -> {"reload_cb", "sections": [...]}
        self.sections = {}         # "file.section" -> {"read_cb", "write_cb"}
        # contents of config files: name -> [(section, option, value)]
        self.files = {}
        self.read_result = 0
        self.servers = {}          # name -> dict
        self.buffers = {}          # pointer -> dict, in creation order
        self.secured = {}
        self.secure_locked = False
        self.current = ""          # current buffer

    # -- test setup helpers ------------------------------------------------

    def add_server(self, name="test", nick="me", connected=True, casemapping="rfc1459",
                   statusmsg="@+", caps=(), user_max_length=0, host_max_length=0):
        self.servers[name] = {
            "nick": nick, "connected": connected,
            "isupport": {"CASEMAPPING": casemapping, "STATUSMSG": statusmsg},
            "caps": set(caps), "user_max_length": user_max_length,
            "host_max_length": host_max_length, "channels": [],
        }
        self.buffers["buf:%s" % name] = {
            "plugin": "irc", "name": "irc.server.%s" % name,
            "localvars": {"type": "server", "server": name}}
        return "buf:%s" % name

    def add_channel(self, server, name, topic="", private=False, part=False):
        """A channel/private of a server, with its buffer; returns the buffer."""
        self.servers[server]["channels"].append(
            {"name": name, "topic": topic, "type": 1 if private else 0, "part": part})
        ptr = "buf:%s/%s" % (server, name)
        self.buffers[ptr] = {
            "plugin": "irc", "name": "irc.%s.%s" % (server, name),
            "localvars": {"type": "private" if private else "channel",
                          "server": server, "channel": name}}
        return ptr

    def set_option(self, name, value, type_="string", null=False):
        self.options[name] = {"type": type_, "value": str(value), "default": str(value),
                              "values": [], "null": null}

    def option_value(self, name):
        return self.options[name]["value"]

    def lines(self, buffer=None):
        return [p["message"] for p in self.printed
                if buffer is None or p["buffer"] == buffer]

    def call(self, callback, *args):
        """Run a callback of fish.py given by name, as WeeChat would."""
        return getattr(self.module, callback)(*args)

    # -- output -------------------------------------------------------------

    def prnt(self, buffer, message):
        self.printed.append({"buffer": buffer, "tags": "", "message": message})

    def prnt_date_tags(self, buffer, date, tags, message):
        self.printed.append({"buffer": buffer, "tags": tags, "message": message})

    def color(self, name):
        return ""

    def prefix(self, name):
        return ""

    # -- commands -----------------------------------------------------------

    def command_options(self, buffer, command, options):
        self.commands.append((buffer, command, dict(options)))
        words = command.split()
        if words[:3] == ["/mute", "/secure", "set"] and len(words) >= 5:
            if not self.secure_locked:
                self.secured[words[3]] = command.split(" ", 4)[4]
        elif words[:3] == ["/mute", "/secure", "del"] and len(words) == 4:
            if not self.secure_locked:
                self.secured.pop(words[3], None)
        return self.WEECHAT_RC_OK

    def string_eval_expression(self, expr, pointers, extra_vars, options):
        match = _SECURED_RE.match(expr)
        if not match:
            raise AssertionError("unsupported expression in fake: %r" % expr)
        if self.secure_locked:
            return ""
        return self.secured.get(match.group(1), "")

    # -- hooks and bar items ------------------------------------------------

    def hook_command(self, *args):
        return "hook"

    def hook_modifier(self, *args):
        return "hook"

    def hook_line(self, *args):
        return "hook"

    def hook_signal(self, *args):
        return "hook"

    def hook_command_run(self, *args):
        return "hook"

    def hook_timer(self, interval, align, max_calls, callback, data):
        self.timers.append((callback, data))
        return "hook"

    def bar_item_new(self, *args):
        return "item"

    def bar_item_update(self, name):
        self.bar_updates += 1

    # -- configuration ------------------------------------------------------

    def config_new(self, name, reload_cb, data):
        self.config_files[name] = {"reload_cb": reload_cb, "sections": []}
        return name

    def config_set_version(self, config_file, version, callback, data):
        return 1

    def config_new_section(self, config_file, name, user_can_add, user_can_delete,
                           read_cb, read_data, write_cb, write_data, *rest):
        full = "%s.%s" % (config_file, name)
        self.sections[full] = {"read_cb": read_cb, "write_cb": write_cb, "name": name}
        self.config_files[config_file]["sections"].append(full)
        return full

    def config_new_option(self, config_file, section, name, type_, description,
                          string_values, min_, max_, default, value, null_allowed, *callbacks):
        full = "%s.%s" % (section, name)
        self.options[full] = {
            "type": type_, "value": value, "default": default,
            "values": string_values.split("|") if string_values else [], "null": False}
        return full

    def config_free(self, config_file):
        pass

    def config_get(self, name):
        return name if name in self.options else ""

    def config_string(self, option):
        return self.options[option]["value"]

    def config_color(self, option):
        return self.options[option]["value"]

    def config_boolean(self, option):
        return 1 if self.options[option]["value"] in ("on", "1", "true") else 0

    def config_integer(self, option):
        return int(self.options[option]["value"] or 0)

    def config_enum(self, option):
        opt = self.options[option]
        return opt["values"].index(opt["value"])

    def config_option_is_null(self, option):
        return 1 if self.options[option]["null"] else 0

    def config_option_set(self, option, value, run_callback):
        self.options[option]["value"] = value
        self.options[option]["null"] = False
        return self.WEECHAT_CONFIG_OPTION_SET_OK_CHANGED

    def _read(self, config_file):
        if self.read_result != self.WEECHAT_CONFIG_READ_OK:
            return self.read_result
        for section, option, value in self.files.get(config_file, []):
            full = "%s.%s" % (config_file, section)
            read_cb = self.sections.get(full, {}).get("read_cb")
            if read_cb:
                self.call(read_cb, "", config_file, full, option, value)
            else:
                self.options["%s.%s" % (full, option)]["value"] = value
        return self.WEECHAT_CONFIG_READ_OK

    def config_read(self, config_file):
        return self._read(config_file)

    def config_reload(self, config_file):
        for name, opt in self.options.items():
            if name.startswith(config_file + "."):
                opt["value"] = opt["default"]
        return self._read(config_file)

    def config_write(self, config_file):
        lines = []
        self._writing = lines
        for full in self.config_files[config_file]["sections"]:
            section = self.sections[full]
            self._writing_section = section["name"]
            if section["write_cb"]:
                self.call(section["write_cb"], "", config_file, section["name"])
                continue
            prefix = full + "."
            for name, opt in self.options.items():
                if name.startswith(prefix) and opt["value"] != opt["default"]:
                    lines.append((section["name"], name[len(prefix):], opt["value"]))
        self.files[config_file] = lines
        return self.WEECHAT_CONFIG_WRITE_OK

    def config_write_line(self, config_file, name, value):
        if name == self._writing_section and value == "":
            return 1  # section header
        self._writing.append((self._writing_section, name, value))
        return 1

    # -- infos --------------------------------------------------------------

    def info_get(self, name, arguments):
        if name == "version_number":
            return str(self.version_number)
        if name == "version":
            return self.version
        server, _, rest = arguments.partition(",")
        srv = self.servers.get(server)
        if name == "irc_nick":
            return srv["nick"] if srv else ""
        if name == "irc_server_isupport_value":
            return srv["isupport"].get(rest, "") if srv else ""
        if name == "irc_server_cap":
            return "1" if srv and rest in srv["caps"] else ""
        if name == "irc_is_channel":
            return "1" if rest[:1] in ("#", "&") else ""
        if name == "irc_is_nick":
            return "1" if rest and rest[:1] not in ("#", "&") \
                and not any(c in rest for c in " ,") else ""
        if name == "irc_buffer":
            for ptr, buf in self.buffers.items():
                lv = buf["localvars"]
                if lv.get("server") == server and lv.get("channel") is not None \
                        and lv["channel"].lower() == rest.lower():
                    return ptr
            return ""
        raise AssertionError("unsupported info in fake: %s" % name)

    def info_get_hashtable(self, name, table):
        if name != "irc_message_parse":
            raise AssertionError("unsupported hashtable info in fake: %s" % name)
        return parse_irc_message(table["message"])

    # -- buffers --------------------------------------------------------------

    def current_buffer(self):
        return self.current

    def buffer_get_string(self, buffer, prop):
        buf = self.buffers.get(buffer)
        if buf is None:
            return ""
        if prop.startswith("localvar_"):
            return buf["localvars"].get(prop[len("localvar_"):], "")
        return buf.get(prop, "")

    def buffer_set(self, buffer, prop, value):
        buf = self.buffers.get(buffer)
        if buf is None:
            return
        if prop.startswith("localvar_set_"):
            buf["localvars"][prop[len("localvar_set_"):]] = value
        elif prop.startswith("localvar_del_"):
            buf["localvars"].pop(prop[len("localvar_del_"):], None)
        else:
            raise AssertionError("unsupported buffer property in fake: %s" % prop)

    # -- hdata ----------------------------------------------------------------
    # pointers: buffers are their keys; servers "srv:<name>";
    # channels "chan:<server>:<index>"

    def hdata_get(self, name):
        return name

    def hdata_get_list(self, hdata, name):
        if name == "gui_buffers":
            return next(iter(self.buffers), "")
        if name == "irc_servers":
            return "srv:%s" % next(iter(self.servers)) if self.servers else ""
        raise AssertionError("unsupported hdata list in fake: %s" % name)

    def _channel(self, ptr):
        _, server, index = ptr.split(":", 2)
        return server, int(index), self.servers[server]["channels"][int(index)]

    def hdata_move(self, hdata, ptr, count):
        assert count == 1
        if hdata == "buffer":
            keys = list(self.buffers)
            i = keys.index(ptr) + 1
            return keys[i] if i < len(keys) else ""
        if hdata == "irc_server":
            keys = list(self.servers)
            i = keys.index(ptr[4:]) + 1
            return "srv:%s" % keys[i] if i < len(keys) else ""
        if hdata == "irc_channel":
            server, index, _ = self._channel(ptr)
            if index + 1 < len(self.servers[server]["channels"]):
                return "chan:%s:%d" % (server, index + 1)
            return ""
        raise AssertionError("unsupported hdata in fake: %s" % hdata)

    def hdata_string(self, hdata, ptr, name):
        if hdata == "irc_server" and name == "name":
            return ptr[4:]
        if hdata == "irc_channel" and name in ("name", "topic"):
            return self._channel(ptr)[2][name]
        raise AssertionError("unsupported hdata string in fake: %s.%s" % (hdata, name))

    def hdata_integer(self, hdata, ptr, name):
        if hdata == "irc_server":
            srv = self.servers[ptr[4:]]
            if name == "is_connected":
                return 1 if srv["connected"] else 0
            if name in ("user_max_length", "host_max_length"):
                return srv[name]
        if hdata == "irc_channel" and name in ("type", "part"):
            return int(self._channel(ptr)[2][name])
        raise AssertionError("unsupported hdata integer in fake: %s.%s" % (hdata, name))

    def hdata_pointer(self, hdata, ptr, name):
        if hdata == "irc_server" and name == "channels":
            server = ptr[4:]
            return "chan:%s:0" % server if self.servers[server]["channels"] else ""
        raise AssertionError("unsupported hdata pointer in fake: %s.%s" % (hdata, name))


def load_fish(fake=None, init_config=True):
    """Import a fresh copy of fish.py that talks to `fake` instead of WeeChat."""
    fake = fake or FakeWeeChat()
    saved = sys.modules.get("weechat")
    sys.modules["weechat"] = fake
    try:
        spec = importlib.util.spec_from_file_location("fish_under_test", FISH_PATH)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        if saved is None:
            sys.modules.pop("weechat", None)
        else:
            sys.modules["weechat"] = saved
    mod.weechat = fake
    fake.module = mod
    if init_config:
        assert mod.fish_config_init()
    return mod

"""WeeChat helper script for the e2e tests: dumps every displayed line.

Each line printed in a formatted buffer is appended as JSON to the file
named by the environment variable FISH_TEST_LINEDUMP. It hooks lines with
the lowest priority so it sees them after fish.py's own line hook.
"""

import json
import os

import weechat

weechat.register("linedump", "tests", "1", "GPL3", "dump lines for tests", "", "")

DUMP = os.environ["FISH_TEST_LINEDUMP"]


def line_cb(data, line):
    entry = {
        "buffer": line.get("buffer_name", ""),
        "tags": [t for t in line.get("tags", "").split(",") if t],
        "prefix": weechat.string_remove_color(line.get("prefix", ""), ""),
        "message": weechat.string_remove_color(line.get("message", ""), ""),
    }
    with open(DUMP, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return {}


weechat.hook_line("1|formatted", "*", "", "line_cb", "")

"""Minimal IRC server for end-to-end tests of fish.py.

It is not a real ircd: it registers clients, answers CAP negotiation, joins
channels, echoes messages when echo-message is enabled, logs every line it
receives and lets the test inject raw lines through a control socket.

Usage:
  python3 -I fake_ircd.py --port-file F --log L --control SOCK
                          [--caps "echo-message message-tags ..."]
                          [--casemapping rfc1459]
"""

import argparse
import asyncio
import os

SERVER = "fake.ircd"


class Client:
    def __init__(self, server, reader, writer):
        self.server = server
        self.reader = reader
        self.writer = writer
        self.nick = "*"
        self.user = "user"
        self.host = "127.0.0.1"
        self.caps = set()
        self.registered = False
        self.cap_negotiating = False

    @property
    def prefix(self):
        return "%s!%s@%s" % (self.nick, self.user, self.host)

    def send(self, line):
        self.writer.write((line + "\r\n").encode("utf-8", "surrogateescape"))

    def numeric(self, num, text):
        self.send(":%s %s %s %s" % (SERVER, num, self.nick, text))

    def welcome(self):
        self.registered = True
        self.numeric("001", ":Welcome to the fake network %s" % self.prefix)
        self.numeric("002", ":Your host is %s" % SERVER)
        self.numeric("003", ":This server was created today")
        self.numeric("004", "%s fake-1 io ntklb" % SERVER)
        self.numeric("005", "CASEMAPPING=%s CHANTYPES=# PREFIX=(ov)@+ STATUSMSG=@+ "
                            "NICKLEN=30 :are supported by this server"
                     % self.server.casemapping)
        self.numeric("422", ":MOTD File is missing")

    def handle(self, line):
        tags = ""
        rest = line
        if rest.startswith("@"):
            tags, _, rest = rest.partition(" ")
        parts = rest.split(" ")
        cmd = parts[0].upper()
        if cmd == "CAP":
            sub = parts[1].upper()
            if sub == "LS":
                self.cap_negotiating = True
                self.send(":%s CAP * LS :%s" % (SERVER, " ".join(self.server.caps)))
            elif sub == "REQ":
                req = rest.split(":", 1)[1].split()
                self.caps.update(c.lstrip("-") for c in req)
                self.send(":%s CAP %s ACK :%s" % (SERVER, self.nick, " ".join(req)))
            elif sub == "END":
                self.cap_negotiating = False
                if self.nick != "*" and not self.registered:
                    self.welcome()
        elif cmd == "NICK":
            self.nick = parts[1].lstrip(":")
        elif cmd == "USER":
            self.user = parts[1]
            if not self.cap_negotiating and not self.registered:
                self.welcome()
        elif cmd == "PING":
            self.send(":%s PONG %s :%s" % (SERVER, SERVER, parts[-1].lstrip(":")))
        elif cmd == "JOIN":
            for chan in parts[1].split(","):
                self.send(":%s JOIN %s" % (self.prefix, chan))
                self.numeric("353", "= %s :@%s peer" % (chan, self.nick))
                self.numeric("366", "%s :End of /NAMES list." % chan)
        elif cmd in ("PRIVMSG", "NOTICE", "TAGMSG", "BATCH"):
            if "echo-message" in self.caps:
                out_tags = tags if "message-tags" in self.caps else ""
                self.send("%s:%s %s" % (out_tags + " " if out_tags else "",
                                        self.prefix, rest))
            if cmd in ("PRIVMSG", "NOTICE") and len(parts) > 1:
                # route to the other clients: all of them for a channel
                for other in self.server.clients:
                    if other is not self and (parts[1].startswith("#")
                                              or other.nick.lower() == parts[1].lower()):
                        other.send(":%s %s" % (self.prefix, rest))
        elif cmd == "TOPIC" and len(parts) > 2:
            for other in self.server.clients:
                other.send(":%s %s" % (self.prefix, rest))
        elif cmd == "QUIT":
            self.writer.close()


class Server:
    def __init__(self, args):
        self.caps = args.caps.split()
        self.casemapping = args.casemapping
        self.log = open(args.log, "a", encoding="utf-8", errors="surrogateescape")
        self.clients = []

    async def client_cb(self, reader, writer):
        client = Client(self, reader, writer)
        self.clients.append(client)
        try:
            while True:
                raw = await reader.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", "surrogateescape").rstrip("\r\n")
                self.log.write(line + "\n")
                self.log.flush()
                client.handle(line)
                await writer.drain()
        except ConnectionError:
            pass
        finally:
            self.clients.remove(client)

    async def control_cb(self, reader, writer):
        """Each line received on the control socket is sent to all clients.

        The token {nick} is replaced by the client's current nick.
        """
        while True:
            raw = await reader.readline()
            if not raw:
                break
            line = raw.decode("utf-8").rstrip("\r\n")
            for client in self.clients:
                client.send(line.replace("{nick}", client.nick))
                await client.writer.drain()
        writer.close()


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port-file", required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("--control", required=True)
    parser.add_argument("--caps", default="")
    parser.add_argument("--casemapping", default="rfc1459")
    args = parser.parse_args()

    server = Server(args)
    irc = await asyncio.start_server(server.client_cb, "127.0.0.1", 0)
    ctl = await asyncio.start_unix_server(server.control_cb, args.control)
    port = irc.sockets[0].getsockname()[1]
    tmp = args.port_file + ".tmp"
    with open(tmp, "w") as f:
        f.write(str(port))
    os.rename(tmp, args.port_file)
    async with irc, ctl:
        await asyncio.gather(irc.serve_forever(), ctl.serve_forever())


if __name__ == "__main__":
    asyncio.run(main())

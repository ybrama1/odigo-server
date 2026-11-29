# Troubleshooting: the server prints nothing

1. **Did the client get redirected?** Run
   `python -m odigo_server.clientconfig "<Odigo>\Config\pen" show`.
   `Network.OdigoRTServer` and `Network.OdigoRTServerIp` must be your
   machine's address. The shipped values (`fet.odigo.com`, `216.33.42.72`)
   point at a server that no longer exists. Odigo must be fully closed
   when you patch, and restarted afterwards.
2. **Is the server on the ports the client uses?** The client uses
   `Network.OdigoPort` (2562, persistent TCP) or `Network.OdigoTcpPort`
   (80, HTTP tunnel). Port 5190 (used in earlier versions of this README)
   is not a port the client ever contacts. `python -m odigo_server` listens
   on 2562 and 80; port 80 needs administrator/root and must be free
   (IIS, Skype, XAMPP often hold it).
3. **Firewall.** Allow inbound TCP 2562/80 for Python. With the server and
   client on one machine and `127.0.0.1` as the target this is normally
   not an issue.
4. **Does the client even try?** Run `python -m odigo_server -v`. Any
   connection prints `connected` and the transport. A connection with no
   decodable messages prints a warning with a hex dump of the first bytes;
   send that dump back for analysis.
5. **Login needed first.** The client only sends traffic after it starts
   networking; if it is offline-mode or shows a proxy dialog, check
   Odigo's connection settings (direct vs HTTP proxy).
   Which mode is the default was not established from the binary.

The server answers only the requests that `handlers.py` implements; any
other request is logged and left unanswered, so the client may retry or
time out on it. Send the log (`-v`) to see which one.

## First real-client log (what it showed)

The client connected to port 2562 and sent AuthRequest (opcode 36) every
10 s, four times, then closed. The server had no reply for it, so the client
never sent Registration. The captured request is `REAL_AUTH_REQUEST` in
`tests/test_handlers.py`. Fixed by answering with the server RSA key.

Second log: the client accepted the key and sent Registration, but with an
extra 49-byte block after the opcode, so the header looked corrupt ("fragment
numbers out of range"). `strip_auth_block` in `header.py` removes it; the
captured bytes are `REAL_REGISTRATION` in `tests/test_handlers.py`.

## E012 "Registration failed" although the server answered

The client saves every user it registers and refuses a new one whose id it
already has: after a successful RegistrationResponse (status 1) it calls
`CDataStorage::AddUser`, which returns 0 for an existing id and the client then
shows E012 [V OdigoEngineDll 0x10012173-0x100121d7, OdigoShared 0x1000ac20].
Ids restarted at 100000 whenever `odigo.db` was deleted, so they collided with
the client's old users. The CLI now starts ids at the current time (`first_user_id`
in `Store`), so a deleted database no longer repeats ids. Whether the client
accepted any earlier registration is not shown by the logs [I].

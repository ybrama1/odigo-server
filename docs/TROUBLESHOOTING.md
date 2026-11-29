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

Since the server never replies, the client will retry/time out after its
first request. Without `--reply` the server never answers (receive-only); with it, Login and Registration get a minimal success reply.

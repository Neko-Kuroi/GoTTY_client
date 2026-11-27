#!/usr/bin/env python3
"""WebSocket terminal client for ttyd (Unix only).

ttyd protocol (binary frames, subprotocol "tty")
  Client -> Server: '0' Input (raw bytes), '1' ResizeTerminal,
                    '2' Pause, '3' Resume
  Server -> Client: '0' Output (raw bytes), '1' SetWindowTitle,
                    '2' SetPreferences
  The first client message is a JSON object whose first byte '{' is
  itself the JSON_DATA command; it also spawns the server process:
      {"AuthToken": "...", "columns": 80, "rows": 24}
  The token comes from GET <prefix>/token -> {"token": "..."} and is
  the server credential itself (base64 of "user:password", "" when the
  server runs without -c). The WebSocket handshake needs the "tty"
  subprotocol and, when credentials are set, a Basic auth header.

  Pause/Resume are flow control for clients that render
  asynchronously. This client writes to stdout synchronously, so the
  receive loop itself applies backpressure and they are never sent.

Unified behaviour (GoTTY Python final + GoTTY Rust, merged)
  - Bytes before Ctrl+] in the same chunk are sent before quitting,
    and the client then waits up to 0.5 s for the output they produce:
    without that grace the server kills the process on WebSocket
    close before it has read the input, and the bytes are lost anyway
    (verified against a real ttyd server).
  - SetWindowTitle is sanitised before it is put into an OSC sequence:
    only control characters are stripped, non-ASCII titles are kept.
  - Token-fetch failures keep their HTTP status.
  - Session end is classified (user quit / stdin EOF / server closed);
    only server-closed sessions reconnect, and only with --reconnect.
  - Connection errors retry with backoff 1, 2, 4, ... capped at 30 s
    (up to --retries attempts, or forever with --reconnect). The
    failure count resets as soon as a handshake succeeds, so a drop
    after a good connection restarts the backoff from 1 s.
  - Input queued while disconnected is dropped at the next session.
  - Auth failures (including a 401/403 WebSocket handshake) and
    invalid URLs are never retried.

Exit the local client with Ctrl+]  (Ctrl+C / Ctrl+D go to the remote shell).
The server must run with -W for input to reach the shell.
"""
import argparse
import asyncio
import base64
import enum
import json
import os
import re
import signal
import sys
import termios
import tty
import urllib.parse

import aiohttp
import websockets
from websockets.exceptions import ConnectionClosed, InvalidHandshake, InvalidURI

TTYD_URL = "ws://127.0.0.1:7681/ws"
EXIT_KEY = b"\x1d"  # Ctrl+]

DEBUG = False


class AuthError(Exception):
    """Authentication failed (not retried)."""


class End(enum.Enum):
    USER_QUIT = "user_quit"
    STDIN_EOF = "stdin_eof"
    SERVER_CLOSED = "server_closed"


def debug_print(*args):
    """Debug output. '\\r\\n' is used because the terminal is in raw mode."""
    if DEBUG:
        sys.stderr.write(" ".join(str(a) for a in args) + "\r\n")
        sys.stderr.flush()


def parse_args():
    parser = argparse.ArgumentParser(description="WebSocket terminal client for ttyd")
    parser.add_argument("--url", default=TTYD_URL,
                        help="WebSocket URL (default: %(default)s)")
    parser.add_argument("--retries", type=int, default=3,
                        help="Max connection attempts (ignored with --reconnect) "
                             "(default: %(default)s)")
    parser.add_argument("--reconnect", action="store_true",
                        help="Keep reconnecting forever after server-closed sessions "
                             "and connection errors")
    parser.add_argument("--username", help="Username for basic authentication")
    parser.add_argument("--password", help="Password for basic authentication")
    parser.add_argument("--arg", action="append", default=[], dest="args",
                        help="Command argument sent as ?arg= in the WebSocket URL "
                             "(repeatable; server must run with -a)")
    parser.add_argument("--debug", action="store_true", help="Enable debug output")
    return parser.parse_args()


def basic_auth_headers(username, password):
    if username and password:
        raw = f"{username}:{password}".encode("utf-8")
        return {"Authorization": "Basic " + base64.b64encode(raw).decode("ascii")}
    return {}


def ws_extra_headers_kwargs(headers):
    """websockets >= 14 uses additional_headers, older versions extra_headers."""
    if not headers:
        return {}
    try:
        major = int(websockets.__version__.split(".")[0])
    except ValueError:
        major = 14
    key = "additional_headers" if major >= 14 else "extra_headers"
    return {key: headers}


def build_ws_url(ws_url, extra_args):
    """Append ?arg=... pairs (ttyd -a) to the WebSocket URL."""
    if not extra_args:
        return ws_url
    p = urllib.parse.urlparse(ws_url)
    query = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    query.extend(("arg", a) for a in extra_args)
    return urllib.parse.urlunparse(p._replace(query=urllib.parse.urlencode(query)))


async def fetch_auth_token(ws_url, headers, has_credentials):
    """Fetch the token from <prefix>/token. Returns "" if not needed."""
    p = urllib.parse.urlparse(ws_url)
    scheme = "https" if p.scheme == "wss" else "http"
    path = urllib.parse.urljoin(p.path or "/", "token")
    url = urllib.parse.urlunparse((scheme, p.netloc, path, "", "", ""))
    debug_print(f"Fetching auth token from: {url}")

    timeout = aiohttp.ClientTimeout(total=5)
    try:
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(url, headers=headers) as resp:
                if resp.status in (401, 403):
                    raise AuthError(f"HTTP {resp.status} - check credentials")
                if resp.status == 404 and not has_credentials:
                    debug_print("token endpoint not found - assuming no auth")
                    return ""
                if resp.status != 200:
                    raise ConnectionError(
                        f"Failed to fetch auth token: HTTP {resp.status}")
                body = await resp.text()
    except aiohttp.ClientError as e:
        if not has_credentials:
            debug_print(f"token endpoint unavailable ({e}) - assuming no auth")
            return ""
        status = getattr(e, "status", None)
        raise ConnectionError(
            f"Failed to fetch auth token: {e}"
            + (f" (HTTP {status})" if status else "")
        )

    try:
        token = json.loads(body).get("token", "")
    except (ValueError, AttributeError):
        token = ""
    debug_print("Auth token fetched" if token else "No auth token in response")
    return token or ""


async def main_session(ws, auth_token, stdin_queue):
    fd = sys.stdin.fileno()
    loop = asyncio.get_running_loop()
    old_settings = termios.tcgetattr(fd)

    resize_event = asyncio.Event()
    tasks = {}
    reader_added = False
    signal_added = False
    prefix_sent = False

    # Drop input queued while disconnected (typed during the last
    # session's tail or between reconnects).
    while True:
        try:
            stdin_queue.get_nowait()
        except asyncio.QueueEmpty:
            break

    def on_stdin_readable():
        nonlocal reader_added
        try:
            data = os.read(fd, 1024)
        except OSError:
            data = b""
        stdin_queue.put_nowait(data)
        if not data:
            try:
                loop.remove_reader(fd)
                reader_added = False
            except Exception:
                pass

    async def send_input():
        nonlocal prefix_sent
        while True:
            data = await stdin_queue.get()
            if not data:
                debug_print("EOF on stdin")
                return End.STDIN_EOF
            if EXIT_KEY in data:
                debug_print("Exit key (Ctrl+]) pressed")
                # Send any bytes before the key so they aren't lost.
                # ttyd input is raw bytes, so no decoding is needed.
                prefix = data.split(EXIT_KEY, 1)[0]
                if prefix:
                    await ws.send(b"0" + prefix)
                    prefix_sent = True
                return End.USER_QUIT
            await ws.send(b"0" + data)

    async def send_size():
        try:
            cols, rows = os.get_terminal_size(fd)
        except OSError as e:
            debug_print(f"Failed to get terminal size: {e}")
            return
        await ws.send(b"1" + json.dumps({"columns": cols, "rows": rows}).encode())
        debug_print(f"-> Resize: {cols}x{rows}")

    async def resize_watcher():
        while True:
            await resize_event.wait()
            resize_event.clear()
            await send_size()

    async def recv_output():
        async for msg in ws:
            if isinstance(msg, str):
                msg = msg.encode("utf-8")
            if not msg:
                continue
            msg_type, msg_data = msg[:1], msg[1:]

            if msg_type == b"0":  # Output (raw bytes, may be binary)
                sys.stdout.buffer.write(msg_data)
                sys.stdout.buffer.flush()
            elif msg_type == b"1":  # SetWindowTitle (plain text)
                title = msg_data.decode("utf-8", errors="replace")
                # Strip only control chars (incl. \007, ESC, newlines) so the
                # OSC sequence can't be terminated or inject cursor moves.
                # Non-ASCII text (e.g. Japanese titles) is kept as-is.
                title = re.sub(r"[\x00-\x1f\x7f-\x9f]+", " ", title)
                sys.stdout.write(f"\033]0;{title}\007")
                sys.stdout.flush()
            elif msg_type == b"2":  # SetPreferences (JSON)
                debug_print(f"<- SetPreferences: {msg_data[:200]!r}")
            else:
                debug_print(f"<- Unknown message type: {msg_type!r}")
        return End.SERVER_CLOSED

    try:
        tty.setraw(fd)
        loop.add_reader(fd, on_stdin_readable)
        reader_added = True
        loop.add_signal_handler(signal.SIGWINCH, resize_event.set)
        signal_added = True

        # First message: JSON starting with '{' (the JSON_DATA command).
        # It carries the initial size and spawns the server process.
        try:
            cols, rows = os.get_terminal_size(fd)
        except OSError:
            cols, rows = 80, 24
        await ws.send(json.dumps(
            {"AuthToken": auth_token, "columns": cols, "rows": rows}).encode())

        tasks = {
            asyncio.create_task(send_input()): "input",
            asyncio.create_task(recv_output()): "recv",
            asyncio.create_task(resize_watcher()): "resize",
        }
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        end = End.SERVER_CLOSED
        for t in done:
            result = t.result()  # re-raise ConnectionClosed etc. for the caller
            if isinstance(result, End):
                end = result
        if end is End.USER_QUIT and prefix_sent:
            # Grace period so the server can process the prefix input
            # and return its output before the close kills the process.
            recv_task = next(t for t, n in tasks.items() if n == "recv")
            await asyncio.wait({recv_task}, timeout=0.5)
        return end
    finally:
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        if reader_added:
            try:
                loop.remove_reader(fd)
            except Exception:
                pass
        if signal_added:
            try:
                loop.remove_signal_handler(signal.SIGWINCH)
            except Exception:
                pass
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
        print("\n🔌 Disconnected. Terminal restored.", file=sys.stderr)


async def run_session(uri, headers, has_credentials, stdin_queue, on_connected=None):
    # Re-fetch every time: tokens may expire between attempts
    token = await fetch_auth_token(uri, headers, has_credentials)
    async with websockets.connect(
        uri, subprotocols=["tty"], ping_interval=20, ping_timeout=10,
        **ws_extra_headers_kwargs(headers),
    ) as ws:
        if on_connected is not None:
            on_connected()  # handshake succeeded: caller resets its retry count
        print(f"✅ Connected to {uri}  (exit: Ctrl+])", file=sys.stderr)
        return await main_session(ws, token, stdin_queue)


async def connect_loop(uri, max_retries, reconnect, username=None, password=None):
    headers = basic_auth_headers(username, password)
    has_credentials = bool(headers)
    max_retries = max(1, max_retries)
    stdin_queue = asyncio.Queue()

    p = urllib.parse.urlparse(uri)
    if p.scheme not in ("ws", "wss") or not p.netloc:
        raise InvalidURI(f"invalid WebSocket URL: {uri}")

    # `attempt` counts consecutive failures. It is reset to 0 as soon as
    # a handshake succeeds (on_connected below), so a drop after a good
    # connection restarts the backoff instead of growing it further.
    attempt = 0

    def on_connected():
        nonlocal attempt
        attempt = 0

    while True:
        err = None
        try:
            end = await run_session(uri, headers, has_credentials, stdin_queue,
                                    on_connected)
        except (AuthError, InvalidURI):
            raise  # retrying will not help
        except (OSError, InvalidHandshake, ConnectionClosed, asyncio.TimeoutError,
                ConnectionError) as e:
            # A handshake rejected with 401/403 is an auth failure on every
            # websockets generation: current versions raise InvalidStatus
            # (status on e.response), legacy ones InvalidStatusCode (status
            # on the exception itself). Both are InvalidHandshake subclasses,
            # so read the status from either place before retrying.
            code = getattr(getattr(e, "response", None), "status_code", None) \
                or getattr(e, "status_code", None)
            if code in (401, 403):
                raise AuthError(f"HTTP {code} on WebSocket handshake") from e
            err = e

        if err is not None:
            attempt += 1
            msg = "Session disconnected" if isinstance(err, ConnectionClosed) else str(err)
            if not reconnect and attempt >= max_retries:
                print(f"\n❌ Failed after {attempt} attempts.", file=sys.stderr)
                raise err
            total = "∞" if reconnect else str(max_retries)
            print(f"\n⚠️  Attempt {attempt}/{total} failed: {msg}", file=sys.stderr)
            # 1s, 2s, 4s, ... capped at 30s
            wait = min(2 ** (attempt - 1), 30)
            print(f"   Retrying in {wait}s...", file=sys.stderr)
            await asyncio.sleep(wait)
            continue

        if end in (End.USER_QUIT, End.STDIN_EOF):
            return
        # Server closed the session.
        print("\n🔌 Session ended by server.", file=sys.stderr)
        if not reconnect:
            return
        # attempt was already reset by on_connected when this session began.
        print("   Reconnecting in 2s...", file=sys.stderr)
        await asyncio.sleep(2)


def main():
    global DEBUG
    args = parse_args()
    DEBUG = args.debug

    if bool(args.username) != bool(args.password):
        print("❌ --username and --password must be given together.", file=sys.stderr)
        sys.exit(2)

    if not sys.stdin.isatty():
        print("❌ stdin is not a TTY.", file=sys.stderr)
        sys.exit(1)

    try:
        asyncio.run(connect_loop(
            build_ws_url(args.url, args.args), args.retries, args.reconnect,
            args.username, args.password))
    except KeyboardInterrupt:
        print("\n⛔ Interrupted by user.", file=sys.stderr)
    except Exception as e:
        print(f"❌ Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

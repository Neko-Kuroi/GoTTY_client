#!/usr/bin/env node
/**
 * WebSocket terminal client for ttyd (Node.js, TypeScript).
 *
 * ttyd protocol (binary frames, subprotocol "tty")
 *   Client -> Server: '0' Input (raw bytes), '1' ResizeTerminal,
 *                     '2' Pause, '3' Resume
 *   Server -> Client: '0' Output (raw bytes), '1' SetWindowTitle,
 *                     '2' SetPreferences
 *   The first client message is a JSON object whose first byte '{' is
 *   itself the JSON_DATA command; it also spawns the server process:
 *       {"AuthToken": "...", "columns": 80, "rows": 24}
 *   The token comes from GET <prefix>/token -> {"token": "..."} and is
 *   the server credential itself (base64 of "user:password", "" when
 *   the server runs without -c). The WebSocket handshake needs the
 *   "tty" subprotocol and, when credentials are set, a Basic auth
 *   header.
 *
 *   Pause/Resume are flow control for clients that render
 *   asynchronously. This client writes to stdout synchronously, so
 *   the receive path itself applies backpressure and they are never
 *   sent.
 *
 * Unified behaviour (same spec as ttyd_client.py, the reference
 * implementation; session behaviour cross-checked with the Rust gotty
 * client):
 *   - Bytes before Ctrl+] in the same chunk are sent before quitting,
 *     and the client then waits up to 0.5 s for the output they
 *     produce: without that grace the server kills the process on
 *     WebSocket close before it has read the input.
 *   - SetWindowTitle is sanitised before it is put into an OSC
 *     sequence: only control characters are stripped (each run of
 *     them becomes one space), non-ASCII titles are kept.
 *   - Token-fetch failures keep their HTTP status.
 *   - Session end is classified (user quit / stdin EOF / server
 *     closed); only server-closed sessions reconnect, and only with
 *     --reconnect.
 *   - Connection errors retry with backoff 1, 2, 4, ... capped at
 *     30 s (up to --retries attempts, or forever with --reconnect).
 *     The failure count resets as soon as a handshake succeeds.
 *   - Input typed while disconnected is dropped.
 *   - Auth failures (including a 401/403 WebSocket handshake) and
 *     invalid URLs are never retried.
 *
 * Exit the local client with Ctrl+]  (Ctrl+C / Ctrl+D go to the
 * remote shell). The server must run with -W for input to reach the
 * shell.
 */
import WebSocket from "ws";

const TTYD_URL = "ws://127.0.0.1:7681/ws";
const EXIT_KEY = 0x1d; // Ctrl+]

let DEBUG = false;

class AuthError extends Error {}
class InvalidURIError extends Error {}

type End = "user_quit" | "stdin_eof" | "server_closed";

function debugPrint(...args: unknown[]): void {
  // '\r\n' is used because the terminal is in raw mode.
  if (DEBUG) {
    process.stderr.write(args.map(String).join(" ") + "\r\n");
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// ---------------------------------------------------------------- CLI

interface Args {
  url: string;
  retries: number;
  reconnect: boolean;
  username?: string;
  password?: string;
  args: string[];
  debug: boolean;
}

function usageError(msg: string): never {
  process.stderr.write(`❌ ${msg}\n`);
  process.exit(2);
}

function parseArgs(argv: string[]): Args {
  const out: Args = {
    url: TTYD_URL,
    retries: 3,
    reconnect: false,
    args: [],
    debug: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const need = (): string => {
      if (i + 1 >= argv.length) usageError(`option ${a} requires a value`);
      return argv[++i];
    };
    switch (a) {
      case "--url":
        out.url = need();
        break;
      case "--retries": {
        const v = Number(need());
        if (!Number.isInteger(v)) usageError("--retries must be an integer");
        out.retries = v;
        break;
      }
      case "--reconnect":
        out.reconnect = true;
        break;
      case "--username":
        out.username = need();
        break;
      case "--password":
        out.password = need();
        break;
      case "--arg":
        out.args.push(need());
        break;
      case "--debug":
        out.debug = true;
        break;
      default:
        usageError(`unknown option: ${a}`);
    }
  }
  return out;
}

function basicAuthHeaders(
  username?: string,
  password?: string,
): Record<string, string> {
  if (username && password) {
    const raw = Buffer.from(`${username}:${password}`, "utf-8");
    return { Authorization: "Basic " + raw.toString("base64") };
  }
  return {};
}

function buildWsUrl(wsUrl: string, extraArgs: string[]): string {
  if (extraArgs.length === 0) return wsUrl;
  const u = new URL(wsUrl);
  for (const a of extraArgs) u.searchParams.append("arg", a);
  return u.toString();
}

// ------------------------------------------------------- token fetch

async function fetchAuthToken(
  wsUrl: string,
  headers: Record<string, string>,
  hasCredentials: boolean,
): Promise<string> {
  const p = new URL(wsUrl);
  const scheme = p.protocol === "wss:" ? "https:" : "http:";
  // Replace the last path segment with "token" (urljoin semantics).
  const tokenUrl = new URL("token", `${scheme}//${p.host}${p.pathname}`);
  debugPrint(`Fetching auth token from: ${tokenUrl.toString()}`);

  // Only the network exchange belongs in the try: an HTTP status is
  // a result, not a transport failure. (The Python reference gets
  // this split for free because its status raise is a builtin
  // ConnectionError, which its `except ClientError` does not catch;
  // TypeScript has no such split, so the status checks must live
  // outside the try, or the catch below would swallow them.)
  let resp: Response;
  let body: string;
  try {
    resp = await fetch(tokenUrl, {
      headers,
      signal: AbortSignal.timeout(5000),
    });
    if (resp.status === 200) {
      body = await resp.text();
    } else {
      // Do not leave a non-200 body unread; release the connection.
      try {
        await resp.body?.cancel();
      } catch {
        /* ignore */
      }
      body = "";
    }
  } catch (e) {
    if (!hasCredentials) {
      debugPrint(`token endpoint unavailable (${String(e)}) - assuming no auth`);
      return "";
    }
    throw new Error(`Failed to fetch auth token: ${String(e)}`);
  }
  if (resp.status === 401 || resp.status === 403) {
    throw new AuthError(`HTTP ${resp.status} - check credentials`);
  }
  if (resp.status === 404 && !hasCredentials) {
    debugPrint("token endpoint not found - assuming no auth");
    return "";
  }
  if (resp.status !== 200) {
    throw new Error(`Failed to fetch auth token: HTTP ${resp.status}`);
  }

  let token = "";
  try {
    const parsed: unknown = JSON.parse(body);
    if (parsed !== null && typeof parsed === "object" && "token" in parsed) {
      const t = (parsed as { token: unknown }).token;
      if (typeof t === "string") token = t;
    }
  } catch {
    token = "";
  }
  debugPrint(token ? "Auth token fetched" : "No auth token in response");
  return token;
}

// ------------------------------------------------------ stdin routing
//
// A single pair of process-level listeners feeds whichever session is
// active. Input that arrives while no session is active (typed during
// a reconnect wait) is dropped, matching the reference client, which
// discards its input queue at every session start.

interface InputSink {
  onData(chunk: Buffer): void;
  onEof(): void;
}

let activeSink: InputSink | null = null;

function installStdinRouting(): void {
  process.stdin.on("data", (chunk: Buffer) => {
    if (activeSink !== null) activeSink.onData(chunk);
    // else: dropped (typed while disconnected)
  });
  process.stdin.on("end", () => {
    if (activeSink !== null) activeSink.onEof();
  });
  process.stdin.resume();
}

function terminalSize(): { cols: number; rows: number } {
  const cols = process.stdout.columns ?? 80;
  const rows = process.stdout.rows ?? 24;
  return { cols, rows };
}

// ------------------------------------------------------------ session

function runSession(
  ws: WebSocket,
  authToken: string,
): Promise<End> {
  return new Promise<End>((resolve, reject) => {
    let settled = false;
    let prefixSent = false;
    let userQuit = false;
    let pingOutstanding = false;
    let graceTimer: NodeJS.Timeout | null = null;

    const stdin = process.stdin as NodeJS.ReadStream & {
      setRawMode?: (mode: boolean) => void;
    };
    const wasRawCapable = typeof stdin.setRawMode === "function";
    if (wasRawCapable) stdin.setRawMode!(true);

    const settle = (end: End): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(end);
    };
    const fail = (err: Error): void => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const sendSize = (): void => {
      const { cols, rows } = terminalSize();
      const payload = Buffer.concat([
        Buffer.from("1"),
        Buffer.from(JSON.stringify({ columns: cols, rows: rows })),
      ]);
      if (ws.readyState === WebSocket.OPEN) ws.send(payload);
      debugPrint(`-> Resize: ${cols}x${rows}`);
    };
    const onResize = (): void => sendSize();
    process.stdout.on("resize", onResize);

    // Keepalive: ping every 20 s; if the previous ping is still
    // unanswered at the next tick, the connection is dead (the
    // reference client's 10 s pong timeout has long passed by then).
    const pingTimer = setInterval(() => {
      if (pingOutstanding) {
        fail(new Error("pong timeout"));
        try {
          ws.terminate();
        } catch {
          /* already gone */
        }
        return;
      }
      pingOutstanding = true;
      try {
        ws.ping();
      } catch {
        /* send on a closing socket; the close path will settle */
      }
    }, 20000);
    ws.on("pong", () => {
      pingOutstanding = false;
    });

    const sink: InputSink = {
      onData(chunk: Buffer): void {
        const idx = chunk.indexOf(EXIT_KEY);
        if (idx >= 0) {
          debugPrint("Exit key (Ctrl+]) pressed");
          // Send any bytes before the key so they aren't lost.
          // ttyd input is raw bytes, so no decoding is needed.
          const prefix = chunk.subarray(0, idx);
          if (prefix.length > 0) {
            ws.send(Buffer.concat([Buffer.from("0"), prefix]));
            prefixSent = true;
          }
          if (prefixSent) {
            // The quit is decided now, not when the grace timer
            // fires: the prefix may end the shell (e.g. "exit"), in
            // which case the server closes the connection inside
            // the grace window, and that close must not be read as
            // a server-initiated end (it would trigger --reconnect).
            userQuit = true;
            // Grace period so the server can process the prefix
            // input and return its output before the close kills
            // the remote process. Incoming messages keep flowing
            // to stdout during the wait (the message handler below
            // stays attached until cleanup).
            graceTimer = setTimeout(() => {
              try {
                ws.close();
              } catch {
                /* ignore */
              }
              settle("user_quit");
            }, 500);
            // Stop taking further input.
            if (activeSink === sink) activeSink = null;
          } else {
            try {
              ws.close();
            } catch {
              /* ignore */
            }
            settle("user_quit");
          }
          return;
        }
        ws.send(Buffer.concat([Buffer.from("0"), chunk]));
      },
      onEof(): void {
        debugPrint("EOF on stdin");
        settle("stdin_eof");
      },
    };
    activeSink = sink;

    ws.on("message", (data: WebSocket.Data) => {
      const msg = Buffer.isBuffer(data)
        ? data
        : Buffer.from(String(data), "utf-8");
      if (msg.length === 0) return;
      const msgType = msg[0];
      const msgData = msg.subarray(1);
      if (msgType === 0x30) {
        // '0' Output (raw bytes, may be binary)
        process.stdout.write(msgData);
      } else if (msgType === 0x31) {
        // '1' SetWindowTitle (plain text)
        let title = msgData.toString("utf-8");
        // Strip only control chars (incl. BEL, ESC, newlines) so the
        // OSC sequence can't be terminated or inject cursor moves.
        // Non-ASCII text (e.g. Japanese titles) is kept as-is.
        title = title.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ");
        process.stdout.write(`\x1b]0;${title}\x07`);
      } else if (msgType === 0x32) {
        // '2' SetPreferences (JSON)
        debugPrint(`<- SetPreferences: ${msgData.subarray(0, 200).toString()}`);
      } else {
        debugPrint(`<- Unknown message type: ${String.fromCharCode(msgType)}`);
      }
    });

    ws.on("close", (code: number) => {
      if (userQuit) {
        settle("user_quit");
      } else if (code === 1000 || code === 1001) {
        settle("server_closed");
      } else {
        fail(new Error(`connection closed abnormally (code ${code})`));
      }
    });
    ws.on("error", (err: Error) => {
      if (userQuit) settle("user_quit");
      else fail(err);
    });

    function cleanup(): void {
      clearInterval(pingTimer);
      if (graceTimer !== null) clearTimeout(graceTimer);
      process.stdout.removeListener("resize", onResize);
      if (activeSink === sink) activeSink = null;
      if (wasRawCapable) {
        try {
          stdin.setRawMode!(false);
        } catch {
          /* ignore */
        }
      }
      process.stderr.write("\n🔌 Disconnected. Terminal restored.\n");
    }

    // First message: JSON starting with '{' (the JSON_DATA command).
    // It carries the initial size and spawns the server process.
    const { cols, rows } = terminalSize();
    ws.send(
      Buffer.from(
        JSON.stringify({ AuthToken: authToken, columns: cols, rows: rows }),
      ),
    );
  });
}

async function runOneAttempt(
  uri: string,
  headers: Record<string, string>,
  hasCredentials: boolean,
  onConnected: () => void,
): Promise<End> {
  // Re-fetch every time: tokens may expire between attempts.
  const token = await fetchAuthToken(uri, headers, hasCredentials);

  const ws = new WebSocket(uri, "tty", {
    headers,
    handshakeTimeout: 10000,
  });

  const end = await new Promise<End>((resolve, reject) => {
    let opened = false;
    ws.on("open", () => {
      opened = true;
      onConnected(); // handshake succeeded: caller resets its retry count
      process.stderr.write(`✅ Connected to ${uri}  (exit: Ctrl+])\n`);
      runSession(ws, token).then(resolve, reject);
    });
    ws.on("unexpected-response", (_req, res) => {
      const code = res.statusCode ?? 0;
      if (code === 401 || code === 403) {
        reject(new AuthError(`HTTP ${code} on WebSocket handshake`));
      } else {
        reject(new Error(`HTTP ${code} on WebSocket handshake`));
      }
      try {
        ws.terminate();
      } catch {
        /* ignore */
      }
    });
    ws.on("error", (err: Error) => {
      if (!opened) reject(err);
      // After open, the session's own error handler settles.
    });
  });
  return end;
}

// -------------------------------------------------------- connect loop

async function connectLoop(
  uri: string,
  maxRetries: number,
  reconnect: boolean,
  username?: string,
  password?: string,
): Promise<void> {
  const headers = basicAuthHeaders(username, password);
  const hasCredentials = Object.keys(headers).length > 0;
  maxRetries = Math.max(1, maxRetries);

  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    throw new InvalidURIError(`invalid WebSocket URL: ${uri}`);
  }
  if (
    (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") ||
    !parsed.host
  ) {
    throw new InvalidURIError(`invalid WebSocket URL: ${uri}`);
  }

  // `attempt` counts consecutive failures. It is reset to 0 as soon
  // as a handshake succeeds, so a drop after a good connection
  // restarts the backoff from 1 s.
  let attempt = 0;
  const onConnected = (): void => {
    attempt = 0;
  };

  for (;;) {
    let end: End | null = null;
    let err: Error | null = null;
    try {
      end = await runOneAttempt(uri, headers, hasCredentials, onConnected);
    } catch (e) {
      if (e instanceof AuthError || e instanceof InvalidURIError) throw e;
      err = e instanceof Error ? e : new Error(String(e));
    }

    if (err !== null) {
      attempt += 1;
      if (!reconnect && attempt >= maxRetries) {
        process.stderr.write(`\n❌ Failed after ${attempt} attempts.\n`);
        throw err;
      }
      const total = reconnect ? "∞" : String(maxRetries);
      process.stderr.write(
        `\n⚠️  Attempt ${attempt}/${total} failed: ${err.message}\n`,
      );
      // 1s, 2s, 4s, ... capped at 30s
      const wait = Math.min(2 ** (attempt - 1), 30);
      process.stderr.write(`   Retrying in ${wait}s...\n`);
      await sleep(wait * 1000);
      continue;
    }

    if (end === "user_quit" || end === "stdin_eof") {
      return;
    }
    // Server closed the session.
    process.stderr.write("\n🔌 Session ended by server.\n");
    if (!reconnect) {
      return;
    }
    // attempt was already reset by onConnected when this session began.
    process.stderr.write("   Reconnecting in 2s...\n");
    await sleep(2000);
  }
}

// ---------------------------------------------------------------- main

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  DEBUG = args.debug;

  if (Boolean(args.username) !== Boolean(args.password)) {
    process.stderr.write(
      "❌ --username and --password must be given together.\n",
    );
    process.exit(2);
  }

  if (!process.stdin.isTTY) {
    process.stderr.write("❌ stdin is not a TTY.\n");
    process.exit(1);
  }

  installStdinRouting();

  process.on("SIGINT", () => {
    process.stderr.write("\n⛔ Interrupted by user.\n");
    process.exit(0);
  });

  try {
    await connectLoop(
      buildWsUrl(args.url, args.args),
      args.retries,
      args.reconnect,
      args.username,
      args.password,
    );
    // The stdin routing keeps the event loop alive (a resumed TTY
    // stdin is an active handle), so exit explicitly, like the
    // reference client whose main() simply returns.
    process.exit(0);
  } catch (e) {
    process.stderr.write(`❌ Error: ${e instanceof Error ? e.message : String(e)}\n`);
    process.exit(1);
  }
}

void main();

#!/usr/bin/env python3
import argparse
import hmac
import os
import re
import socket
import sys
import threading
from pathlib import Path

UPSTREAM_HOST = '127.0.0.1'
UPSTREAM_PORT = 9876
TOKEN_HEADER = 'X-Proxy-Token'
DEFAULT_TOKEN_FILE = Path(__file__).resolve().with_name('burp-proxy.token')


def split_http(data: bytes):
    text = data.decode('utf-8', errors='replace')
    if '\r\n\r\n' in text:
        head, body = text.split('\r\n\r\n', 1)
        sep = '\r\n\r\n'
    elif '\n\n' in text:
        head, body = text.split('\n\n', 1)
        sep = '\n\n'
    else:
        head, body, sep = text, '', ''
    return head, body, sep


def header_block(data: bytes) -> str:
    return split_http(data)[0]


def request_token(data: bytes):
    match = re.search(r'(?im)^X-Proxy-Token:[ \t]*([^\r\n]+)', header_block(data))
    return match.group(1).strip() if match else None


def strip_token_header(head: str) -> str:
    return re.sub(r'(?im)^X-Proxy-Token:[^\r\n]*(?:\r?\n)?', '', head)


def _rewrite_http(data: bytes) -> bytes:
    """Rewrite Host header and strip Origin/token headers from an HTTP request.

    Only the header block is rewritten. The request body is passed through
    byte-exact: tool calls like send_http1_request put raw HTTP requests
    (containing 'Host: ...') inside the JSON-RPC body, and rewriting inside
    the body corrupts the JSON and hangs the MCP server.
    """
    head, body, sep = split_http(data)
    head = re.sub(r'(?im)^Host: [^\r\n]+', f'Host: localhost:{UPSTREAM_PORT}', head)
    head = re.sub(r'(?im)^Origin:[^\r\n]*(?:\r?\n)?', '', head)
    head = strip_token_header(head)
    return (head + sep + body).encode('utf-8') if sep else head.encode('utf-8')


def _strip_connect_token(data: bytes) -> bytes:
    head, body, sep = split_http(data)
    head = strip_token_header(head)
    return (head + sep + body).encode('utf-8') if sep else head.encode('utf-8')


def _is_connect(data: bytes) -> bool:
    return data.startswith(b'CONNECT ')


def _authorized(data: bytes, expected_token) -> bool:
    if not expected_token:
        return True
    provided = request_token(data) or ''
    return hmac.compare_digest(provided, expected_token)


def load_token(explicit: str):
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_file():
            sys.exit(f'[!] token file not found: {path}')
        token = path.read_text(encoding='utf-8').strip()
        if not token:
            sys.exit(f'[!] token file is empty: {path}')
        return token
    env_token = os.environ.get('BURP_PROXY_TOKEN', '').strip()
    if env_token:
        return env_token
    if DEFAULT_TOKEN_FILE.is_file():
        token = DEFAULT_TOKEN_FILE.read_text(encoding='utf-8').strip()
        if token:
            return token
    return None


def is_loopback(host: str) -> bool:
    return host in {'127.0.0.1', '::1', 'localhost'}


def handle_connect(conn: socket.socket, target: socket.socket, first_chunk: bytes):
    """Handle HTTPS CONNECT tunnel: pass through raw bytes after initial rewrite."""
    target.sendall(first_chunk)
    resp = target.recv(65536)
    conn.sendall(resp)

    def pipe(src, dst):
        try:
            while True:
                buf = src.recv(65536)
                if not buf:
                    break
                dst.sendall(buf)
        except Exception:
            pass
        finally:
            try:
                src.close()
            except Exception:
                pass
            try:
                dst.close()
            except Exception:
                pass

    threading.Thread(target=pipe, args=(conn, target), daemon=True).start()
    threading.Thread(target=pipe, args=(target, conn), daemon=True).start()


def handle_http(conn: socket.socket, target: socket.socket, first_chunk: bytes):
    """Handle plain HTTP — rewrite Host, strip Origin, then bidir bridge."""
    rewritten = _rewrite_http(first_chunk)
    target.sendall(rewritten)

    def bridge(src, dst):
        try:
            while True:
                buf = src.recv(65536)
                if not buf:
                    break
                dst.sendall(buf)
        except Exception:
            pass
        finally:
            try:
                src.close()
            except Exception:
                pass
            try:
                dst.close()
            except Exception:
                pass

    threading.Thread(target=bridge, args=(conn, target), daemon=True).start()
    threading.Thread(target=bridge, args=(target, conn), daemon=True).start()


def handle(conn, addr, expected_token):
    first_chunk = conn.recv(65536)
    if not first_chunk:
        conn.close()
        return

    if not _authorized(first_chunk, expected_token):
        try:
            if not _is_connect(first_chunk):
                conn.sendall(
                    b'HTTP/1.1 401 Unauthorized\r\n'
                    b'Content-Type: text/plain\r\n'
                    b'Content-Length: 13\r\n'
                    b'Connection: close\r\n\r\n'
                    b'unauthorized\n'
                )
        except Exception:
            pass
        conn.close()
        return

    if _is_connect(first_chunk):
        first_chunk = _strip_connect_token(first_chunk)

    target = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        target.connect((UPSTREAM_HOST, UPSTREAM_PORT))
    except OSError:
        try:
            if not _is_connect(first_chunk):
                conn.sendall(b'HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
        except Exception:
            pass
        target.close()
        conn.close()
        return

    if _is_connect(first_chunk):
        handle_connect(conn, target, first_chunk)
    else:
        handle_http(conn, target, first_chunk)


def parse_args():
    parser = argparse.ArgumentParser(description='Restricted localhost proxy for Burp MCP')
    parser.add_argument(
        '--bind-host',
        default='127.0.0.1',
        help='address to listen on (default: 127.0.0.1; use the WSL vEthernet IP for WSL)',
    )
    parser.add_argument(
        '--listen-only',
        action='store_true',
        help='force binding to 127.0.0.1',
    )
    parser.add_argument(
        '--token-file',
        default=None,
        help='file containing the shared proxy token (default: burp-proxy.token next to this script)',
    )
    return parser.parse_args()


def main():
    args = parse_args()
    bind_host = '127.0.0.1' if args.listen_only else args.bind_host
    token = load_token(args.token_file)

    if not is_loopback(bind_host) and not token:
        sys.exit(
            f'[!] refusing to bind {bind_host}:9872 without authentication; '
            'provide --token-file or set BURP_PROXY_TOKEN (or use --bind-host 127.0.0.1)'
        )

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind_host, 9872))
    srv.listen(50)
    auth_state = 'token auth enabled' if token else 'loopback-only, no token required'
    print(
        f'Proxy on {bind_host}:9872 -> {UPSTREAM_HOST}:{UPSTREAM_PORT} '
        f'({auth_state}; Host rewritten, Origin stripped, HTTPS CONNECT passthrough)',
        flush=True,
    )
    while True:
        try:
            conn, addr = srv.accept()
            threading.Thread(target=handle, args=(conn, addr, token), daemon=True).start()
        except KeyboardInterrupt:
            break
        except Exception:
            pass


if __name__ == '__main__':
    main()

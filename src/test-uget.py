"""Check uget against a local HTTP server: complete requests for short and long
device URLs, URLs that must be refused or whose request would not fit, a header
that arrives in parts, a header that is too long, a reply other than 200, a
chunked description, large and oversized descriptions, a refused connection, a
device that stays silent, a device that does not stop sending, and failure to
create or write the temporary file."""

import socket
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Event, Thread


def description(path):
    body = f"<description>{path}</description>".encode()
    if path == "/large.xml":
        # Larger than the stdio buffer, so that writing it to the
        # temporary file fails while the response is still being read.
        body *= 512
    elif path == "/chunked.xml":
        # Enough for chunks longer than what uget reads at a time.
        body *= 64
    elif path == "/fields.xml":
        # The start of the body, although it looks like a header field.
        body = b"Transfer-Encoding: chunked\r\n" + body
    elif path == "/huge.xml":
        # Far more than the 1 MiB that uget accepts and than the socket
        # buffers hold: the server can only send all of it if uget reads
        # it all.
        body *= (32 << 20) // len(body)
    return body


def chunked(body):
    """Encode a body in chunks of growing size, each after a line with its size
    in hex and a long chunk extension, and end it with a trailer field."""
    out, size = b"", 27
    while body:
        out += b"%X;ext=%s\r\n%s\r\n" % (len(body[:size]), b"x" * 40, body[:size])
        body, size = body[size:], size * 3
    return out + b"0\r\nX-Trailer: 1\r\n\r\n"


class Device(BaseHTTPRequestHandler):
    timeout = 5
    # Buffered, so that header and body leave in one write unless do_GET
    # sends the body in parts.
    wbufsize = -1

    def parse_request(self):
        # Record every request line, also those http.server rejects.
        self.server.requests.append(self.raw_requestline)
        return super().parse_request()

    def send_part(self):
        # Send the header fields so far on their own, like a slow device.
        self.flush_headers()
        self.wfile.flush()
        time.sleep(0.02)

    def drip(self, body):
        # Send the body again and again, until uget hangs up or six seconds
        # have passed.  uget takes 200 ms of silence for the end of a reply;
        # the pauses here are far shorter, unless this machine is too busy:
        # report the longest one.  The body is written to the socket itself:
        # a write that fails would stay in the buffer of wfile and fail once
        # more, with a traceback, when the request is finished.
        self.wfile.flush()
        start = last = time.monotonic()
        longest = 0
        try:
            while last - start < 6:
                self.request.sendall(body)
                time.sleep(0.02)
                now = time.monotonic()
                longest = max(longest, now - last)
                last = now
        finally:
            self.server.longest = longest
            self.server.reported.set()

    def do_GET(self):
        headers = {
            "Host": f"127.0.0.1:{self.server.server_port}",
            "Cache-Control": "no-cache",
            "Connection": "close",
            "Pragma": "no-cache",
            "Accept": "text/xml, application/xml",
            "User-Agent": "ssdp-scan/1.0 UPnP/1.0",
        }
        if (self.request_version != "HTTP/1.1"
                or any(self.headers.get(k) != v for k, v in headers.items())):
            self.send_error(400)
            return
        if self.path == "/missing.xml":
            # Only the status line counts, not a "200 OK" elsewhere.
            self.send_error(404, "200 OK")
            return

        if self.path == "/huge.xml":
            # Keep the kernel from buffering much of the oversized response.
            self.request.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
        self.send_response(200)
        if self.path == "/split.xml":
            # Send the header in three parts: the second one is longer than
            # the 255 bytes that uget reads at a time, and the CR LF that
            # ends the header comes after another pause.
            self.send_part()
            self.send_header("X-Padding", "x" * 300)
            self.send_part()
        elif self.path == "/padded.xml":
            # More header than uget accepts.
            self.send_header("X-Padding", "x" * 4096)
        elif self.path in ("/chunked.xml", "/unchunked.xml", "/zeros.xml"):
            # Field name and coding are case-insensitive.
            self.send_header("transfer-encoding", "Chunked")
        self.end_headers()
        try:
            body = description(self.path)
            cut = 0
            if self.path == "/large.xml":
                # Send it in two parts with a pause, like a slow device.
                cut = len(body) // 2
            elif self.path == "/chunked.xml":
                # The same for a chunked body, cut inside its first size line.
                body = chunked(body)
                cut = 1
            elif self.path == "/zeros.xml":
                # One chunk whose size has more digits than uget takes in.
                body = b"%040X\r\n%s\r\n0\r\n\r\n" % (len(body), body)
            elif self.path == "/slow.xml":
                # A device that does not stop sending.
                self.drip(body)
                return
            if cut:
                self.wfile.write(body[:cut])
                self.wfile.flush()
                time.sleep(0.02)
            self.wfile.write(body[cut:])
            self.wfile.flush()
        except ConnectionError:
            self.server.hung_up.set()


def run(args, stderr=None, timeout=5):
    try:
        return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=stderr, timeout=timeout)
    except subprocess.TimeoutExpired:
        sys.exit(f"uget timed out fetching {args[-1][:80]}")


def main():
    paths = [
        "/description.xml",
        "/devices/" + "living-room/media-server/" * 12 + "description.xml",
    ]
    # A request for this path does not fit in uget's request buffer.
    too_long = "/" + "x" * 1983 + "/description.xml"

    with HTTPServer(("127.0.0.1", 0), Device) as server:
        server.requests = []
        server.hung_up = Event()
        server.longest = 0
        server.reported = Event()
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            for path in paths:
                proc = run([sys.argv[1], base + path])
                if (proc.returncode != 0
                        or proc.stdout != description(path)):
                    sys.exit(f"uget did not fetch the {len(path)} character path"
                             f" (exit status {proc.returncode})")

            seen = len(server.requests)
            proc = run([sys.argv[1], base + too_long], stderr=subprocess.PIPE)
            if (proc.returncode != 1 or proc.stdout
                    or b"URL too long" not in proc.stderr):
                sys.exit(f"uget did not reject the {len(too_long)} character path"
                         f" (exit status {proc.returncode})")
            if len(server.requests) != seen:
                sys.exit("uget sent a request for the overlong path")

            # The scheme may be in upper case and the path may be missing.
            port = server.server_port
            for url, path in ((f"HTTP://127.0.0.1:{port}{paths[0]}", paths[0]),
                              (f"http://127.0.0.1:{port}", "/")):
                proc = run([sys.argv[1], url])
                if proc.returncode != 0 or proc.stdout != description(path):
                    sys.exit(f"uget did not fetch {url}"
                             f" (exit status {proc.returncode})")

            # What cannot be fetched must be refused before anything is looked
            # up or sent, not taken for something else: https, a port that is
            # out of range or not just digits, user information, no host, and
            # a query where the path should begin.
            seen = len(server.requests)
            for url in (f"https://127.0.0.1:{port}{paths[0]}",
                        f"http://127.0.0.1:{port + 65536}{paths[0]}",
                        f"http://127.0.0.1:65536{paths[0]}",
                        f"http://127.0.0.1:{port}x{paths[0]}",
                        f"http://127.0.0.1:+{port}{paths[0]}",
                        f"http://user@127.0.0.1:{port}{paths[0]}",
                        f"http://:{port}{paths[0]}",
                        f"http://127.0.0.1?{port}{paths[0]}"):
                proc = run([sys.argv[1], url], stderr=subprocess.PIPE)
                # Only the line from main(), after the name of the program.
                message = proc.stderr.split(b": ", 1)[-1]
                if (proc.returncode != 1 or proc.stdout
                        or len(server.requests) != seen
                        or message != f"Failed fetching {url}\n".encode()):
                    sys.exit(f"uget did not refuse {url}"
                             f" (exit status {proc.returncode})")

            # The header may be longer than what uget reads at a time and
            # arrive in parts.
            proc = run([sys.argv[1], base + "/split.xml"])
            if proc.returncode != 0 or proc.stdout != description("/split.xml"):
                sys.exit("uget did not fetch the description with the split header"
                         f" (exit status {proc.returncode})")

            # Any reply other than 200 must be reported, not taken for an
            # empty description.
            proc = run([sys.argv[1], base + "/missing.xml"], stderr=subprocess.PIPE)
            if (proc.returncode != 1 or proc.stdout
                    or b"HTTP status 404" not in proc.stderr):
                sys.exit("uget did not report the 404 reply"
                         f" (exit status {proc.returncode})")

            # A chunked description must be decoded, also when a size line
            # arrives in two parts.  A body that is not what its header says,
            # or has a size that cannot be read, must be reported.
            proc = run([sys.argv[1], base + "/chunked.xml"])
            if proc.returncode != 0 or proc.stdout != description("/chunked.xml"):
                sys.exit("uget did not decode the chunked description"
                         f" (exit status {proc.returncode})")
            for path in ("/unchunked.xml", "/zeros.xml"):
                proc = run([sys.argv[1], base + path], stderr=subprocess.PIPE)
                if (proc.returncode != 1 or proc.stdout
                        or b"No valid HTTP reply" not in proc.stderr):
                    sys.exit(f"uget did not report the chunked body of {path}"
                             f" (exit status {proc.returncode})")

            # Only the header can make a body chunked, not text that follows it.
            proc = run([sys.argv[1], base + "/fields.xml"])
            if proc.returncode != 0 or proc.stdout != description("/fields.xml"):
                sys.exit("uget took the start of the body for a header field"
                         f" (exit status {proc.returncode})")

            # A large description, sent in two parts, must be fetched in full.
            # An oversized one must be given up on, and without reading it to
            # the end first.
            proc = run([sys.argv[1], base + "/large.xml"])
            if proc.returncode != 0 or proc.stdout != description("/large.xml"):
                sys.exit("uget did not fetch the large description"
                         f" (exit status {proc.returncode})")
            proc = run([sys.argv[1], base + "/huge.xml"], stderr=subprocess.PIPE)
            if (proc.returncode != 1 or proc.stdout
                    or b"is too large" not in proc.stderr):
                sys.exit("uget did not give up on the oversized description"
                         f" (exit status {proc.returncode})")
            if not server.hung_up.wait(5):
                sys.exit("uget did not stop reading the oversized description")

            # A refused connection must be reported as such.
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                refused = f"http://127.0.0.1:{sock.getsockname()[1]}{paths[0]}"
                proc = run([sys.argv[1], refused], stderr=subprocess.PIPE)
            if (proc.returncode != 1 or proc.stdout
                    or b"Failed connecting" not in proc.stderr
                    or b"Connection refused" not in proc.stderr):
                sys.exit("uget did not report the refused connection"
                         f" (exit status {proc.returncode})")

            # The URL itself must be left as it was, for the caller to print.
            if f"Failed fetching {refused}\n".encode() not in proc.stderr:
                sys.exit("uget changed the URL it was given")

            # So must a device that accepts the connection and stays silent.
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                sock.listen(1)
                silent = f"http://127.0.0.1:{sock.getsockname()[1]}{paths[0]}"
                proc = run([sys.argv[1], silent], stderr=subprocess.PIPE)
            if (proc.returncode != 1 or proc.stdout
                    or b"No valid HTTP reply" not in proc.stderr):
                sys.exit("uget did not report the silent device"
                         f" (exit status {proc.returncode})")

            # And so must a header that is too long for uget.
            proc = run([sys.argv[1], base + "/padded.xml"], stderr=subprocess.PIPE)
            if (proc.returncode != 1 or proc.stdout
                    or b"No valid HTTP reply" not in proc.stderr):
                sys.exit("uget did not reject the overlong header"
                         f" (exit status {proc.returncode})")

            # A device that goes on sending must be given up on after three
            # seconds.  When this machine is too busy, the device cannot send
            # in time and uget takes a long pause for the end of the reply:
            # that says nothing, so ask the device before blaming uget.
            start = time.monotonic()
            proc = run([sys.argv[1], base + "/slow.xml"], stderr=subprocess.PIPE,
                       timeout=15)
            took = time.monotonic() - start
            if (proc.returncode != 1 or proc.stdout or took < 2.9
                    or b"takes too long" not in proc.stderr):
                server.reported.wait(15)
                if server.longest < 0.1:
                    sys.exit("uget did not give up on the slow device after three"
                             f" seconds (exit status {proc.returncode},"
                             f" {took:.1f} s)")
                print("machine too busy to check uget against a slow device")

            # With no descriptor left for the temporary file, uget must fail
            # instead of crashing.  stdin, stdout and stderr take 0-2 and the
            # socket takes 3.
            proc = run(["sh", "-c", 'ulimit -n 4 && exec "$0" "$1"',
                        sys.argv[1], base + paths[0]], stderr=subprocess.PIPE)
            if (proc.returncode != 1 or proc.stdout
                    or b"temporary file" not in proc.stderr):
                sys.exit("uget did not fail cleanly without a temporary file"
                         f" (exit status {proc.returncode})")

            # With file growth forbidden, writing the response to the temporary
            # file fails and uget must report it instead of printing nothing.
            # SIGXFSZ is ignored so the write fails with EFBIG instead of
            # killing uget.
            for path in (paths[0], "/large.xml"):
                proc = run(["sh", "-c", 'trap "" XFSZ && ulimit -f 0 && exec "$0" "$1"',
                            sys.argv[1], base + path], stderr=subprocess.PIPE)
                if (proc.returncode != 1 or proc.stdout
                        or b"writing temporary file" not in proc.stderr):
                    sys.exit("uget did not report the failed write to its temporary file"
                             f" for {path} (exit status {proc.returncode})")
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()

"""Check that uget sends complete HTTP requests for short and long device URLs,
rejects a URL whose request would not fit, without sending anything, and fails
cleanly when it cannot create the temporary file for the response."""

import subprocess
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread


class Device(BaseHTTPRequestHandler):
    timeout = 5
    # Send each response in one write, so a client that hangs up after the
    # first bytes does not make the next write fail.
    wbufsize = -1

    def parse_request(self):
        # Record every request line, also those http.server rejects.
        self.server.requests.append(self.raw_requestline)
        return super().parse_request()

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

        self.send_response(200)
        self.end_headers()
        self.wfile.write(f"<description>{self.path}</description>".encode())


def run(args, stderr=None):
    try:
        return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=stderr, timeout=5)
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
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            for path in paths:
                proc = run([sys.argv[1], base + path])
                if (proc.returncode != 0
                        or proc.stdout != f"<description>{path}</description>".encode()):
                    sys.exit(f"uget did not fetch the {len(path)} character path"
                             f" (exit status {proc.returncode})")

            seen = len(server.requests)
            proc = run([sys.argv[1], base + too_long])
            if proc.returncode != 1 or proc.stdout:
                sys.exit(f"uget did not reject the {len(too_long)} character path"
                         f" (exit status {proc.returncode})")
            if len(server.requests) != seen:
                sys.exit("uget sent a request for the overlong path")

            # With no descriptor left for the temporary file, uget must fail
            # instead of crashing.  stdin, stdout and stderr take 0-2 and the
            # socket takes 3.
            proc = run(["sh", "-c", 'ulimit -n 4 && exec "$0" "$1"',
                        sys.argv[1], base + paths[0]], stderr=subprocess.PIPE)
            if (proc.returncode != 1 or proc.stdout
                    or b"temporary file" not in proc.stderr):
                sys.exit("uget did not fail cleanly without a temporary file"
                         f" (exit status {proc.returncode})")
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    main()

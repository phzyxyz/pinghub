"""A loopback origin owned for the duration of a browser or local trust check."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread


class Whoami(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        body = f"pinghub whoami\npeer {self.client_address}\n\n{self.requestline}\r\n{self.headers}".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_HEAD = do_GET


class Origin(ThreadingHTTPServer):
    request_queue_size = 64
    allow_reuse_address = False


@contextmanager
def local_origin():
    with Origin(("127.0.0.1", 0), Whoami) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()

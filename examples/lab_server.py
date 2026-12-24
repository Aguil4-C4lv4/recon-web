"""Laboratorio local para probar recon-web sin tocar sistemas de terceros.

Levanta dos sitios en tu propia máquina:
  - http://127.0.0.1:8080/  -> sitio "descuidado": expone versiones y le faltan cabeceras
  - http://localhost:8081/  -> sitio "bien configurado": cabeceras de seguridad completas

Uso:
    python examples/lab_server.py
    # en otra terminal:
    recon-web --hosts http://127.0.0.1:8080/,http://localhost:8081/ \
              --scope 127.0.0.1,localhost --acepto-alcance -o informe-lab.md
"""

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

WEAK_PAGE = b"""<!doctype html><html><head><title>Intranet de pruebas</title>
<meta name="generator" content="WordPress 6.4.2">
<link rel="stylesheet" href="/wp-content/themes/demo/style.css">
<script src="/js/jquery-3.6.0.min.js"></script></head><body>Sitio de laboratorio</body></html>"""

HARDENED_PAGE = b"""<!doctype html><html><head><title>Portal seguro de pruebas</title></head>
<body>Sitio de laboratorio con cabeceras completas</body></html>"""


class WeakHandler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.41"
    sys_version = "(Ubuntu)"

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("X-Powered-By", "PHP/7.4.3")
        self.send_header("Set-Cookie", "PHPSESSID=lab; Path=/")
        self.end_headers()
        self.wfile.write(WEAK_PAGE)

    def log_message(self, fmt, *args):
        print("[lab:8080]", fmt % args)


class HardenedHandler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Set-Cookie", "session=lab; Path=/; HttpOnly; SameSite=Strict")
        self.end_headers()
        self.wfile.write(HARDENED_PAGE)

    def log_message(self, fmt, *args):
        print("[lab:8081]", fmt % args)


def main():
    servers = [ThreadingHTTPServer(("127.0.0.1", 8080), WeakHandler),
               ThreadingHTTPServer(("127.0.0.1", 8081), HardenedHandler)]
    for srv in servers:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    print("Laboratorio arriba en http://127.0.0.1:8080/ y http://localhost:8081/ (Ctrl+C para cortar)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        for srv in servers:
            srv.shutdown()


if __name__ == "__main__":
    main()

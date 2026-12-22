"""Local stand-in for the external services Odoo talks to: HTTP on 8080, SMTP on 2525."""

import json
import socketserver
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


class HttpHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        url = urlparse(self.path)
        if url.path.startswith("/oauth/userinfo"):
            token = parse_qs(url.query).get("access_token", ["anonymous"])[0]
            subject = token[-12:]
            self.reply({"sub": subject, "email": f"{subject.lower()}@oauth.example", "name": "OAuth User"})
        else:
            self.reply({"status": "ok"})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path.startswith("/broken"):
            self.reply({"error": "invalid_token"}, 401)
            return
        try:
            request = json.loads(body)
        except ValueError:
            request = {}
        request = request if isinstance(request, dict) else {}
        self.reply({"jsonrpc": "2.0", "id": request.get("id"), "result": self.rpc_result(request)})

    def rpc_result(self, request):
        """Answer SMS sending in the shape sms_api expects, anything else with an empty dict."""
        messages = (request.get("params") or {}).get("messages") or []
        return [
            {"uuid": number.get("uuid") or uuid.uuid4().hex, "state": "success", "credit": 1}
            for message in messages
            for number in message.get("numbers", [])
        ] if "sms" in self.path else {}

    def reply(self, payload, status=200):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class SmtpHandler(socketserver.StreamRequestHandler):
    def say(self, line):
        self.wfile.write(f"{line}\r\n".encode())

    def handle(self):
        self.say("220 smtp.mock.example ESMTP")
        while line := self.rfile.readline():
            command = line.decode(errors="replace").strip()
            verb = command.upper().split(" ")[0]
            if verb == "EHLO":
                self.say("250-smtp.mock.example")
                self.say("250-8BITMIME")
                self.say("250-SMTPUTF8")
                self.say("250 AUTH PLAIN LOGIN")
            elif verb == "AUTH":
                self.authenticate(command)
            elif verb == "DATA":
                self.say("354 End data with <CR><LF>.<CR><LF>")
                while self.rfile.readline().rstrip(b"\r\n") != b".":
                    pass
                self.say(f"250 Ok: queued as {uuid.uuid4().hex[:12].upper()}")
            elif verb == "QUIT":
                self.say("221 Bye")
                return
            else:
                self.say("250 Ok")

    def authenticate(self, command):
        if command.upper().startswith("AUTH LOGIN"):
            if len(command.split(" ")) < 3:
                self.say("334 VXNlcm5hbWU6")
                self.rfile.readline()
            self.say("334 UGFzc3dvcmQ6")
            self.rfile.readline()
        self.say("235 Authentication successful")


class SmtpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


threading.Thread(target=SmtpServer(("", 2525), SmtpHandler).serve_forever, daemon=True).start()
ThreadingHTTPServer(("", 8080), HttpHandler).serve_forever()

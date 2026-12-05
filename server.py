import http.server
import socketserver
from urllib.parse import urlsplit

PORT = 3000

class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if urlsplit(self.path).path == '/signal-blueprint.svg':
            return super().do_GET()

        self.send_response(200)
        self.send_header('Content-type', 'text/html; charset=utf-8')
        self.end_headers()
        html = """
        <!doctype html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <meta name="theme-color" content="#081522">
            <title>HomeSync Passive Wi-Fi Monitor</title>
            <style>
                * { box-sizing: border-box; }
                body {
                    background: #081522 url('/signal-blueprint.svg') center / cover fixed no-repeat;
                    color: #e9dfc8;
                    font-family: Georgia, 'Times New Roman', serif;
                    display: grid;
                    place-items: center;
                    min-height: 100vh;
                    margin: 0;
                    padding: 24px;
                }
                .container {
                    text-align: center;
                    border: 1px solid rgba(214, 173, 102, .65);
                    padding: clamp(28px, 6vw, 56px);
                    border-radius: 8px;
                    background: rgba(7, 17, 29, .88);
                    box-shadow: 0 18px 70px rgba(0, 0, 0, .45);
                    backdrop-filter: blur(5px);
                    max-width: 680px;
                }
                h1 { color: #e2c58f; font-size: clamp(2rem, 5vw, 3.2rem); margin-top: 0; }
                code {
                    background: #050b12;
                    border: 1px solid #536474;
                    padding: 14px 18px;
                    display: inline-block;
                    border-radius: 4px;
                    color: #d7b574;
                    font-size: 15px;
                    line-height: 1.8;
                    margin-top: 12px;
                }
                p { line-height: 1.65; color: #c4d0d2; }
                .notice {
                    text-align: left;
                    background: rgba(5, 11, 18, .8);
                    border-left: 3px solid #d6ad66;
                    padding: 18px 20px;
                    border-radius: 4px;
                    margin: 22px 0;
                }
                .label { color: #e2c58f; letter-spacing: .12em; font-size: .78rem; }
                @media (max-width: 600px) {
                    body { background-position: 63% center; }
                    .container { padding: 28px 20px; }
                    code { font-size: 13px; }
                }
            </style>
        </head>
        <body>
            <main class="container">
                <div class="label">LOCAL · AUTHORIZED · PASSIVE</div>
                <h1>HomeSync Passive Wi-Fi Monitor</h1>
                <p>A terminal tool for passive, local observations of access points you own or are explicitly authorized to monitor.</p>
                <div class="notice">
                    <span class="label">[ SIMULATION ]</span><br><br>
                    This preview performs no wireless monitoring. Try the simulated terminal dashboard without an adapter:
                </div>
                <code>python3 -m pip install -r requirements.txt<br><br>python3 main.py --demo-mode</code>
                <p>Live monitoring requires an authorized local monitor-mode adapter and an explicit BSSID allowlist. No jamming, disconnection, or signal transmission is performed. See the README for requirements and privacy information.</p>
            </main>
        </body>
        </html>
        """
        self.wfile.write(html.encode('utf-8'))

with socketserver.TCPServer(("", PORT), Handler) as httpd:
    print(f"Serving preview placeholder on port {PORT}")
    httpd.serve_forever()

import argparse
import functools
import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse


RESET = "\033[0m"
BOLD = "\033[1m"
STAR_COLOR = "\033[93m"
LINK_COLOR = "\033[96m"
OK_COLOR = "\033[92m"
MUTED_COLOR = "\033[90m"


def is_cloud_runtime() -> bool:
    """Kiểm tra xem chương trình có đang chạy trên Render / môi trường cloud không."""
    return bool(os.environ.get("RENDER") or os.environ.get("PORT"))


def enable_windows_ansi() -> None:
    """Bật mã màu ANSI trên Windows Console / PowerShell."""
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.GetStdHandle(-11)
            mode = ctypes.c_ulong()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        except Exception:
            pass


def copy_to_clipboard(text: str) -> bool:
    """Copy đường dẫn vào clipboard trên Windows nếu có thể."""
    if is_cloud_runtime():
        return False
    if os.name == "nt":
        try:
            subprocess.run(["clip"], input=text.encode("utf-16le"), check=True)
            return True
        except Exception:
            return False
    return False


def find_free_port(preferred_port: int = 8000) -> int:
    """Tìm cổng trống cho chạy cục bộ, ưu tiên preferred_port nếu rảnh."""
    for port in (preferred_port, 0):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", port))
            return sock.getsockname()[1]
    return 8000


class AuthTreeHandler(SimpleHTTPRequestHandler):
    """Handler phục vụ trang nhập pass và trang cây thông sau khi xác thực."""

    def __init__(self, *args, expected_code: str, valid_tokens: set[str], **kwargs):
        self.expected_code = expected_code
        self.valid_tokens = valid_tokens
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args) -> None:
        return

    def _send_json(self, status_code: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/api/verify":
            self._send_json(404, {"ok": False, "message": "Không tìm thấy endpoint."})
            return

        content_len = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(content_len) if content_len > 0 else b"{}"
        try:
            data = json.loads(raw_body.decode("utf-8"))
        except Exception:
            self._send_json(400, {"ok": False, "message": "Dữ liệu gửi lên không hợp lệ."})
            return

        submitted_code = str(data.get("code", "")).strip()
        if submitted_code == self.expected_code:
            token = secrets.token_urlsafe(16)
            self.valid_tokens.add(token)
            self._send_json(200, {"ok": True, "redirect_url": f"/cay-thong.html?token={token}"})
        else:
            self._send_json(401, {"ok": False, "message": "Sai pass rồi, thử lại nha!"})

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        clean_path = parsed.path

        if clean_path == "/":
            self.path = "/nhap-ma.html"
            return super().do_GET()

        if clean_path == "/cay-thong.html":
            query_params = parse_qs(parsed.query)
            token = query_params.get("token", [""])[0]
            if token not in self.valid_tokens:
                self.send_response(302)
                self.send_header("Location", "/nhap-ma.html")
                self.end_headers()
                return
            self.path = "/cay-thong.html"
            return super().do_GET()

        self.path = clean_path
        return super().do_GET()


def start_web_server(
    serve_dir: Path,
    host: str,
    port: int,
    expected_code: str,
    background: bool = True,
) -> tuple[ThreadingHTTPServer, str]:
    """Khởi động HTTP server và trả về (server, url đường dẫn trang nhập pass)."""
    valid_tokens: set[str] = set()
    handler = functools.partial(
        AuthTreeHandler,
        directory=str(serve_dir),
        expected_code=expected_code,
        valid_tokens=valid_tokens,
    )
    server = ThreadingHTTPServer((host, port), handler)

    entry_file = "nhap-ma.html" if (serve_dir / "nhap-ma.html").exists() else ""
    display_host = "127.0.0.1" if host == "0.0.0.0" else host
    url = f"http://{display_host}:{port}/{entry_file}"

    if background:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
    else:
        server.serve_forever()

    return server, url


def parse_args() -> argparse.Namespace:
    """Đọc tham số dòng lệnh."""
    default_code = os.environ.get("ACCESS_CODE", "213205")
    parser = argparse.ArgumentParser(description="Khởi động server và hiển thị đường dẫn để copy.")
    parser.add_argument("--port", type=int, default=8000, help="Cổng HTTP ưu tiên khi chạy local (mặc định: 8000)")
    parser.add_argument("--code", type=str, default=default_code, help="Pass mở trang cây thông (mặc định: 213205)")
    return parser.parse_args()


def main() -> None:
    """Hàm chính: hỗ trợ cả chạy cục bộ (in link + clipboard) và chạy trên Render."""
    args = parse_args()
    serve_dir = Path(__file__).resolve().parent
    enable_windows_ansi()

    if is_cloud_runtime():
        port = int(os.environ.get("PORT", args.port))
        print(f"Đang khởi động server trên Render tại cổng {port}...", flush=True)
        start_web_server(
            serve_dir=serve_dir,
            host="0.0.0.0",
            port=port,
            expected_code=args.code,
            background=False,
        )
        return

    port = find_free_port(args.port)
    server, url = start_web_server(
        serve_dir=serve_dir,
        host="127.0.0.1",
        port=port,
        expected_code=args.code,
        background=True,
    )
    copied = copy_to_clipboard(url)

    clip_status = f" {OK_COLOR}(Đã copy vào clipboard){RESET}" if copied else ""
    print(f"Đường dẫn: {BOLD}{LINK_COLOR}{url}{RESET}{clip_status}")
    print(f"Pass:       {BOLD}{STAR_COLOR}{args.code}{RESET}")
    print(f"{MUTED_COLOR}Nhấn Ctrl + C để dừng server.{RESET}", flush=True)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        server.shutdown()
        server.server_close()
        print(f"\n{BOLD}{STAR_COLOR}Đã dừng server.{RESET}")
        sys.exit(0)


if __name__ == "__main__":
    main()
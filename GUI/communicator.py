import socket
import struct
import json
import constants as c


class Communicator:
    def __init__(self):
        self.sock = None

    def _connect(self):
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.settimeout(c.SOCKET_TIMEOUT)
            self.sock.connect((c.SERVER_IP, c.SERVER_PORT))
            return True
        except Exception as e:
            print(f"Connection Error: {e}")
            return False

    def send_request(self, file_bytes):
        if not self._connect():
            return {"status_code": c.SERVER_CONNECTION_ERROR_CODE, "code": "Could not connect to server.", "cfg": ""}

        try:
            size_header = struct.pack("<I", len(file_bytes))
            self.sock.sendall(size_header)
            self.sock.sendall(file_bytes)
            return self._get_response()
        except Exception as e:
            return {"status_code": c.SERVER_TRANSMISSION_ERROR_CODE, "code": f"Transmission Error: {e}", "cfg": ""}
        finally:
            if self.sock:
                self.sock.close()
                self.sock = None

    def _get_response(self):
        full_data = ""
        try:
            while True:
                chunk = self.sock.recv(c.BUFFER_SIZE).decode('utf-8', errors='ignore')
                if not chunk:
                    break
                full_data += chunk
                if c.DELIMITER in full_data:
                    break
        except socket.timeout:
            return {"status_code": c.SERVER_TRANSMISSION_ERROR_CODE, "code": "Server timed out while processing.", "cfg": ""}

        if not full_data.strip():
            return {"status_code": c.SERVER_TRANSMISSION_ERROR_CODE, "code": "Server closed connection without response.", "cfg": ""}

        clean_json = full_data.split(c.DELIMITER)[0].strip()
        if not clean_json:
            return {"status_code": c.SERVER_TRANSMISSION_ERROR_CODE, "code": "Empty response from server.", "cfg": ""}

        try:
            return json.loads(clean_json)
        except json.JSONDecodeError as e:
            return {"status_code": c.SERVER_TRANSMISSION_ERROR_CODE, "code": f"Invalid JSON from server: {e}", "cfg": ""}

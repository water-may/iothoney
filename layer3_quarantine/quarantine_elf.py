#!/usr/bin/env python3
"""Tail Cowrie command events and quarantine remotely fetched payloads.

This watcher is deliberately decoupled from Cowrie. It reads the append-only
JSON event log, recognizes wget/curl/tftp attempts, fetches bounded payloads
without executing them, computes SHA-256 and ELF metadata, and records JSONL
metadata. Captured bytes belong on a noexec quarantine mount.

Only public HTTP(S) or TFTP destinations are fetched. HTTP redirects, URL
credentials, private/loopback destinations, and payloads larger than
``MAX_BYTES`` are rejected. No captured file is executed or unpacked.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import ipaddress
import re
import shlex
import socket
import ssl
import struct
import sys
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Literal
from urllib.parse import quote, urlsplit

MAX_BYTES = 10 * 1024 * 1024
DEFAULT_TIMEOUT = 15.0
DEFAULT_RETRIES = 4
ELF_MAGIC = b"\x7fELF"
ELF_ARCHITECTURES = {
    3: "x86",
    8: "mips",
    20: "powerpc",
    21: "powerpc64",
    40: "arm",
    62: "x86_64",
    183: "aarch64",
    243: "riscv",
}
URL_PATTERN = re.compile(r"(?:https?|tftp)://[^\s'\"<>]+", re.IGNORECASE)
TRAILING_URL_PUNCTUATION = ",);]}>"


@dataclass(frozen=True)
class DownloadTarget:
    """Describe one download URL extracted from a Cowrie shell command."""

    url: str
    tool: str
    command: str


def utc_now() -> str:
    """Return the current UTC time in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def extract_download_targets(command: str) -> list[DownloadTarget]:
    """Extract HTTP(S) URLs and common TFTP targets from shell commands.

    Handles simple command chains, paths such as ``/usr/bin/curl``, BusyBox
    applets, and the common ``tftp -g -r FILE HOST`` / ``tftp HOST -c get
    FILE`` forms. It never runs the command.
    """
    targets: list[DownloadTarget] = []
    seen: set[str] = set()

    for segment in re.split(r"&&|\|\||[;|]", command):
        try:
            tokens = shlex.split(segment, posix=True)
        except ValueError:
            tokens = segment.split()
        if not tokens:
            continue

        tool_index = next(
            (
                index
                for index, token in enumerate(tokens)
                if Path(token).name.lower() in {"wget", "curl", "tftp"}
            ),
            None,
        )
        if tool_index is None:
            continue
        tool = Path(tokens[tool_index]).name.lower()

        for token in tokens[tool_index + 1 :]:
            for match in URL_PATTERN.findall(token):
                url = match.rstrip(TRAILING_URL_PUNCTUATION)
                if url and url not in seen:
                    targets.append(DownloadTarget(url=url, tool=tool, command=command))
                    seen.add(url)

        if tool == "tftp" and not any(item.command == command and item.tool == tool for item in targets):
            tftp_url = _extract_tftp_url(tokens[tool_index + 1 :])
            if tftp_url and tftp_url not in seen:
                targets.append(DownloadTarget(url=tftp_url, tool=tool, command=command))
                seen.add(tftp_url)

    return targets


def _extract_tftp_url(arguments: list[str]) -> str | None:
    """Convert common BusyBox TFTP command arguments into a TFTP URL."""
    if not arguments:
        return None

    if "-r" in arguments:
        remote_index = arguments.index("-r") + 1
        if remote_index >= len(arguments):
            return None
        remote_name = arguments[remote_index]
        positional = [
            token
            for index, token in enumerate(arguments)
            if not token.startswith("-") and index != remote_index
        ]
        host = positional[-1] if positional else ""
    elif "get" in arguments:
        get_index = arguments.index("get")
        if get_index + 1 >= len(arguments):
            return None
        remote_name = arguments[get_index + 1]
        before_get = arguments[:get_index]
        positional = [token for token in before_get if not token.startswith("-")]
        if positional:
            host = positional[-1]
        else:
            after_name = arguments[get_index + 2 :]
            host = next((item for item in after_name if not item.startswith("-")), "")
    else:
        return None

    if not host or not remote_name:
        return None
    path = quote(remote_name.lstrip("/"), safe="/._-~")
    return f"tftp://{host}/{path}"


def parse_elf_metadata(data: bytes) -> dict[str, object]:
    """Parse ELF class, byte order, and ``e_machine`` without executing data."""
    if not data.startswith(ELF_MAGIC):
        return {"is_elf": False, "elf_class": None, "endianness": None, "e_machine": None, "architecture": None}
    if len(data) < 20:
        return {"is_elf": True, "elf_class": None, "endianness": None, "e_machine": None, "architecture": "truncated_elf"}

    class_id = data[4]
    data_encoding = data[5]
    elf_class = {1: 32, 2: 64}.get(class_id)
    endian = {1: "little", 2: "big"}.get(data_encoding)
    if endian is None:
        return {"is_elf": True, "elf_class": elf_class, "endianness": None, "e_machine": None, "architecture": "unknown"}

    machine = int.from_bytes(data[18:20], endian)
    return {
        "is_elf": True,
        "elf_class": elf_class,
        "endianness": endian,
        "e_machine": machine,
        "architecture": ELF_ARCHITECTURES.get(machine, f"unknown_{machine}"),
    }


def _resolve_public_addresses(host: str, port: int) -> list[tuple[int, tuple[object, ...]]]:
    """Resolve a remote hostname and reject non-public IP destinations."""
    try:
        literal = ipaddress.ip_address(host)
        addresses = [(socket.AF_INET6 if literal.version == 6 else socket.AF_INET, (literal.compressed, port, 0, 0) if literal.version == 6 else (literal.compressed, port))]
    except ValueError:
        try:
            addresses = [
                (family, sockaddr)
                for family, _socktype, _protocol, _canonname, sockaddr in socket.getaddrinfo(
                    host, port, type=socket.SOCK_STREAM
                )
            ]
        except OSError as error:
            raise ValueError(f"unable to resolve download host: {error}") from error

    if not addresses:
        raise ValueError("download host resolved to no addresses")
    for _family, sockaddr in addresses:
        address = ipaddress.ip_address(str(sockaddr[0]))
        if not address.is_global:
            raise ValueError(f"refusing non-public download destination: {address}")
    return addresses


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to a checked public IP while retaining TLS hostname validation."""

    def __init__(self, host: str, port: int, resolved_ip: str, timeout: float) -> None:
        super().__init__(host, port=port, timeout=timeout)
        self._resolved_ip = resolved_ip

    def connect(self) -> None:
        """Open the socket to the previously validated address, using host SNI."""
        sock = socket.create_connection((self._resolved_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _http_download(url: str, timeout: float, max_bytes: int) -> bytes:
    """Fetch one HTTP(S) resource from a validated public address, no redirects."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("only absolute HTTP(S) URLs are supported")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are not accepted")
    port = parsed.port or (443 if scheme == "https" else 80)
    if (scheme == "http" and port != 80) or (scheme == "https" and port != 443):
        raise ValueError("only HTTP port 80 and HTTPS port 443 are allowed")
    addresses = _resolve_public_addresses(parsed.hostname, port)
    family, sockaddr = addresses[0]
    resolved_ip = str(sockaddr[0])
    connection_class = _PinnedHTTPSConnection if scheme == "https" else http.client.HTTPConnection
    if scheme == "https":
        connection = connection_class(parsed.hostname, port, resolved_ip, timeout)
    else:
        connection = connection_class(resolved_ip, port=port, timeout=timeout)

    request_target = parsed.path or "/"
    if parsed.query:
        request_target += "?" + parsed.query
    host_header = parsed.hostname
    if port != (443 if scheme == "https" else 80):
        host_header = f"{host_header}:{port}"

    try:
        connection.request(
            "GET",
            request_target,
            headers={
                "Host": host_header,
                "User-Agent": "Wget/1.21.4",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        if 300 <= response.status < 400:
            raise ValueError("HTTP redirects are not followed")
        if response.status < 200 or response.status >= 300:
            raise ValueError(f"download server returned HTTP {response.status}")
        data = response.read(max_bytes + 1)
    finally:
        connection.close()

    if len(data) > max_bytes:
        raise ValueError(f"payload exceeds maximum allowed size ({max_bytes} bytes)")
    return data


def _tftp_download(url: str, timeout: float, max_bytes: int, retries: int) -> bytes:
    """Fetch a TFTP RRQ in octet mode with size, timeout, and public-IP limits."""
    parsed = urlsplit(url)
    if parsed.scheme.lower() != "tftp" or not parsed.hostname or not parsed.path:
        raise ValueError("TFTP target must include a host and remote filename")
    if parsed.username or parsed.password:
        raise ValueError("TFTP URLs containing credentials are not accepted")
    port = parsed.port or 69
    if port != 69:
        raise ValueError("only TFTP port 69 is allowed")
    addresses = _resolve_public_addresses(parsed.hostname, port)
    family, server_address = addresses[0]
    remote_name = parsed.path.lstrip("/")
    if not remote_name or "\x00" in remote_name:
        raise ValueError("TFTP remote filename is invalid")

    request = struct.pack("!H", 1) + remote_name.encode("utf-8") + b"\x00octet\x00"
    data = bytearray()
    expected_block = 1
    peer: tuple[object, ...] | None = None
    outgoing = request
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.settimeout(timeout)

    try:
        sock.sendto(request, server_address)
        while True:
            packet: bytes | None = None
            for _attempt in range(retries):
                try:
                    packet, sender = sock.recvfrom(4 + 512 + 4)
                    if peer is None:
                        if str(sender[0]) != str(server_address[0]):
                            raise ValueError("TFTP response came from an unexpected host")
                        peer = sender
                    elif sender != peer:
                        continue
                    break
                except socket.timeout:
                    destination = peer if peer is not None else server_address
                    sock.sendto(outgoing, destination)
            if packet is None:
                raise TimeoutError("TFTP server did not respond after retries")
            if len(packet) < 4:
                raise ValueError("TFTP response packet is truncated")

            opcode, block = struct.unpack("!HH", packet[:4])
            if opcode == 5:
                message = packet[4:].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                raise ValueError(f"TFTP server returned error: {message}")
            if opcode != 3:
                raise ValueError(f"unexpected TFTP opcode {opcode}")
            if block != expected_block:
                if block == expected_block - 1 and peer is not None:
                    outgoing = struct.pack("!HH", 4, block)
                    sock.sendto(outgoing, peer)
                    continue
                raise ValueError(f"unexpected TFTP block {block}; expected {expected_block}")

            chunk = packet[4:]
            data.extend(chunk)
            if len(data) > max_bytes:
                raise ValueError(f"payload exceeds maximum allowed size ({max_bytes} bytes)")
            outgoing = struct.pack("!HH", 4, block)
            sock.sendto(outgoing, peer)
            if len(chunk) < 512:
                return bytes(data)
            expected_block += 1
    finally:
        sock.close()


def fetch_url(url: str, timeout: float = DEFAULT_TIMEOUT, max_bytes: int = MAX_BYTES) -> bytes:
    """Fetch a bounded HTTP(S) or TFTP payload without following redirects."""
    scheme = urlsplit(url).scheme.lower()
    if scheme in {"http", "https"}:
        return _http_download(url, timeout, max_bytes)
    if scheme == "tftp":
        return _tftp_download(url, timeout, max_bytes, DEFAULT_RETRIES)
    raise ValueError(f"unsupported download scheme: {scheme or '(missing)'}")


def _port_for_url(url: str) -> int | None:
    """Return the explicit or protocol-default port represented by a URL."""
    parsed = urlsplit(url)
    if parsed.port:
        return parsed.port
    return {"http": 80, "https": 443, "tftp": 69}.get(parsed.scheme.lower())


def _event_context(event: dict[str, object]) -> dict[str, object]:
    """Build canonical Attacker and Session context from a Cowrie event."""
    timestamp = str(event.get("timestamp") or utc_now())
    context: dict[str, object] = {
        "Zeitstempel_erster_Kontakt": timestamp,
        "Datum": timestamp,
        "Startzeit": timestamp,
        "bekannt": False,
    }
    source_ip = event.get("src_ip")
    if isinstance(source_ip, str):
        context["IP-Adresse"] = source_ip
    session_id = event.get("session")
    if session_id:
        context["Session_ID"] = str(session_id)
    return context


def append_metadata(metadata_path: Path, metadata: dict[str, object]) -> None:
    """Append one normalized JSON event to the quarantine JSONL log."""
    metadata_path.parent.mkdir(parents=True, exist_ok=True)
    with metadata_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(metadata, ensure_ascii=False, separators=(",", ":")) + "\n")


def store_payload(
    data: bytes,
    source_url: str,
    quarantine_dir: Path,
    metadata_path: Path,
    event: dict[str, object] | None = None,
    tool: str = "unknown",
) -> dict[str, object]:
    """Hash, identify, and write one non-executable sample plus JSONL metadata."""
    if len(data) > MAX_BYTES:
        raise ValueError(f"payload exceeds maximum allowed size ({MAX_BYTES} bytes)")

    sha256 = hashlib.sha256(data).hexdigest()
    elf = parse_elf_metadata(data)
    suffix = ".elf" if elf["is_elf"] else ".bin"
    quarantine_dir.mkdir(parents=True, exist_ok=True)
    target = quarantine_dir / f"{sha256}{suffix}"
    if not target.exists():
        target.write_bytes(data)
    target.chmod(0o600)

    context = _event_context(event or {})
    now = utc_now()
    record: dict[str, object] = {
        "Log_ID": str(uuid.uuid4()),
        "Zeitstempel": now,
        "Angriffskategorie": "download_capture",
        "Payload": json.dumps({"url": source_url, "sha256": sha256, "size_bytes": len(data)}, ensure_ascii=False),
        "Protokoll": urlsplit(source_url).scheme.lower(),
        "Port": _port_for_url(source_url),
        "sha256": sha256,
        "size_bytes": len(data),
        "source_url": source_url,
        "stored_path": str(target),
        "tool": tool,
        **elf,
        **context,
    }
    if not record["Protokoll"]:
        record["Protokoll"] = "unknown"
    append_metadata(metadata_path, record)
    return record


def quarantine_url(
    url: str,
    quarantine_dir: Path,
    metadata_path: Path | None = None,
    event: dict[str, object] | None = None,
    tool: str = "manual",
) -> dict[str, object]:
    """Fetch a bounded public URL and store the resulting sample and metadata."""
    metadata_file = metadata_path or Path("logs/quarantine/events.jsonl")
    data = fetch_url(url)
    return store_payload(data, url, quarantine_dir, metadata_file, event=event, tool=tool)


class CowrieLogWatcher:
    """Follow Cowrie JSON events and capture recognized download attempts."""

    def __init__(
        self,
        cowrie_log: Path,
        quarantine_dir: Path,
        metadata_path: Path,
        state_file: Path,
        poll_interval: float = 1.0,
        downloader: Callable[[str], bytes] = fetch_url,
    ) -> None:
        """Configure log paths, tail state, and an injectable downloader."""
        self.cowrie_log = cowrie_log
        self.quarantine_dir = quarantine_dir
        self.metadata_path = metadata_path
        self.state_file = state_file
        self.poll_interval = poll_interval
        self.downloader = downloader
        self._inode: int | None = None
        self._initialized = state_file.exists()
        self._offset = 0
        if self._initialized:
            self._load_state()
        elif cowrie_log.exists():
            self._offset = cowrie_log.stat().st_size
            self._inode = cowrie_log.stat().st_ino
            self._initialized = True

    def _load_state(self) -> None:
        """Restore the last file inode and byte offset, tolerating bad state."""
        try:
            state = json.loads(self.state_file.read_text(encoding="utf-8"))
            self._inode = int(state["inode"])
            self._offset = int(state["offset"])
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
            self._inode = None
            self._offset = 0

    def _save_state(self, inode: int, offset: int) -> None:
        """Persist the tail position atomically so restarts avoid duplicate work."""
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.state_file.with_suffix(self.state_file.suffix + ".tmp")
        temporary.write_text(json.dumps({"inode": inode, "offset": offset}), encoding="utf-8")
        temporary.replace(self.state_file)

    def process_line(self, line: str) -> list[dict[str, object]]:
        """Process one Cowrie JSON line and capture each recognized download."""
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            return []
        if not isinstance(event, dict):
            return []
        event_id = str(event.get("eventid", ""))
        if event_id and event_id not in {"cowrie.command.input", "cowrie.command"}:
            return []

        command = event.get("input") or event.get("command")
        if not isinstance(command, str):
            return []

        records: list[dict[str, object]] = []
        for target in extract_download_targets(command):
            try:
                data = self.downloader(target.url)
                record = store_payload(
                    data,
                    target.url,
                    self.quarantine_dir,
                    self.metadata_path,
                    event=event,
                    tool=target.tool,
                )
            except Exception as error:
                record = {
                    "Log_ID": str(uuid.uuid4()),
                    "Zeitstempel": utc_now(),
                    "Angriffskategorie": "download_capture_failed",
                    "Payload": json.dumps({"url": target.url, "error": str(error)}, ensure_ascii=False),
                    "Protokoll": urlsplit(target.url).scheme.lower() or "unknown",
                    "Port": _port_for_url(target.url),
                    "source_url": target.url,
                    "tool": target.tool,
                    **_event_context(event),
                }
                append_metadata(self.metadata_path, record)
            records.append(record)
        return records

    def run_forever(self) -> None:
        """Tail Cowrie logs, handling file creation, rotation, and truncation."""
        while True:
            try:
                stat = self.cowrie_log.stat()
            except FileNotFoundError:
                time.sleep(self.poll_interval)
                continue

            if self._inode is None and not self._initialized:
                # Start at the current end on first sight to avoid replaying old
                # events collected before the watcher service started.
                self._inode = stat.st_ino
                self._offset = stat.st_size
                self._initialized = True
                self._save_state(self._inode, self._offset)
                time.sleep(self.poll_interval)
                continue

            if self._inode != stat.st_ino or stat.st_size < self._offset:
                self._inode = stat.st_ino
                self._offset = 0

            with self.cowrie_log.open("rb") as handle:
                handle.seek(self._offset)
                while True:
                    raw_line = handle.readline()
                    if not raw_line:
                        break
                    self._offset = handle.tell()
                    self.process_line(raw_line.decode("utf-8", errors="replace"))
                    self._save_state(self._inode, self._offset)
            time.sleep(self.poll_interval)


def parse_args() -> argparse.Namespace:
    """Parse watcher and one-shot download command-line options."""
    parser = argparse.ArgumentParser(description="Cowrie download quarantine watcher")
    parser.add_argument("url", nargs="?", help="download one URL instead of running the watcher")
    parser.add_argument("--watch", action="store_true", help="tail Cowrie's JSON log")
    parser.add_argument("--cowrie-log", default="/logs/cowrie/cowrie.json", help="Cowrie JSON event log")
    parser.add_argument("--quarantine-dir", default="/quarantine", help="noexec sample directory")
    parser.add_argument("--metadata-log", default="/logs/quarantine/events.jsonl", help="JSONL metadata log")
    parser.add_argument("--state-file", default="/logs/quarantine/cowrie.offset.json", help="tail offset state")
    parser.add_argument("--poll-interval", type=float, default=1.0, help="log polling interval in seconds")
    return parser.parse_args()


def main() -> int:
    """Start the log watcher or fetch one URL, returning a process status."""
    args = parse_args()
    quarantine_dir = Path(args.quarantine_dir)
    metadata_path = Path(args.metadata_log)
    if args.watch:
        watcher = CowrieLogWatcher(
            cowrie_log=Path(args.cowrie_log),
            quarantine_dir=quarantine_dir,
            metadata_path=metadata_path,
            state_file=Path(args.state_file),
            poll_interval=args.poll_interval,
        )
        try:
            watcher.run_forever()
        except KeyboardInterrupt:
            return 0
        return 0
    if not args.url:
        print("Usage: quarantine_elf.py --watch | <http(s)/tftp URL>", file=sys.stderr)
        return 2
    try:
        record = quarantine_url(args.url, quarantine_dir, metadata_path)
    except Exception as error:
        print(json.dumps({"error": str(error)}, ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps(record, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

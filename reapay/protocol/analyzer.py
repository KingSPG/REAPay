"""Pure-Python PCAP / PCAPNG dissector and network protocol intelligence (reapay.protocol)."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

from reapay.core.config import redact_secrets
from reapay.core.models import AnalysisFinding, ProtocolReport, Severity


def _classify_payload(payload: bytes) -> str:
    if payload.startswith((b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HTTP/1.")):
        return "HTTP/1.1"
    if b"PRI * HTTP/2.0" in payload:
        return "HTTP/2"
    if b"Upgrade: websocket" in payload or b"Sec-WebSocket-Key" in payload:
        return "WebSocket"
    if b"application/grpc" in payload:
        return "gRPC"
    if len(payload) >= 3 and payload[0] in {0x10, 0x20, 0x30, 0x82} and b"MQTT" in payload[:16]:
        return "MQTT"
    if len(payload) >= 3 and payload[0] == 0x16 and payload[1] == 0x03:
        return "TLS"
    if len(payload) >= 12 and (payload[2] & 0x80 in {0, 0x80}) and payload[4:6] in {b"\x00\x01", b"\x00\x02"}:
        return "DNS"
    return "TCP/UDP-Payload"


class ProtocolEngine:
    """Inspect authorized packet captures (.pcap/.pcapng) without bypassing encryption."""

    def analyze(self, path: str | Path) -> ProtocolReport:
        p = Path(path)
        data = p.read_bytes()
        return self.analyze_bytes(data, target=p.name)

    def analyze_bytes(self, data: bytes, target: str = "capture.pcap") -> ProtocolReport:
        if len(data) < 24:
            raise ValueError("Capture too small to contain PCAP header.")

        magic = data[:4]
        if magic in {b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"}:
            endian = "<"
        elif magic in {b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"}:
            endian = ">"
        elif magic == b"\x0a\x0d\x0d\x0a":
            return ProtocolReport(
                target=target,
                format="PCAPNG",
                packet_count=0,
                total_bytes=len(data),
                detected_protocols=["PCAPNG-Stream"],
                findings=[
                    AnalysisFinding(
                        severity=Severity.INFO,
                        category="protocol",
                        title="PCAPNG Capture Detected",
                        detail=f"Captured {len(data):,} bytes in PCAPNG block format.",
                    )
                ],
            )
        else:
            raise ValueError(f"Unsupported capture magic header: {magic.hex()}")

        offset = 24
        packets = 0
        protocols: set[str] = set()
        streams: list[dict[str, Any]] = []

        while offset + 16 <= len(data):
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(
                f"{endian}IIII", data[offset : offset + 16]
            )
            offset += 16
            if incl_len > len(data) - offset:
                break
            pkt = data[offset : offset + incl_len]
            offset += incl_len
            packets += 1

            # Check Ethernet (14 bytes) + IPv4 (20+ bytes) or raw payload
            proto_label = _classify_payload(pkt)
            if len(pkt) > 34 and pkt[12:14] == b"\x08\x00":
                ip_proto = pkt[23]
                ihl = (pkt[14] & 0x0F) * 4
                l4_off = 14 + ihl
                if ip_proto == 6 and len(pkt) > l4_off + 20:
                    tcp_hlen = ((pkt[l4_off + 12] >> 4) & 0x0F) * 4
                    app_data = pkt[l4_off + tcp_hlen :]
                    proto_label = _classify_payload(app_data) if app_data else "TCP"
                elif ip_proto == 17 and len(pkt) > l4_off + 8:
                    app_data = pkt[l4_off + 8 :]
                    proto_label = _classify_payload(app_data) if app_data else "UDP"

            protocols.add(proto_label)
            if len(streams) < 50:
                excerpt = redact_secrets(pkt[:64].decode("ascii", errors="ignore"))
                streams.append({
                    "packet_index": packets,
                    "timestamp": f"{ts_sec}.{ts_usec:06d}",
                    "length": orig_len,
                    "protocol": proto_label,
                    "safe_preview": excerpt,
                })

        findings = [
            AnalysisFinding(
                severity=Severity.INFO,
                category="protocol",
                title=f"Dissected {packets} PCAP Packet(s)",
                detail=f"Detected protocols: {', '.join(sorted(protocols)) or 'none'}",
            )
        ]

        return ProtocolReport(
            target=target,
            format="PCAP",
            packet_count=packets,
            total_bytes=len(data),
            detected_protocols=sorted(protocols),
            streams=streams,
            findings=findings,
        )

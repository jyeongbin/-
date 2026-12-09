import asyncio
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Optional

import pyshark
from scapy.all import IP, PcapReader, Raw, TCP


@dataclass
class DirectionalStream:
    """특정 TCP 스트림의 단일 방향(src -> dst)으로 재조립된 바이트 스트림"""
    stream_id: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    packet_count: int
    frame_numbers: list[int]
    raw_bytes: bytes


class PacketCollector:
    """
    [모듈 1] .pcap / .pcapng 파일에서 특정 카메라 IP와 TCP 2700(자사 프로토콜)으로
    통신하는 스트림만 필터링하여 방향별 Payload 바이트 배열을 추출합니다.
    """

    def __init__(
        self,
        pcap_path: str | Path,
        camera_ip: Optional[str] = None,
        port: int = 2700,
        backend: Literal["pyshark", "scapy"] = "pyshark",
        tshark_path: Optional[str] = None,
    ) -> None:
        self.pcap_path = Path(pcap_path)
        if not self.pcap_path.is_file():
            raise FileNotFoundError(f"PCAP 파일을 찾을 수 없습니다: {self.pcap_path}")
        self.camera_ip = camera_ip
        self.port = port
        self.backend = backend
        self.tshark_path = tshark_path

    @staticmethod
    def _field_to_bytes(field_obj) -> bytes:
        if field_obj is None:
            return b""
        if hasattr(field_obj, "binary_value"):
            return field_obj.binary_value
        hex_str = str(field_obj).replace(":", "").replace(",", "").strip()
        return bytes.fromhex(hex_str) if hex_str else b""

    def collect_streams(self, stream_id: Optional[int] = None) -> list[DirectionalStream]:
        if self.backend == "scapy":
            return self._collect_with_scapy()
        return self._collect_with_pyshark(stream_id=stream_id)

    def _collect_with_pyshark(self, stream_id: Optional[int] = None) -> list[DirectionalStream]:
        filters = [
            f"tcp.port == {self.port}",
            "tcp.len > 0",
            "!tcp.analysis.retransmission",
            "!tcp.analysis.fast_retransmission",
            "!tcp.analysis.out_of_order",
        ]
        if self.camera_ip:
            filters.insert(0, f"ip.addr == {self.camera_ip}")
        if stream_id is not None:
            filters.append(f"tcp.stream == {stream_id}")

        display_filter = " && ".join(filters)
        loop = asyncio.new_event_loop()
        capture = pyshark.FileCapture(
            input_file=str(self.pcap_path),
            display_filter=display_filter,
            keep_packets=False,
            tshark_path=self.tshark_path,
            eventloop=loop,
        )

        grouped_bytes: dict[tuple[int, str, str, int, int], bytearray] = defaultdict(bytearray)
        grouped_frames: dict[tuple[int, str, str, int, int], list[int]] = defaultdict(list)

        try:
            for pkt in capture:
                if not hasattr(pkt, "ip") or not hasattr(pkt, "tcp"):
                    continue
                payload = self._field_to_bytes(getattr(pkt.tcp, "payload", None))
                if not payload:
                    continue

                sid = int(getattr(pkt.tcp, "stream", 0))
                key = (sid, pkt.ip.src, pkt.ip.dst, int(pkt.tcp.srcport), int(pkt.tcp.dstport))
                grouped_bytes[key].extend(payload)
                grouped_frames[key].append(int(pkt.number))
        finally:
            capture.close()
            loop.close()

        return [
            DirectionalStream(
                stream_id=key[0],
                src_ip=key[1],
                dst_ip=key[2],
                src_port=key[3],
                dst_port=key[4],
                packet_count=len(grouped_frames[key]),
                frame_numbers=grouped_frames[key],
                raw_bytes=bytes(buf),
            )
            for key, buf in grouped_bytes.items()
        ]

    def _collect_with_scapy(self) -> list[DirectionalStream]:
        """tshark 없이 순수 Python(PcapReader)으로 스트리밍 추출 (대용량 및 테스트 환경용)"""
        flow_map: dict[tuple[str, str, int, int], list[tuple[int, int, bytes]]] = defaultdict(list)
        stream_id_map: dict[tuple[str, str, int, int], int] = {}

        with PcapReader(str(self.pcap_path)) as reader:
            for frame_no, pkt in enumerate(reader, start=1):
                if IP not in pkt or TCP not in pkt or Raw not in pkt[TCP]:
                    continue
                src_ip, dst_ip = pkt[IP].src, pkt[IP].dst
                sport, dport = int(pkt[TCP].sport), int(pkt[TCP].dport)

                if sport != self.port and dport != self.port:
                    continue
                if self.camera_ip and self.camera_ip not in (src_ip, dst_ip):
                    continue

                payload = bytes(pkt[TCP][Raw].load)
                if not payload:
                    continue

                # 양방향 쌍을 하나의 논리 stream_id로 매핑
                canonical = tuple(sorted([(src_ip, sport), (dst_ip, dport)]))
                canon_key = (canonical[0][0], canonical[1][0], canonical[0][1], canonical[1][1])
                if canon_key not in stream_id_map:
                    stream_id_map[canon_key] = len(stream_id_map)

                flow_map[(src_ip, dst_ip, sport, dport)].append((int(pkt[TCP].seq), frame_no, payload))

        streams: list[DirectionalStream] = []
        for (src_ip, dst_ip, sport, dport), segments in flow_map.items():
            # TCP Seq 기반 중복(재전송) 제거 및 순서 역전(Out-of-Order) 재정렬
            seen_seqs: set[tuple[int, int]] = set()
            ordered = sorted(segments, key=lambda x: x[0])
            buf = bytearray()
            frames: list[int] = []
            for seq, fno, data in ordered:
                if (seq, len(data)) in seen_seqs:
                    continue
                seen_seqs.add((seq, len(data)))
                buf.extend(data)
                frames.append(fno)

            canonical = tuple(sorted([(src_ip, sport), (dst_ip, dport)]))
            sid = stream_id_map[(canonical[0][0], canonical[1][0], canonical[0][1], canonical[1][1])]
            streams.append(
                DirectionalStream(
                    stream_id=sid,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=sport,
                    dst_port=dport,
                    packet_count=len(frames),
                    frame_numbers=frames,
                    raw_bytes=bytes(buf),
                )
            )
        return streams
import base64
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding

PID_TTA_AUTH_RESP = 0xADA00007
PID_PSENDSTREAM = 0xAA020101
DEFAULT_BLOWFISH_KEY = bytes.fromhex("a1b2c3d4")


@dataclass
class FocusMessage:
    """12바이트 Focus 헤더 언패킹 결과"""
    msg_index: int
    protocol_id: int
    error_code: int
    payload: bytes


@dataclass
class SessionCryptoKeys:
    """TTA_AUTH_RESPONSE(0xADA00007)에서 복원된 세션 암호화 파라미터"""
    aes_key: bytes               # 32 Bytes
    aes_iv: bytes                # 16 Bytes
    blowfish_key: bytes          # 기본 4 Bytes (a1b2c3d4)
    raw_encrypted_b64: str = ""
    is_default_bf_key: bool = True


@dataclass
class StreamFrameUnit:
    """PSENDSTREAM(0xAA020101)에서 추출된 개별 비디오 프레임"""
    msg_index: int
    channel: int
    ssf_type: int                # 0: Header, 1: Data
    flag: int
    is_iframe: bool              # (flag & 0x80) != 0
    timestamp: int
    frame_data: bytes


class FocusProtocolExtractor:
    """
    [모듈 2] struct와 re를 사용하여 Focus 프로토콜(TCP 2700) 스트림에서
    1) 12B 헤더 프레이밍, 2) 0xADA00007 RSA 세션키 복호화, 3) 0xAA020101 프레임 분리를 수행합니다.
    """

    HDR_STRUCT = struct.Struct(">III")
    MAX_PAYLOAD_SIZE = 64 * 1024 * 1024
    SESSION_RE = re.compile(r"^([0-9a-fA-F]{64}):([0-9a-fA-F]{32})$")

    def iter_focus_messages(self, stream_blob: bytes) -> Iterator[FocusMessage]:
        """재조립된 TCP 바이트 스트림에서 Focus 메시지(12B 헤더 + 페이로드)를 순차 파싱"""
        offset = 0
        total = len(stream_blob)
        idx = 0
        while offset + self.HDR_STRUCT.size <= total:
            pid, err, plen = self.HDR_STRUCT.unpack_from(stream_blob, offset)
            if plen > self.MAX_PAYLOAD_SIZE or offset + 12 + plen > total:
                break
            payload = stream_blob[offset + 12 : offset + 12 + plen]
            yield FocusMessage(msg_index=idx, protocol_id=pid, error_code=err, payload=payload)
            offset += 12 + plen
            idx += 1

    def extract_encrypted_keys_b64(self, messages: list[FocusMessage]) -> list[str]:
        """
        0xADA00007 (TTA_AUTH_RESPONSE) 패킷에서 성공(auth_result == 1) 응답의
        Base64 encrypted_keys 목록을 추출합니다.
        """
        found: list[str] = []
        for msg in messages:
            if msg.protocol_id != PID_TTA_AUTH_RESP or len(msg.payload) < 6:
                continue
            auth_result, keys_len = struct.unpack_from(">IH", msg.payload, 0)
            if auth_result != 1 or keys_len == 0 or len(msg.payload) < 6 + keys_len:
                continue
            b64_str = msg.payload[6 : 6 + keys_len].decode("ascii", errors="ignore").strip()
            if b64_str:
                found.append(b64_str)
        return found

    def decrypt_session_keys(
        self,
        encrypted_keys_b64: str,
        nvr_private_key_pem: bytes | str | Path,
        blowfish_key: bytes = DEFAULT_BLOWFISH_KEY,
    ) -> SessionCryptoKeys:
        """
        Base64 디코딩 후 NVR RSA 개인키(PKCS#1 v1.5)로 복호화하고,
        정규식(re)으로 '64hex:32hex'에서 AES 키(32B)와 IV(16B)를 파싱합니다.
        """
        if isinstance(nvr_private_key_pem, (str, Path)):
            pem_bytes = Path(nvr_private_key_pem).read_bytes()
        else:
            pem_bytes = nvr_private_key_pem

        priv_key = serialization.load_pem_private_key(pem_bytes, password=None)
        cipher_bin = base64.b64decode(re.sub(r"\s+", "", encrypted_keys_b64))
        decrypted_raw = priv_key.decrypt(cipher_bin, padding.PKCS1v15())

        try:
            plain_session = decrypted_raw.decode("ascii").strip()
        except UnicodeDecodeError as exc:
            raise ValueError(
                f"키 불일치(비-ASCII 출력) | 복호화 길이={len(decrypted_raw)}B, 앞 16B={decrypted_raw[:16].hex()}"
            ) from exc

        match = self.SESSION_RE.match(plain_session)
        if not match:
            raise ValueError(f"포맷 불일치('64hex:32hex' 아님): {plain_session!r}")

        return SessionCryptoKeys(
            aes_key=bytes.fromhex(match.group(1)),
            aes_iv=bytes.fromhex(match.group(2)),
            blowfish_key=blowfish_key,
            raw_encrypted_b64=encrypted_keys_b64,
            is_default_bf_key=(blowfish_key == DEFAULT_BLOWFISH_KEY),
        )

    def decrypt_session_keys_from_path(
        self,
        encrypted_keys_b64: str,
        key_path: str | Path,
        blowfish_key: bytes = DEFAULT_BLOWFISH_KEY,
    ) -> tuple[Path, SessionCryptoKeys]:
        """단일 파일 또는 폴더 내 모든 개인키를 순회하며 복호화에 성공하는 키를 자동 탐색합니다."""
        target = Path(key_path)
        candidates = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file())
        if not candidates:
            raise FileNotFoundError(f"개인키 파일을 찾을 수 없습니다: {target}")

        errors: list[str] = []
        for path in candidates:
            try:
                keys = self.decrypt_session_keys(encrypted_keys_b64, path, blowfish_key=blowfish_key)
                return path, keys
            except Exception as exc:
                errors.append(f"  - {path.name}: {exc}")

        raise RuntimeError(
            "지정한 경로의 어떤 개인키로도 복호화에 성공하지 못했습니다.\n" + "\n".join(errors)
        )

    def parse_psendstream(self, msg: FocusMessage) -> Optional[StreamFrameUnit]:
        """
        0xAA020101 (PSENDSTREAM) 페이로드에서 채널, 타입, I-Frame 플래그, 프레임 데이터를 추출합니다.
        """
        payload = msg.payload
        if msg.protocol_id != PID_PSENDSTREAM or len(payload) < 13:
            return None

        ch = payload[0]
        ssf_type = payload[1]
        dataunitsz = struct.unpack_from("<I", payload, 2)[0]
        flag = payload[6]
        timestamp = struct.unpack_from("<I", payload, 7)[0]

        expected = dataunitsz - 11 if dataunitsz >= 11 else -1
        hdr_len = 13
        for cand in (13, 11, 12):
            if len(payload) >= cand and expected >= 0 and (len(payload) - cand) == expected:
                hdr_len = cand
                break

        frame_data = payload[hdr_len:]
        if not frame_data:
            return None

        return StreamFrameUnit(
            msg_index=msg.msg_index,
            channel=ch,
            ssf_type=ssf_type,
            flag=flag,
            is_iframe=(flag & 0x80) != 0,
            timestamp=timestamp,
            frame_data=frame_data,
        )
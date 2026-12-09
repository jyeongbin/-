from dataclasses import dataclass
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

try:
    # cryptography >= 43 호환 처리
    from cryptography.hazmat.decrepit.ciphers.algorithms import Blowfish as BlowfishAlgo
except ImportError:
    from cryptography.hazmat.primitives.ciphers.algorithms import Blowfish as BlowfishAlgo


@dataclass
class NalInspectionResult:
    codec: str                  # 'h264', 'h265', 'unknown'
    has_start_code: bool
    nal_types: list[int]
    has_sps: bool
    has_pps: bool
    has_idr: bool


class PartialDualDecryptor:
    """
    [모듈 3] 상위 128B AES-256-CTR -> 상위 32B Blowfish-ECB(8B 정렬) -> 잔여 평문 병합
    커스텀 이중 복호화 및 테스트용 정방향 암호화 엔진
    """

    AES_SLICE_LEN = 128
    BF_SLICE_LEN = 32
    BF_BLOCK_SIZE = 8

    @classmethod
    def decrypt_frame(
        cls,
        frame_bytes: bytes,
        aes_key: bytes,
        aes_iv: bytes,
        blowfish_key: bytes,
    ) -> bytes:
        """역방향 복호화 (LIFO): AES-256-CTR(128B) -> Blowfish-ECB(32B) -> 재조립"""
        if not frame_bytes:
            return b""
        if len(aes_key) != 32 or len(aes_iv) != 16:
            raise ValueError("AES-256 키(32B)와 IV(16B) 길이가 유효하지 않습니다.")
        if len(blowfish_key) < 4:
            raise ValueError("Blowfish 키는 최소 4바이트 이상이어야 합니다.")

        # 1. 데이터 슬라이싱: 상위 128B와 잔여 평문 구간 분리
        head_128 = frame_bytes[: cls.AES_SLICE_LEN]
        plain_tail = frame_bytes[cls.AES_SLICE_LEN :]

        # 2. 1차 복호화 (AES-256-CTR): 128B 미만 단편 패킷도 패딩 없이 처리
        aes_dec = Cipher(algorithms.AES(aes_key), modes.CTR(aes_iv)).decryptor()
        aes_decrypted = aes_dec.update(head_128) + aes_dec.finalize()

        # 3. 2차 슬라이싱 및 복호화 (Blowfish-ECB): 8B 블록 배수 정렬로 단편 예외 방지
        bf_len = (min(cls.BF_SLICE_LEN, len(aes_decrypted)) // cls.BF_BLOCK_SIZE) * cls.BF_BLOCK_SIZE
        if bf_len > 0:
            bf_dec = Cipher(BlowfishAlgo(blowfish_key), modes.ECB()).decryptor()
            bf_decrypted = bf_dec.update(aes_decrypted[:bf_len]) + bf_dec.finalize()
        else:
            bf_decrypted = b""

        # 4. 프레임 재조립: [Blowfish 복원] + [AES 잔여] + [원본 평문]
        return bf_decrypted + aes_decrypted[bf_len:] + plain_tail

    @classmethod
    def encrypt_frame(
        cls,
        plain_frame: bytes,
        aes_key: bytes,
        aes_iv: bytes,
        blowfish_key: bytes,
    ) -> bytes:
        """1단계 기준 데이터셋(Golden Dataset) 생성용 정방향 암호화: Blowfish(32B) -> AES-CTR(128B)"""
        if not plain_frame:
            return b""
        data = bytearray(plain_frame)

        bf_len = (min(cls.BF_SLICE_LEN, len(data)) // cls.BF_BLOCK_SIZE) * cls.BF_BLOCK_SIZE
        if bf_len > 0:
            bf_enc = Cipher(BlowfishAlgo(blowfish_key), modes.ECB()).encryptor()
            data[:bf_len] = bf_enc.update(bytes(data[:bf_len])) + bf_enc.finalize()

        aes_len = min(cls.AES_SLICE_LEN, len(data))
        if aes_len > 0:
            aes_enc = Cipher(algorithms.AES(aes_key), modes.CTR(aes_iv)).encryptor()
            data[:aes_len] = aes_enc.update(bytes(data[:aes_len])) + aes_enc.finalize()

        return bytes(data)


def inspect_nal_units(frame: bytes) -> NalInspectionResult:
    """복원된(또는 평문) 비디오 프레임에서 H.264/H.265 시작 코드 및 SPS/PPS/IDR NAL Unit 스캔"""
    has_start_code = frame.startswith(b"\x00\x00\x00\x01") or frame.startswith(b"\x00\x00\x01")
    codec = "unknown"
    nal_types: list[int] = []

    # 4바이트 시작 코드(0x00000001) 기준으로 NAL Unit 분리
    chunks = frame.split(b"\x00\x00\x00\x01")
    valid_nals = [c for c in chunks[1:] if c]

    if valid_nals:
        first_hdr = valid_nals[0][0]
        if first_hdr in (0x67, 0x68, 0x65, 0x61, 0x41, 0x21, 0x06):
            codec = "h264"
            nal_types = [c[0] & 0x1F for c in valid_nals]
        elif first_hdr in (0x40, 0x42, 0x44, 0x26, 0x28, 0x02):
            codec = "h265"
            nal_types = [(c[0] >> 1) & 0x3F for c in valid_nals]

    if codec == "h264":
        has_sps, has_pps, has_idr = (7 in nal_types), (8 in nal_types), (5 in nal_types)
    elif codec == "h265":
        has_sps, has_pps, has_idr = (33 in nal_types), (34 in nal_types), (19 in nal_types or 20 in nal_types)
    else:
        has_sps = has_pps = has_idr = False

    return NalInspectionResult(
        codec=codec,
        has_start_code=has_start_code,
        nal_types=nal_types,
        has_sps=has_sps,
        has_pps=has_pps,
        has_idr=has_idr,
    )
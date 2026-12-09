import hashlib
import json
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path

from test3 import inspect_nal_units


@dataclass
class SecurityFinding:
    severity: str       # CRITICAL, HIGH, MEDIUM
    category: str       # CTR_IV_REUSE, CTR_COUNTER_OVERLAP, PLAINTEXT_IFRAME, WEAK_BLOWFISH_KEY
    msg_index: int
    first_seen_index: int
    detail: str
    evidence_hex: str = ""


class SecurityVulnerabilityAuditor:
    """
    [모듈 4] CTR 모드 IV 재사용(해시 테이블), 128B 블록 카운터 중첩,
    I-Frame 평문 노출, 약한 고정 Blowfish 키를 자동 탐지하고 리포트를 생성합니다.
    """

    AES_BLOCK_SIZE = 16
    PARTIAL_ENC_LEN = 128

    def __init__(self) -> None:
        self._seen_exact_iv: dict[tuple[str, bytes], tuple[int, bytes]] = {}
        self._seen_counter_blocks: dict[tuple[str, int], int] = {}
        self.iv_reuse_counts: dict[str, int] = defaultdict(int)
        self.findings: list[SecurityFinding] = []
        self.inspected_iframes = 0
        self.inband_sps_pps_count = 0

    @staticmethod
    def _key_fingerprint(key: bytes) -> str:
        return hashlib.sha256(key).hexdigest()[:12]

    @staticmethod
    def _xor_bytes(a: bytes, b: bytes) -> bytes:
        return bytes(x ^ y for x, y in zip(a, b))

    def audit_blowfish_key(self, blowfish_key: bytes, is_default: bool) -> None:
        if is_default or len(blowfish_key) < 8:
            self.findings.append(
                SecurityFinding(
                    severity="HIGH",
                    category="WEAK_BLOWFISH_KEY",
                    msg_index=0,
                    first_seen_index=0,
                    detail=f"약한/고정 Blowfish 키 사용 ({len(blowfish_key)}B, ECB 모드 패턴 유출 위험)",
                    evidence_hex=blowfish_key.hex(),
                )
            )

    def inspect_encrypted_iframe(
        self,
        msg_index: int,
        aes_key: bytes,
        aes_iv: bytes,
        raw_encrypted_frame: bytes,
    ) -> None:
        """복호화 직전 I-Frame을 검사하여 평문 노출 및 CTR IV 재사용/카운터 중첩 탐지"""
        self.inspected_iframes += 1
        head_128 = raw_encrypted_frame[: self.PARTIAL_ENC_LEN]

        # 1) 암호화 적용 누락(평문 SPS/PPS/IDR 노출) 점검
        raw_nal = inspect_nal_units(head_128)
        if raw_nal.has_start_code and (raw_nal.has_sps or raw_nal.has_pps or raw_nal.has_idr):
            self.findings.append(
                SecurityFinding(
                    severity="CRITICAL",
                    category="PLAINTEXT_IFRAME",
                    msg_index=msg_index,
                    first_seen_index=msg_index,
                    detail=f"암호화 누락: 복호화 전 Raw 프레임에서 평문 {raw_nal.codec.upper()} NAL({raw_nal.nal_types}) 검출",
                    evidence_hex=head_128[:16].hex(),
                )
            )

        # 2) (Key Fingerprint, IV) 해시 테이블 기반 Exact IV Reuse 탐지
        key_id = self._key_fingerprint(aes_key)
        exact_key = (key_id, aes_iv)
        if exact_key in self._seen_exact_iv:
            first_idx, first_cipher = self._seen_exact_iv[exact_key]
            iv_hex = aes_iv.hex()
            self.iv_reuse_counts[iv_hex] += 1
            xor_leak = self._xor_bytes(first_cipher[:16], head_128[:16]).hex()
            self.findings.append(
                SecurityFinding(
                    severity="CRITICAL",
                    category="CTR_IV_REUSE",
                    msg_index=msg_index,
                    first_seen_index=first_idx,
                    detail=f"동일 세션 키({key_id})에서 동일 CTR IV 재사용 감지 (C1 XOR C2 키스트림 상쇄)",
                    evidence_hex=f"iv={iv_hex}, xor16={xor_leak}",
                )
            )
            return

        self._seen_exact_iv[exact_key] = (msg_index, head_128)

        # 3) 128B(최대 8블록) 구간 내 카운터 중첩(Counter Block Overlap) 탐지
        num_blocks = (len(head_128) + self.AES_BLOCK_SIZE - 1) // self.AES_BLOCK_SIZE
        base_ctr = int.from_bytes(aes_iv, "big")
        mod_128 = 1 << 128
        overlap_first = None

        for blk in range(num_blocks):
            ctr_val = (base_ctr + blk) % mod_128
            blk_key = (key_id, ctr_val)
            if blk_key in self._seen_counter_blocks and overlap_first is None:
                overlap_first = self._seen_counter_blocks[blk_key]
            else:
                self._seen_counter_blocks[blk_key] = msg_index

        if overlap_first is not None:
            self.findings.append(
                SecurityFinding(
                    severity="CRITICAL",
                    category="CTR_COUNTER_OVERLAP",
                    msg_index=msg_index,
                    first_seen_index=overlap_first,
                    detail=f"128B AES-CTR 블록 카운터 중첩 감지 (최초 사용 메시지 #{overlap_first})",
                    evidence_hex=aes_iv.hex(),
                )
            )

    def record_decrypted_nal(self, decrypted_frame: bytes) -> None:
        """복호화 완료 프레임의 In-band SPS/PPS 동기화 카운트 기록"""
        res = inspect_nal_units(decrypted_frame)
        if res.has_sps and res.has_pps:
            self.inband_sps_pps_count += 1

    def generate_report(self, output_path: Optional[str | Path] = None) -> dict:
        by_category: dict[str, int] = defaultdict(int)
        for f in self.findings:
            by_category[f.category] += 1

        report = {
            "audit_status": "VULNERABLE" if self.findings else "SECURE",
            "summary": {
                "inspected_iframes": self.inspected_iframes,
                "unique_iv_count": len(self._seen_exact_iv),
                "total_iv_reuse_events": sum(self.iv_reuse_counts.values()),
                "inband_sps_pps_frames": self.inband_sps_pps_count,
                "findings_by_category": dict(by_category),
            },
            # 리포트 폭주 방지를 위해 동일 유형 상세 항목은 최대 50건 저장
            "findings_sample": [asdict(f) for f in self.findings[:50]],
        }
        if output_path:
            Path(output_path).parent.mkdir(parents=True, exist_ok=True)
            Path(output_path).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        return report
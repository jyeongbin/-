from collections import defaultdict
from pathlib import Path

from test1 import PacketCollector
from test2 import DEFAULT_BLOWFISH_KEY, FocusProtocolExtractor, PID_PSENDSTREAM
from test3 import PartialDualDecryptor, inspect_nal_units
from test4 import SecurityVulnerabilityAuditor

# ==============================================================================
# [실제 경로 설정]
# ==============================================================================
PCAP_PATH = r"C:\Users\TTACCTV\Desktop\복호화 테스트\FIC-BM8A1-G\FIC-BM8A1-G(영상암호화).pcapng"
CAMERA_IP = "192.168.1.100"
PORT = 2700
BACKEND = "pyshark"

TARGET_STREAM_ID = 68

# 개인키가 들어있는 폴더 경로 (폴더 내 모든 키를 자동 탐색)
NVR_KEY_PEM = r"C:\Users\TTACCTV\Desktop\복호화 테스트\FIC-BM8A1-G\camera_stream_privatekey"

AES_KEY_HEX = None
AES_IV_HEX = None
BF_KEY_HEX = "a1b2c3d4"

OUT_DIR = r"C:\Users\TTACCTV\Desktop\복호화 테스트\result"
# ==============================================================================


def run_pipeline():
    print("=== [1단계] TCP 2700 스트림 수집 ===")
    collector = PacketCollector(
        pcap_path=PCAP_PATH,
        camera_ip=CAMERA_IP,
        port=PORT,
        backend=BACKEND,
    )
    streams = collector.collect_streams()
    print(f"추출된 방향별 스트림 수: {len(streams)}개")
    if not streams:
        raise RuntimeError(f"TCP {PORT} 스트림을 찾을 수 없습니다.")

    print("\n=== [2단계] Focus 프로토콜 파싱 및 키 추출 ===")
    extractor = FocusProtocolExtractor()
    auditor = SecurityVulnerabilityAuditor()

    candidates = []
    for st in streams:
        msgs = list(extractor.iter_focus_messages(st.raw_bytes))
        video_cnt = sum(1 for m in msgs if m.protocol_id == PID_PSENDSTREAM)
        kex_cnt = len(extractor.extract_encrypted_keys_b64(msgs))
        if video_cnt > 0 or kex_cnt > 0:
            print(
                f" - 후보 Stream #{st.stream_id:2d} ({st.src_ip}:{st.src_port} -> {st.dst_ip}:{st.dst_port}) | "
                f"총 크기: {len(st.raw_bytes):>10,}B | 전체 메시지: {len(msgs):4d}개 | "
                f"영상(0xAA020101): {video_cnt:4d}개 | 키교환(0xADA00007): {kex_cnt}개"
            )
        if video_cnt > 0:
            candidates.append((st, msgs, video_cnt))

    if not candidates:
        raise RuntimeError("유효한 PSENDSTREAM(0xAA020101) 영상 스트림이 존재하지 않습니다.")

    if TARGET_STREAM_ID is not None:
        matched = [c for c in candidates if c[0].stream_id == TARGET_STREAM_ID]
        if not matched:
            raise RuntimeError(f"지정한 Stream #{TARGET_STREAM_ID}에서 영상 메시지가 파싱되지 않았습니다.")
        best_stream, best_messages, best_video_cnt = max(matched, key=lambda x: len(x[0].raw_bytes))
    else:
        best_stream, best_messages, best_video_cnt = max(candidates, key=lambda x: len(x[0].raw_bytes))

    print(f"\n선택된 영상 스트림: Stream #{best_stream.stream_id} (용량 {len(best_stream.raw_bytes):,}B, 영상 메시지 {best_video_cnt}개)")

    bf_key = bytes.fromhex(BF_KEY_HEX)
    if AES_KEY_HEX and AES_IV_HEX:
        aes_key, aes_iv = bytes.fromhex(AES_KEY_HEX), bytes.fromhex(AES_IV_HEX)
        is_default_bf = bf_key == DEFAULT_BLOWFISH_KEY
    elif NVR_KEY_PEM:
        same_sid_msgs = [
            m
            for st in streams
            if st.stream_id == best_stream.stream_id
            for m in extractor.iter_focus_messages(st.raw_bytes)
        ]
        b64_list = extractor.extract_encrypted_keys_b64(same_sid_msgs)
        if not b64_list:
            raise RuntimeError(f"stream_id={best_stream.stream_id}에서 0xADA00007 키 교환 패킷을 찾지 못했습니다.")
        matched_key_file, keys = extractor.decrypt_session_keys_from_path(
            b64_list[-1], NVR_KEY_PEM, blowfish_key=bf_key
        )
        aes_key, aes_iv, is_default_bf = keys.aes_key, keys.aes_iv, keys.is_default_bf_key
        print(f"일치 개인키 발견: {matched_key_file.name}")
        print(f"세션 키 복호화 성공 | AES Key: {aes_key.hex()} | IV: {aes_iv.hex()}")
    else:
        print("\n[안내] NVR_KEY_PEM 경로를 입력하고 다시 실행하세요.")
        return

    print("\n=== [3~4단계] 부분 이중 복호화 및 취약점 감사 ===")
    auditor.audit_blowfish_key(bf_key, is_default=is_default_bf)

    out_root = Path(OUT_DIR)
    out_root.mkdir(parents=True, exist_ok=True)
    ch_buffers: dict[int, bytearray] = defaultdict(bytearray)
    ch_ext: dict[int, str] = {}
    stats = defaultdict(int)

    for msg in best_messages:
        unit = extractor.parse_psendstream(msg)
        if not unit or unit.ssf_type != 1:
            continue

        frame = unit.frame_data
        if unit.is_iframe:
            auditor.inspect_encrypted_iframe(unit.msg_index, aes_key, aes_iv, frame)
            frame = PartialDualDecryptor.decrypt_frame(frame, aes_key, aes_iv, bf_key)
            auditor.record_decrypted_nal(frame)
            stats["iframes_decrypted"] += 1

        if unit.channel not in ch_ext:
            nal = inspect_nal_units(frame[:64])
            ch_ext[unit.channel] = nal.codec if nal.codec in ("h264", "h265") else "bin"

        ch_buffers[unit.channel].extend(frame)
        stats["total_frames"] += 1

    for ch, buf in ch_buffers.items():
        saved = out_root / f"recovered_ch{ch}_stream{best_stream.stream_id}.{ch_ext[ch]}"
        saved.write_bytes(buf)
        print(f" - 복원 영상 저장: {saved} ({len(buf):,}B)")

    report_path = out_root / f"forensic_audit_stream{best_stream.stream_id}.json"
    report = auditor.generate_report(report_path)
    print(f"\n[복원 완료] 총 프레임: {stats['total_frames']}개, 복호화 I-Frame: {stats['iframes_decrypted']}개")
    print(f"[보안 감사] 상태: {report['audit_status']} | IV 재사용 이벤트: {report['summary']['total_iv_reuse_events']}건")
    print(f"[리포트 저장] {report_path}")


if __name__ == "__main__":
    run_pipeline()
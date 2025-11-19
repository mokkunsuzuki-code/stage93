# protocol.py
#
# 暗号化されたメッセージを「どのような形でネットワークに流すか」を定義する。
#
# [1 byte]  version
# [1 byte]  nonce_len
# [4 bytes] ciphertext_len (big-endian, unsigned int)
# [..]      nonce
# [..]      ciphertext_with_tag

import struct
from typing import Tuple

PROTOCOL_VERSION = 1


def build_packet(nonce: bytes, ciphertext: bytes) -> bytes:
    """
    nonce と ciphertext から送信用パケットを組み立てる。
    """
    if len(nonce) > 255:
        raise ValueError("nonce が長すぎます（255バイトまで）。")

    header = struct.pack("!BBI", PROTOCOL_VERSION, len(nonce), len(ciphertext))
    return header + nonce + ciphertext


def parse_packet(packet: bytes) -> Tuple[int, bytes, bytes]:
    """
    受信したパケットを解析して (version, nonce, ciphertext) を取り出す。
    フォーマットがおかしければ ValueError。
    """
    if len(packet) < 6:
        raise ValueError("パケットが短すぎます。")

    version, nonce_len, ciphertext_len = struct.unpack("!BBI", packet[:6])

    expected_len = 6 + nonce_len + ciphertext_len
    if len(packet) != expected_len:
        raise ValueError(f"パケット長が不正です。expected={expected_len}, actual={len(packet)}")

    nonce = packet[6:6 + nonce_len]
    ciphertext = packet[6 + nonce_len:]

    if len(ciphertext) != ciphertext_len:
        raise ValueError("ciphertext の長さがヘッダと一致しません。")

    return version, nonce, ciphertext


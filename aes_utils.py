# aes_utils.py
#
# QKDで生成した final_key.bin から AES-GCM 用の鍵を導出し、
# メッセージの暗号化・復号を行うユーティリティ。
#
# ・QKD鍵は「元の乱数」
# ・SHA-256でハッシュして 256bit（32バイト）の AES鍵にする
# ・AES-GCM で暗号化（nonce + ciphertext を返す）

import os
from pathlib import Path
from typing import Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_FILE = "final_key.bin"


def load_qkd_key(path: str = KEY_FILE) -> bytes:
    """QKDで生成した鍵（final_key.bin）を読み込む。"""
    key_path = Path(path)
    if not key_path.exists():
        raise FileNotFoundError(f"鍵ファイルが見つかりません: {key_path.resolve()}")
    return key_path.read_bytes()


def derive_aes_key(qkd_key: bytes) -> bytes:
    """
    QKD鍵から AES-256 用の鍵を導出する。
    ここではシンプルに SHA-256(qkd_key) を使う。
    """
    digest = hashes.Hash(hashes.SHA256())
    digest.update(qkd_key)
    aes_key = digest.finalize()  # 32バイト = 256bit
    return aes_key


def encrypt_with_aes_gcm(plaintext: bytes, aes_key: bytes) -> Tuple[bytes, bytes]:
    """
    AES-GCM で暗号化する。
    戻り値: (nonce, ciphertext_with_tag)
    """
    # GCMでは 12バイト nonce がよく使われる
    nonce = os.urandom(12)
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=None)
    return nonce, ciphertext


def decrypt_with_aes_gcm(nonce: bytes, ciphertext: bytes, aes_key: bytes) -> bytes:
    """
    AES-GCM で復号する。
    認証に失敗した場合（改ざんなど）は例外が出る。
    """
    aesgcm = AESGCM(aes_key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data=None)
    return plaintext

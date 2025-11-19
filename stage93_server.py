# stage93_server.py
#
# Stage93: 1つのTCP接続の中で、複数メッセージを受信できるサーバー。
# QKD鍵から導出した AES-256-GCM 鍵を使い、
# クライアントから送られた暗号化メッセージをループで復号する。

import socket
from typing import Optional

from aes_utils import load_qkd_key, derive_aes_key, decrypt_with_aes_gcm
from protocol import parse_packet, PROTOCOL_VERSION


HOST = "localhost"
PORT = 9000


def read_exact(conn: socket.socket, nbytes: int) -> Optional[bytes]:
    """
    TCPストリームから、ちょうど nbytes バイト分だけ読み取る。
    接続が途中で切れた場合は None を返す。
    """
    data = b""
    while len(data) < nbytes:
        chunk = conn.recv(nbytes - len(data))
        if not chunk:
            # 接続が切れた
            return None
        data += chunk
    return data


def main() -> None:
    # 1. QKD鍵を読み込み、AES鍵を導出
    try:
        qkd_key = load_qkd_key()
    except FileNotFoundError as e:
        print("❌ final_key.bin が見つかりません。Stage92 からコピーしてください。")
        print(e)
        return

    aes_key = derive_aes_key(qkd_key)
    print("✅ QKD鍵から AES-256 鍵を導出しました。")

    # 2. TCPサーバー起動
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind((HOST, PORT))
            s.listen(1)
        except OSError as e:
            print(f"❌ ポート {PORT} をバインドできません: {e}")
            return

        print(f"✅ Stage93 サーバー待ち受け中: {HOST}:{PORT}")
        print("   （クライアントからの接続を待っています…）")

        conn, addr = s.accept()
        with conn:
            print(f"\n📡 クライアント接続: {addr}")
            print("   ※ クライアントが接続を切るまで、複数メッセージを受信します。")

            while True:
                # まずヘッダ6バイトを読む
                header = read_exact(conn, 6)
                if header is None:
                    print("\n🔚 クライアントが接続を終了しました。")
                    break

                # ヘッダから長さ情報だけ先に取り出す
                try:
                    version, nonce_len, ciphertext_len = _peek_header(header)
                except ValueError as e:
                    print(f"❌ ヘッダ解析に失敗しました: {e}")
                    break

                if version != PROTOCOL_VERSION:
                    print(f"⚠ 想定外のプロトコルバージョンです: {version}")
                    break

                body_len = nonce_len + ciphertext_len

                # 残りのボディ部分（nonce + ciphertext）を読む
                body = read_exact(conn, body_len)
                if body is None:
                    print("\n⚠ メッセージ途中で接続が切れました。")
                    break

                packet = header + body
                print(f"\n📦 パケット受信: {len(packet)} バイト "
                      f"(nonce={nonce_len}, ciphertext={ciphertext_len})")

                # パケット全体を parse_packet で解析
                try:
                    version2, nonce, ciphertext = parse_packet(packet)
                except ValueError as e:
                    print(f"❌ パケット解析に失敗しました: {e}")
                    break

                # 復号
                try:
                    plaintext = decrypt_with_aes_gcm(nonce, ciphertext, aes_key)
                except Exception as e:
                    print("❌ 復号に失敗しました（鍵が違う・改ざんなど）。")
                    print(e)
                    break

                try:
                    message = plaintext.decode("utf-8")
                except UnicodeDecodeError:
                    message = plaintext.decode("utf-8", errors="replace")

                print("📩 受信メッセージ:")
                print("----------------------------------------")
                print(message)
                print("----------------------------------------")

    print("\n✅ Stage93 サーバー処理を終了します。")


def _peek_header(header: bytes):
    """ヘッダ6バイトから (version, nonce_len, ciphertext_len) を取り出すヘルパー。"""
    if len(header) != 6:
        raise ValueError("ヘッダ長が不正です。")
    import struct
    version, nonce_len, ciphertext_len = struct.unpack("!BBI", header)
    return version, nonce_len, ciphertext_len


if __name__ == "__main__":
    main()


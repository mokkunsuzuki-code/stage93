# stage93_client.py
#
# Stage93: 1つのTCP接続の中で、複数メッセージを送信できるクライアント。
# QKD鍵から導出した AES-256-GCM 鍵で暗号化し、プロトコル形式で送信する。

import socket

from aes_utils import load_qkd_key, derive_aes_key, encrypt_with_aes_gcm
from protocol import build_packet

HOST = "localhost"
PORT = 9000


def main() -> None:
    print("=== Stage93 クライアント（QKD鍵 × AES-GCM × TCPチャット）===")

    # 1. QKD鍵 → AES鍵
    try:
        qkd_key = load_qkd_key()
    except FileNotFoundError as e:
        print("❌ final_key.bin が見つかりません。Stage92 からコピーしてください。")
        print(e)
        return

    aes_key = derive_aes_key(qkd_key)
    print("✅ QKD鍵から AES-256 鍵を導出しました。")

    # 2. サーバーへ接続（この接続を切らずに複数メッセージを送る）
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            print(f"\n📤 サーバー {HOST}:{PORT} に接続しています...")
            s.connect((HOST, PORT))
            print("✅ 接続完了。メッセージを送信できます。")
            print("   終了したいときは `exit` か空行で Enter を押してください。\n")

            while True:
                msg = input("> ").strip()
                if msg == "" or msg.lower() == "exit":
                    print("🔚 接続を終了します。")
                    break

                plaintext = msg.encode("utf-8")
                nonce, ciphertext = encrypt_with_aes_gcm(plaintext, aes_key)

                packet = build_packet(nonce, ciphertext)
                try:
                    s.sendall(packet)
                except OSError as e:
                    print(f"❌ 送信中にエラーが発生しました: {e}")
                    break

                print(f"✅ 送信完了（nonce={len(nonce)}B, ciphertext={len(ciphertext)}B, "
                      f"packet={len(packet)}B）")

    except OSError as e:
        print(f"❌ サーバーへの接続に失敗しました: {e}")
        return

    print("✅ Stage93 クライアントを終了します。")


if __name__ == "__main__":
    main()


import base64
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("utf-8")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("utf-8"))


def generate_rsa_keys():
    """
    Generates an RSA key pair.
    Returns: (private_key_pem, public_key_pem)
    """
    key = RSA.generate(2048)
    private_key_pem = key.export_key()
    public_key_pem = key.publickey().export_key()
    return private_key_pem, public_key_pem


def encrypt_message(message: str, receiver_public_key_pem: bytes):
    """
    Encrypts a message for the receiver.
    - AES encrypts the message
    - RSA encrypts the AES key
    Returns a packet that can be sent over the network.
    """
    # 1) Create a random AES session key
    session_key = get_random_bytes(32)  # 256-bit AES key

    # 2) Encrypt the session key with receiver's RSA public key
    receiver_public_key = RSA.import_key(receiver_public_key_pem)
    rsa_cipher = PKCS1_OAEP.new(receiver_public_key)
    encrypted_session_key = rsa_cipher.encrypt(session_key)

    # 3) Encrypt the message with AES-GCM
    aes_cipher = AES.new(session_key, AES.MODE_GCM)
    ciphertext, tag = aes_cipher.encrypt_and_digest(message.encode("utf-8"))

    # 4) Package everything into a transportable format
    packet = {
        "enc_session_key": b64e(encrypted_session_key),
        "nonce": b64e(aes_cipher.nonce),
        "tag": b64e(tag),
        "ciphertext": b64e(ciphertext),
    }
    return packet


def decrypt_message(packet: dict, receiver_private_key_pem: bytes):
    """
    Decrypts the packet using receiver's private key.
    Returns the original plaintext message.
    """
    # 1) Recover encrypted parts
    enc_session_key = b64d(packet["enc_session_key"])
    nonce = b64d(packet["nonce"])
    tag = b64d(packet["tag"])
    ciphertext = b64d(packet["ciphertext"])

    # 2) Decrypt AES session key using RSA private key
    receiver_private_key = RSA.import_key(receiver_private_key_pem)
    rsa_cipher = PKCS1_OAEP.new(receiver_private_key)
    session_key = rsa_cipher.decrypt(enc_session_key)

    # 3) Decrypt the message using AES-GCM
    aes_cipher = AES.new(session_key, AES.MODE_GCM, nonce=nonce)
    plaintext = aes_cipher.decrypt_and_verify(ciphertext, tag)

    return plaintext.decode("utf-8")


class User:
    def __init__(self, name: str):
        self.name = name
        self.private_key, self.public_key = generate_rsa_keys()

    def send_message(self, message: str, receiver: "User"):
        packet = encrypt_message(message, receiver.public_key)
        print(f"\n{self.name} sent an encrypted message to {receiver.name}")
        print(f"Encrypted packet: {packet}")
        return packet

    def receive_message(self, packet: dict, sender: "User"):
        message = decrypt_message(packet, self.private_key)
        print(f"\n{self.name} received a message from {sender.name}")
        print(f"Decrypted message: {message}")


def main():
    # Create two users
    alice = User("Alice")
    bob = User("Bob")

    print("End-to-End Encrypted Chat Demo")
    print("--------------------------------")

    # Alice sends Bob a message
    packet1 = alice.send_message("Hi Bob, this is a secret message!", bob)
    bob.receive_message(packet1, alice)

    # Bob replies
    packet2 = bob.send_message("Hi Alice, message received securely.", alice)
    alice.receive_message(packet2, bob)


if __name__ == "__main__":
    main()
import oqs
import base64
from cryptography.fernet import Fernet
import socket

HOST = "0.0.0.0"
PORT = 5000

print("receiver ready")
print("waiting for sender")

sock = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
sock.bind((HOST,PORT))
_,addr = sock.recvfrom(1024)
print("received")

kem = oqs.KeyEncapsulation("ML-KEM-768")
recv_public_key = kem.generate_keypair()
sock.sendto(recv_public_key,addr)

kem_ciphertext,_ = sock.recvfrom(9000)
shared_secret = kem.decap_secret(kem_ciphertext)
print("shared secret established")
key = base64.urlsafe_b64encode(shared_secret[:32])
cipher = Fernet(key)

ciphertext,_ = sock.recvfrom(9000)
send_public_key,_ = sock.recvfrom(9000)
signature,_ = sock.recvfrom(9000)

verifier = oqs.Signature("ML-DSA-65")
valid = verifier.verify(ciphertext,signature,send_public_key)

if valid:
    print("this is valid")
    plaintext = cipher.decrypt(ciphertext)
    print(f"plaintext: {plaintext.decode()}")

else:
    print("nah")

sock.close()                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                
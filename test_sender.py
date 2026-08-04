import oqs
import base64
from cryptography.fernet import Fernet
import socket

SERVER = "127.0.0.1"
PORT = 5000

sock = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
sock.sendto(b"Hello", (SERVER,PORT))

recv_public_key,_ = sock.recvfrom(9000)
print("got receiver public key")

kem = oqs.KeyEncapsulation("ML-KEM-768")
kem_ciphertext,shared_secret = kem.encap_secret(recv_public_key)
sock.sendto(kem_ciphertext,(SERVER,PORT))
print("shared secret established")
key = base64.urlsafe_b64encode(shared_secret[:32])
cipher = Fernet(key)

message = b"I am eatingggg hiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii"
ciphertext = cipher.encrypt(message)

sign = oqs.Signature("ML-DSA-65")
send_public_key = sign.generate_keypair()
signature = sign.sign(ciphertext)

sock.sendto(ciphertext,(SERVER,PORT))
sock.sendto(send_public_key,(SERVER,PORT))
sock.sendto(signature,(SERVER,PORT))

print("message sent")
sock.close()
# End-to-End Encrypted Messaging System

## Overview

This project demonstrates a simple end-to-end encrypted messaging system using RSA and AES encryption. It simulates secure communication between two users similar to modern messaging applications like WhatsApp.

## Technologies Used

* Python
* AES (Advanced Encryption Standard)
* RSA (Rivest–Shamir–Adleman)
* PyCryptodome library

## Working

1. Each user generates an RSA key pair.
2. The sender creates a random AES session key.
3. The message is encrypted using AES.
4. The AES key is encrypted using the receiver's RSA public key.
5. The receiver decrypts the AES key using their private key.
6. The original message is recovered.

## How to Run

1. Install dependencies:
   pip install -r requirements.txt

2. Run the program:
   python e2ee_chat.py

## Output

The program simulates secure message exchange between two users (Alice and Bob) and displays encrypted and decrypted messages.

## Conclusion

This project demonstrates the basic principles of end-to-end encryption using hybrid cryptography.

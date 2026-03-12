import socket
import json
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Util.Padding import pad, unpad
import os
import base64

class Client:

    def __init__(self):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        #self.host = socket.gethostname()
        
        self.username = ''

        self.private_key_bytes = b''
        self.public_key_bytes = b''
        self.serverpub_keys = b''
        self.session_key = ''
        self.algorithm_type = 'AES'
        self.is_encrypted = 0

        self.create_keys(1024)

    def create_keys(self, number_of_bits):
        # Contains both the public and the private key
        key_pair = RSA.generate(number_of_bits)

        # Converts each key to bytes
        self.private_key_bytes = key_pair.export_key()
        self.public_key_bytes = key_pair.public_key().export_key()

        

    def recAndPrint(self, s):
        msg_len = int(s.recv(10).decode())

        # Then read exactly msg_len bytes
        chunks = []
        received = 0

        while received < msg_len:
            chunk = s.recv(1024)
            chunks.append(chunk)
            received += len(chunk)

        full_message = b''.join(chunks)
        
        full_message = getattr(self, f'{self.algorithm_type}_Decryption')(self.session_key.encode(), full_message)

        return json.loads(full_message)

    def write_mode(self, s):
        lines = []
        msg = "data to be inputed "

        while msg != "":
            msg = input()
            lines.append(msg)

        full_msg = '\n'.join(lines)

        #s.send('\n'.join(lines).encode('utf-8'))
        enc_data = getattr(self, f'{self.algorithm_type}_Encryption')(self.session_key.encode(), full_msg)

        pre_fix_length = str(len(enc_data)).zfill(10)

        s.send(pre_fix_length.encode('utf-8') + enc_data)
        #self.sendEnc(msg, s)
        print(self.recAndPrint(s)[1])

    def encryption_handshake(self):
        
        self.host=input("Enter host name: ")
        port = 8888

        #To check if entered hostname is correct
        try:
            self.s.connect((self.host, port))
        except:
            print("Hostname could not be found.")
            return 
        
        self.username = input("Enter username: ")

        CC_packet = tuple(('SS', 'RFMP', '1.0', '1'))

        self.s.send(json.dumps(CC_packet).encode())
        server_res = self.recAndPrint(self.s)
        #print(server_res[1].encode())
        self.server_pub_key_bytes = base64.b64decode(server_res[1].encode()) 
        print("\nChoose encryption method (AES / Caesar)")
        #private_key_bytes, public_key_bytes = self.create_keys(1024)
        self.algorithm_type = input("Enter choice: ").strip()
        if self.algorithm_type.lower()== "caesar":
            self.session_key = input("Enter Caesar Integer Shift: ").strip()
            session_key_bytes = self.session_key.encode() 
        else:
            self.algorithm_type = "AES"
            session_key_bytes = os.urandom(16) #this generates 16 random bytes(which is equal to 128 bit AES key)
            self.session_key = session_key_bytes.hex() #.hex() turns it into readable text

    #RSA encrypts the session key 
        encrypted_session_key_bytes = self.RSA_Encryption(
        self.server_pub_key_bytes,
        self.session_key)
    #base64 converts encrypted bytes to text
        encrypted_session_key_b64 = base64.b64encode(encrypted_session_key_bytes).decode()

    #converts clients public RSA key into base64 text
        public_key_b64 = base64.b64encode(self.public_key_bytes).decode()
        #username = "client"

        packet = (
            "EC", 
            self.algorithm_type, 
            encrypted_session_key_b64, 
            f"{self.username}:{public_key_b64}" 
        )
        json_packet = json.dumps(packet).encode()#converts packet to JSON

        self.s.send(json_packet)
        self.is_encrypted = 1
        #waits for servers configuration
        #print("\n[+] EC packet sent.")
        print("[*] Waiting for server confirmation...\n")
        print(self.recAndPrint(self.s)[1])
        self.main()
        

    def main(self):

        while True:
            msg=input(f"{self.username.upper()}> ")

            msg_array = msg.split(' ')
            packet = tuple(('CM', msg_array[0], " ".join(msg_array[1:len(msg_array)])))

            if msg=="exit":
                packet = ('End')
                self.sendEnc(json.dumps(packet), self.s)
                print("[*] Ending Connection")
                self.s.close()
                break

            if msg=="":
                print("\n")
                continue

            t_string = json.dumps(packet)
            #self.s.send(t_string.encode("utf-8"))

            self.sendEnc(t_string, self.s)

            

            #msg_len = int(s.recv(10).decode())

            '''
            chunks = []
            received = 0

            while received < msg_len:
                chunk = s.recv(1024)
                chunks.append(chunk)
                received += len(chunk)

            full_message = b''.join(chunks).decode()
            print(full_message)
            '''

            full_msg = self.recAndPrint(self.s)
            print(full_msg[1])

            if full_msg[1] == "Enter following text to append":
                self.write_mode(self.s)

    def AES_Encryption(self, session_key, plaintext):
        # Creates a cipher object that can be encrypted/decrypted

        cipher_object = AES.new(session_key, AES.MODE_ECB)

        plaintext_bytes = plaintext.encode()

        padded_plaintext_bytes = pad(plaintext_bytes, AES.block_size)

        # Encrypting the padded plaintext bytes
        cipher_text_bytes = cipher_object.encrypt(padded_plaintext_bytes)

        return cipher_text_bytes
    
    def RSA_Encryption(self, public_key_bytes, plaintext):
        # Converts the bytes to a RSA key object
        public_key_object = RSA.import_key(public_key_bytes)

        cipher_object = PKCS1_OAEP.new(public_key_object)

        plaintext_bytes = plaintext.encode()

        cipher_text_bytes = cipher_object.encrypt(plaintext_bytes)

        return cipher_text_bytes
    
    def AES_Decryption(self, session_key, cipher_text_bytes):

        if self.is_encrypted == 0:
            return cipher_text_bytes.decode()

        cipher_object = AES.new(session_key, AES.MODE_ECB)

        # Decrypting the encrypted bytes
        padded_plaintext_bytes = cipher_object.decrypt(cipher_text_bytes)

        unpadded_plaintext_bytes = unpad(padded_plaintext_bytes, AES.block_size)

        plaintext = unpadded_plaintext_bytes.decode()

        return plaintext
    
    def Caesar_Decryption(self, number_of_shifts, cipher_text):
        
        number_of_shifts = int(number_of_shifts)
        if self.is_encrypted == 0:
            return plaintext.decode()
        # Decrypting the cipher text by shifting backwards (-number_of_shifts)
        cipher_text=cipher_text.decode()
        plaintext = self.Caesar_Encryption(-number_of_shifts, cipher_text)

        return plaintext

    def Caesar_Encryption(self, number_of_shifts, plaintext):
        # Used to store the final cipher text
        cipher_text = ""
        
        number_of_shifts = int(number_of_shifts)
        for character in plaintext:
            
            # Used to check if the character is a letter
            if character.isalpha():
                
                if character.isupper():
                    starting_ascii = ord('A')
                else:
                    starting_ascii = ord('a')

                alphabet_index = ord(character) - starting_ascii

                # Used the caesar cipher formula to shift the alphabet index forwards
                shifted_alphabet_index = (alphabet_index + number_of_shifts) % 26

                # Used to convert the shifted alaphet index back to ascii then store the actual value
                shifted_character = chr(shifted_alphabet_index + starting_ascii)

                # Adds the shifted character to the final cipher text
                cipher_text = cipher_text + shifted_character

            else:
                
                # Adds the non letter character to the final cipher text
                cipher_text = cipher_text + character
        
        return cipher_text.encode()

    def sendEnc(self, packet, s):
        enc_data = getattr(self, f'{self.algorithm_type}_Encryption')(self.session_key.encode(), packet)
        s.send(enc_data)

if __name__ == '__main__':
    myClient = Client()
    myClient.encryption_handshake()

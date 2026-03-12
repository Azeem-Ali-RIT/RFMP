import socket
import os, sys, stat #This will be used for like commands and stuff
import threading
import json
import subprocess
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Util.Padding import pad, unpad
import base64


class myThread(threading.Thread):
    def __init__(self,s,add):
        threading.Thread.__init__(self)
        self.sock=s
        self.add=add
        self.is_encrypted = 0
        #Intializes keys
        self.private_key_bytes = b''
        self.public_key_bytes = b''
        #creates a key for this connection 
        self.create_keys(1024)

        self.session_key = ''
        self.client_public_key_bytes = b''
        self.algorithm_type = 'AES'

        
        self.dir = os.getcwd()


    def recAndPrint(self, s):
        #reads the first 10 bytes of the message
        msg_len = int(s.recv(10).decode())

        # Then read exactly msg_len bytes
        chunks = []
        received = 0

        #checks the exact length of the message 
        while received < msg_len:
            chunk = s.recv(1024)
            chunks.append(chunk)
            received += len(chunk)

        full_message = b''.join(chunks)
       
       #decrypts message using the key
        full_message = getattr(self, f'{self.algorithm_type}_Decryption')(self.session_key, full_message)

        return full_message

    def run(self):
        #send key to the client and allows them to encrypt the seission key
        confirm_packet = tuple(('CC', base64.b64encode(self.public_key_bytes).decode()))
        print("Got a connection from %s" % str(self.add))

        #check if the message is encrypted or decrypted
        req = self.sock.recv(2024)

        msg = req.decode("utf-8")
        msg = json.loads(msg)
        is_encrypted = int(msg[3])


        #skips the decryption part          
        if not is_encrypted:
            self.send_data('CC', '')
            self.chatting()
            return
        
        
        self.send_data(confirm_packet[0], confirm_packet[1])

        self.is_encrypted = is_encrypted
        print(self.is_encrypted)
        client_enc_packet = json.loads(self.sock.recv(2024)) 
        self.algorithm_type = client_enc_packet[1]
        print(self.algorithm_type)
        self.client_public_key_bytes = base64.b64decode(client_enc_packet[3].encode())

        self.session_key = self.RSA_Decryption(self.private_key_bytes, base64.b64decode(client_enc_packet[2].encode())).encode()
        
        self.chatting()


        
    def create_keys(self, number_of_bits):
        # Contains both the public and the private key
        key_pair = RSA.generate(number_of_bits)

        # Converts each key to bytes (.export_key())
        self.private_key_bytes = key_pair.export_key()
        self.public_key_bytes = key_pair.public_key().export_key()

        #return private_key_bytes, public_key_bytes   
        #This will be where I feel like ok it will send a packet to say if encrypted sesstion or not
        #Should I send like an ecrypted packet or smthing like if reponse packet 1 then encrypted, if 0 then not
        #I could also play around like with permissions or smthing cuz I aint gonna make a whole code for readWrite or openWrite


    def chatting(self):

        welcome_msg = f"""
[*] Connected to the server at: {socket.gethostbyname(socket.gethostname())}
[*] Current directory connected to: {self.dir}
        """

        print(welcome_msg)
        self.send_data('SC', welcome_msg)

        while True:

            #print("Got a connection from %s" % str(self.add))
            req = self.sock.recv(2024)

            #msg = req.decode("utf-8")

            msg = getattr(self, f'{self.algorithm_type}_Decryption')(self.session_key, req)
            msg = json.loads(msg)
            print(msg)
            #self.sock.send(msg[1].encode('utf-8'))

            if "End" in msg:
                print("client:%s has ended connection" %str(self.add))
                break

            if msg[1].lower() in ['prompt', 'openread', 'openwrite', 'cd', 'help']:
                    getattr(self, msg[1])(msg[2])
            else:
                    #self.prompt(msg[1] + " " + msg[2])
                    self.send_data('EE', "Wrong command, see: 'help' for more information")
                #getattr(self, msg[1])(msg[2])

        self.sock.close()

    def decrypted_session(self):
        welcome_msg = '''
        WELCOME TO SERVER
        Session type: Decrypted
        '''
    
    def cd(self, dir):

        if(self.is_encrypted == 0):
            self.send_data("EE", "CD can not be used for non-encrypted sessions")
            return

        os.chdir(dir)
        self.dir = os.getcwd()
        self.send_data('SC', f'Directory changed to {self.dir}')

    def help(self, arg):
        help_msg = """
cd: To change directory
openRead: to read a file
openWrite: to append lines to files, creates a new file if specified file not found
prompt: runs command prompt commands on server and returns result
"""
        self.send_data('SC', help_msg)

    def prompt(self, user_prompt, flag=1):
        #msg = "This a prompt"
        #self.sock.send(msg.encode('utf-8'))
        
        if(self.is_encrypted == 0 and flag != 2):
            self.send_data("EE", "prompt can not be used for non-encrypted sessions")
            return

        try:
            result = subprocess.run(
                user_prompt,
                shell=True,
                capture_output = True,
                text = True,
                check = True,
                cwd=self.dir
            )
            #self.sock.send(result.stdout.encode('utf-8'))
            self.send_data('SC',result.stdout, flag)
        except subprocess.CalledProcessError as e:
            #self.sock.send(e.stderr.encode('utf-8'))
            self.send_data('EE', e.stdout + e.stderr, flag)

    def openRead(self, file_name):
        #self.prompt(f'type {file_name}', 2)
        #try block added just in case file doesnt exist
        try:
            with open(f'{file_name}', 'r') as f:
                lines = ''.join(f.readlines())
                self.send_data('SC', lines)
        except Exception as e:
            self.send_data('EE', f"No such file exists")

    def openWrite(self, filename):

        if(self.is_encrypted == 0):
            self.send_data("EE", "openWrite can not be used for non-encrypted sessions")
            return

        self.send_data("SC", "Enter following text to append")

        data_to_write = self.recAndPrint(self.sock)
        #data_to_write = data_to_write.decode()
        #data_to_write = data_to_write.decode('utf-8')
        #data_to_write = getattr(self, f'{self.algorithm_type}_Decryption')(self.session_key.encode(), data_to_write)
        print(repr(data_to_write))
        a = data_to_write.split('\n')
        #self.prompt(f"echo '{a[0:len(a)]}' > {filename}")

        '''
        for lines in a[0:len(a) - 1]:
            self.prompt(f"echo {lines} >> {filename}", 0)
        '''
        #Automatically creates a file if doesnt exist
        with open(f"{filename}", "a") as f:
            for lines in a[0:len(a)-1]:
                f.write(lines + '\n') #appends the file
        self.send_data('SC', f"Appended {len(a) - 1} lines to the file")

    def send_data(self, st_flag, msg_to_send, flag=1):

        if flag == 0:
            return
        
        data = json.dumps(tuple((st_flag, msg_to_send)))
        enc_data = getattr(self, f'{self.algorithm_type}_Encryption')(self.session_key, data)

        pre_fix_length = str(len(enc_data)).zfill(10)

        self.sock.send(pre_fix_length.encode('utf-8') + enc_data)


    def RSA_Decryption(self, private_key_bytes, cipher_text_bytes):
        # Converts to the bytes to a RSA key object
        # Parameters include modulus, and exponent
        # Need to convert because strings cannot be driectly used by RSA to encrypt/decrypt
        private_key_object = RSA.import_key(private_key_bytes)

        # Creates a cipher text object that can be encrypted/decrypted
        cipher_object = PKCS1_OAEP.new(private_key_object)

        # Decrypting the encrypted bytes, storing plaintext bytes
        plaintext_bytes = cipher_object.decrypt(cipher_text_bytes)
        
        # Coverts the plaintext bytes to string
        # Default decoding used is utf-8
        plaintext = plaintext_bytes.decode()

        return plaintext
    
    def Caesar_Decryption(self, number_of_shifts, cipher_text):

        cipher_text = cipher_text.decode()
        number_of_shifts = int(number_of_shifts)
        plaintext = self.Caesar_Encryption(-number_of_shifts, cipher_text)

        return plaintext.decode()
    
    def Caesar_Encryption(self, number_of_shifts, plaintext):

        if self.is_encrypted == 0:
            return plaintext.encode()
         # Used to store the final cipher text
        number_of_shifts = int(number_of_shifts)
        cipher_text = ""
        print(plaintext)
        for character in plaintext:
            
            # Used to check if the character is a letter
            if character.isalpha():
                
                # The starting ascii (base) is used convert the letters to the alphabet index
                # The alphabet index represents letters from 0 to 25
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
    
    def AES_Encryption(self, session_key, plaintext):

        if self.is_encrypted == 0:
            
            return plaintext.encode()
        
        
        # Creates a cipher object that can be encrypted/decrypted
        # ECB - Electronic Codebook, each block is encrypted/decrypted independently with the same key
        cipher_object = AES.new(session_key, AES.MODE_ECB)

        # Converts the plaintext to bytes
        # Default encoding used is utf-8
        plaintext_bytes = plaintext.encode()

        # Padding the plaintext bytes
        # Block size is always 16 bytes (128 bits)
        padded_plaintext_bytes = pad(plaintext_bytes, AES.block_size)

        # Encrypting the padded plaintext bytes, storing the encrypted bytes
        cipher_text_bytes = cipher_object.encrypt(padded_plaintext_bytes)

        return cipher_text_bytes
    
    def AES_Decryption(self, session_key, cipher_text_bytes):

        if self.is_encrypted == 0:
            return cipher_text_bytes.decode()
        
        # Creates a cipher object that can be encrypted/decrypted
        # ECB - Electronic Codebook, each block is encrypted/decrypted independently with the same key
        cipher_object = AES.new(session_key, AES.MODE_ECB)

        # Decrypting the encrypted bytes, storing padded plaintext bytes
        padded_plaintext_bytes = cipher_object.decrypt(cipher_text_bytes)

        # Unpadding the padded plaintext bytes
        # Block size is always 16 bytes (128 bits)
        unpadded_plaintext_bytes = unpad(padded_plaintext_bytes, AES.block_size)

        # Coverts the unpadded plaintext bytes to string
        # Default decoding used is utf-8
        plaintext = unpadded_plaintext_bytes.decode()

        return plaintext
    


serversocket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
host = socket.gethostname()
port = 8888
serversocket.bind((host, port))
serversocket.listen(5)

while True:
    clientsocket, addr = serversocket.accept()

    t1=myThread(clientsocket, addr)
    t1.start()

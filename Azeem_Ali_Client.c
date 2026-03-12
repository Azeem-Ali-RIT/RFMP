#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>


#pragma comment(lib, "Ws2_32.lib")

//Configuration
#define SERVER_PORT 8888

#define SERVER_HOST "192.168.0.180" 
#define BUFFER_SIZE 2048 // Used for command line input and small buffers
#define LENGTH_PREFIX_SIZE 10
#define MAX_FILE_SIZE (2 * 1024 * 1024) 


// Function prototypes
void send_raw_packet(SOCKET client_socket, const char *data);
char* receive_length_prefixed_data(SOCKET client_socket);
char* extract_message_from_json(const char *json_string);
char* unescape_string(char *str); 
void print_large_message_in_chunks(const char *message); 
SOCKET initial_handshake(char *username_buffer);
void client_main_loop(SOCKET client_socket, const char *username);


// Sends raw data without any prefix or padding. 
void send_raw_packet(SOCKET client_socket, const char *data) {
    size_t data_len = strlen(data);
    
    // Sends only the actual data length.
    if (send(client_socket, data, data_len, 0) == SOCKET_ERROR) {
        fprintf(stderr, "Error sending raw packet (Winsock Error: %d)\n", WSAGetLastError());
        exit(EXIT_FAILURE);
    }
    
    // Debugging print to confirm size sent
    printf("[*] Raw packet sent: %zu bytes\n", data_len);
}


// Receives data that starts with a 10-byte length prefix 
// This function makes that all bytes are read, mitigating issues with large file content.
char* receive_length_prefixed_data(SOCKET client_socket) {
    char prefix[LENGTH_PREFIX_SIZE + 1];
    int bytes_received;

    // Read the 10-byte prefix
    
    bytes_received = recv(client_socket, prefix, LENGTH_PREFIX_SIZE, MSG_WAITALL); 
    
    if (bytes_received == SOCKET_ERROR) {
        fprintf(stderr, "Error reading length prefix (Winsock Error: %d)\n", WSAGetLastError());
        return NULL;
    }
    if (bytes_received == 0) {
        printf("\n[*] Connection closed by server.\n");
        return NULL;
    }
    if (bytes_received != LENGTH_PREFIX_SIZE) {
        fprintf(stderr, "Partial length prefix read. Expected %d, got %d.\n", LENGTH_PREFIX_SIZE, bytes_received);
        return NULL;
    }
    prefix[LENGTH_PREFIX_SIZE] = '\0';

    
    const char *start_of_digits = prefix;
    while (*start_of_digits == ' ' && *start_of_digits != '\0') {
        start_of_digits++;
    }
    
    int msg_len = atoi(start_of_digits); 
    
    
    if (msg_len <= 0 || msg_len > MAX_FILE_SIZE) { 
        fprintf(stderr, "Invalid or excessively large message length received: %d (Max allowed: %d)\n", msg_len, MAX_FILE_SIZE);
        return NULL;
    }

    // Allocate memory for the full message
    char *full_message = (char *)malloc(msg_len + 1);
    if (full_message == NULL) {
        perror("Memory allocation failed");
        return NULL;
    }

    int total_received = 0;
    while (total_received < msg_len) {
        int remaining = msg_len - total_received;
        bytes_received = recv(client_socket, full_message + total_received, remaining, 0);

        if (bytes_received == SOCKET_ERROR) {
            fprintf(stderr, "Error reading data payload (Winsock Error: %d)\n", WSAGetLastError());
            free(full_message);
            return NULL;
        }
        if (bytes_received == 0) {
            fprintf(stderr, "\n[*] Connection closed prematurely.\n");
            free(full_message);
            return NULL;
        }
        total_received += bytes_received;
    }

    full_message[msg_len] = '\0';
    return full_message;
}

// Helper function to extract the string message from a simple JSON array: ["TYPE", "MESSAGE"]
char* extract_message_from_json(const char *json_string) {
    if (!json_string) return NULL;


    // checks if any quotes and been missed
    const char *p = json_string;
    int quote_count = 0;


    while (*p != '\0') {
        if (*p == '"') {
            if (p > json_string && *(p - 1) == '\\') {
            } else {
                quote_count++;
                if (quote_count == 3) {
                    const char *start_message = p + 1;
                    const char *end_message = start_message;
                    while (*end_message != '\0') {
                        if (*end_message == '"' && *(end_message - 1) != '\\') {
                            size_t message_len = end_message - start_message;

                            char *message = (char *)malloc(message_len + 1);
                            if (!message) {
                                perror("Memory allocation failed for message extraction");
                                return NULL;
                            }
                            strncpy(message, start_message, message_len);
                            message[message_len] = '\0';
                            return message;
                        }
                        end_message++;
                    }
                    return NULL; 
                }
            }
        }
        p++;
    }
    return NULL; 
}


// Function to replace the literal sequence "\n" with a true newline character '\n'.
char* unescape_string(char *str) {
    if (!str) return NULL;
    
    char *read_ptr = str;
    char *write_ptr = str;
    
    while (*read_ptr != '\0') {
        // Check for the literal sequence '\n' 
        if (*read_ptr == '\\' && *(read_ptr + 1) == 'n') {
            *write_ptr = '\n'; 
            read_ptr += 2;     
        } 
        // We must also handle the literal sequence '\\' which represents an actual backslash in the received JSON string.
        else if (*read_ptr == '\\' && *(read_ptr + 1) == '\\') {
            *write_ptr = '\\'; // 
            read_ptr += 2;
        }
        // Handle escaped quotes 
        else if (*read_ptr == '\\' && *(read_ptr + 1) == '"') {
             *write_ptr = '"'; // Write a single quote
             read_ptr += 2;
        }
        else {
            *write_ptr = *read_ptr; // Copy character as is
            read_ptr++;
        }
        write_ptr++;
    }
    *write_ptr = '\0'; 
    
    return str;
}

// Function to print a potentially large string in smaller chunks.
void print_large_message_in_chunks(const char *message) {
    if (!message) return;
    
    const char *ptr = message;
    size_t len = strlen(message);
    const size_t chunk_size = 4096; 
    
    
    
    while (len > 0) {
        size_t to_print = (len < chunk_size) ? len : chunk_size;
        
        // Print the chunk directly to stdout
        printf("%.*s", (int)to_print, ptr);
        

        fflush(stdout); 
        
        ptr += to_print;
        len -= to_print;
    }
    

}


SOCKET initial_handshake(char *username_buffer) {
    SOCKET client_socket = INVALID_SOCKET;
    struct sockaddr_in serv_addr;

    printf("Enter username: ");
    if (fgets(username_buffer, BUFFER_SIZE, stdin) == NULL) {
        fprintf(stderr, "Error reading username.\n");
        exit(EXIT_FAILURE);
    }
    username_buffer[strcspn(username_buffer, "\n")] = 0; 

    client_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (client_socket == INVALID_SOCKET) {
        fprintf(stderr, "Socket creation failed (Winsock Error: %d)\n", WSAGetLastError());
        WSACleanup();
        exit(EXIT_FAILURE);
    }

    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(SERVER_PORT);

    if (inet_pton(AF_INET, SERVER_HOST, &serv_addr.sin_addr) <= 0) {
        fprintf(stderr, "\nInvalid address/ Address not supported \n");
        closesocket(client_socket);
        WSACleanup();
        exit(EXIT_FAILURE);
    }

    printf("[*] Attempting to connect to %s:%d...\n", SERVER_HOST, SERVER_PORT);

    // 2. Connect to server
    if (connect(client_socket, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) == SOCKET_ERROR) {
        fprintf(stderr, "ERROR connecting (Winsock Error: %d)\n", WSAGetLastError());
        closesocket(client_socket);
        WSACleanup();
        exit(EXIT_FAILURE);
    }

    printf("[+] Connected.\n");
    
    char handshake_packet[BUFFER_SIZE];
    // Corrected type code from "CC" to "SS" and added "RFMP"
    snprintf(handshake_packet, sizeof(handshake_packet), 
             "[\"SS\", \"RFMP\", \"%s\", 0]", username_buffer);

    send_raw_packet(client_socket, handshake_packet);
    printf("[*] Handshake (Raw) sent: %s\n", handshake_packet);
    

    
    // Blocking read for the first response
    char *server_confirmation = receive_length_prefixed_data(client_socket);
    if (server_confirmation != NULL) {
        char *extracted_msg = extract_message_from_json(server_confirmation);
        if (extracted_msg) {
            
            printf("[*] Server Confirmation: %s\n", unescape_string(extracted_msg));
            free(extracted_msg);
        } else {
            printf("[*] Server Confirmation: %s (Failed to parse)\n", server_confirmation);
        }
        free(server_confirmation);
    } else {
        fprintf(stderr, "Error receiving server confirmation.\n");
        closesocket(client_socket);
        WSACleanup();
        exit(EXIT_FAILURE);
    }

    // Blocking read for the second response
    char *welcome_message = receive_length_prefixed_data(client_socket);
    if (welcome_message != NULL) {
        char *extracted_msg = extract_message_from_json(welcome_message);
        if (extracted_msg) {

            printf("[*] Welcome Message: %s\n", unescape_string(extracted_msg));
            free(extracted_msg);
        } else {
            printf("[*] Welcome Message: %s (Failed to parse)\n", welcome_message);
        }
        free(welcome_message);
    } else {

        fprintf(stderr, "Connection closed or error receiving welcome message.\n");
        closesocket(client_socket);
        WSACleanup();
        exit(EXIT_FAILURE);
    }
    
    return client_socket;
}

void client_main_loop(SOCKET client_socket, const char *username) {

    char input_buffer[BUFFER_SIZE]; 

    while (1) {
        printf("\n%s> ", username);

        if (fgets(input_buffer, BUFFER_SIZE, stdin) == NULL) {
            break; // EOF
        }

        input_buffer[strcspn(input_buffer, "\n")] = 0; 

        if (strcmp(input_buffer, "exit") == 0 || strcmp(input_buffer, "End") == 0) {
            const char *exit_packet = "[\"End\"]";
            send_raw_packet(client_socket, exit_packet); 
            printf("[*] Ending Connection\n");
            break;
        }

        if (strlen(input_buffer) == 0) {
            continue;
        }

        // Make a copy of the input_buffer for strtok, as strtok modifies its input
        char input_copy[BUFFER_SIZE];
        strncpy(input_copy, input_buffer, BUFFER_SIZE);
        input_copy[BUFFER_SIZE - 1] = '\0';
        

        char *cmd = strtok(input_copy, " ");
        
        char *args = strtok(NULL, ""); 
        if (args == NULL) {
            args = ""; 
        }

        char cm_packet[BUFFER_SIZE];
        

        snprintf(cm_packet, sizeof(cm_packet), 
                 "[\"CM\", \"%s\", \"%s\"]", cmd, args);

        // Command message is sent
        send_raw_packet(client_socket, cm_packet);
        printf("[*] %s command sent (raw).\n", cmd);

 
        char *full_msg = receive_length_prefixed_data(client_socket);
        if (full_msg == NULL) {
            break; 
        }


        char *extracted_msg = extract_message_from_json(full_msg);
        if (extracted_msg) {

            unescape_string(extracted_msg); 
            

            print_large_message_in_chunks(extracted_msg);
            
            free(extracted_msg);
        } else {
            printf("Server Response: %s (Failed to parse)\n", full_msg);
        }

        free(full_msg);
    }
}

int main() {
    WSADATA wsaData;
    SOCKET client_socket;
    char username_buffer[BUFFER_SIZE];


    int iResult = WSAStartup(MAKEWORD(2, 2), &wsaData);
    if (iResult != 0) {
        fprintf(stderr, "WSAStartup failed: %d\n", iResult);
        return EXIT_FAILURE;
    }

    client_socket = initial_handshake(username_buffer);

    // Enter the main loop, assuming the server runs the unencrypted path in `chatting`
    client_main_loop(client_socket, username_buffer);

    // Close
    closesocket(client_socket);
    WSACleanup();

    return EXIT_SUCCESS;
}
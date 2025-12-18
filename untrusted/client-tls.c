#include "client-tls.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/certs_test.h>

#define MAXDATASIZE  8192
#define SERV_PORT    11111

/* Generate a sample set of integers for testing */
static void generate_sample_set(int client_num, int* set, int* size) {
    if (client_num == 1) {
        int data[] = {1, 2, 3, 4, 5, 10, 15, 20};
        *size = 8;
        memcpy(set, data, sizeof(data));
    } else {
        int data[] = {3, 4, 5, 6, 7, 15, 25, 30};
        *size = 8;
        memcpy(set, data, sizeof(data));
    }
}

/* Format: "SIZE:int1,int2,int3,..." */
static int format_set_message(int* set, int size, char* buffer, int buffer_size) {
    int offset = 0;
    
    offset += snprintf(buffer + offset, buffer_size - offset, "%d:", size);
    
    for (int i = 0; i < size; i++) {
        offset += snprintf(buffer + offset, buffer_size - offset, "%d", set[i]);
        if (i < size - 1) {
            offset += snprintf(buffer + offset, buffer_size - offset, ",");
        }
    }
    
    return offset;
}

/* Remote Attestation mock */
static const uint8_t EXPECTED_ENCLAVE_HASH[32] = {
0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,
0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,
0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x20
};

static void intel_verify_mock(const uint8_t* sig)
{
	const char SECRET_KEY[] = "AttestationKey12";
	uint8_t recovered_hash[32];

	for (int i = 0; i < 32; i++) {
		recovered_hash[i] = sig[i] ^ SECRET_KEY[i % 16];
	}

	if (memcmp(recovered_hash, EXPECTED_ENCLAVE_HASH, 32) != 0) {
		printf("Mock remote attestation FAILED\n");
		exit(EXIT_FAILURE);
	}

	printf("Mock remote attestation PASSED\n");
}

int client_connect(int client_num)
{
    int sockfd;
    struct sockaddr_in servAddr;
    int ret = 0;

    WOLFSSL_METHOD* method;
    WOLFSSL_CTX* ctx;
    WOLFSSL* ssl;

    int my_set[1000];
    int set_size;
    char sendBuff[MAXDATASIZE];
    char rcvBuff[MAXDATASIZE] = {0};

    printf("=== PSI Client %d ===\n\n", client_num);

    /* Generate sample data */
    generate_sample_set(client_num, my_set, &set_size);
    
    printf("My private set (%d integers): ", set_size);
    for (int i = 0; i < set_size; i++) {
        printf("%d ", my_set[i]);
    }
    printf("\n\n");

    /* Initialize wolfSSL */
    wolfSSL_Init();

    /* Create socket */
    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        printf("Failed to create socket. errno: %i\n", errno);
        return EXIT_FAILURE;
    }

    memset(&servAddr, 0, sizeof(servAddr));
    servAddr.sin_family = AF_INET;
    servAddr.sin_port = htons(SERV_PORT);

    if (inet_pton(AF_INET, "127.0.0.1", &servAddr.sin_addr) < 1) {
        ret = errno;
        printf("Invalid Address. errno: %i\n", ret);
        close(sockfd);
        return EXIT_FAILURE;
    }

    printf("Connecting to server...\n");
    if (connect(sockfd, (struct sockaddr *) &servAddr, sizeof(servAddr)) < 0) {
        ret = errno;
        printf("Connect error. Error: %i\n", ret);
        close(sockfd);
        return EXIT_FAILURE;
    }
    printf("Connected to server\n");

    /* Create wolfSSL context */
    method = wolfTLSv1_2_client_method();
    if (method == NULL) {
        printf("wolfTLSv1_2_client_method failure\n");
        close(sockfd);
        return EXIT_FAILURE;
    }

    ctx = wolfSSL_CTX_new(method);
    if (ctx == NULL) {
        printf("wolfSSL_CTX_new failure\n");
        close(sockfd);
        return EXIT_FAILURE;
    }

    /* Load client certificate */
    ret = wolfSSL_CTX_use_certificate_chain_buffer_format(ctx,
            client_cert_der_2048, sizeof_client_cert_der_2048, SSL_FILETYPE_ASN1);
    if (ret != SSL_SUCCESS) {
        printf("wolfSSL_CTX_use_certificate_chain_buffer_format failure\n");
        wolfSSL_CTX_free(ctx);
        close(sockfd);
        return EXIT_FAILURE;
    }

    /* Load client private key */
    ret = wolfSSL_CTX_use_PrivateKey_buffer(ctx,
            client_key_der_2048, sizeof_client_key_der_2048, SSL_FILETYPE_ASN1);
    if (ret != SSL_SUCCESS) {
        printf("wolfSSL_CTX_use_PrivateKey_buffer failure\n");
        wolfSSL_CTX_free(ctx);
        close(sockfd);
        return EXIT_FAILURE;
    }

    /* Load CA certificate */
    ret = wolfSSL_CTX_load_verify_buffer(ctx, 
            ca_cert_der_2048, sizeof_ca_cert_der_2048, SSL_FILETYPE_ASN1);
    if (ret != SSL_SUCCESS) {
        printf("Error loading CA cert\n");
        wolfSSL_CTX_free(ctx);
        close(sockfd);
        return EXIT_FAILURE;
    }

    /* Create SSL object */
    ssl = wolfSSL_new(ctx);
    if (ssl == NULL) {
        printf("wolfSSL_new error.\n");
        wolfSSL_CTX_free(ctx);
        close(sockfd);
        return EXIT_FAILURE;
    }

    /* Attach to socket */
    ret = wolfSSL_set_fd(ssl, sockfd);
    if (ret != SSL_SUCCESS) {
        printf("wolfSSL_set_fd failure\n");
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
        close(sockfd);
        return EXIT_FAILURE;
    }

    /* TLS handshake */
    printf("Starting TLS handshake...\n");
    ret = wolfSSL_connect(ssl);
    if (ret != SSL_SUCCESS) {
        printf("Failed to connect to server (SSL handshake failed)\n");
        printf("Error: %d\n", wolfSSL_get_error(ssl, ret));
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
        close(sockfd);
        return EXIT_FAILURE;
    }

    printf("TLS connection established with enclave\n\n");

	/* Remote Attestation mock */
	uint8_t attestation_sig[32];
	ret = wolfSSL_read(ssl, attestation_sig, sizeof(attestation_sig));
	if (ret != 32) {
		printf("Failed to receive attestation data from enclave\n");
		wolfSSL_free(ssl);
		wolfSSL_CTX_free(ctx);
		close(sockfd);
		return EXIT_FAILURE;
	}

	intel_verify_mock(attestation_sig);
    printf("Enclave hash verified\n");

    /* Format and send data */
    int msg_len = format_set_message(my_set, set_size, sendBuff, sizeof(sendBuff));
    
    printf("Sending encrypted data to enclave...\n");
    ret = wolfSSL_write(ssl, sendBuff, msg_len);

    if (ret != msg_len) {
        ret = wolfSSL_get_error(ssl, ret);
        printf("Write error: Error: %i\n", ret);
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
        close(sockfd);
        return EXIT_FAILURE;
    }

    printf("Data sent (encrypted in transit, will be decrypted inside enclave)\n");

    /* Receive acknowledgment */
    printf("Waiting for ACK from enclave...\n");
    ret = wolfSSL_read(ssl, rcvBuff, MAXDATASIZE - 1);
    if (ret < 0) {
        ret = wolfSSL_get_error(ssl, ret);
        printf("Read error. Error: %i\n", ret);
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
        close(sockfd);
        return EXIT_FAILURE;
    }
    
    rcvBuff[ret] = '\0';
    printf("Received: %s\n\n", rcvBuff);

    /* Receive intersection result */
    printf("Waiting for intersection result from enclave...\n");
    memset(rcvBuff, 0, sizeof(rcvBuff));
    ret = wolfSSL_read(ssl, rcvBuff, MAXDATASIZE - 1);
    if (ret < 0) {
        ret = wolfSSL_get_error(ssl, ret);
        printf("Read error. Error: %i\n", ret);
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
        close(sockfd);
        return EXIT_FAILURE;
    }
    
    rcvBuff[ret] = '\0';
    
    /* Parse result */
    printf("\n=== RESULT ===\n");
    if (strncmp(rcvBuff, "RESULT:", 7) == 0) {
        char* data = rcvBuff + 7;
        char* size_end = strchr(data, ':');
        if (size_end) {
            *size_end = '\0';
            int result_size = atoi(data);
            char* numbers = size_end + 1;
            
            printf("Intersection size: %d\n", result_size);
            if (result_size > 0) {
                printf("Common elements: ");
                char* token = strtok(numbers, ",");
                while (token != NULL) {
                    printf("%s ", token);
                    token = strtok(NULL, ",");
                }
                printf("\n");
            } else {
                printf("No common elements found\n");
            }
        }
    } else {
        printf("Received: %s\n", rcvBuff);
    }

    /* Cleanup */
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    wolfSSL_Cleanup();
    close(sockfd);

    return 0;
}

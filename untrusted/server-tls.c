#include "server-tls.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <unistd.h>
#include <wolfssl/ssl.h>
#include <wolfssl/certs_test.h>

#define DEFAULT_PORT 11111

static void print_hex_dump(const char* label, const unsigned char* data, size_t len) {
    printf("%s (%zu bytes):\n", label, len);
    for (size_t i = 0; i < len; i++) {
        printf("%02x ", data[i]);
        if ((i + 1) % 16 == 0) printf("\n");
    }
    if (len % 16 != 0) printf("\n");
}

static void spy_on_socket(int fd, int client_num) {
    unsigned char spy_buffer[8192];
    ssize_t bytes;
    
    printf("\n[SERVER SPY] Attempting to read raw socket data for client %d...\n", client_num);
    
    bytes = recv(fd, spy_buffer, sizeof(spy_buffer), MSG_PEEK | MSG_DONTWAIT);
    
    if (bytes > 0) {
        printf("[SERVER SPY] Captured %zd encrypted bytes from socket:\n", bytes);
        print_hex_dump("[SERVER SPY] Encrypted data", spy_buffer, bytes > 128 ? 128 : bytes);
        
        printf("[SERVER SPY] Attempting to read as ASCII text: ");
        int printable = 0;
        for (ssize_t i = 0; i < (bytes > 64 ? 64 : bytes); i++) {
            if (spy_buffer[i] >= 32 && spy_buffer[i] <= 126) {
                printf("%c", spy_buffer[i]);
                printable++;
            } else {
                printf(".");
            }
        }
        printf("\n");
        printf("[SERVER SPY] Only %d/%zd bytes are printable ASCII (random encrypted data)\n", 
               printable, bytes > 64 ? 64 : bytes);
    } else if (bytes == 0) {
        printf("[SERVER SPY] No data available to spy on yet\n");
    } else {
        printf("[SERVER SPY] Cannot read: %s\n", strerror(errno));
    }
}

int server_connect(sgx_enclave_id_t id)
{
    int sgxStatus;
    int sockfd;
    int client1_fd, client2_fd;
    struct sockaddr_in servAddr;
    struct sockaddr_in clientAddr;
    socklen_t size = sizeof(clientAddr);
    int ret = 0;

    long ctx;
    long ssl1, ssl2;
    long method;

    printf("=== Private Set Intersection Server ===\n\n");

    /* Initialize wolfSSL lib inside the enclave */
    enc_wolfSSL_Init(id, &sgxStatus);

    /* Create socket */
    if ((sockfd = socket(AF_INET, SOCK_STREAM, 0)) == -1) {
        fprintf(stderr, "ERROR: failed to create the socket\n");
        return -1;
    }

    /* Create and initialize WOLFSSL_CTX */
    sgxStatus = enc_wolfTLSv1_2_server_method(id, &method);
    if (sgxStatus != SGX_SUCCESS) {
        printf("wolfTLSv1_2_server_method failure\n");
        close(sockfd);
        return EXIT_FAILURE;
    }

    sgxStatus = enc_wolfSSL_CTX_new(id, &ctx, method);
    if (sgxStatus != SGX_SUCCESS || ctx < 0) {
        printf("wolfSSL_CTX_new failure\n");
        close(sockfd);
        return EXIT_FAILURE;
    }

    /* Load server certificate */
    sgxStatus = enc_wolfSSL_CTX_use_certificate_buffer(id, &ret, ctx,
            server_cert_der_2048, sizeof_server_cert_der_2048, SSL_FILETYPE_ASN1);
    if (sgxStatus != SGX_SUCCESS || ret != SSL_SUCCESS) {
        printf("Failed to load server certificate\n");
        close(sockfd);
        return EXIT_FAILURE;
    }

    /* Load server key */
    sgxStatus = enc_wolfSSL_CTX_use_PrivateKey_buffer(id, &ret, ctx,
            server_key_der_2048, sizeof_server_key_der_2048, SSL_FILETYPE_ASN1);
    if (sgxStatus != SGX_SUCCESS || ret != SSL_SUCCESS) {
        printf("Failed to load server private key\n");
        close(sockfd);
        return EXIT_FAILURE;
    }

    /* Setup server address */
    memset(&servAddr, 0, sizeof(servAddr));
    servAddr.sin_family = AF_INET;
    servAddr.sin_port = htons(DEFAULT_PORT);
    servAddr.sin_addr.s_addr = INADDR_ANY;

    /* Bind socket */
    int opt = 1;
    if (setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
        perror("setsockopt");
    }
    
    if (bind(sockfd, (struct sockaddr*)&servAddr, sizeof(servAddr)) == -1) {
        fprintf(stderr, "ERROR: bind failed: %s\n", strerror(errno));
        close(sockfd);
        return -1;
    }

    /* Listen */
    if (listen(sockfd, 5) == -1) {
        fprintf(stderr, "ERROR: failed to listen\n");
        close(sockfd);
        return -1;
    }

    printf("Server listening on port %d\n", DEFAULT_PORT);
    printf("Waiting for 2 clients to connect...\n\n");

    /* Accept first client */
    printf("[SERVER] Waiting for Client 1...\n");
    if ((client1_fd = accept(sockfd, (struct sockaddr*)&clientAddr, &size)) == -1) {
        fprintf(stderr, "ERROR: failed to accept client 1\n");
        close(sockfd);
        return -1;
    }
    printf("[SERVER] Client 1 connected from %s:%d\n", 
           inet_ntoa(clientAddr.sin_addr), ntohs(clientAddr.sin_port));

    /* Create SSL object for client 1 */
    sgxStatus = enc_wolfSSL_new(id, &ssl1, ctx);
    if (sgxStatus != SGX_SUCCESS || ssl1 < 0) {
        printf("Failed to create SSL for client 1\n");
        close(client1_fd);
        close(sockfd);
        return EXIT_FAILURE;
    }

    /* Attach SSL to client 1's socket */
    sgxStatus = enc_wolfSSL_set_fd(id, &ret, ssl1, client1_fd);
    if (sgxStatus != SGX_SUCCESS || ret != SSL_SUCCESS) {
        printf("Failed to set fd for client 1\n");
        close(client1_fd);
        close(sockfd);
        return EXIT_FAILURE;
    }

	/* Remote Attestation mock */
    sgxStatus = enc_send_attestation(id, &ret, ssl1);

	/* Server doesn't see plaintext */
	// sleep(2);
    // spy_on_socket(client1_fd, 1);

    /* Accept second client */
    printf("[SERVER] Waiting for Client 2...\n");
    if ((client2_fd = accept(sockfd, (struct sockaddr*)&clientAddr, &size)) == -1) {
        fprintf(stderr, "ERROR: failed to accept client 2\n");
        close(client1_fd);
        close(sockfd);
        return -1;
    }
    printf("[SERVER] Client 2 connected from %s:%d\n\n", 
           inet_ntoa(clientAddr.sin_addr), ntohs(clientAddr.sin_port));

    /* Create SSL object for client 2 */
    sgxStatus = enc_wolfSSL_new(id, &ssl2, ctx);
    if (sgxStatus != SGX_SUCCESS || ssl2 < 0) {
        printf("Failed to create SSL for client 2\n");
        close(client2_fd);
        close(client1_fd);
        close(sockfd);
        return EXIT_FAILURE;
    }

    /* Attach SSL to client 2's socket */
    sgxStatus = enc_wolfSSL_set_fd(id, &ret, ssl2, client2_fd);
    if (sgxStatus != SGX_SUCCESS || ret != SSL_SUCCESS) {
        printf("Failed to set fd for client 2\n");
        close(client2_fd);
        close(client1_fd);
        close(sockfd);
        return EXIT_FAILURE;
    }

    sgxStatus = enc_send_attestation(id, &ret, ssl2);
	
	// sleep(2);
    // spy_on_socket(client2_fd, 2);

    printf("[SERVER] Both clients connected. Starting PSI protocol in enclave...\n\n");

    /* Handle client 1 - data stays in enclave */
    printf("[SERVER] Handling Client 1 data\n");
    sgxStatus = enc_psi_handle_client(id, &ret, ssl1, 0);
    if (sgxStatus != SGX_SUCCESS || ret != 0) {
        printf("[SERVER] Failed to handle client 1\n");

		enc_wolfSSL_free(id, ssl1);
		enc_wolfSSL_free(id, ssl2);
		close(client1_fd);
		close(client2_fd);
		enc_wolfSSL_CTX_free(id, ctx);
		enc_wolfSSL_Cleanup(id, &ret);
		close(sockfd);
		return EXIT_FAILURE;
    }

    /* Handle client 2 - data stays in enclave */
    printf("[SERVER] Handling Client 2 data\n");
    sgxStatus = enc_psi_handle_client(id, &ret, ssl2, 1);
    if (sgxStatus != SGX_SUCCESS || ret != 0) {
        printf("[SERVER] Failed to handle client 2\n");

		enc_wolfSSL_free(id, ssl1);
		enc_wolfSSL_free(id, ssl2);
		close(client1_fd);
		close(client2_fd);
		enc_wolfSSL_CTX_free(id, ctx);
		enc_wolfSSL_Cleanup(id, &ret);
		close(sockfd);
		return EXIT_FAILURE;
    }

    printf("\n[SERVER] Both clients' data received by enclave\n");
    printf("[SERVER] Computing intersection inside enclave\n\n");

    /* Compute intersection and send results - all inside enclave */
    sgxStatus = enc_psi_compute_and_send_results(id, &ret, ssl1, ssl2);
    if (sgxStatus != SGX_SUCCESS || ret != 0) {
        printf("[SERVER] Failed to compute/send results\n");

		enc_wolfSSL_free(id, ssl1);
		enc_wolfSSL_free(id, ssl2);
		close(client1_fd);
		close(client2_fd);
		enc_wolfSSL_CTX_free(id, ctx);
		enc_wolfSSL_Cleanup(id, &ret);
		close(sockfd);
		return EXIT_FAILURE;
    }

    printf("[SERVER] PSI protocol completed successfully!\n");

    enc_wolfSSL_free(id, ssl1);
    enc_wolfSSL_free(id, ssl2);
    close(client1_fd);
    close(client2_fd);
    
    enc_wolfSSL_CTX_free(id, ctx);
    enc_wolfSSL_Cleanup(id, &ret);
    close(sockfd);
    
    return 0;
}

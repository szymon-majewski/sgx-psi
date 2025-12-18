#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include "sgx_urts.h"
#include <sys/types.h>
#include <sys/socket.h>

#include "Wolfssl_Enclave_u.h"

#include "client-tls.h"
#include "server-tls.h"

#define ENCLAVE_FILENAME "Wolfssl_Enclave.signed.so"

int main(int argc, char* argv[])
{
	sgx_enclave_id_t id;
	sgx_launch_token_t t;
	int ret = 0;
	int updated = 0;

	if (argc != 2 || strlen(argv[1]) != 2) {
        return 0;
	}

    switch(argv[1][1]) {
        case '1':
            client_connect(1);
            break;
            
        case '2':
            client_connect(2);
            break;
            
        case 's':
            printf("Starting PSI Server with SGX Enclave...\n\n");
            memset(t, 0, sizeof(sgx_launch_token_t));
            ret = sgx_create_enclave(ENCLAVE_FILENAME, 0, &t, &updated, &id, NULL);
            if (ret != SGX_SUCCESS) {
                printf("Failed to create Enclave : error %d - %#x.\n", ret, ret);
                return 1;
            }
            printf("Enclave created successfully (ID: %lu)\n\n", id);
            
            server_connect(id);
            
            printf("\nDestroying enclave...\n");
            sgx_destroy_enclave(id);
            break;
            
        default:
            printf("Unrecognized option: %s\n", argv[1]);
            printf("Use -s for server, -1 for client 1, -2 for client 2\n");
            break;
    }

    return 0;
}

static double current_time()
{
	struct timeval tv;
	gettimeofday(&tv, NULL);
	return (double)(1000000 * tv.tv_sec + tv.tv_usec)/1000000.0;
}

void ocall_print_string(const char *str)
{
    printf("%s", str);
}

void ocall_current_time(double* time)
{
    if(!time) return;
    *time = current_time();
    return;
}

void ocall_low_res_time(int* time)
{
    struct timeval tv;
    if(!time) return;
    *time = tv.tv_sec;
    return;
}

size_t ocall_recv(int sockfd, void *buf, size_t len, int flags)
{
    return recv(sockfd, buf, len, flags);
}

size_t ocall_send(int sockfd, const void *buf, size_t len, int flags)
{
    return send(sockfd, buf, len, flags);
}

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "Wolfssl_Enclave_t.h"
#include "sgx_trts.h"

#if defined(XMALLOC_USER) || defined(XMALLOC_OVERRIDE)
    #warning verification of heap hint pointers needed when overriding default malloc/free
#endif

/* Max number of WOLFSSL_CTX's */
#ifndef MAX_WOLFSSL_CTX
#define MAX_WOLFSSL_CTX 2
#endif
WOLFSSL_CTX* CTX_TABLE[MAX_WOLFSSL_CTX];

/* Max number of WOLFSSL's */
#ifndef MAX_WOLFSSL
#define MAX_WOLFSSL 4  /* Increased for multiple clients */
#endif
WOLFSSL* SSL_TABLE[MAX_WOLFSSL];

/* Private Set Intersection storage - STAYS IN ENCLAVE */
#define MAX_SET_SIZE 1000
typedef struct {
    int data[MAX_SET_SIZE];
    int size;
} IntSet;

static IntSet client_sets[2];  /* Storage for two clients' sets */
static int sets_received = 0;   /* Counter for received sets */

/* Helper functions for set operations */
static void sort_int_array(int* arr, int n) {
    for (int i = 0; i < n - 1; i++) {
        for (int j = 0; j < n - i - 1; j++) {
            if (arr[j] > arr[j + 1]) {
                int temp = arr[j];
                arr[j] = arr[j + 1];
                arr[j + 1] = temp;
            }
        }
    }
}

static int compute_intersection(IntSet* set1, IntSet* set2, int* result) {
    int result_size = 0;
    int i = 0, j = 0;
    
    /* Sort both sets for efficient intersection */
    sort_int_array(set1->data, set1->size);
    sort_int_array(set2->data, set2->size);
    
    /* Compute intersection */
    while (i < set1->size && j < set2->size) {
        if (set1->data[i] < set2->data[j]) {
            i++;
        } else if (set1->data[i] > set2->data[j]) {
            j++;
        } else {
            result[result_size++] = set1->data[i];
            i++;
            j++;
        }
    }
    
    return result_size;
}

/* returns ID assigned on success and -1 on failure */
static long AddCTX(WOLFSSL_CTX* ctx)
{
    long i;
    for (i = 0; i < MAX_WOLFSSL_CTX; i++) {
         if (CTX_TABLE[i] == NULL) {
             CTX_TABLE[i] = ctx;
             return i;
         }
    }
    return -1;
}

/* returns ID assigned on success and -1 on failure */
static long AddSSL(WOLFSSL* ssl)
{
    long i;
    for (i = 0; i < MAX_WOLFSSL; i++) {
         if (SSL_TABLE[i] == NULL) {
             SSL_TABLE[i] = ssl;
             return i;
         }
    }
    return -1;
}

/* returns the WOLFSSL_CTX pointer on success and NULL on failure */
static WOLFSSL_CTX* GetCTX(long id)
{
    if (id >= MAX_WOLFSSL_CTX || id < 0)
        return NULL;
    return CTX_TABLE[id];
}

/* returns the WOLFSSL pointer on success and NULL on failure */
static WOLFSSL* GetSSL(long id)
{
    if (id >= MAX_WOLFSSL || id < 0)
        return NULL;
    return SSL_TABLE[id];
}

/* Free's and removes the WOLFSSL_CTX associated with 'id' */
static void RemoveCTX(long id)
{
    if (id >= MAX_WOLFSSL_CTX || id < 0)
        return;
    wolfSSL_CTX_free(CTX_TABLE[id]);
    CTX_TABLE[id] = NULL;
}

/* Free's and removes the WOLFSSL associated with 'id' */
static void RemoveSSL(long id)
{
    if (id >= MAX_WOLFSSL || id < 0)
        return;
    wolfSSL_free(SSL_TABLE[id]);
    SSL_TABLE[id] = NULL;
}

int wc_test(void* args)
{
#ifdef HAVE_WOLFSSL_TEST
	return wolfcrypt_test(args);
#else
    return -1;
#endif
}

int wc_benchmark_test(void* args)
{
#ifdef HAVE_WOLFSSL_BENCHMARK
    return benchmark_test(args);
#else
    return -1;
#endif
}

void enc_wolfSSL_Debugging_ON(void)
{
    wolfSSL_Debugging_ON();
}

void enc_wolfSSL_Debugging_OFF(void)
{
    wolfSSL_Debugging_OFF();
}

int enc_wolfSSL_Init(void)
{
    /* Reset PSI state */
    memset(client_sets, 0, sizeof(client_sets));
    sets_received = 0;
    return wolfSSL_Init();
}

#define WOLFTLSv12_CLIENT 1
#define WOLFTLSv12_SERVER 2

long enc_wolfTLSv1_2_client_method(void)
{
    return WOLFTLSv12_CLIENT;
}

long enc_wolfTLSv1_2_server_method(void)
{
    return WOLFTLSv12_SERVER;
}

static WOLFSSL_METHOD* GetMethod(long id)
{
    switch (id) {
        case WOLFTLSv12_CLIENT: return wolfTLSv1_2_client_method();
        case WOLFTLSv12_SERVER: return wolfTLSv1_2_server_method();
        default:
            return NULL;
    }
}

long enc_wolfSSL_CTX_new(long method)
{
    WOLFSSL_CTX* ctx;
    long id = -1;

    ctx = wolfSSL_CTX_new(GetMethod(method));
    if (ctx != NULL) {
        id = AddCTX(ctx);
    }
    return id;
}

int enc_wolfSSL_CTX_use_certificate_chain_buffer_format(long id,
        const unsigned char* buf, long sz, int type)
{
    WOLFSSL_CTX* ctx = GetCTX(id);
    if (ctx == NULL) {
        return -1;
    }
    return wolfSSL_CTX_use_certificate_chain_buffer_format(ctx, buf, sz, type);
}

int enc_wolfSSL_CTX_use_certificate_buffer(long id,
        const unsigned char* buf, long sz, int type)
{
    WOLFSSL_CTX* ctx = GetCTX(id);
    if (ctx == NULL) {
        return -1;
    }
    return wolfSSL_CTX_use_certificate_buffer(ctx, buf, sz, type);
}

int enc_wolfSSL_CTX_use_PrivateKey_buffer(long id, const unsigned char* buf, long sz, int type)
{
    WOLFSSL_CTX* ctx = GetCTX(id);
    if (ctx == NULL) {
        return -1;
    }
    return wolfSSL_CTX_use_PrivateKey_buffer(ctx, buf, sz, type);
}

int enc_wolfSSL_CTX_load_verify_buffer(long id, const unsigned char* in, long sz, int format)
{
    WOLFSSL_CTX* ctx = GetCTX(id);
    if (ctx == NULL) {
        return -1;
    }
    return wolfSSL_CTX_load_verify_buffer(ctx, in, sz, format);
}

int enc_wolfSSL_CTX_set_cipher_list(long id, const char* list)
{
    WOLFSSL_CTX* ctx = GetCTX(id);
    if (ctx == NULL) {
        return -1;
    }
    return wolfSSL_CTX_set_cipher_list(ctx, list);
}

long enc_wolfSSL_new(long id)
{
    WOLFSSL_CTX* ctx;
    WOLFSSL* ssl;
    long ret = -1;

    ctx = GetCTX(id);
    if (ctx == NULL) {
        return -1;
    }
    ssl = wolfSSL_new(ctx);
    if (ssl != NULL) {
        ret = AddSSL(ssl);
    }
    return ret;
}

int enc_wolfSSL_set_fd(long sslId, int fd)
{
    WOLFSSL* ssl = GetSSL(sslId);
    if (ssl == NULL) {
        return -1;
    }
    return wolfSSL_set_fd(ssl, fd);
}

int enc_wolfSSL_connect(long sslId)
{
    WOLFSSL* ssl = GetSSL(sslId);
    if (ssl == NULL) {
        return -1;
    }
    return wolfSSL_connect(ssl);
}

int enc_wolfSSL_accept(long sslId)
{
    WOLFSSL* ssl = GetSSL(sslId);
    if (ssl == NULL) {
        return -1;
    }

    return wolfSSL_accept(ssl);
}

int enc_send_attestation(long sslID) {
    WOLFSSL* ssl = GetSSL(sslID);

	uint8_t attestation_sig[32];
	get_attestation(attestation_sig);

    int ret = wolfSSL_write(ssl, attestation_sig, strlen(attestation_sig));
	return 0;
}

int enc_psi_handle_client(long sslId, int client_num)
{
    WOLFSSL* ssl = GetSSL(sslId);
    char buffer[8192];  /* Buffer stays in enclave */
    int bytes_read;
    int ret;
    
    if (ssl == NULL || client_num < 0 || client_num >= 2) {
        printf("[ENCLAVE] Invalid parameters\n");
        return -1;
    }
    
    /* Perform TLS handshake */
    ret = wolfSSL_accept(ssl);
    if (ret != SSL_SUCCESS) {
        printf("[ENCLAVE] TLS handshake failed for client %d\n", client_num);
        return -1;
    }
    
    printf("[ENCLAVE] TLS handshake successful for client %d\n", client_num);
    
    /* Read encrypted data from client - decrypt inside enclave */
    bytes_read = wolfSSL_read(ssl, buffer, sizeof(buffer) - 1);
    
    if (bytes_read <= 0) {
        printf("[ENCLAVE] Failed to read data from client %d\n", client_num);
        return -1;
    }
    
    buffer[bytes_read] = '\0';
    printf("[ENCLAVE] Received %d bytes from client %d\n", bytes_read, client_num);
    
    /* Parse the received data (format: "SIZE:int1,int2,int3,...") */
    IntSet* set = &client_sets[client_num];
    set->size = 0;
    
    char* token = buffer;
    char* size_str = token;
    
    /* Find the SIZE value */
    while (*token != ':' && *token != '\0') token++;
    if (*token == '\0') {
        printf("[ENCLAVE] Invalid data format from client %d\n", client_num);
        return -1;
    }
    *token = '\0';
    token++;
    
    int expected_size = 0;

    for (char* p = size_str; *p != '\0'; p++) {
        if (*p >= '0' && *p <= '9') {
            expected_size = expected_size * 10 + (*p - '0');
        }
    }
    
    printf("[ENCLAVE] Client %d sent set of size %d\n", client_num, expected_size);
    
    /* Parse integers */
    char* num_start = token;
    int current_num = 0;
    int is_negative = 0;
    
    for (char* p = token; ; p++) {
        if (*p == '-' && p == num_start) {
            is_negative = 1;
        } else if (*p >= '0' && *p <= '9') {
            current_num = current_num * 10 + (*p - '0');
        } else if (*p == ',' || *p == '\0') {
            if (set->size < MAX_SET_SIZE) {
                set->data[set->size++] = is_negative ? -current_num : current_num;
            }
            current_num = 0;
            is_negative = 0;
            num_start = p + 1;
            
            if (*p == '\0') break;
        }
    }
    
    printf("[ENCLAVE] Parsed %d integers from client %d\n", set->size, client_num);
    printf("[ENCLAVE] First few values: ");
    for (int i = 0; i < (set->size < 5 ? set->size : 5); i++) {
        printf("%d ", set->data[i]);
    }
    printf("\n");
    
    /* Send acknowledgment */
    const char* ack = "ACK:Data received by enclave";
    ret = wolfSSL_write(ssl, ack, strlen(ack));
    
    if (ret != strlen(ack)) {
        printf("[ENCLAVE] Failed to send ACK to client %d\n", client_num);
        return -1;
    }
    
    sets_received++;
    printf("[ENCLAVE] Client %d data stored securely. Total sets: %d/2\n", 
           client_num, sets_received);
    
    return 0;
}

/* Compute intersection and send results to both clients */
int enc_psi_compute_and_send_results(long ssl1, long ssl2)
{
    WOLFSSL* client1_ssl = GetSSL(ssl1);
    WOLFSSL* client2_ssl = GetSSL(ssl2);
    int intersection[MAX_SET_SIZE];
    int intersection_size;
    char result_buffer[8192];
    int ret;
    
    if (client1_ssl == NULL || client2_ssl == NULL) {
        printf("[ENCLAVE] Invalid SSL handles\n");
        return -1;
    }
    
    if (sets_received != 2) {
        printf("[ENCLAVE] Not all sets received yet (%d/2)\n", sets_received);
        return -1;
    }
    
    printf("[ENCLAVE] Computing intersection...\n");
    printf("[ENCLAVE] Set 1 size: %d, Set 2 size: %d\n", 
           client_sets[0].size, client_sets[1].size);
    
    intersection_size = compute_intersection(&client_sets[0], &client_sets[1], 
                                            intersection);
    
    printf("[ENCLAVE] Intersection size: %d\n", intersection_size);
    
    /* Format result */
    int offset = 0;
    offset += snprintf(result_buffer + offset, sizeof(result_buffer) - offset,
                      "RESULT:%d:", intersection_size);
    
    for (int i = 0; i < intersection_size; i++) {
        offset += snprintf(result_buffer + offset, sizeof(result_buffer) - offset,
                          "%d", intersection[i]);
        if (i < intersection_size - 1) {
            offset += snprintf(result_buffer + offset, sizeof(result_buffer) - offset, ",");
        }
    }
    
    printf("[ENCLAVE] Sending results to clients...\n");
    
    ret = wolfSSL_write(client1_ssl, result_buffer, strlen(result_buffer));
    if (ret != strlen(result_buffer)) {
        printf("[ENCLAVE] Failed to send result to client 1\n");
        return -1;
    }
    
    ret = wolfSSL_write(client2_ssl, result_buffer, strlen(result_buffer));
    if (ret != strlen(result_buffer)) {
        printf("[ENCLAVE] Failed to send result to client 2\n");
        return -1;
    }
    
    printf("[ENCLAVE] Results sent successfully to both clients\n");
    
    /* Clear sensitive data */
    memset(client_sets, 0, sizeof(client_sets));
    sets_received = 0;
    
    return 0;
}

void enc_wolfSSL_free(long sslId)
{
    RemoveSSL(sslId);
}

void enc_wolfSSL_CTX_free(long id)
{
    RemoveCTX(id);
}

int enc_wolfSSL_Cleanup(void)
{
    long id;

    /* free up all WOLFSSL's */
    for (id = 0; id < MAX_WOLFSSL; id++)
        RemoveSSL(id);

    /* free up all WOLFSSL_CTX's */
    for (id = 0; id < MAX_WOLFSSL_CTX; id++)
        RemoveCTX(id);
    
    wolfSSL_Cleanup();
    return 0;
}

void printf(const char *fmt, ...)
{
    char buf[BUFSIZ] = {'\0'};
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, BUFSIZ, fmt, ap);
    va_end(ap);
    ocall_print_string(buf);
}

int sprintf(char* buf, const char *fmt, ...)
{
    va_list ap;
    int ret;
    va_start(ap, fmt);
    ret = vsnprintf(buf, BUFSIZ, fmt, ap);
    va_end(ap);
    return ret;
}

int snprintf(char* buf, size_t size, const char *fmt, ...)
{
    va_list ap;
    int ret;
    va_start(ap, fmt);
    ret = vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return ret;
}

double current_time(void)
{
    double curr;
    ocall_current_time(&curr);
    return curr;
}

int LowResTimer(void)
{
    int time;
    ocall_low_res_time(&time);
    return time;
}

size_t recv(int sockfd, void *buf, size_t len, int flags)
{
    size_t ret;
    int sgxStatus;
    sgxStatus = ocall_recv(&ret, sockfd, buf, len, flags);
    return ret;
}

size_t send(int sockfd, const void *buf, size_t len, int flags)
{
    size_t ret;
    int sgxStatus;
    sgxStatus = ocall_send(&ret, sockfd, buf, len, flags);
    return ret;
}


/* Mock enclave measurement (32 bytes) */
static const uint8_t ENCLAVE_HASH[32] = {
0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,
0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,
0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x20
};

void get_attestation(uint8_t* signature_out)
{
	const char SECRET_KEY[] = "AttestationKey12"; /* 16 bytes */

	for (int i = 0; i < 32; i++) {
		signature_out[i] = ENCLAVE_HASH[i] ^ SECRET_KEY[i % 16];
	}
}

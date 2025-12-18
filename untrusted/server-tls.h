#ifndef SERVER_TLS_H
#define SERVER_TLS_H

#include "sgx_urts.h"	 /* for enclave_id etc.*/
#include "Wolfssl_Enclave_u.h"   /* contains untrusted wrapper functions used to call enclave functions*/

int server_connect(sgx_enclave_id_t id);

#endif /* SERVER_TLS_H */

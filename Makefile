SGX_SDK ?= /opt/intel/sgxsdk
SGX_ARCH ?= x64
SGX_WOLFSSL_LIB ?= ./

SGX_MODE = SIM

all:
	$(MAKE) -ef sgx_u.mk all
	$(MAKE) -ef sgx_t.mk all

clean:
	$(MAKE) -ef sgx_u.mk clean
	$(MAKE) -ef sgx_t.mk clean


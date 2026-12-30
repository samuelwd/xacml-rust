/* Loaded into a process of ../module.rs. OpenSSL can't make a key, as when the
 * module is lost right after it was checked. */
#include <openssl/err.h>
#include <openssl/evp.h>

int EVP_PKEY_keygen(EVP_PKEY_CTX *context, EVP_PKEY **key) {
    ERR_raise(ERR_LIB_EVP, ERR_R_FETCH_FAILED);
    return 0;
}

/* Preloaded into a test process of ../module.rs. It replaces EVP_PKEY_keygen with a
 * function that always fails, as if the module had become unavailable right after
 * the checks. */
#include <openssl/err.h>
#include <openssl/evp.h>

int EVP_PKEY_keygen(EVP_PKEY_CTX *context, EVP_PKEY **key) {
    ERR_raise(ERR_LIB_EVP, ERR_R_FETCH_FAILED);
    return 0;
}

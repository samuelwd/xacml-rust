/* Preloaded into a test process of ../module.rs. It replaces getppid(), so that the
 * test can inspect and change the source of OpenSSL's random numbers, which the
 * openssl crate has no call for:
 *
 * - With RANDOM_WAY=method, getppid() calls RAND_set_rand_method with a function
 *   that fills the buffer with bytes of value 7, and returns 1 if that succeeds.
 * - Otherwise, getppid() returns whether the calling thread's private generator
 *   was used since the last call: 2 if it was, and 1 if it wasn't. Each call resets
 *   the generator to its uninstantiated state, and OpenSSL instantiates it again at
 *   its next use. If there is no such generator, or if it belongs to the FIPS
 *   module, getppid() returns 0 and changes nothing. */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>

static int sevens(unsigned char *out, int length) {
    memset(out, 7, (size_t)length);
    return 1;
}

static int is_ready(void) { return 1; }

static const RAND_METHOD METHOD = {NULL, sevens, NULL, NULL, sevens, is_ready};

pid_t getppid(void) {
    const char *way = getenv("RANDOM_WAY");
    if (way != NULL && strcmp(way, "method") == 0)
        return RAND_set_rand_method(&METHOD);
    EVP_RAND_CTX *generator = RAND_get0_private(NULL);
    if (generator == NULL)
        return 0;
    const OSSL_PROVIDER *from = EVP_RAND_get0_provider(EVP_RAND_CTX_get0_rand(generator));
    if (strcmp(OSSL_PROVIDER_get0_name(from), "fips") == 0)
        return 0;
    int asked = EVP_RAND_get_state(generator) == EVP_RAND_STATE_READY;
    EVP_RAND_uninstantiate(generator);
    return asked ? 2 : 1;
}

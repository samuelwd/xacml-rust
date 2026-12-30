/* Loaded into a process of ../module.rs. getppid() lets the test see and change
 * where OpenSSL takes the random numbers of the process from, for which the
 * openssl crate has no call:
 *
 * - With RANDOM_WAY=method, it does what a host could: it puts a function in their
 *   place, which always gives sevens.
 * - Otherwise it says whether the process's private generator has been asked
 *   since the last time: 2 if so, 1 if not, and 0 if that generator is the FIPS
 *   module's. It puts the generator back to where it begins, which the next one
 *   who asks it undoes. */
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

/* Preloaded into test processes of ../module.rs, where it replaces getppid(). It makes sure
 * that OpenSSL's general random number functions don't use the FIPS module.
 *
 * If SAYS isn't empty, getppid() sets a random number method that returns only zeros, as a
 * host program could. Otherwise, the configuration has selected a generator that returns an
 * error. The process aborts if RAND_priv_bytes() doesn't behave that way, because the test
 * would then prove nothing. */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include <openssl/rand.h>

static int zeros(unsigned char *out, int length) {
    memset(out, 0, (size_t)length);
    return 1;
}

static int is_ready(void) { return 1; }

static const RAND_METHOD method = {NULL, zeros, NULL, NULL, zeros, is_ready};

static void end(const char *why) {
    fprintf(stderr, "%s\n", why);
    abort();
}

pid_t getppid(void) {
    unsigned char byte = 1;
    const char *says = getenv("SAYS");
    if (says != NULL && says[0] != 0) {
        RAND_set_rand_method(&method);
        if (RAND_priv_bytes(&byte, 1) != 1 || byte != 0) end("the method isn't used");
    } else {
        if (RAND_priv_bytes(&byte, 1) == 1) end("the configuration isn't used");
    }
    return (pid_t)syscall(SYS_getppid);
}

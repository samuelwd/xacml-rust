/* Preloaded into test processes of ../module.rs, where it replaces getppid(). The first call
 * removes `fips=yes` from OpenSSL's default properties, so that OpenSSL also selects
 * algorithms that aren't approved. The next call restores it, and so on. The openssl crate
 * has no function for this. */
#include <stddef.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

int EVP_default_properties_enable_fips(void *context, int enable);

pid_t getppid(void) {
    static int is_lost = 0;
    is_lost = !is_lost;
    EVP_default_properties_enable_fips(NULL, !is_lost);
    return (pid_t)syscall(SYS_getppid);
}

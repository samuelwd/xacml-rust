/* Preloaded into a test process of ../module.rs. It replaces getppid(), so that the
 * test can remove `fips=yes` from the default properties, which the openssl crate
 * has no call for. Requests by name can then select algorithms that aren't
 * approved. */
#include <stddef.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

int EVP_default_properties_enable_fips(void *context, int enable);

pid_t getppid(void) {
    EVP_default_properties_enable_fips(NULL, 0);
    return (pid_t)syscall(SYS_getppid);
}

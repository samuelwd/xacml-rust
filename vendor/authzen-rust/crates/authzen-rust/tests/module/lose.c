/* Loaded into a process of ../module.rs. The first call of getppid() does what a
 * host must not do: it lets OpenSSL answer by name with algorithms that aren't
 * approved. The openssl crate has no call for that. */
#include <stddef.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

int EVP_default_properties_enable_fips(void *context, int enable);

pid_t getppid(void) {
    EVP_default_properties_enable_fips(NULL, 0);
    return (pid_t)syscall(SYS_getppid);
}

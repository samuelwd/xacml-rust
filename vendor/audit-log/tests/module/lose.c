/* Loaded into a process of ../module.rs. Each call of getppid() does what a host must
 * not do: the first lets OpenSSL answer by name with algorithms that aren't approved,
 * and the next takes that back. The openssl crate has no call for that. */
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

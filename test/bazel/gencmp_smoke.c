#include <stddef.h>
#include <genericCMPClient.h>
#include <credential_loading.h>

#if defined(USE_LIBCMP) || defined(GENCMP_NO_SECUTILS) || defined(GENCMP_NO_TLS)
# error "Unexpected gencmp feature selection"
#endif

int main(void)
{
    return CMPclient_init("gencmp_smoke", NULL) == CMP_OK ? 0 : 1;
}

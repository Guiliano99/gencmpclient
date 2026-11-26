#include <secutils/util/util.h>

#if defined(SECUTILS_USE_UTA) || defined(SECUTILS_USE_ICV) || defined(SECUTILS_NO_TLS)
# error "Unexpected libsecutils feature selection"
#endif

int main(void)
{
    return UTIL_atoint("42") == 42 ? 0 : 1;
}

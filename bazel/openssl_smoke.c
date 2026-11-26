#include <stddef.h>
#include <openssl/cmp.h>
#include <openssl/ssl.h>

int main(void)
{
    OSSL_CMP_CTX *cmp = OSSL_CMP_CTX_new(NULL, NULL);
    SSL_CTX *tls = SSL_CTX_new(TLS_method());
    int status = (cmp != NULL && tls != NULL) ? 0 : 1;

    SSL_CTX_free(tls);
    OSSL_CMP_CTX_free(cmp);
    return status;
}

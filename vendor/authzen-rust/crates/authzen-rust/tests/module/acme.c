/* An OpenSSL provider for the tests in ../module.rs. It plays a provider that a
 * host loads beside the FIPS module and whose algorithms also claim `fips=yes`.
 * Every key, digest, and MAC that it returns is 32 bytes of value 7. The
 * environment variable ACME selects what it offers:
 *
 * - "sha256": SHA-256
 * - "generate": Ed25519 keys, which it can generate but not import
 * - "ed25519": Ed25519 keys, which it can generate and import
 * - "hmac": HMAC keys and the HMAC operation */
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <stdlib.h>
#include <string.h>

#define SAYS "provider=acme,fips=yes"
#define F(id, function) {id, (void (*)(void))(function)}

static const unsigned char SEVENS[32] = {7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                                         7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7};

/* A table of functions has no types. So each function is declared here with
 * OpenSSL's type for it, and the compiler compares the definition with that. */
static OSSL_FUNC_provider_query_operation_fn query;
static OSSL_FUNC_digest_newctx_fn made_from;
static OSSL_FUNC_digest_init_fn digest_init;
static OSSL_FUNC_digest_update_fn update;
static OSSL_FUNC_digest_final_fn sevens;
static OSSL_FUNC_digest_get_params_fn digest_params;
static OSSL_FUNC_keymgmt_new_fn made_from;
static OSSL_FUNC_keymgmt_has_fn has;
static OSSL_FUNC_keymgmt_import_fn import;
static OSSL_FUNC_keymgmt_import_types_fn types;
static OSSL_FUNC_keymgmt_export_fn export;
static OSSL_FUNC_keymgmt_export_types_fn types;
static OSSL_FUNC_keymgmt_gen_init_fn generator;
static OSSL_FUNC_keymgmt_gen_fn generate;
static OSSL_FUNC_signature_newctx_fn signer;
static OSSL_FUNC_signature_digest_sign_init_fn sign_init;
static OSSL_FUNC_signature_digest_sign_update_fn update;
static OSSL_FUNC_signature_digest_sign_final_fn sevens;

/* Contexts and keys hold no data. Each is an allocation of one unused byte. */
static void *made(void) { return malloc(1); }
static void *made_from(void *from) { return made(); }
static void *signer(void *provider, const char *properties) { return made(); }

static int digest_init(void *context, const OSSL_PARAM params[]) { return 1; }
static int sign_init(void *context, const char *digest, void *key, const OSSL_PARAM params[]) {
    return 1;
}
static int update(void *context, const unsigned char *data, size_t length) { return 1; }
static int has(const void *key, int selection) { return 1; }
static int import(void *key, int selection, const OSSL_PARAM params[]) { return 1; }

static int sevens(void *context, unsigned char *out, size_t *length, size_t size) {
    *length = sizeof(SEVENS);
    if (out == NULL)
        return 1;
    if (size < sizeof(SEVENS))
        return 0;
    memcpy(out, SEVENS, sizeof(SEVENS));
    return 1;
}

static int digest_params(OSSL_PARAM params[]) {
    OSSL_PARAM *size = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_SIZE);
    OSSL_PARAM *block = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_BLOCK_SIZE);
    return (size == NULL || OSSL_PARAM_set_size_t(size, sizeof(SEVENS))) &&
           (block == NULL || OSSL_PARAM_set_size_t(block, 64));
}

static const OSSL_DISPATCH DIGEST[] = {
    F(OSSL_FUNC_DIGEST_NEWCTX, made_from), F(OSSL_FUNC_DIGEST_FREECTX, free),
    F(OSSL_FUNC_DIGEST_INIT, digest_init), F(OSSL_FUNC_DIGEST_UPDATE, update),
    F(OSSL_FUNC_DIGEST_FINAL, sevens),     F(OSSL_FUNC_DIGEST_GET_PARAMS, digest_params),
    {0, NULL}};

static void *generator(void *provider, int selection, const OSSL_PARAM params[]) {
    return made();
}
static void *generate(void *generator, OSSL_CALLBACK *callback, void *argument) { return made(); }

static const OSSL_PARAM *types(int selection) {
    static const OSSL_PARAM TYPES[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0), OSSL_PARAM_END};
    return TYPES;
}
static int export(void *key, int selection, OSSL_CALLBACK *callback, void *argument) {
    OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, (void *)SEVENS, sizeof(SEVENS)),
        OSSL_PARAM_END};
    return callback(params, argument);
}

#define KEYS                                                                                 \
    F(OSSL_FUNC_KEYMGMT_NEW, made_from), F(OSSL_FUNC_KEYMGMT_FREE, free),                    \
        F(OSSL_FUNC_KEYMGMT_HAS, has), F(OSSL_FUNC_KEYMGMT_EXPORT, export),                  \
        F(OSSL_FUNC_KEYMGMT_EXPORT_TYPES, types), F(OSSL_FUNC_KEYMGMT_GEN_INIT, generator),  \
        F(OSSL_FUNC_KEYMGMT_GEN, generate), F(OSSL_FUNC_KEYMGMT_GEN_CLEANUP, free)
static const OSSL_DISPATCH ONLY_MAKES[] = {KEYS, {0, NULL}};
static const OSSL_DISPATCH TAKES_IN[] = {KEYS, F(OSSL_FUNC_KEYMGMT_IMPORT, import),
                                         F(OSSL_FUNC_KEYMGMT_IMPORT_TYPES, types), {0, NULL}};

static const OSSL_DISPATCH MAC[] = {F(OSSL_FUNC_SIGNATURE_NEWCTX, signer),
                                    F(OSSL_FUNC_SIGNATURE_FREECTX, free),
                                    F(OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, sign_init),
                                    F(OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE, update),
                                    F(OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, sevens),
                                    {0, NULL}};

static const OSSL_ALGORITHM *query(void *provider, int operation, int *no_cache) {
    static const OSSL_ALGORITHM DIGESTS[] = {{"SHA2-256:SHA-256:SHA256", SAYS, DIGEST}, {0}};
    static const OSSL_ALGORITHM GENERATE[] = {{"ED25519", SAYS, ONLY_MAKES}, {0}};
    static const OSSL_ALGORITHM ED25519[] = {{"ED25519", SAYS, TAKES_IN}, {0}};
    static const OSSL_ALGORITHM HMAC[] = {{"HMAC", SAYS, TAKES_IN}, {0}};
    static const OSSL_ALGORITHM MACS[] = {{"HMAC", SAYS, MAC}, {0}};
    const char *offers = getenv("ACME");
    *no_cache = 0;
    if (offers == NULL)
        return NULL;
    if (operation == OSSL_OP_DIGEST && strcmp(offers, "sha256") == 0)
        return DIGESTS;
    if (operation == OSSL_OP_KEYMGMT && strcmp(offers, "generate") == 0)
        return GENERATE;
    if (operation == OSSL_OP_KEYMGMT && strcmp(offers, "ed25519") == 0)
        return ED25519;
    if (operation == OSSL_OP_KEYMGMT && strcmp(offers, "hmac") == 0)
        return HMAC;
    if (operation == OSSL_OP_SIGNATURE && strcmp(offers, "hmac") == 0)
        return MACS;
    return NULL;
}

int OSSL_provider_init(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out, void **provider) {
    static const OSSL_DISPATCH PROVIDER[] = {F(OSSL_FUNC_PROVIDER_QUERY_OPERATION, query),
                                             {0, NULL}};
    *out = PROVIDER;
    *provider = (void *)handle;
    return 1;
}

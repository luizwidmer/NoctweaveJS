#include <oqs/oqs.h>
#include <stddef.h>
#include <stdint.h>

#define NOCTWEAVE_OK 0
#define NOCTWEAVE_ERR_INVALID_ARGUMENT -1
#define NOCTWEAVE_ERR_UNAVAILABLE -2
#define NOCTWEAVE_ERR_CRYPTO -3
#define NOCTWEAVE_ERR_PROFILE_CONFLICT -4
#define NOCTWEAVE_MAX_SIGNED_MESSAGE_LENGTH (512u * 1024u)

enum noctweave_oqs_profile {
    NOCTWEAVE_PROFILE_768_65 = 0,
    NOCTWEAVE_PROFILE_1024_87 = 1
};

_Static_assert(OQS_KEM_ml_kem_768_length_public_key == 1184, "Unexpected ML-KEM-768 public-key length");
_Static_assert(OQS_KEM_ml_kem_768_length_secret_key == 2400, "Unexpected ML-KEM-768 secret-key length");
_Static_assert(OQS_KEM_ml_kem_768_length_ciphertext == 1088, "Unexpected ML-KEM-768 ciphertext length");
_Static_assert(OQS_KEM_ml_kem_768_length_shared_secret == 32, "Unexpected ML-KEM-768 shared-secret length");
_Static_assert(OQS_SIG_ml_dsa_65_length_public_key == 1952, "Unexpected ML-DSA-65 public-key length");
_Static_assert(OQS_SIG_ml_dsa_65_length_secret_key == 4032, "Unexpected ML-DSA-65 secret-key length");
_Static_assert(OQS_SIG_ml_dsa_65_length_signature == 3309, "Unexpected ML-DSA-65 signature length");
_Static_assert(OQS_KEM_ml_kem_1024_length_public_key == 1568, "Unexpected ML-KEM-1024 public-key length");
_Static_assert(OQS_KEM_ml_kem_1024_length_secret_key == 3168, "Unexpected ML-KEM-1024 secret-key length");
_Static_assert(OQS_KEM_ml_kem_1024_length_ciphertext == 1568, "Unexpected ML-KEM-1024 ciphertext length");
_Static_assert(OQS_KEM_ml_kem_1024_length_shared_secret == 32, "Unexpected ML-KEM-1024 shared-secret length");
_Static_assert(OQS_SIG_ml_dsa_87_length_public_key == 2592, "Unexpected ML-DSA-87 public-key length");
_Static_assert(OQS_SIG_ml_dsa_87_length_secret_key == 4896, "Unexpected ML-DSA-87 secret-key length");
_Static_assert(OQS_SIG_ml_dsa_87_length_signature == 4627, "Unexpected ML-DSA-87 signature length");

static OQS_KEM *noctweave_kem = NULL;
static OQS_SIG *noctweave_sig = NULL;
static int noctweave_profile = NOCTWEAVE_PROFILE_768_65;

int noctweave_oqs_init_profile(int profile) {
    const char *kem_algorithm;
    const char *signature_algorithm;
    switch (profile) {
        case NOCTWEAVE_PROFILE_768_65:
            kem_algorithm = OQS_KEM_alg_ml_kem_768;
            signature_algorithm = OQS_SIG_alg_ml_dsa_65;
            break;
        case NOCTWEAVE_PROFILE_1024_87:
            kem_algorithm = OQS_KEM_alg_ml_kem_1024;
            signature_algorithm = OQS_SIG_alg_ml_dsa_87;
            break;
        default:
            return NOCTWEAVE_ERR_INVALID_ARGUMENT;
    }

    if (noctweave_kem != NULL) {
        return noctweave_profile == profile ? NOCTWEAVE_OK : NOCTWEAVE_ERR_PROFILE_CONFLICT;
    }

    OQS_init();
    OQS_KEM *kem = OQS_KEM_new(kem_algorithm);
    OQS_SIG *sig = OQS_SIG_new(signature_algorithm);
    if (kem == NULL || sig == NULL) {
        OQS_KEM_free(kem);
        OQS_SIG_free(sig);
        return NOCTWEAVE_ERR_UNAVAILABLE;
    }

    noctweave_kem = kem;
    noctweave_sig = sig;
    noctweave_profile = profile;
    return NOCTWEAVE_OK;
}

int noctweave_oqs_init(void) {
    return noctweave_oqs_init_profile(NOCTWEAVE_PROFILE_768_65);
}

static int noctweave_require_init(void) {
    return noctweave_kem == NULL ? noctweave_oqs_init() : NOCTWEAVE_OK;
}

const char *noctweave_oqs_profile_json(void) {
    if (noctweave_profile == NOCTWEAVE_PROFILE_1024_87) {
        return "{\"kem\":{\"algorithm\":\"ML-KEM-1024\",\"publicKeyLength\":1568,\"secretKeyLength\":3168,\"ciphertextLength\":1568,\"sharedSecretLength\":32},\"signature\":{\"algorithm\":\"ML-DSA-87\",\"publicKeyLength\":2592,\"secretKeyLength\":4896,\"signatureLength\":4627}}";
    }
    return "{\"kem\":{\"algorithm\":\"ML-KEM-768\",\"publicKeyLength\":1184,\"secretKeyLength\":2400,\"ciphertextLength\":1088,\"sharedSecretLength\":32},\"signature\":{\"algorithm\":\"ML-DSA-65\",\"publicKeyLength\":1952,\"secretKeyLength\":4032,\"signatureLength\":3309}}";
}

int noctweave_kem_public_key_length(void) {
    return noctweave_kem == NULL ? OQS_KEM_ml_kem_768_length_public_key : noctweave_kem->length_public_key;
}

int noctweave_kem_secret_key_length(void) {
    return noctweave_kem == NULL ? OQS_KEM_ml_kem_768_length_secret_key : noctweave_kem->length_secret_key;
}

int noctweave_kem_ciphertext_length(void) {
    return noctweave_kem == NULL ? OQS_KEM_ml_kem_768_length_ciphertext : noctweave_kem->length_ciphertext;
}

int noctweave_kem_shared_secret_length(void) {
    return noctweave_kem == NULL ? OQS_KEM_ml_kem_768_length_shared_secret : noctweave_kem->length_shared_secret;
}

int noctweave_sig_public_key_length(void) {
    return noctweave_sig == NULL ? OQS_SIG_ml_dsa_65_length_public_key : noctweave_sig->length_public_key;
}

int noctweave_sig_secret_key_length(void) {
    return noctweave_sig == NULL ? OQS_SIG_ml_dsa_65_length_secret_key : noctweave_sig->length_secret_key;
}

int noctweave_sig_signature_length(void) {
    return noctweave_sig == NULL ? OQS_SIG_ml_dsa_65_length_signature : noctweave_sig->length_signature;
}

int noctweave_kem_keypair(uint8_t *public_key, uint8_t *secret_key) {
    if (public_key == NULL || secret_key == NULL) {
        return NOCTWEAVE_ERR_INVALID_ARGUMENT;
    }
    if (noctweave_require_init() != NOCTWEAVE_OK) {
        return NOCTWEAVE_ERR_UNAVAILABLE;
    }
    return OQS_KEM_keypair(noctweave_kem, public_key, secret_key) == OQS_SUCCESS
        ? NOCTWEAVE_OK
        : NOCTWEAVE_ERR_CRYPTO;
}

int noctweave_kem_encaps(
    uint8_t *ciphertext,
    uint8_t *shared_secret,
    const uint8_t *public_key,
    size_t public_key_len
) {
    if (
        ciphertext == NULL ||
        shared_secret == NULL ||
        public_key == NULL ||
        public_key_len != (size_t)noctweave_kem_public_key_length()
    ) {
        return NOCTWEAVE_ERR_INVALID_ARGUMENT;
    }
    if (noctweave_require_init() != NOCTWEAVE_OK) {
        return NOCTWEAVE_ERR_UNAVAILABLE;
    }
    return OQS_KEM_encaps(noctweave_kem, ciphertext, shared_secret, public_key) == OQS_SUCCESS
        ? NOCTWEAVE_OK
        : NOCTWEAVE_ERR_CRYPTO;
}

int noctweave_kem_decaps(
    uint8_t *shared_secret,
    const uint8_t *ciphertext,
    size_t ciphertext_len,
    const uint8_t *secret_key,
    size_t secret_key_len
) {
    if (
        shared_secret == NULL ||
        ciphertext == NULL ||
        secret_key == NULL ||
        ciphertext_len != (size_t)noctweave_kem_ciphertext_length() ||
        secret_key_len != (size_t)noctweave_kem_secret_key_length()
    ) {
        return NOCTWEAVE_ERR_INVALID_ARGUMENT;
    }
    if (noctweave_require_init() != NOCTWEAVE_OK) {
        return NOCTWEAVE_ERR_UNAVAILABLE;
    }
    return OQS_KEM_decaps(noctweave_kem, shared_secret, ciphertext, secret_key) == OQS_SUCCESS
        ? NOCTWEAVE_OK
        : NOCTWEAVE_ERR_CRYPTO;
}

int noctweave_sig_keypair(uint8_t *public_key, uint8_t *secret_key) {
    if (public_key == NULL || secret_key == NULL) {
        return NOCTWEAVE_ERR_INVALID_ARGUMENT;
    }
    if (noctweave_require_init() != NOCTWEAVE_OK) {
        return NOCTWEAVE_ERR_UNAVAILABLE;
    }
    return OQS_SIG_keypair(noctweave_sig, public_key, secret_key) == OQS_SUCCESS
        ? NOCTWEAVE_OK
        : NOCTWEAVE_ERR_CRYPTO;
}

int noctweave_sig_sign(
    uint8_t *signature,
    size_t *signature_len,
    const uint8_t *message,
    size_t message_len,
    const uint8_t *secret_key,
    size_t secret_key_len
) {
    if (
        signature == NULL ||
        signature_len == NULL ||
        message == NULL ||
        secret_key == NULL ||
        message_len > NOCTWEAVE_MAX_SIGNED_MESSAGE_LENGTH ||
        secret_key_len != (size_t)noctweave_sig_secret_key_length()
    ) {
        return NOCTWEAVE_ERR_INVALID_ARGUMENT;
    }
    if (noctweave_require_init() != NOCTWEAVE_OK) {
        return NOCTWEAVE_ERR_UNAVAILABLE;
    }
    return OQS_SIG_sign(noctweave_sig, signature, signature_len, message, message_len, secret_key) == OQS_SUCCESS
        ? NOCTWEAVE_OK
        : NOCTWEAVE_ERR_CRYPTO;
}

int noctweave_sig_verify(
    const uint8_t *message,
    size_t message_len,
    const uint8_t *signature,
    size_t signature_len,
    const uint8_t *public_key,
    size_t public_key_len
) {
    if (
        message == NULL ||
        signature == NULL ||
        public_key == NULL ||
        message_len > NOCTWEAVE_MAX_SIGNED_MESSAGE_LENGTH ||
        signature_len != (size_t)noctweave_sig_signature_length() ||
        public_key_len != (size_t)noctweave_sig_public_key_length()
    ) {
        return NOCTWEAVE_ERR_INVALID_ARGUMENT;
    }
    if (noctweave_require_init() != NOCTWEAVE_OK) {
        return NOCTWEAVE_ERR_UNAVAILABLE;
    }
    return OQS_SIG_verify(noctweave_sig, message, message_len, signature, signature_len, public_key) == OQS_SUCCESS
        ? NOCTWEAVE_OK
        : NOCTWEAVE_ERR_CRYPTO;
}

void noctweave_memzero(uint8_t *ptr, size_t len) {
    if (ptr == NULL) {
        return;
    }
    volatile uint8_t *volatile_ptr = ptr;
    while (len > 0) {
        *volatile_ptr++ = 0;
        len--;
    }
}

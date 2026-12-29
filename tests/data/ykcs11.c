/* A stand-in for Yubico's module (YKCS11) with a YubiKey for every token of SoftHSM. It follows the
 * rules of the original's source (ykcs11.c, objects.c, token.c of yubico-piv-tool):
 *  - keys and certificates are written only after a login as SO, with the management key, or
 *    with the PIN if PROTECTED is defined; the objects stay visible then;
 *  - the ID is the slot, 1 to 25; what was in it is overwritten without a word;
 *  - a new key gets a placeholder certificate, and one that attests it with CKA_TOKEN false;
 *  - an RSA key is refused if it comes with its modulus or private exponent, and public keys
 *    are refused altogether;
 *  - for Ed25519 the curve is given by its name, not by its OID. */
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>
typedef unsigned long U;
typedef unsigned char B;
typedef struct { U type; void *value; U length; } A;
#define KEY "010203040506070801020304050607080102030405060708"
#ifndef MINOR
#define MINOR 71
#endif
static void *list[69], *real[69];
/* What the module knows of one YubiKey */
static struct { U slot; int role /* 0 nobody, 1 user, 2 SO */, sessions; char pin[64]; U length; } keys[8], *key;
#define role key->role
#define user_pin key->pin
#define user_length key->length

#define R(n, types) ((U (*) types)real[n])

static void in_slot(U slot) {
    for (key = keys; key->sessions && key->slot != slot; key++);
    key->slot = slot;
}

static void of(U session) {
    U info[4] = { 0 };
    R(16, (U, U *))(session, info);
    in_slot(info[0]);
}

static U open_session(U slot, U flags, void *a, void *b, U *session) {
    U result = R(13, (U, U, void *, void *, U *))(slot, flags, a, b, session);
    if (!result) { in_slot(slot); if (!key->sessions++) role = 0; }
    return result;
}

static U close_session(U session) {
    of(session);
    key->sessions--;
    return R(14, (U))(session);
}

static A *find(A *t, U n, U type) {
    for (U i = 0; i < n; i++) if (t[i].type == type) return t + i;
    return 0;
}

static U login(U session, U user, char *pin, U length) {
    of(session);
    if (user == 2) return R(19, (U, U, char *, U))(session, user, pin, length);
    if (role) return role == (user == 0 ? 2 : 1) ? 0x100 : 0x104;
    if (user == 0) {
        if (length == strlen(KEY)) {
            if (memcmp(pin, KEY, length)) return 0xA0;
        } else {
#ifdef PROTECTED
            if (length != user_length || memcmp(pin, user_pin, length)) return 0xA0;
#else
            return 0x102;
#endif
        }
        U result = R(19, (U, U, char *, U))(session, 1, user_pin, user_length);
        if (!result) role = 2;
        return result;
    }
    U result = R(19, (U, U, char *, U))(session, 1, pin, length);
    if (!result) { role = 1; memcpy(user_pin, pin, length); user_length = length; }
    return result;
}

static U logout(U session) {
    of(session);
    role = 0;
    return R(20, (U))(session);
}

static U session_info(U session, U *info) {
    U result = R(16, (U, U *))(session, info);
    if (!result) { in_slot(info[0]); if (role == 2) info[1] = 4; }
    return result;
}

static U token_info(U slot, B *info) {
    U result = R(7, (U, B *))(slot, info);
    if (!result) { info[186] = 5; info[187] = MINOR; }
    /* Another YubiKey in the same reader */
    if (!result && getenv("YKCS11_SWAPPED")) memcpy(info + 80, "87654321        ", 16);
    return result;
}

static void clear(U session, B id, int certificates_only) {
    U class = 1, found[16], n = 0;
    A wanted[] = { { 0x102, &id, 1 }, { 0, &class, sizeof class } };
    if (R(27, (U, A *, U))(session, wanted, certificates_only ? 2 : 1)) return;
    R(28, (U, U *, U, U *))(session, found, 16, &n);
    R(29, (U))(session);
    for (U i = 0; i < n; i++) R(23, (U, U))(session, found[i]);
}

/* DER, written from the end to the front */
static B der[2048];
static U at;
static void put(const void *data, U n) { at -= n; memcpy(der + at, data, n); }
static void head(B tag, U end) {
    U n = end - at;
    B h[4] = { tag, 0x82, n >> 8, n };
    if (n < 128) { h[1] = n; put(h, 2); } else put(h, 4);
}
static void name(const char *text) {
    U end = at;
    put(text, strlen(text)); head(0x0c, end); put("\x06\x03\x55\x04\x03", 5); head(0x30, end); head(0x31, end); head(0x30, end);
}

static U certificate(U session, U public, B id, const char *subject, B on_token) {
    static B number[600];
    static const char algorithm[] = "\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
    A point = { 0x181, number, sizeof number }, modulus = { 0x120, number, sizeof number };
    at = sizeof der;
    U end = at;
    put("\x03\x09\x00\x30\x06\x02\x01\x01\x02\x01\x01", 11);
    put(algorithm, 12);
    U body = at;
    if (!R(25, (U, U, A *, U))(session, public, &point, 1) && point.length == 67) {
        put(number + 2, 65);
        put("\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00", 26);
    } else if (point.length == 34) {
        put(number + 2, 32);
        put("\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00", 12);
    } else if (!R(25, (U, U, A *, U))(session, public, &modulus, 1) && modulus.length == 256) {
        put("\x02\x03\x01\x00\x01", 5);
        put(number, 256);
        put("\x30\x82\x01\x22\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00\x03\x82\x01\x0f\x00\x30\x82\x01\x0a\x02\x82\x01\x01\x00", 33);
    } else return 0x30;
    name(subject);
    put("\x30\x1e\x17\x0d" "261227120000Z" "\x17\x0d" "261227120000Z", 32);
    name(subject);
    put(algorithm, 12);
    put("\xa0\x03\x02\x01\x02\x02\x01\x00", 8);
    head(0x30, body);
    head(0x30, end);
    U class = 1, type = 0, made;
    B no = 0;
    A t[] = { { 0, &class, sizeof class }, { 0x80, &type, sizeof type }, { 1, &on_token, 1 }, { 2, &no, 1 }, { 0x102, &id, 1 },
        { 3, (void *)subject, strlen(subject) }, { 0x101, (void *)"\x30\x00", 2 }, { 0x11, der + at, sizeof der - at } };
    return R(21, (U, A *, U, U *))(session, t, 8, &made);
}

static U generate(U session, void *mechanism, A *public, U n, A *private, U m, U *public_key, U *private_key) {
    of(session);
    static const char hex[] = "0123456789abcdef";
    A *id = find(public, n, 0x102);
    if (!id || id->length != 1 || !*(B *)id->value || *(B *)id->value > 25) return 0xD0;
    if (role != 2) return 0x103;
    if (*(U *)mechanism == 0x1055) {
        A *curve = find(public, n, 0x180);
        if (!curve || curve->length != 14 || memcmp(curve->value, "\x13\x0c" "edwards25519", 14)) return 0x13;
        /* SoftHSM knows only the OID. */
        curve->value = "\x06\x03\x2b\x65\x70";
        curve->length = 5;
    }
    B slot = *(B *)id->value, piv = slot < 3 ? 0x98 + 2 * slot : slot == 3 ? 0x9d : slot == 4 ? 0x9e : 0x82 + slot - 5;
    clear(session, slot, 0);
    U result = R(60, (U, void *, A *, U, A *, U, U *, U *))(session, mechanism, public, n, private, m, public_key, private_key);
    if (result) return result;
    char text[] = "YubiKey PIV Slot 00";
    text[17] = hex[piv >> 4]; text[18] = hex[piv & 15];
    result = certificate(session, *public_key, slot, text, 1);
    return result ? result : certificate(session, *public_key, slot, "YubiKey PIV Attestation", 0);
}

static U create(U session, A *t, U n, U *object) {
    of(session);
    A *class = find(t, n, 0), *id = find(t, n, 0x102);
    if (!class || *(U *)class->value == 2) return 0x13;
    if (!id || id->length != 1 || !*(B *)id->value || *(B *)id->value > 25) return 0xD0;
    if (*(U *)class->value == 1) {
        if (role != 2) return 0x103;
        clear(session, *(B *)id->value, 1);
        return R(21, (U, A *, U, U *))(session, t, n, object);
    }
    A *p = find(t, n, 0x124), *q = find(t, n, 0x125), *e = find(t, n, 0x122);
    if (find(t, n, 0x120) || find(t, n, 0x123)) return 0x12;
    if (!p || !q || !e) return 0xD0;
    if (role != 2) return 0x103;
    clear(session, *(B *)id->value, 0);
    /* SoftHSM wants the modulus, and any private exponent: it computes with the primes. */
    static B modulus[1024];
    U size = p->length + q->length;
    memset(modulus, 0, sizeof modulus);
    for (long i = p->length - 1; i >= 0; i--) {
        U carry = 0;
        for (long j = q->length - 1; j >= 0; j--) {
            U v = modulus[i + j + 1] + (U)((B *)p->value)[i] * ((B *)q->value)[j] + carry;
            modulus[i + j + 1] = v; carry = v >> 8;
        }
        modulus[i] += carry;
    }
    A all[32];
    memcpy(all, t, n * sizeof *t);
    all[n] = (A){ 0x120, modulus, size };
    all[n + 1] = (A){ 0x123, find(t, n, 0x126)->value, find(t, n, 0x126)->length };
    U result = R(21, (U, A *, U, U *))(session, all, n + 2, object);
    if (result) return result;
    U public = 2, rsa = 0, made;
    B yes = 1, no = 0;
    A half[] = { { 0, &public, sizeof public }, { 0x100, &rsa, sizeof rsa }, { 1, &yes, 1 }, { 2, &no, 1 }, *id, { 0x120, modulus, size }, *e };
    return R(21, (U, A *, U, U *))(session, half, 7, &made);
}

static U refuse_so(U session, U object) { of(session); return role == 2 ? R(23, (U, U))(session, object) : 0x103; }

U C_GetFunctionList(void ***out) {
    void **functions;
    void *module = dlopen(MODULE, RTLD_NOW);
    if (!module) return 5;
    ((U (*)(void ***))dlsym(module, "C_GetFunctionList"))(&functions);
    memcpy(real, functions, sizeof real);
    memcpy(list, functions, sizeof list);
    list[13] = (void *)open_session;
    list[14] = (void *)close_session;
    list[7] = (void *)token_info;
    list[16] = (void *)session_info;
    list[19] = (void *)login;
    list[20] = (void *)logout;
    list[21] = (void *)create;
    list[23] = (void *)refuse_so;
    list[60] = (void *)generate;
    *out = list;
    return 0;
}

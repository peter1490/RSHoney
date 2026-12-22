/*
 * kref: MIT libkrb5 as an independent reference for rsh-proto-kerberos tests.
 *
 *   kref prf ETYPE KEYHEX INPUTHEX
 *   kref cf2 ETYPE1 KEY1HEX ETYPE2 KEY2HEX PEPPER1 PEPPER2
 *   kref verify-pac CCACHE SERVER ETYPE KEYHEX PRIVSVR_ETYPE PRIVSVR_KEYHEX PACFILE
 *   kref set-password CLIENT PASSWORD TARGET NEWPASSWORD
 *
 * verify-pac reads the ticket for SERVER from CCACHE, decrypts it with the service key, checks
 * the PAC the way an MIT KDC does (server, KDC, ticket and full checksums, then the client name
 * and authtime) and writes the raw PAC to PACFILE.
 *
 * set-password asks for a kadmin/changepw ticket as CLIENT and sets the password of TARGET
 * through krb5_set_password (RFC 3244 version 0xFF80, which kpasswd(1) cannot send).
 */
#include <krb5.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

krb5_error_code krb5_decrypt_tkt_part(krb5_context, const krb5_keyblock *, krb5_ticket *);

static krb5_context ctx;

static void fail(const char *what, krb5_error_code code) {
    const char *msg = krb5_get_error_message(ctx, code);
    printf("error: %s: %s (%ld)\n", what, msg, (long)code);
    exit(1);
}

#define CHECK(what, call)                      \
    do {                                       \
        krb5_error_code c__ = (call);          \
        if (c__) fail(what, c__);              \
    } while (0)

static unsigned char *unhex(const char *s, size_t *len) {
    size_t n = strlen(s) / 2;
    unsigned char *out = calloc(n + 1, 1);
    for (size_t i = 0; i < n; i++) {
        unsigned int b;
        sscanf(s + 2 * i, "%2x", &b);
        out[i] = (unsigned char)b;
    }
    *len = n;
    return out;
}

static void puthex(const unsigned char *d, size_t n) {
    for (size_t i = 0; i < n; i++) printf("%02x", d[i]);
    printf("\n");
}

static krb5_keyblock keyblock(const char *etype, const char *hex) {
    krb5_keyblock k;
    size_t len;
    memset(&k, 0, sizeof(k));
    k.enctype = atoi(etype);
    k.contents = unhex(hex, &len);
    k.length = (unsigned int)len;
    return k;
}

static int cmd_prf(char **argv) {
    krb5_keyblock k = keyblock(argv[0], argv[1]);
    size_t inlen, outlen;
    unsigned char *in = unhex(argv[2], &inlen);
    krb5_data input = {0, (unsigned int)inlen, (char *)in};
    CHECK("prf length", krb5_c_prf_length(ctx, k.enctype, &outlen));
    krb5_data output = {0, (unsigned int)outlen, malloc(outlen)};
    CHECK("prf", krb5_c_prf(ctx, &k, &input, &output));
    puthex((unsigned char *)output.data, output.length);
    return 0;
}

static int cmd_cf2(char **argv) {
    krb5_keyblock k1 = keyblock(argv[0], argv[1]);
    krb5_keyblock k2 = keyblock(argv[2], argv[3]);
    krb5_keyblock *out;
    CHECK("cf2", krb5_c_fx_cf2_simple(ctx, &k1, argv[4], &k2, argv[5], &out));
    printf("%d ", out->enctype);
    puthex(out->contents, out->length);
    return 0;
}

static int cmd_verify_pac(char **argv) {
    const char *ccache_name = argv[0];
    krb5_keyblock server_key = keyblock(argv[2], argv[3]);
    krb5_keyblock privsvr_key = keyblock(argv[4], argv[5]);
    krb5_principal server;
    CHECK("server name", krb5_parse_name(ctx, argv[1], &server));
    krb5_ccache cc;
    CHECK("ccache", krb5_cc_resolve(ctx, ccache_name, &cc));
    krb5_cc_cursor cur;
    CHECK("ccache cursor", krb5_cc_start_seq_get(ctx, cc, &cur));
    krb5_creds creds;
    int found = 0;
    while (!krb5_cc_next_cred(ctx, cc, &cur, &creds)) {
        if (krb5_principal_compare(ctx, creds.server, server)) {
            found = 1;
            break;
        }
    }
    if (!found) {
        printf("error: no ticket for %s in the cache\n", argv[1]);
        return 1;
    }
    krb5_ticket *ticket;
    CHECK("decode ticket", krb5_decode_ticket(&creds.ticket, &ticket));
    CHECK("decrypt ticket", krb5_decrypt_tkt_part(ctx, &server_key, ticket));
    krb5_enc_tkt_part *enc = ticket->enc_part2;

    krb5_authdata **found_ad = NULL;
    CHECK("find authdata", krb5_find_authdata(ctx, enc->authorization_data, NULL,
                                              KRB5_AUTHDATA_WIN2K_PAC, &found_ad));
    if (!found_ad || !found_ad[0]) {
        printf("error: the ticket carries no PAC\n");
        return 1;
    }
    FILE *f = fopen(argv[6], "wb");
    if (!f || fwrite(found_ad[0]->contents, 1, found_ad[0]->length, f) != found_ad[0]->length) {
        printf("error: cannot write the PAC\n");
        return 1;
    }
    fclose(f);

    krb5_pac pac = NULL;
    CHECK("krb5_kdc_verify_ticket",
          krb5_kdc_verify_ticket(ctx, enc, ticket->server, &server_key, &privsvr_key, &pac));
    if (!pac) {
        printf("error: MIT found no PAC\n");
        return 1;
    }
    CHECK("krb5_pac_verify", krb5_pac_verify(ctx, pac, enc->times.authtime, enc->client,
                                             &server_key, &privsvr_key));
    size_t n;
    krb5_ui_4 *types;
    CHECK("pac types", krb5_pac_get_types(ctx, pac, &n, &types));
    printf("types:");
    for (size_t i = 0; i < n; i++) printf(" %u", types[i]);
    printf("\nPAC-VERIFIED\n");
    return 0;
}

static int cmd_set_password(char **argv) {
    krb5_principal client, target;
    CHECK("client name", krb5_parse_name(ctx, argv[0], &client));
    CHECK("target name", krb5_parse_name(ctx, argv[2], &target));
    krb5_creds creds;
    memset(&creds, 0, sizeof(creds));
    CHECK("changepw ticket", krb5_get_init_creds_password(ctx, &creds, client, argv[1], NULL, NULL,
                                                          0, "kadmin/changepw", NULL));
    int code = -1;
    krb5_data code_string = {0, 0, NULL}, result = {0, 0, NULL};
    CHECK("set password",
          krb5_set_password(ctx, &creds, argv[3], target, &code, &code_string, &result));
    printf("result: %d [%.*s] [%.*s]\n", code, (int)code_string.length,
           code_string.data ? code_string.data : "", (int)result.length,
           result.data ? result.data : "");
    return code == 0 ? 0 : 1;
}

int main(int argc, char **argv) {
    CHECK("context", krb5_init_context(&ctx));
    if (argc == 5 && !strcmp(argv[1], "prf")) return cmd_prf(argv + 2);
    if (argc == 8 && !strcmp(argv[1], "cf2")) return cmd_cf2(argv + 2);
    if (argc == 9 && !strcmp(argv[1], "verify-pac")) return cmd_verify_pac(argv + 2);
    if (argc == 6 && !strcmp(argv[1], "set-password")) return cmd_set_password(argv + 2);
    fprintf(stderr, "usage: kref prf|cf2|verify-pac|set-password ...\n");
    return 2;
}

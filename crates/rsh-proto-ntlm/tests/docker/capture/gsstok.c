/* Prints, in hexadecimal, the first token of gss_init_sec_context for a host-based service
 * with the mechanism named on the command line (krb5 or spnego). */
#include <gssapi/gssapi.h>
#include <gssapi/gssapi_krb5.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    static gss_OID_desc spnego = {6, (void *)"\x2b\x06\x01\x05\x05\x02"};
    OM_uint32 major, minor;
    gss_buffer_desc name_buf, out = GSS_C_EMPTY_BUFFER;
    gss_name_t target;
    gss_ctx_id_t ctx = GSS_C_NO_CONTEXT;
    size_t i;

    if (argc != 3)
        return 2;
    name_buf.value = argv[2];
    name_buf.length = strlen(argv[2]);
    major = gss_import_name(&minor, &name_buf, GSS_C_NT_HOSTBASED_SERVICE, &target);
    if (GSS_ERROR(major))
        return 1;
    major = gss_init_sec_context(&minor, GSS_C_NO_CREDENTIAL, &ctx, target,
                                 strcmp(argv[1], "spnego") == 0 ? &spnego
                                                                : (gss_OID)gss_mech_krb5,
                                 GSS_C_MUTUAL_FLAG | GSS_C_INTEG_FLAG, 0,
                                 GSS_C_NO_CHANNEL_BINDINGS, GSS_C_NO_BUFFER, NULL, &out,
                                 NULL, NULL);
    if (GSS_ERROR(major)) {
        fprintf(stderr, "gss_init_sec_context: %u/%u\n", major, minor);
        return 1;
    }
    for (i = 0; i < out.length; i++)
        printf("%02x", ((unsigned char *)out.value)[i]);
    printf("\n");
    return 0;
}

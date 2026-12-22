/*
 * A minimal libfreerdp client that asks for RDSTLS. xfreerdp only does so after a server
 * redirection; this sets what a redirection would have set and connects.
 *
 *   rdstls-client HOST PORT USER DOMAIN GUID PASSWORD-BLOB-HEX
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <freerdp/freerdp.h>
#include <freerdp/settings.h>

static size_t unhex(const char* hex, BYTE* out, size_t max)
{
	size_t n = 0;
	for (; hex[0] && hex[1] && n < max; hex += 2)
	{
		unsigned v = 0;
		if (sscanf(hex, "%2x", &v) != 1)
			break;
		out[n++] = (BYTE)v;
	}
	return n;
}

int main(int argc, char** argv)
{
	if (argc < 7)
		return 2;
	freerdp* instance = freerdp_new();
	if (!instance || !freerdp_context_new(instance))
		return 2;
	rdpSettings* s = instance->context->settings;
	BOOL ok = TRUE;
	ok &= freerdp_settings_set_string(s, FreeRDP_ServerHostname, argv[1]);
	ok &= freerdp_settings_set_uint32(s, FreeRDP_ServerPort, (UINT32)atoi(argv[2]));
	ok &= freerdp_settings_set_bool(s, FreeRDP_RdstlsSecurity, TRUE);
	ok &= freerdp_settings_set_bool(s, FreeRDP_NlaSecurity, FALSE);
	ok &= freerdp_settings_set_bool(s, FreeRDP_TlsSecurity, FALSE);
	ok &= freerdp_settings_set_bool(s, FreeRDP_RdpSecurity, FALSE);
	ok &= freerdp_settings_set_bool(s, FreeRDP_IgnoreCertificate, TRUE);
	ok &= freerdp_settings_set_bool(s, FreeRDP_AuthenticationOnly, TRUE);

	static BYTE blob[4096];
	static WCHAR guid[128];
	ok &= freerdp_settings_set_string(s, FreeRDP_Username, argv[3]);
	ok &= freerdp_settings_set_string(s, FreeRDP_Domain, argv[4]);
	size_t units = strlen(argv[5]);
	if (units >= sizeof(guid) / sizeof(guid[0]))
		return 2;
	for (size_t i = 0; i <= units; i++)
		guid[i] = (WCHAR)argv[5][i];
	ok &= freerdp_settings_set_pointer_len(s, FreeRDP_RedirectionGuid, (const BYTE*)guid,
	                                       (units + 1) * sizeof(WCHAR));
	const size_t n = unhex(argv[6], blob, sizeof(blob));
	ok &= freerdp_settings_set_pointer_len(s, FreeRDP_RedirectionPassword, blob, n);
	ok &= freerdp_settings_set_uint32(s, FreeRDP_RedirectionFlags,
	                                  0x00004000 /* LB_PASSWORD_IS_PK_ENCRYPTED */);
	if (!ok)
	{
		fprintf(stderr, "a setting was refused\n");
		return 2;
	}
	const BOOL connected = freerdp_connect(instance);
	const UINT32 error = freerdp_get_last_error(instance->context);
	printf("connected=%d error=0x%08X %s\n", connected, error, freerdp_get_last_error_name(error));
	freerdp_disconnect(instance);
	freerdp_context_free(instance);
	freerdp_free(instance);
	return 0;
}

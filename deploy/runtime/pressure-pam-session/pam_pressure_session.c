#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <security/pam_appl.h>
#include <security/pam_modules.h>

#include "auth_record.h"

#define PRESSURE_PAM_SERVICE "garm-pressure-ssh"

static int valid_account(const char *name)
{
	size_t i;
	if (name == NULL)
		return 0;
	for (i = 0; i <= 32; ++i) {
		unsigned char c = (unsigned char)name[i];
		if (c == '\0')
			return i > 0;
		if (!((c >= 'a' && c <= 'z') ||
		      (i > 0 && ((c >= '0' && c <= '9') || c == '-' || c == '_'))))
			return 0;
	}
	return 0;
}

/* No broker exists in this source stage. Even the exact accepted PAM-handle
 * record cannot authorize a grant, operation, or descriptor handoff. */
PAM_EXTERN int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	const void *service = NULL, *user = NULL;
	const char *record;
	(void)flags;
	if (pamh == NULL || pam_get_item(pamh, PAM_SERVICE, &service) != PAM_SUCCESS || service == NULL)
		return PAM_SESSION_ERR;
	if (strcmp(service, PRESSURE_PAM_SERVICE) != 0)
		return PAM_IGNORE;
	/* Future protected PAM stack supplies exactly account and raw-key
	 * SPKI pin, never process environment or an arbitrary path. */
	if (geteuid() != 0 || argc != 2 || argv == NULL || !valid_account(argv[0]) ||
	    pam_get_item(pamh, PAM_USER, &user) != PAM_SUCCESS || user == NULL ||
	    strcmp(user, argv[0]) != 0)
		return PAM_PERM_DENIED;
	record = pam_getenv(pamh, "SSH_AUTH_INFO_0");
	if (!garm_pressure_auth_record_matches(record, argv[1]))
		return PAM_PERM_DENIED;
	return PAM_SESSION_ERR;
}

PAM_EXTERN int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)pamh;
	(void)flags;
	(void)argc;
	(void)argv;
	/* No state was created and there is nothing to revoke yet. */
	return PAM_IGNORE;
}

#ifndef GARM_PRESSURE_PAM_AUTH_RECORD_H
#define GARM_PRESSURE_PAM_AUTH_RECORD_H

/* A syntax + public-key match, not a process/session proof or grant.
 * Both inputs are C strings; only fixed small lengths are read. */
int garm_pressure_auth_record_matches(const char *record, const char *expected_spki);

#endif

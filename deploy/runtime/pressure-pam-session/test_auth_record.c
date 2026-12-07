#include "auth_record.h"

#include <stdio.h>
#include <string.h>

#define BLOB "AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g"
#define RECORD "publickey ssh-ed25519 " BLOB "\n"
#define PIN "b570e91749359b37ded3a5db7d05f6e00e91c19144822370cbed215005027e96"

int main(void)
{
	static const char *const bad[] = {
		NULL, "", "publickey ssh-ed25519 " BLOB, "publickey ssh-ed25519 " BLOB "\r\n",
		"publickey ssh-ed25519 " BLOB "\npublickey ssh-ed25519 " BLOB "\n",
		"publickey ssh-ed25519 " BLOB " comment\n",
		"publickey ssh-ed25519-cert-v01@openssh.com " BLOB "\n",
		"publickey/partial ssh-ed25519 " BLOB "\n",
		"none ssh-ed25519 " BLOB "\n", "publickey\tssh-ed25519 " BLOB "\n",
		"publickey ssh-ed25519 A=AAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g\n",
		"publickey ssh-ed25519 AABAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g\n",
		"publickey ssh-ed25519 A_AAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g\n"
	};
	static const char *const bad_pins[] = {
		NULL, "", "b570e91749359b37ded3a5db7d05f6e00e91c19144822370cbed215005027e97",
		"B570e91749359b37ded3a5db7d05f6e00e91c19144822370cbed215005027e96",
		"0000000000000000000000000000000000000000000000000000000000000000", PIN "\n"
	};
	size_t i;
	char mutated[] = RECORD;
	if (!garm_pressure_auth_record_matches(RECORD, PIN)) {
		fputs("canonical Ed25519 SPKI mismatch\n", stderr);
		return 1;
	}
	for (i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
		if (garm_pressure_auth_record_matches(bad[i], PIN))
			return 2;
	for (i = 0; i < sizeof(bad_pins) / sizeof(bad_pins[0]); ++i)
		if (garm_pressure_auth_record_matches(RECORD, bad_pins[i]))
			return 3;
	/* Change every byte independently, including method/wire/line ending. */
	for (i = 0; i < sizeof(mutated) - 1; ++i) {
		mutated[i] ^= 1;
		if (garm_pressure_auth_record_matches(mutated, PIN))
			return 4;
		mutated[i] ^= 1;
	}
	puts("strict authentication-record fixtures passed");
	return 0;
}

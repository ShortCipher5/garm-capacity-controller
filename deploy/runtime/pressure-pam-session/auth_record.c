#include "auth_record.h"

#include <stddef.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/sha.h>

static size_t bounded_len(const char *s, size_t limit)
{
	size_t n = 0;
	if (s == NULL)
		return limit;
	while (n < limit && s[n] != '\0')
		++n;
	return n;
}

static int lowercase_nibble(unsigned char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	return -1;
}

int garm_pressure_auth_record_matches(const char *record, const char *expected_spki)
{
	static const char prefix[] = "publickey ssh-ed25519 ";
	/* RFC 8709 SSH public-key blob: string algorithm, string 32-byte key. */
	static const unsigned char wire_prefix[] = {
		0, 0, 0, 11, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9',
		0, 0, 0, 32
	};
	/* RFC 8410 Ed25519 SPKI: SEQUENCE, OID without params, BIT STRING. */
	unsigned char spki[44] = {
		0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
	};
	enum { wire_len = 51, b64_len = 68, record_len = sizeof(prefix) - 1 + b64_len + 1 };
	unsigned char wire[wire_len], encoded[b64_len + 1], digest[SHA256_DIGEST_LENGTH];
	unsigned char expected[SHA256_DIGEST_LENGTH], nonzero = 0;
	const unsigned char *b64;
	size_t i;

	if (bounded_len(record, record_len + 1) != record_len ||
	    bounded_len(expected_spki, 2 * SHA256_DIGEST_LENGTH + 1) != 2 * SHA256_DIGEST_LENGTH ||
	    memcmp(record, prefix, sizeof(prefix) - 1) != 0 ||
	    record[record_len - 1] != '\n')
		return 0;
	for (i = 0; i < sizeof(expected); ++i) {
		int hi = lowercase_nibble((unsigned char)expected_spki[2 * i]);
		int lo = lowercase_nibble((unsigned char)expected_spki[2 * i + 1]);
		if (hi < 0 || lo < 0)
			return 0;
		expected[i] = (unsigned char)((hi << 4) | lo);
		nonzero |= expected[i];
	}
	if (nonzero == 0)
		return 0;

	b64 = (const unsigned char *)record + sizeof(prefix) - 1;
	for (i = 0; i < b64_len; ++i) {
		unsigned char c = b64[i];
		if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		      (c >= '0' && c <= '9') || c == '+' || c == '/'))
			return 0;
	}
	if (EVP_DecodeBlock(wire, b64, b64_len) != wire_len ||
	    memcmp(wire, wire_prefix, sizeof(wire_prefix)) != 0 ||
	    EVP_EncodeBlock(encoded, wire, wire_len) != b64_len ||
	    memcmp(encoded, b64, b64_len) != 0)
		return 0;
	memcpy(spki + 12, wire + sizeof(wire_prefix), 32);
	return SHA256(spki, sizeof(spki), digest) != NULL &&
	       CRYPTO_memcmp(digest, expected, sizeof(digest)) == 0;
}

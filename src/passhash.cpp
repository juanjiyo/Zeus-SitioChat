#include "passhash.h"
#include "sha256.h"

#include <argon2.h>
#include <sys/random.h>
#include <cstring>
#include <cstdlib>
#include <stdexcept>
#include <vector>

// Parámetros: argon2id, 3 pasadas, 16 MiB, 1 hilo (unos 20-40 ms por hash).
static const uint32_t T_COST = 3;
static const uint32_t M_COST = 16384;
static const uint32_t PARALLELISM = 1;
static const size_t SALT_LEN = 16;
static const size_t HASH_LEN = 32;

bool PassHash::IsLegacy(const std::string &stored) {
	if (stored.size() != 64)
		return false;
	return stored.find_first_not_of("0123456789abcdef") == std::string::npos;
}

std::string PassHash::Hash(const std::string &pass) {
	unsigned char salt[SALT_LEN];
	size_t got = 0;
	while (got < SALT_LEN) {
		ssize_t r = getrandom(salt + got, SALT_LEN - got, 0);
		if (r <= 0)
			throw std::runtime_error("getrandom failed");
		got += (size_t) r;
	}
	size_t len = argon2_encodedlen(T_COST, M_COST, PARALLELISM, SALT_LEN, HASH_LEN, Argon2_id);
	std::vector<char> out(len + 1);
	int rc = argon2id_hash_encoded(T_COST, M_COST, PARALLELISM, pass.data(), pass.size(), salt, SALT_LEN, HASH_LEN, out.data(), out.size());
	if (rc != ARGON2_OK)
		throw std::runtime_error(argon2_error_message(rc));
	return std::string(out.data());
}

bool PassHash::Verify(const std::string &stored, const std::string &pass) {
	if (stored.empty())
		return false;
	if (stored.compare(0, 10, "$argon2id$") == 0)
		return argon2id_verify(stored.c_str(), pass.data(), pass.size()) == ARGON2_OK;
	if (stored.compare(0, 9, "$argon2i$") == 0)
		return argon2i_verify(stored.c_str(), pass.data(), pass.size()) == ARGON2_OK;
	if (IsLegacy(stored)) {
		std::string h = sha256(pass);
		if (h.size() != stored.size())
			return false;
		unsigned char diff = 0;	// comparación en tiempo constante
		for (size_t i = 0; i < h.size(); i++)
			diff |= (unsigned char) (h[i] ^ stored[i]);
		return diff == 0;
	}
	return false;
}

bool PassHash::NeedsRehash(const std::string &stored) {
	if (IsLegacy(stored))
		return true;
	return stored.compare(0, 10, "$argon2id$") != 0;
}

#pragma once

#include <string>

// Hash de contraseñas con Argon2id (formato PHC: $argon2id$v=19$m=...,t=...,p=...$sal$hash).
// Verify() acepta también el formato antiguo (SHA-256 en hexadecimal, 64 caracteres)
// para poder migrar las contraseñas en el primer login.
namespace PassHash {
	std::string Hash(const std::string &pass);
	bool Verify(const std::string &stored, const std::string &pass);
	// true si el hash guardado es antiguo o tiene parámetros más débiles que los actuales
	bool NeedsRehash(const std::string &stored);
	bool IsLegacy(const std::string &stored);
}

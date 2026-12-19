#include "cloak.h"
#include "Config.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <arpa/inet.h>
#include <cctype>
#include <cstdio>

static std::string gKey[3];
static bool gLoaded = false;

static bool MixedCase(const std::string &k) {
	bool lo = false, up = false, di = false;
	for (unsigned char c : k) {
		if (islower(c)) lo = true;
		else if (isupper(c)) up = true;
		else if (isdigit(c)) di = true;
	}
	return lo && up && di;
}

std::string Cloak::Init() {
	YAML::Node n = config["cloak-keys"];
	if (!n || !n.IsSequence() || n.size() != 3)
		return "cloak-keys: se necesitan exactamente 3 claves secretas (lista en zeus.yaml).";
	std::string k[3];
	for (int i = 0; i < 3; i++) {
		k[i] = n[i].as<std::string>();
		if (k[i].size() < 80 || k[i].size() > 1000)
			return "cloak-keys: cada clave debe tener entre 80 y 1000 caracteres.";
		if (MixedCase(k[i]) == false)
			return "cloak-keys: cada clave debe mezclar minusculas, mayusculas y numeros.";
	}
	if (k[0] == k[1] || k[1] == k[2] || k[0] == k[2])
		return "cloak-keys: las 3 claves deben ser distintas.";
	for (int i = 0; i < 3; i++)
		gKey[i] = k[i];
	gLoaded = true;
	return "";
}

// 256 bits -> 32 bits plegando con XOR, como hace UnrealIRCd
static unsigned int Hmac32(const std::string &key, const std::string &data) {
	unsigned char md[EVP_MAX_MD_SIZE];
	unsigned int len = 0;
	HMAC(EVP_sha256(), key.data(), (int) key.size(), (const unsigned char *) data.data(), data.size(), md, &len);
	unsigned int out = 0;
	for (int i = 0; i < 4; i++) {
		unsigned char b = 0;
		for (int j = 0; j < 8; j++)
			b ^= md[i * 8 + j];
		out = (out << 8) | b;
	}
	return out;
}

std::string Cloak::Make(const std::string &host) {
	if (gLoaded == false)
		return "cloak-error";	// no deberia pasar: main sale si Init() falla
	char buf[128];
	unsigned char a4[4];
	unsigned char a6[16];
	if (inet_pton(AF_INET, host.c_str(), a4) == 1) {
		char s3[32], s2[32], s4[32];
		snprintf(s4, sizeof(s4), "%u.%u.%u.%u", a4[0], a4[1], a4[2], a4[3]);
		snprintf(s3, sizeof(s3), "%u.%u.%u", a4[0], a4[1], a4[2]);
		snprintf(s2, sizeof(s2), "%u.%u", a4[0], a4[1]);
		snprintf(buf, sizeof(buf), "%X.%X.%X.IP", Hmac32(gKey[0], std::string("ip4:") + s4), Hmac32(gKey[1], std::string("ip4/24:") + s3), Hmac32(gKey[2], std::string("ip4/16:") + s2));
		return buf;
	}
	if (inet_pton(AF_INET6, host.c_str(), a6) == 1) {
		char full[64], s112[64], s64[64];
		int w[8];
		for (int i = 0; i < 8; i++)
			w[i] = (a6[2 * i] << 8) | a6[2 * i + 1];
		snprintf(full, sizeof(full), "%x:%x:%x:%x:%x:%x:%x:%x", w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]);
		snprintf(s112, sizeof(s112), "%x:%x:%x:%x:%x:%x:%x", w[0], w[1], w[2], w[3], w[4], w[5], w[6]);
		snprintf(s64, sizeof(s64), "%x:%x:%x:%x", w[0], w[1], w[2], w[3]);
		snprintf(buf, sizeof(buf), "%X:%X:%X:IP", Hmac32(gKey[0], std::string("ip6:") + full), Hmac32(gKey[1], std::string("ip6/112:") + s112), Hmac32(gKey[2], std::string("ip6/64:") + s64));
		return buf;
	}
	// Nombre de host (p. ej. WEBIRC): prefijo de la red + hash + dominio sin la primera etiqueta
	std::string lower = host;
	for (auto &c : lower)
		c = tolower((unsigned char) c);
	std::string prefix = config["network"] ? config["network"].as<std::string>() : "Zeus";
	snprintf(buf, sizeof(buf), "%X", Hmac32(gKey[0], "host:" + lower));
	std::string res = prefix + "-" + buf;
	size_t p = 0;
	while ((p = lower.find('.', p)) != std::string::npos) {
		if (p + 1 < lower.size() && isalpha((unsigned char) lower[p + 1])) {
			res += lower.substr(p);
			break;
		}
		p++;
	}
	if (res.size() > 63)
		res = res.substr(res.size() - 63);
	return res;
}

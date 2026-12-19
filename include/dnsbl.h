#pragma once

#include <string>
#include <vector>
#include <cstdint>
#include <cstring>
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>

// Consulta de un DNSBL por DNS. Una IP listada responde con direcciones 127.0.0.N, donde N es el codigo
// de la lista (p. ej. DroneBL 3 = drone de IRC, 9 = proxy HTTP). 127.255.255.x son errores de la lista
// (consulta rechazada, sobrecarga...): nunca son un "listado". Respuestas fuera de 127/8 (resolvedores
// que redirigen los NXDOMAIN) se ignoran.
namespace Dnsbl {
	struct Reply {
		std::vector<int> codes;	// N de cada 127.0.0.N recibido
		bool other = false;	// otra 127.x.y.z que no es 127.0.0.N ni un error
		bool error = false;	// 127.255.255.x
	};

	inline Reply Query(const std::string &host) {
		Reply r;
		struct addrinfo hints, *res = nullptr;
		memset(&hints, 0, sizeof hints);
		hints.ai_family = AF_INET;
		hints.ai_socktype = SOCK_STREAM;
		if (getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0)
			return r;
		for (struct addrinfo *p = res; p; p = p->ai_next) {
			if (p->ai_family != AF_INET)
				continue;
			const uint32_t a = ntohl(((struct sockaddr_in *) p->ai_addr)->sin_addr.s_addr);
			if ((a >> 24) != 127)
				continue;
			if ((a >> 8) == 0x7FFFFF)
				r.error = true;
			else if ((a >> 8) == 0x7F0000)
				r.codes.push_back((int) (a & 0xFF));
			else
				r.other = true;
		}
		freeaddrinfo(res);
		return r;
	}

	// Sin lista de codigos: vale cualquier respuesta que no sea un error. Con ella: solo si algun codigo esta en la lista.
	inline bool Listed(const Reply &r, const std::vector<int> &allowed) {
		if (allowed.empty())
			return !r.codes.empty() || r.other;
		for (int c : r.codes)
			for (int a : allowed)
				if (c == a)
					return true;
		return false;
	}

	inline std::string CodesText(const Reply &r) {
		if (r.codes.empty())
			return "";
		std::string s = r.codes.size() == 1 ? " (codigo " : " (codigos ";
		for (size_t i = 0; i < r.codes.size(); i++)
			s += (i ? ", " : "") + std::to_string(r.codes[i]);
		return s + ")";
	}
}

#include "smtp.h"

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <netdb.h>
#include <poll.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <arpa/inet.h>

#include <cerrno>
#include <cstring>
#include <ctime>
#include <memory>

namespace {

std::string B64(const std::string &in) {
	if (in.empty())
		return "";
	std::string out((in.size() + 2) / 3 * 4 + 1, '\0');
	int n = EVP_EncodeBlock((unsigned char *) &out[0], (const unsigned char *) in.data(), (int) in.size());
	out.resize(n);
	return out;
}

// Base64 en lineas de 76 caracteres, para el cuerpo del mensaje
std::string B64Lines(const std::string &in) {
	const std::string b = B64(in);
	std::string out;
	for (size_t i = 0; i < b.size(); i += 76)
		out += b.substr(i, 76) + "\r\n";
	return out;
}

bool SoloAscii(const std::string &s) {
	for (unsigned char c : s)
		if (c < 32 || c > 126)
			return false;
	return true;
}

// Cabecera con texto UTF-8 (RFC 2047)
std::string Cabecera(const std::string &s) {
	return SoloAscii(s) ? s : "=?UTF-8?B?" + B64(s) + "?=";
}

class Conn {
  public:
	int fd = -1;
	SSL_CTX *ctx = nullptr;
	SSL *ssl = nullptr;
	std::string buf;
	int timeout = 20;
	std::string err;

	~Conn() {
		if (ssl) { SSL_shutdown(ssl); SSL_free(ssl); }
		if (ctx) SSL_CTX_free(ctx);
		if (fd >= 0) close(fd);
	}

	bool Connect(const std::string &host, int port) {
		struct addrinfo hints, *res = nullptr;
		memset(&hints, 0, sizeof(hints));
		hints.ai_socktype = SOCK_STREAM;
		if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0 || res == nullptr) {
			err = "no se puede resolver " + host;
			return false;
		}
		for (struct addrinfo *a = res; a != nullptr; a = a->ai_next) {
			int s = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
			if (s < 0)
				continue;
			int fl = fcntl(s, F_GETFL, 0);
			fcntl(s, F_SETFL, fl | O_NONBLOCK);
			int r = connect(s, a->ai_addr, a->ai_addrlen);
			if (r < 0 && errno == EINPROGRESS) {
				struct pollfd p = {s, POLLOUT, 0};
				if (poll(&p, 1, timeout * 1000) == 1) {
					int e = 0; socklen_t l = sizeof(e);
					getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &l);
					r = e == 0 ? 0 : -1;
				} else
					r = -1;
			}
			if (r == 0) {
				fcntl(s, F_SETFL, fl);
				struct timeval tv = {timeout, 0};
				setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
				setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
				fd = s;
				break;
			}
			close(s);
		}
		freeaddrinfo(res);
		if (fd < 0) {
			err = "no se puede conectar con " + host + ":" + std::to_string(port);
			return false;
		}
		return true;
	}

	bool StartTLS(const std::string &host, bool verify) {
		ctx = SSL_CTX_new(TLS_client_method());
		if (ctx == nullptr) { err = "no se puede iniciar TLS"; return false; }
		SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
		if (verify) {
			SSL_CTX_set_default_verify_paths(ctx);
			SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
		}
		ssl = SSL_new(ctx);
		if (ssl == nullptr) { err = "no se puede iniciar TLS"; return false; }
		SSL_set_fd(ssl, fd);
		SSL_set_tlsext_host_name(ssl, host.c_str());
		if (verify)
			SSL_set1_host(ssl, host.c_str());
		if (SSL_connect(ssl) != 1) {
			err = verify ? "fallo el cifrado TLS (certificado no valido o servidor sin TLS)" : "fallo el cifrado TLS";
			return false;
		}
		return true;
	}

	bool Write(const std::string &s) {
		size_t off = 0;
		while (off < s.size()) {
			int n = ssl ? SSL_write(ssl, s.data() + off, (int) (s.size() - off)) : (int) send(fd, s.data() + off, s.size() - off, MSG_NOSIGNAL);
			if (n <= 0) { err = "se cortó la conexión al enviar"; return false; }
			off += n;
		}
		return true;
	}

	// Lee una respuesta SMTP completa (puede tener varias lineas "250-..."). Devuelve el codigo, 0 si falla.
	int Reply(std::string &text) {
		text.clear();
		for (;;) {
			size_t nl;
			while ((nl = buf.find("\r\n")) == std::string::npos) {
				char tmp[1024];
				int n = ssl ? SSL_read(ssl, tmp, sizeof(tmp)) : (int) recv(fd, tmp, sizeof(tmp), 0);
				if (n <= 0) { err = "el servidor no responde"; return 0; }
				buf.append(tmp, n);
				if (buf.size() > 65536) { err = "respuesta demasiado larga"; return 0; }
			}
			std::string line = buf.substr(0, nl);
			buf.erase(0, nl + 2);
			text += line + "\n";
			if (line.size() >= 4 && line[3] == ' ')
				return atoi(line.substr(0, 3).c_str());
			if (line.size() < 4)
				return 0;
		}
	}

	bool Expect(int code, const std::string &cmd = "") {
		if (!cmd.empty() && !Write(cmd + "\r\n"))
			return false;
		std::string t;
		int c = Reply(t);
		if (c == code)
			return true;
		if (err.empty()) {
			// una linea de respuesta, sin saltos, para el registro
			std::string l = t.substr(0, t.find('\n'));
			err = "el servidor respondió: " + l.substr(0, 120);
		}
		return false;
	}
};

std::string ID(const std::string &dominio) {
	unsigned char r[12];
	RAND_bytes(r, sizeof(r));
	static const char *h = "0123456789abcdef";
	std::string s;
	for (unsigned char c : r) { s += h[c >> 4]; s += h[c & 15]; }
	return "<" + s + "@" + dominio + ">";
}

} // namespace

bool Smtp::ValidAddress(const std::string &a) {
	if (a.size() < 3 || a.size() > 254)
		return false;
	size_t at = a.find('@');
	if (at == std::string::npos || at == 0 || at != a.rfind('@') || at + 1 >= a.size())
		return false;
	for (unsigned char c : a)
		if (c <= 32 || c == 127 || c == '<' || c == '>' || c == ',' || c == ';' || c == '"' || c == '\\' || c == '(' || c == ')')
			return false;
	return a.find('.', at) != std::string::npos;
}

bool Smtp::Send(const Settings &s, const std::string &to, const std::string &subject, const std::string &body, std::string &error, const std::string &html) {
	error.clear();
	if (s.host.empty() || ValidAddress(s.from) == false || ValidAddress(to) == false) {
		error = "configuración o dirección de correo no válida";
		return false;
	}
	if (subject.find_first_of("\r\n") != std::string::npos || s.fromName.find_first_of("\r\n\"<>") != std::string::npos) {
		error = "asunto o nombre no válido";
		return false;
	}
	Conn c;
	c.timeout = s.timeout < 5 ? 5 : s.timeout;
	auto fail = [&]() { error = c.err.empty() ? "error desconocido" : c.err; return false; };

	if (c.Connect(s.host, s.port) == false)
		return fail();
	const bool directo = s.security != "starttls";
	if (directo && c.StartTLS(s.host, s.verify) == false)
		return fail();
	if (c.Expect(220) == false)
		return fail();
	const std::string dominio = s.from.substr(s.from.find('@') + 1);
	if (c.Expect(250, "EHLO " + dominio) == false)
		return fail();
	if (directo == false) {
		if (c.Expect(220, "STARTTLS") == false || c.StartTLS(s.host, s.verify) == false)
			return fail();
		if (c.Expect(250, "EHLO " + dominio) == false)
			return fail();
	}
	if (s.user.empty() == false) {
		if (c.Expect(334, "AUTH LOGIN") == false || c.Expect(334, B64(s.user)) == false) {
			if (c.err.empty() || c.err.rfind("el servidor respondió", 0) == 0) c.err = "el servidor no acepta AUTH LOGIN";
			return fail();
		}
		if (c.Expect(235, B64(s.password)) == false) {
			c.err = "usuario o contraseña de correo rechazados";
			return fail();
		}
	}
	if (c.Expect(250, "MAIL FROM:<" + s.from + ">") == false || c.Expect(250, "RCPT TO:<" + to + ">") == false)
		return fail();
	if (c.Expect(354, "DATA") == false)
		return fail();

	char fecha[64];
	time_t t = time(nullptr);
	struct tm tm;
	localtime_r(&t, &tm);
	strftime(fecha, sizeof(fecha), "%a, %d %b %Y %H:%M:%S %z", &tm);
	std::string msg;
	msg += "From: " + (s.fromName.empty() ? std::string() : Cabecera(s.fromName) + " ") + "<" + s.from + ">\r\n";
	msg += "To: <" + to + ">\r\n";
	msg += "Subject: " + Cabecera(subject) + "\r\n";
	msg += std::string("Date: ") + fecha + "\r\n";
	msg += "Message-ID: " + ID(dominio) + "\r\n";
	msg += "MIME-Version: 1.0\r\n";
	msg += "Auto-Submitted: auto-generated\r\n";
	if (html.empty()) {
		msg += "Content-Type: text/plain; charset=UTF-8\r\n";
		msg += "Content-Transfer-Encoding: base64\r\n\r\n";
		msg += B64Lines(body);
	} else {
		const std::string b = "=_zeus_" + ID("x").substr(1, 24);
		msg += "Content-Type: multipart/alternative; boundary=\"" + b + "\"\r\n\r\n";
		msg += "--" + b + "\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" + B64Lines(body);
		msg += "--" + b + "\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" + B64Lines(html);
		msg += "--" + b + "--\r\n";
	}
	msg += ".\r\n";
	if (c.Write(msg) == false)
		return fail();
	if (c.Expect(250) == false)
		return fail();
	c.Write("QUIT\r\n");
	return true;
}

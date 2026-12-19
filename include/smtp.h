#pragma once

#include <string>

// Cliente SMTP minimo con OpenSSL: TLS directo (465) o STARTTLS (587), AUTH LOGIN.
// No depende del resto de Zeus. Bloqueante: se usa desde el hilo del servicio de correo.
namespace Smtp {
	struct Settings {
		std::string host;
		int port = 465;
		std::string security = "tls";	// "tls" (cifrado directo) o "starttls"
		bool verify = true;		// validar el certificado del servidor
		std::string user, password;	// vacios = sin autenticacion
		std::string from;		// direccion del remitente (sobre y cabecera From)
		std::string fromName;		// nombre que se ve junto al remitente
		int timeout = 20;		// segundos por operacion
	};
	// Una direccion simple valida: algo@dominio, sin espacios ni caracteres de control
	bool ValidAddress(const std::string &addr);
	// Envia un correo de texto (UTF-8); si se da "html", sale multipart/alternative con las dos versiones. Devuelve true si el servidor lo acepta;
	// si no, "error" dice por que (nunca incluye contraseñas).
	bool Send(const Settings &s, const std::string &to, const std::string &subject, const std::string &body, std::string &error, const std::string &html = "");
}

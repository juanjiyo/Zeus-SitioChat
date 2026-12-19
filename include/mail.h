#pragma once

#include <functional>
#include <string>

// Servicio de correo de Zeus: cola de envios que atiende un hilo aparte (un servidor SMTP lento
// no bloquea el IRC). Configuracion en zeus.yaml, seccion mail: (desactivado por defecto).
namespace Mail {
	// true si mail.enabled y estan los datos minimos (servidor y remitente)
	bool Enabled();
	// Pone un correo en la cola. Devuelve false si el correo esta desactivado, la direccion no es
	// valida o la cola esta llena. "done" se ejecuta mas tarde en el hilo principal (desde Tick)
	// con el resultado: true si el servidor lo acepto y, si no, el motivo.
	bool Queue(const std::string &to, const std::string &subject, const std::string &body,
		std::function<void(bool, const std::string &)> done = nullptr, const std::string &html = "");
	// Se llama desde el bucle principal: entrega los resultados pendientes.
	void Tick();
	// Segundos que hay que esperar entre dos peticiones de SENDNEWPASS para un mismo nick
	int NewPassInterval();
}

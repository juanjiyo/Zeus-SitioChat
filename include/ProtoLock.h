/*
 * Cerrojo global del protocolo de Zeus.
 *
 * Cada conexion corre en su propio hilo (io_context) y todas comparten los mapas Users y Channels,
 * los modos de los canales, la configuracion YAML, etc., casi sin proteccion. Los arreglos puntuales
 * de estabilidad (cola de salida, canales retirados, copias de listas...) no cubren las carreras que
 * quedan, asi que TODO el codigo del protocolo se ejecuta ahora de uno en uno bajo este cerrojo.
 *
 * Se toma al entrar por cualquier camino que toque estado compartido:
 *   - User::Parse (cada linea de un cliente) y User::Exit
 *   - temporizadores (check_deadline / check_ping), aceptar conexiones y destructores de los usuarios
 *   - el hilo de escucha AMQP (on_message) y los errores de envio entre servidores
 *   - el bucle principal (tareas periodicas) y la API HTTP
 * Es recursivo: un comando que llama a otro (JOIN desde AUTOJOIN, Exit desde Parse...) no se bloquea.
 *
 * ORDEN DE ADQUISICION (siempre de fuera a dentro; nunca al reves):
 *     ProtoLock  ->  ServersLock  ->  channel_mtx / user_mtx  ->  quit_mtx  ->  cerrojos hoja
 *                                                                (cola de salida, base de datos, log)
 * Quien tenga ServersLock, channel_mtx, user_mtx... NO puede pedir ProtoLock: se bloquearia con otro
 * hilo que tenga ProtoLock y espere uno de esos. Si una funcion con ServersLock puede acabar en
 * User::Exit o Parse, tiene que tomar ProtoLock ANTES de ServersLock (ver Server::SQUIT).
 *
 * Las esperas largas (DNS) sueltan el cerrojo con ProtoSoltar para no congelar al resto de usuarios.
 * Un cerrojo retenido mas de 1 s se anota en el log (con el sitio); retenido mas de 60 s hay un
 * vigilante que termina el proceso para que run-watch.sh lo relance, en vez de dejar el servidor colgado.
 */
#pragma once
#include <atomic>
#include <mutex>
#include <thread>

class ProtoLockT {
public:
	// Se llama UNA vez al arrancar, antes de crear hilos (zeus.yaml: global_lock). Si es false, lock/unlock no hacen nada
	// y Zeus funciona como antes de existir el cerrojo.
	void configurar(bool activo) { activo_.store(activo, std::memory_order_relaxed); }
	bool activo() const { return activo_.load(std::memory_order_relaxed); }
	void lock(const char *donde);
	void unlock();
	// Suelta TODAS las capas que tiene este hilo (0 si no lo tiene) y devuelve la profundidad para retomarla.
	int soltar();
	void retomar(int profundidad, const char *donde);
	bool esMio() const { return duenio_.load(std::memory_order_relaxed) == std::this_thread::get_id(); }
	// Para el vigilante: ms que lleva retenido (0 si esta libre) y el sitio donde se tomo.
	long long msRetenido(const char **donde) const;

private:
	std::atomic<bool> activo_{true};
	std::mutex m_;
	std::atomic<std::thread::id> duenio_{};
	int profundidad_ = 0;                      // solo la toca el hilo dueño
	std::atomic<long long> desde_{0};          // steady_clock en ns del momento en que se tomo (0 = libre)
	std::atomic<const char *> donde_{nullptr};
};

extern ProtoLockT protoLock;

// Lanza el hilo vigilante (llamar una vez, despues de daemon()).
void ProtoLockVigilante();

struct ProtoGuard {
	explicit ProtoGuard(const char *donde) { protoLock.lock(donde); }
	~ProtoGuard() { protoLock.unlock(); }
	ProtoGuard(const ProtoGuard &) = delete;
	ProtoGuard &operator=(const ProtoGuard &) = delete;
};

// Suelta el cerrojo mientras dura el ambito (esperas largas: DNS...) y lo retoma al salir.
// No hacer nada que dependa del estado compartido mientras esta suelto.
struct ProtoSoltar {
	explicit ProtoSoltar(const char *donde) : donde_(donde), prof_(protoLock.soltar()) {}
	~ProtoSoltar() { if (prof_ > 0) protoLock.retomar(prof_, donde_); }
	ProtoSoltar(const ProtoSoltar &) = delete;
	ProtoSoltar &operator=(const ProtoSoltar &) = delete;
private:
	const char *donde_;
	int prof_;
};

#define PROTO_STR2(x) #x
#define PROTO_STR(x) PROTO_STR2(x)
#define PROTO_CAT2(a, b) a##b
#define PROTO_CAT(a, b) PROTO_CAT2(a, b)
#define PROTO_DONDE __FILE__ ":" PROTO_STR(__LINE__)
#define PROTO_GUARD ProtoGuard PROTO_CAT(proto_guard_, __LINE__)(PROTO_DONDE)
#define PROTO_SOLTAR ProtoSoltar PROTO_CAT(proto_soltar_, __LINE__)(PROTO_DONDE)

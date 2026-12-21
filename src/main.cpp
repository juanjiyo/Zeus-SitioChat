/* 
 * This file is part of the ZeusiRCd distribution (https://github.com/Pryancito/zeusircd).
 * Copyright (c) 2019 Rodrigo Santidrian AKA Pryan.
 * 
 * This program is free software: you can redistribute it and/or modify  
 * it under the terms of the GNU General Public License as published by  
 * the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful, but 
 * WITHOUT ANY WARRANTY; without even the implied warranty of 
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU 
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License 
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
*/

#include "ZeusiRCd.h"
#include "spamserv.h"
#include "Config.h"
#include "Utils.h"
#include "sha256.h"
#include "passhash.h"
#include "cloak.h"
#include "chanfix.h"
#include "mail.h"
#include "clones.h"
#include "expiry.h"
#include "db.h"
#include "services.h"
#include "Server.h"
#include "module.h"

extern std::set <Server*> Servers;
extern std::recursive_mutex ServersLock;

#include <thread>
#include <chrono>
#include <set>
#include <iostream>
#include <ulimit.h>
#include <sys/types.h>
#include <unistd.h>
#include <fstream>
#include <ulimit.h>
#include <sys/resource.h>
#include <csignal>
#include <sys/time.h>

extern std::map<std::string, unsigned int> mThrottle;
extern std::map<std::string, User *> Users;

std::atomic<bool> exiting{false};
time_t encendido = time(0);
std::string OwnAMQP;

void write_pid () {
	std::ofstream procid("zeus.pid");
	procid << getpid() << std::endl;
	procid.close();
}
void FlushSalidas(int ms);   // Server.cpp
void doexit() {
	if (!exiting) {
		exiting = true;
		std::cout << "Exiting Zeus." << std::endl;
		// Vigilante: si algo del cierre se queda esperando (un cerrojo, la base de datos, un enlace caido),
		// el proceso sale igualmente a los 10 s y run-watch.sh lo relanza. Antes podia quedarse colgado para siempre.
		std::thread([]() {
			std::this_thread::sleep_for(std::chrono::seconds(10));
			std::cout << "Cierre forzado: el apagado tardo mas de 10 s." << std::endl;
			std::_Exit(EXIT_FAILURE);
		}).detach();
		if (config["serverName"])
			Server::Send("SQUIT " + config["serverName"].as<std::string>());
		FlushSalidas(3000);   // que el SQUIT salga antes de cerrar (el envio ya no es sincrono)
		for (auto it = Users.begin(); it != Users.end(); it++)
			if (it->second->is_local == true && it->second->getMode('r') == true)
				NickServ::UpdateLogin(it->second);
		system("rm -f zeus.pid");
		// No se descargan los modulos aqui: los hilos de red siguen vivos y ejecutando sus comandos, y
		// borrar los comandos y hacer dlclose bajo sus pies provocaba cierres con SIGSEGV (rc=139).
		// Se llama a _Exit justo despues, asi que el sistema libera todo igualmente.
		std::cout << "Exited." << std::endl;
		std::_Exit(EXIT_SUCCESS);
	}
}

// SIGINT/SIGTERM: antes se ejecutaba doexit() dentro del manejador de senal, donde no es seguro usar
// cerrojos, malloc ni la base de datos (si la senal caia en un hilo que los tenia cogidos, el cierre
// se quedaba colgado). Ahora las senales se bloquean en todos los hilos y un hilo dedicado las espera
// con sigwait() y hace el cierre en contexto normal.
// Debe llamarse lo primero en main(): los modulos (p. ej. api.so) crean hilos al cargarse, y un hilo que
// no tenga SIGINT/SIGTERM bloqueados las recibe con la accion por defecto y mata el proceso sin cerrar.
static void BloquearSenales() {
	sigset_t set;
	sigemptyset(&set);
	sigaddset(&set, SIGINT);
	sigaddset(&set, SIGTERM);
	pthread_sigmask(SIG_BLOCK, &set, nullptr);   // se hereda en todos los hilos que se creen despues
}

static void IniciarManejoSenales() {
	sigset_t set;
	sigemptyset(&set);
	sigaddset(&set, SIGINT);
	sigaddset(&set, SIGTERM);
	BloquearSenales();
	ProtoLockVigilante();
	std::thread([set]() {
		int signum = 0;
		sigset_t espera = set;
		sigwait(&espera, &signum);
		doexit();
	}).detach();
}

void PublicSock::Server(std::string ip, std::string port) {
  try {
    // Validate input
    if (ip.empty() || port.empty()) {
      throw std::invalid_argument("Invalid IP or port provided");
    }

    // Convert port to integer safely
    int port_number = std::stoi(port);
	bool use_ipv6 = ip.find(":") != std::string::npos;
    // Create Listen object with appropriate ownership
    Listen *srv = new Listen(ip, port_number, use_ipv6);
	srv->do_accept();

  } catch (const std::exception& e) {
    // Handle errors gracefully, e.g., log the error and take appropriate actions
    std::cerr << "Error starting server: " << e.what() << std::endl;
  }
}

void PublicSock::SSListen(std::string ip, std::string port)
{
  try {
    // Validate input
    if (ip.empty() || port.empty()) {
      throw std::invalid_argument("Invalid IP or port provided");
    }

    // Convert port to integer safely
    int port_number = std::stoi(port);
	bool use_ipv6 = ip.find(":") != std::string::npos;
    // Create Listen object with appropriate ownership
    auto srv = new ListenSSL(ip, port_number, use_ipv6);
	srv->start_accept();
	
  } catch (const std::exception& e) {
    // Handle errors gracefully, e.g., log the error and take appropriate actions
    std::cerr << "Error starting server: " << e.what() << std::endl;
  }
}

void PublicSock::WebListen(std::string ip, std::string port)
{
  try {
    // Validate input
    if (ip.empty() || port.empty()) {
      throw std::invalid_argument("Invalid IP or port provided");
    }

    // Convert port to integer safely
    int port_number = std::stoi(port);
	bool use_ipv6 = ip.find(":") != std::string::npos;
    // Create Listen object with appropriate ownership
    auto srv = new ListenWSS(ip, port_number, use_ipv6);
	srv->do_accept();
	
  } catch (const std::exception& e) {
    // Handle errors gracefully, e.g., log the error and take appropriate actions
    std::cerr << "Error starting server: " << e.what() << std::endl;
  }
}

void PublicSock::ServerListen(std::string ip, std::string port)
{
	std::string address("//" + ip + ":" + port + "/zeusircd");
	OwnAMQP = ip;
	// Local test change: the AMQP listener ran on the main thread, so the links
	// loop and the ConnectCloud() loop in main() were never reached.
	std::thread([address]() {
		serveramqp srv(address);
		run:
		try {
			proton::container(srv).auto_stop(false);
			// Un solo hilo: el reenvio de mensajes abre contenedores de proton
			// anidados (Server::send) y con varios hilos proton abortaba.
			proton::container(srv).run();
		} catch (const std::exception& ex)  {
			std::cout << "ERROR in QPID: " << ex.what() << std::endl;
			std::this_thread::sleep_for(std::chrono::seconds(1));
			goto run;
		}
	}).detach();
}

int main (int argc, char *argv[])
{
	BloquearSenales();
	bool demonio = true;

	if (argc == 1) {
		std::cout << (Utils::make_string("", "You have started wrong the ircd. For help check: %s -h", argv[0])) << std::endl;
		doexit();
	}
	for (int i = 1; i < argc; i++) {
		if (strcasecmp(argv[i], "-h") == 0 && argc == 2) {
			std::cout << (Utils::make_string("", "Use: %s [-c server.conf] [-p password] -f [-start|-stop|-restart]", argv[0])) << std::endl;
			std::cout << (Utils::make_string("", "Start: %s -start | Stop: %s -stop | Restart: %s -restart", argv[0], argv[0], argv[0])) << std::endl;
			doexit();
		} if (strcasecmp(argv[i], "-c") == 0 && argc > 2) {
			if (access(argv[i+1], W_OK) != 0) {
				std::cout << (Utils::make_string("", "Error loading config file.")) << std::endl;
				doexit();
			} else {
				config_file = argv[i+1];
				continue;
			}
		} if (strcasecmp(argv[i], "-p") == 0 && argc > 2) {
			std::cout << (Utils::make_string("", "Password %s crypted: %s", argv[i+1], PassHash::Hash(argv[i+1]).c_str())) << std::endl;
			doexit();
		} if (strcasecmp(argv[i], "-start") == 0) {
			if (access("zeus.pid", W_OK) != 0 && access(config_file.c_str(), W_OK) == 0)
				continue;
			else if (access(config_file.c_str(), W_OK) != 0) {
				std::cout << (Utils::make_string("", "Error loading config file. ( %s ).", config_file.c_str())) << std::endl;
				doexit();
			} else {
				std::cout << (Utils::make_string("", "The server is already started, if not, delete zeus.pid file.")) << std::endl;
				doexit();
			}
		} else if (strcasecmp(argv[i], "-stop") == 0) {
			if (access("zeus.pid", W_OK) == 0) {
				system("kill -s TERM `cat zeus.pid`");
				system("rm -f zeus.pid");
				doexit();
			} else {
				std::cout << (Utils::make_string("", "The server is not started, if not, stop it manually.")) << std::endl;
				doexit();
			}
		} else if (strcasecmp(argv[i], "-restart") == 0) {
			if (access("zeus.pid", W_OK) == 0)
				system("kill -s TERM `cat zeus.pid`");
			continue;
		} else if (strcasecmp(argv[i], "-f") == 0) {
			demonio = false;
			continue;
		}
	}

	config = YAML::LoadFile(config_file);
	// global_lock: false apaga el cerrojo global del protocolo (ver ProtoLock.h). Por defecto activo.
	protoLock.configurar(!config["global_lock"] || config["global_lock"].as<bool>(true));
	if (!protoLock.activo())
		std::cout << "Cerrojo global del protocolo: DESACTIVADO (global_lock: false)." << std::endl;
	{
		std::string cerr_ = Cloak::Init();
		if (cerr_.empty() == false) {
			std::cout << cerr_ << std::endl;
			exit(1);
		}
	}
	
	std::cout << (Utils::make_string("", "My name is: %s", config["serverName"].as<std::string>().c_str())) << std::endl;
	std::cout << (Utils::make_string("", "Zeus IRC Daemon started")) << std::endl;

	struct rlimit limit;
	int max = config["maxUsers"].as<int>() * 2;
	limit.rlim_cur = max;
	limit.rlim_max = max;
	if (setrlimit(RLIMIT_NOFILE, &limit) != 0) {
		std::cout << "ULIMIT ERROR" << std::endl;
		exit(1);
	} else
		std::cout << (Utils::make_string("", "User limit set to: %s", config["maxUsers"].as<std::string>().c_str())) << std::endl;

	int mod = Module::LoadAll();
	if (mod == -1) {
		std::cout << (Utils::make_string("", "Problem loading modules. ircd stopped")) << std::endl;
		exit(1);
	} else
		std::cout << (Utils::make_string("", "Loaded %d modules.", mod)) << std::endl;

	if (demonio == true)
		daemon(1, 0);

	struct rlimit core_limits;
	core_limits.rlim_cur = core_limits.rlim_max = RLIM_INFINITY;
	setrlimit(RLIMIT_CORE, &core_limits);
	
	write_pid();
	atexit(doexit);
	IniciarManejoSenales();

	if (config["database"]["type"].as<std::string>() == "sqlite3") {
		system("touch zeus.db");
		sqlite3_config(SQLITE_CONFIG_MULTITHREAD);
		DB::SQLiteNoReturn("PRAGMA synchronous = 1;");
	}
	
	DB::IniciarDB();

	srand(time(0));

	for (unsigned int i = 0; i < config["listen"].size(); i++) {
		if (config["listen"][i]["class"].as<std::string>() == "client") {
			std::string ip = config["listen"][i]["ip"].as<std::string>();
			std::string port = config["listen"][i]["port"].as<std::string>();
			if (config["listen"][i]["ssl"].as<bool>() == true) {
				PublicSock::SSListen(ip, port);
			} else {
				PublicSock::Server(ip, port);
			}
		} else if (config["listen"][i]["class"].as<std::string>() == "server") {
			std::string ip = config["listen"][i]["ip"].as<std::string>();
			std::string port = config["listen"][i]["port"].as<std::string>();
			PublicSock::ServerListen(ip, port);
		} else if (config["listen"][i]["class"].as<std::string>() == "websocket") {
			std::string ip = config["listen"][i]["ip"].as<std::string>();
			std::string port = config["listen"][i]["port"].as<std::string>();
			PublicSock::WebListen(ip, port);
		}
	}
	for (unsigned int i = 0; i < config["listen6"].size(); i++) {
		if (config["listen6"][i]["class"].as<std::string>() == "client") {
			std::string ip = config["listen6"][i]["ip"].as<std::string>();
			std::string port = config["listen6"][i]["port"].as<std::string>();
			if (config["listen6"][i]["ssl"].as<bool>() == true) {
				PublicSock::SSListen(ip, port);
			} else {
				PublicSock::Server(ip, port);
			}
		} else if (config["listen6"][i]["class"].as<std::string>() == "server") {
			std::string ip = config["listen6"][i]["ip"].as<std::string>();
			std::string port = config["listen6"][i]["port"].as<std::string>();
			PublicSock::ServerListen(ip, port);
		} else if (config["listen6"][i]["class"].as<std::string>() == "websocket") {
			std::string ip = config["listen6"][i]["ip"].as<std::string>();
			std::string port = config["listen6"][i]["port"].as<std::string>();
			PublicSock::WebListen(ip, port);
		}
	}
	
	for (unsigned int i = 0; i < config["links"].size(); i++) {
		// Local test change: an entry whose ip is our own listen address only
		// provides the link credentials; connecting to it links the server to
		// itself and the SNICK of every user kills that user (ParserServer.cpp).
		if (config["links"][i]["ip"].as<std::string>() == OwnAMQP)
			continue;
		Server *srv = new Server(config["links"][i]["ip"].as<std::string>(), config["links"][i]["port"].as<std::string>());
		{
			std::lock_guard<std::recursive_mutex> guard(ServersLock);
			Servers.insert(srv);
		}
		srv->send("BURST");
		Server::sendBurst(srv);
	}
	
	while (!exiting) {
		sleep(30);
		// Bajo el cerrojo global del protocolo y luego ServersLock (en ese orden): el hilo del listener AMQP y los
		// hilos de los usuarios tocan Users y Servers a la vez.
		PROTO_GUARD;
		std::lock_guard<std::recursive_mutex> guard(ServersLock);
		mThrottle.clear();
		// services: false en zeus.yaml (solo para un servidor enlazado a un hub): este servidor no
		// ejecuta las tareas automaticas de los services (caducidades, ChanFix, AutoLimit, correos...),
		// que ya corren en el hub; si no, se harian dos veces.
		const bool servicios = !config["services"] || config["services"].as<bool>(true);
		if (servicios) {
			OperServ::ExpireTGline();
			ChanFix::Tick();
			Expiry::Tick();
			ChanServ::AutoLimitTick();
			Mail::Tick();
			Clones::Tick();
		}
		Channel::ReapRetired();
		SpamServ::Tick();
		Whowas::Prune();
		Server::ConnectCloud();
	}
	return 0;
}

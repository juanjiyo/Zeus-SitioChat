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

#include <string>
#include <map>
#include <iostream>
#include <sstream>
#include <vector>
#include <cctype>

#include "debugserv.h"
#include "Server.h"
#include "dnsbl.h"
#include "clones.h"
#include "Config.h"
#include "services.h"
#include "oper.h"
#include "amqp.h"
#include "db.h"
#include "Utils.h"

std::map<std::string, unsigned int> mThrottle;
std::set <Server*> Servers;
std::recursive_mutex ServersLock;
extern Memos MemoMsg;
std::mutex mutex_srv;

std::vector<Server *> Server::snapshot()
{
	std::lock_guard<std::recursive_mutex> guard(ServersLock);
	return std::vector<Server *>(Servers.begin(), Servers.end());
}

bool Server::CheckClone(const std::string &ip) {
    if (ip == "127.0.0.1") {
        return false; // No se consideran clones en la IP local
    }

    // Cuenta los usuarios conectados desde la IP especificada
    auto numClones = std::count_if(Users.begin(), Users.end(), 
        [&ip](const auto& userPair) { return userPair.second && userPair.second->mHost == ip; });

    // Si la IP tiene una iline, su numero es el limite de esa IP y SUSTITUYE al general (no se suma), como en UDB.
    // numClones cuenta los que ya estan conectados (la nueva conexion aun no): con N permitidos, entra si hay menos de N
    unsigned int clonesExcepcion = Clones::Limit(ip);
    if (clonesExcepcion != 0) {
        return numClones >= clonesExcepcion;
    }

    // Sin iline: el limite general configurado
    return numClones >= config["clones"].as<unsigned int>();
}

bool Server::CheckThrottle(const std::string &ip) {
	if (ip == "127.0.0.1")
		return false;
	if (mThrottle.count(ip)) 
		return (mThrottle[ip] >= 3);
	else
		return false;
}

void Server::ThrottleUP(const std::string &ip) {
    if (mThrottle.count(ip) > 0)
		mThrottle[ip] += 1;
	else
		mThrottle[ip] = 1;
}

std::string invertir(std::string rstr)
{
    std::reverse(rstr.begin(), rstr.end());
    int size = rstr.size();
    int start = 0;
    int end = 0;
    while (end != size + 1) {
        if (rstr[end] == '.' || end == size) {
            std::reverse(rstr.begin() + start, rstr.begin() + end);
            start = end + 1;
        }
        ++end;
    }
    return rstr;
}

std::string BinToHex(const void* raw, size_t l)
{
	static const char hextable[] = "0123456789abcdef";
	const char* data = static_cast<const char*>(raw);
	std::string rv;
	rv.reserve(l * 2);
	for (size_t i = 0; i < l; i++)
	{
		unsigned char c = data[i];
		rv.push_back(hextable[c >> 4]);
		rv.push_back(hextable[c & 0xF]);
	}
	return rv;
}

std::string invertirv6 (std::string str) {
	struct in6_addr addr;
    inet_pton(AF_INET6,str.c_str(),&addr);
	const unsigned char* ip = addr.s6_addr;
	std::string reversedip;

	std::string buf = BinToHex(ip, 16);
	for (std::string::const_reverse_iterator it = buf.rbegin(); it != buf.rend(); ++it)
	{
		reversedip.push_back(*it);
		reversedip.push_back('.');
	}
	return reversedip;
}

bool resolve (std::string ip) {
	struct addrinfo hints, *res;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    const int rc = getaddrinfo(ip.c_str(), NULL, &hints, &res);
    if (rc == 0)
        freeaddrinfo(res);
    return rc == 0;
}

// except { mask ident@ip; } en zeus.yaml (estilo UnrealIRCd 3.2): la IP queda exenta de TODAS las restricciones de conexion (limite de usuarios, clones, DNSBL, throttle, G-Line, TG-Line, GeoIP). * y ? sin distinguir mayusculas.
static bool wildmatch(const std::string &p, const std::string &s) {
	size_t pi = 0, si = 0, star = std::string::npos, mark = 0;
	while (si < s.size()) {
		if (pi < p.size() && (p[pi] == '?' || tolower((unsigned char)p[pi]) == tolower((unsigned char)s[si]))) { pi++; si++; }
		else if (pi < p.size() && p[pi] == '*') { star = pi++; mark = si; }
		else if (star != std::string::npos) { pi = star + 1; si = ++mark; }
		else return false;
	}
	while (pi < p.size() && p[pi] == '*') pi++;
	return pi == p.size();
}

// shortcut: al aceptar la conexion solo se conoce la IP; una ident concreta no se puede comprobar, asi que esas entradas se ignoran (con aviso). Para usarlas habria que aplazar el DNSBL hasta recibir USER.
bool Server::IsExceptMask(const std::string &ip) {
	static bool avisado = false;
	if (!config["except"] || !config["except"].IsSequence()) return false;
	for (auto e : config["except"]) {
		if (!e["mask"]) continue;
		const std::string m = e["mask"].as<std::string>();
		const size_t at = m.find('@');
		const std::string ident = at == std::string::npos ? "*" : m.substr(0, at);
		const std::string host = at == std::string::npos ? m : m.substr(at + 1);
		if (ident != "*") {
			if (!avisado) std::cerr << "except: la mascara '" << m << "' lleva una ident concreta y se ignora (solo se conoce la IP al aceptar la conexion)." << std::endl;
			continue;
		}
		if (host.find_first_not_of("*?") == std::string::npos) { if (!avisado) std::cerr << "except: la mascara '" << m << "' esta formada solo por comodines y se ignora." << std::endl; continue; } if (wildmatch(host, ip)) return true;
	}
	avisado = true;
	return false;
}

// codes: [..] en cada lista del zeus.yaml: solo esos codigos de respuesta cuentan como "listada"
static std::vector<int> DnsblCodes(const YAML::Node &lista) {
	std::vector<int> v;
	const YAML::Node c = lista["codes"];
	if (c && c.IsSequence())
		for (const auto &x : c)
			v.push_back(x.as<int>(0));
	return v;
}

// Aviso (como mucho cada 10 minutos por lista) de que la lista contesta con un codigo de error y no se rechaza a nadie
static void DnsblError(const std::string &suffix) {
	static std::map<std::string, time_t> ultimo;
	time_t &t = ultimo[suffix];
	if (time(0) - t < 600)
		return;
	t = time(0);
	DebugServ::say("DNSBL", DebugServ::RED + "DNSBL" + DebugServ::C + ": la lista" + DebugServ::BLUE + " " + suffix + " " + DebugServ::C + "devolvio un codigo de error (127.255.255.x): no se rechaza a nadie. Revisa el resolvedor DNS.");
}

bool Server::CheckDNSBL(const std::string &ip) {
	if (ip == "127.0.0.1")
		return false;
	Oper oper;
	if (OperServ::IsException(ip, "dnsbl") > 0)
		return false;
	const bool v6 = ip.find(":") != std::string::npos;
	const std::string clave = v6 ? "dnsbl6" : "dnsbl";
	for (unsigned int i = 0; i < config[clave].size(); i++) {
		const YAML::Node lista = config[clave][i];
		const std::string suffix = lista["suffix"].as<std::string>();
		std::string ipcliente = ip;
		if (lista["reverse"].as<bool>() == true) {
			ipcliente = v6 ? invertirv6(ip) : invertir(ip);
			// invertirv6() deja un punto final y el sufijo ya empieza por otro: sin quitarlo el nombre queda con ".." y no resuelve nunca
			if (ipcliente.empty() == false && ipcliente.back() == '.')
				ipcliente.pop_back();
		}
		const Dnsbl::Reply rd = Dnsbl::Query(ipcliente + suffix);
		if (rd.error)
			DnsblError(suffix);
		if (Dnsbl::Listed(rd, DnsblCodes(lista))) {
			const std::string cod = Dnsbl::CodesText(rd);
			DebugServ::say("DNSBL", DebugServ::RED + "DNSBL" + DebugServ::C + ": conexion rechazada, IP" + DebugServ::BLUE + " " + ip + " " + DebugServ::C + "listada en" + DebugServ::BLUE + " " + suffix + DebugServ::C + cod);
			oper.GlobOPs(std::string(v6 ? "Alerta DNSBL6. " : "Alerta DNSBL. ") + suffix + " IP: " + ip + cod);
			return true;
		}
	}
	return false;
}

bool Server::HUBExiste()
{
	if (config["database"]["cluster"].as<bool>() == true)
		return true;
	else if (config["hub"].as<std::string>() == config["serverName"].as<std::string>())
		return true;
	for (Server *server : Server::snapshot()) {
		if (server->name == config["hub"].as<std::string>())
			return true;
	}
	return false;
}

void Server::Send(std::string message)
{
	for (Server *srv : Server::snapshot()) {
		if (Server::IsConected(srv->ip) == true)
			srv->send(message);
	}
}

void Server::send(std::string message)
{
	try {
		std::string url("//" + ip + ":" + port);
		client c(url, ip, message);
		proton::container(c).run();
	} catch (const std::exception& e) {
		std::cerr << e.what() << std::endl;
	}
}

void Server::sendBurst (Server *server) {
	std::lock_guard<std::recursive_mutex> guard(ServersLock);
	server->send("HUB " + config["hub"].as<std::string>());
	server->send("SERVER " + config["serverName"].as<std::string>());
	if (config["database"]["cluster"].as<bool>() == false) {
		server->send("VERSION " + DB::GetLastRecord());
	}

	auto it = Users.begin();
	for (; it != Users.end(); ++it) {
		std::string modos = "+";
		if (!it->second || it->second == 0 || it->second == nullptr)
			continue;
		if (it->second->getMode('r') == true)
			modos.append("r");
		if (it->second->getMode('z') == true)
			modos.append("z");
		if (it->second->getMode('w') == true)
			modos.append("w");
		if (it->second->getMode('o') == true)
			modos.append("o");
		for (char m : std::string("iInRDTWHKkq"))
			if (it->second->getMode(m) == true)
				modos.push_back(m);
		if (modos == "+")
			modos.append("x");
		server->send("SNICK " + it->second->mNickName + " " + it->second->mIdent + " " + it->second->mHost + " " + it->second->mCloak + " " + it->second->mvHost + " " + std::to_string(it->second->bLogin) + " " + it->second->mServer + " " + modos);
		if (it->second->bAway == true)
			server->send("AWAY " + it->second->mNickName + " " + it->second->mAway);
	}
	auto it2 = Channels.begin();
	for (; it2 != Channels.end(); ++it2) {
		auto users = it2->second->users;
		auto it4 = users.begin();
		for (; it4 != users.end(); ++it4) {
			std::string mode = "+x";
			if (it2->second->IsOperator(*it4) == true)
				mode = "+o";
			else if (it2->second->IsHalfOperator(*it4) == true)
				mode = "+h";
			else if (it2->second->IsVoice(*it4) == true)
				mode = "+v";
			server->send("SJOIN " + (*it4)->mNickName + " " + it2->second->name + " " + mode);
		}
		{
			const std::string sn = config["serverName"].as<std::string>();
			for (char f : it2->second->cflags)
				server->send("CMODE " + sn + " " + it2->second->name + " +" + std::string(1, f));
			for (auto &kv : it2->second->cparam)
				server->send("CMODE " + sn + " " + it2->second->name + " +" + std::string(1, kv.first) + " " + kv.second);
			for (auto &m : it2->second->excepts)
				server->send("CMODE " + sn + " " + it2->second->name + " +e " + m);
		}
		auto bans = it2->second->bans;
		auto it3 = bans.begin();
		for (; it3 != bans.end(); ++it3)
			server->send("SBAN " + it2->second->name + " " + (*it3)->mask() + " " + (*it3)->whois() + " " + std::to_string((*it3)->time()));
		auto pbans = it2->second->pbans;
		auto it7 = pbans.begin();
		for (; it7 != pbans.end(); ++it7)
			server->send("SPBAN " + it2->second->name + " " + (*it7)->mask() + " " + (*it7)->whois() + " " + std::to_string((*it7)->time()));
	}
	auto it6 = MemoMsg.begin();
	for (; it6 != MemoMsg.end(); ++it6)
		server->send("MEMO " + (*it6)->sender + " " + (*it6)->receptor + " " + std::to_string((*it6)->time) + " " + (*it6)->mensaje);
}

bool Server::IsAServer (const std::string &ip) {
	for (unsigned int i = 0; i < config["links"].size(); i++)
		if (config["links"][i]["ip"].as<std::string>() == ip)
				return true;
	return false;
}

bool Server::IsConected (const std::string &ip) {
	for (Server *server : Server::snapshot()) {
		if (server->ip == ip && !server->name.empty())
			return true;
	}
	return false;
}

bool Server::Exists (const std::string name) {
	for (Server *server : Server::snapshot()) {
		if (server->name == name)
			return true;
	}
	return false;
}

size_t Server::count()
{
	size_t i = 0;
	for (Server *server : Server::snapshot()) {
		if (Server::IsConected(server->ip) == true)
			i++;
	}
	return i + 1;
}

void Server::SQUIT(std::string nombre, bool del, bool send)
{ DebugServ::say("SQUIT", std::string("Servidor") + DebugServ::BLUE + " " + nombre + DebugServ::C + " sale de la red.");
	std::lock_guard<std::recursive_mutex> guard(ServersLock);
	// User::QUIT() erases the entry from Users, so walking Users directly left
	// both the iterator and the deleted User reachable (use after free).
	std::vector<User *> remotos;
	for (auto it = Users.begin(); it != Users.end(); ++it) {
		if (it->second && it->second->mServer == nombre)
			remotos.push_back(it->second);
	}
	for (User *user : remotos) {
		std::string key = user->mNickName;
		std::transform(key.begin(), key.end(), key.begin(), ::tolower);
		user->QUIT();
		auto pos = Users.find(key);
		if (pos != Users.end() && pos->second == user)
			Users.erase(pos);
		delete user;
	}
	if (del)
		for (Server *server : Server::snapshot()) {
			if (server->name == nombre) {
				// Solo se le quita el nombre: la entrada sigue siendo el enlace
				// configurado y ConnectCloud() la vuelve a usar para reenlazar.
				server->name = "";
				break;
			}
		}
	if (send)
		Server::Send("SQUIT " + nombre);
	Oper oper;
	oper.GlobOPs(Utils::make_string("", "The server %s was splitted from network.", nombre.c_str()));
}

void Server::Ping()
{
	bPing = time(0);
}

void Server::CheckDead(const boost::system::error_code &e)
{
	if (!e)
	{
		if (bPing + 120 < time(0))
		{
			SQUIT(name, true, false);
		} else {
			this->send("PING");
			deadline.cancel();
			deadline.expires_from_now(boost::posix_time::seconds(30)); 
			deadline.async_wait(boost::bind(&Server::CheckDead, this, boost::asio::placeholders::error));
		}
	}
}

void Server::ConnectCloud() {
	for (Server *server : Server::snapshot()) {
		if (Server::IsConected(server->ip) == false) {
			server->send("BURST");
			Server::sendBurst(server);
		}
	}
}

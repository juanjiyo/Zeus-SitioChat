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
#include "Config.h"
#include "Utils.h"
#include "module.h"
#include "Server.h"
#include <string>
#include <iterator>
#include <algorithm>
#include <mutex>
#include <fstream>

extern time_t encendido;
std::map<std::string, unsigned int> bForce;
extern std::set <Server*> Servers;
extern std::recursive_mutex ServersLock;
extern std::mutex log_mtx;

std::string& ltrim(std::string& str, const std::string& chars = "\t\n\v\f\r ")
{
    str.erase(0, str.find_first_not_of(chars));
    return str;
}
 
std::string& rtrim(std::string& str, const std::string& chars = "\t\n\v\f\r ")
{
    str.erase(str.find_last_not_of(chars) + 1);
    return str;
}
 
std::string& trim(std::string& str, const std::string& chars = "\t\n\v\f\r ")
{
    return ltrim(rtrim(str, chars), chars);
}

// Etiquetas de cliente permitidas (las que empiezan por '+'); las del servidor no se aceptan del cliente.
static std::string FilterClientTags(const std::string &tags)
{
	std::string out;
	size_t ini = 0;
	while (ini <= tags.size()) {
		size_t fin = tags.find(';', ini);
		if (fin == std::string::npos) fin = tags.size();
		std::string t = tags.substr(ini, fin - ini);
		if (t.size() > 1 && t[0] == '+') {
			if (out.size() + t.size() + 1 > 4094) break;
			if (!out.empty()) out.append(";");
			out.append(t);
		}
		ini = fin + 1;
	}
	return out;
}

void User::Parse(std::string message)
{
	// Las lecturas independientes de NICK y de JOIN se lanzan juntas ANTES de tomar el cerrojo global: con la base de
	// datos en otro VPS la espera ya no congela a los demas usuarios (ver DB::Precarga en db.cpp).
	DB::PrecargaAlcance precargaAlcance;
	if (message.size() > 5 && strncasecmp(message.c_str(), "USER ", 5) == 0) {
		std::string host, nick;
		{ PROTO_GUARD; host = mHost; nick = mNickName; }
		DB::PrecargaNick(nick, host);	// si el NICK ya llego, el registro se completa en este USER
	}
	if (message.size() > 5 && (strncasecmp(message.c_str(), "NICK ", 5) == 0 || strncasecmp(message.c_str(), "JOIN ", 5) == 0)) {
		std::string host;
		{ PROTO_GUARD; host = mHost; }
		size_t ini = 5;
		while (ini < message.size() && (message[ini] == ' ' || message[ini] == ':')) ini++;
		size_t fin = message.find_first_of(" \r\n", ini);
		const std::string arg = message.substr(ini, fin == std::string::npos ? std::string::npos : fin - ini);
		if (strncasecmp(message.c_str(), "NICK ", 5) == 0)
			DB::PrecargaNick(arg, host);
		else
			DB::PrecargaJoin(host, arg);
	}
	PROTO_GUARD;
	// Tras Exit() el usuario ya no esta en Users: las lineas que quedaron en el bufer no se ejecutan.
	if (quit)
		return;
	trim(message);
	clientTags.clear();
	if (!message.empty() && message[0] == '@') {
		size_t sp = message.find(' ');
		if (sp == std::string::npos)
			return;
		if (cap_message_tags == true)
			clientTags = FilterClientTags(message.substr(1, sp - 1));
		message.erase(0, sp + 1);
		trim(message);
	}
	std::vector<std::string> results;
	
	Utils::split(message, results, " ");
	if (results.size() == 0)
		return;
	
	std::string cmd = results[0];
	std::transform(cmd.begin(), cmd.end(), cmd.begin(), ::toupper);
	
	if (bShunned == true && bSentNick == true && getMode('o') == false && cmd != "PING" && cmd != "PONG" && cmd != "QUIT" && cmd != "USER" && !(cmd == "PART" && config["allow_part_if_shunned"] && config["allow_part_if_shunned"].as<bool>() == true)) return; /* SHUN: se ignora en silencio, como UnrealIRCd */ if (cmd == "RELOAD")
	{
		if (getMode('o') == false) {
			SendAsServer("461 " + mNickName + " :" + Utils::make_string(mLang, "You do not have iRCop privileges."));
			return;
		} else {
			int unloaded = Module::UnloadAll();
			int loaded = Module::LoadAll();
			if (loaded == -1 || unloaded == -1) {
				SendAsServer("002 " + mNickName + " :" + Utils::make_string(mLang, "Problem loading modules. ircd stopped"));
				exit(1);
			} else
				SendAsServer("002 " + mNickName + " :" + Utils::make_string(mLang, "Unloaded %d modules. Loaded %d modules.", unloaded, loaded));
			return;
		}
	}
	else if (cmd == "REHASH")
	{
		if (getMode('o') == false) {
			SendAsServer("002 " + mNickName + " :" + Utils::make_string(mLang, "You do not have iRCop privileges."));
			return;
		} else {
			config = YAML::LoadFile(config_file);
			// Conserva los enlaces ya establecidos (su nombre y su estado): antes se vaciaba la lista y se creaban objetos nuevos sin nombre,
			// y Server::Send solo envia a los que tienen nombre, asi que el envio al otro servidor se quedaba cortado hasta reiniciar.
			// Solo se quitan los enlaces que ya no estan en la configuracion y solo se anaden (con BURST, como al arrancar) los nuevos.
			std::set<std::string> enConfig;
			for (unsigned int i = 0; i < config["links"].size(); i++) {
				if (config["links"][i]["ip"].as<std::string>() == OwnAMQP)
					continue;
				enConfig.insert(config["links"][i]["ip"].as<std::string>());
			}
			{
				std::lock_guard<std::recursive_mutex> guard(ServersLock);
				for (auto it = Servers.begin(); it != Servers.end();) {
					if (enConfig.count((*it)->ip) == 0) {
						(*it)->deadline.cancel();
						it = Servers.erase(it);
					} else
						++it;
				}
			}
			for (unsigned int i = 0; i < config["links"].size(); i++) {
				if (config["links"][i]["ip"].as<std::string>() == OwnAMQP)
					continue;
				bool existe = false;
				{
					std::lock_guard<std::recursive_mutex> guard(ServersLock);
					for (Server *srv : Servers) {
						if (srv->ip == config["links"][i]["ip"].as<std::string>()) {
							existe = true;
							break;
						}
					}
				}
				if (existe)
					continue;
				Server *srv = new Server(config["links"][i]["ip"].as<std::string>(), config["links"][i]["port"].as<std::string>());
				{
					std::lock_guard<std::recursive_mutex> guard(ServersLock);
					Servers.insert(srv);
				}
				srv->send("BURST");
				Server::sendBurst(srv);
			}
			
			SendAsServer("002 " + mNickName + " :" + Utils::make_string(mLang, "The config has been reloaded."));
			return;
		}
	}
	
	bool command_executed = false;
	for (auto& w : commands) {  // Use range-based for loop for clarity
		if (w != nullptr && w->cmd == cmd) {  // Combine null check and comparison
		    w->command(this, message);
		    command_executed = true;
		    if (w->must_end) {  // Avoid unnecessary comparisons
		        return;
		    }
		    break;  // Exit loop if a matching command is found and doesn't require termination
		}
	}

	if (!command_executed) {  // Handle cases where no matching command is found
		// Handle the situation, e.g., log a warning or throw an exception
		SendAsServer("421 " + mNickName + " :" + Utils::make_string(mLang, "Unknown command.") + " ( " + cmd + " )");
	}
}

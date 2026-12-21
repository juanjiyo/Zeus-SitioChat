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
#include "debugserv.h"
#include "chanmodes.h"
#include "services.h"
#include "sha256.h"
#include "cloak.h"
#include "amqp.h"

extern OperSet miRCOps;
extern Memos MemoMsg;
extern std::set <Server*> Servers;
extern std::recursive_mutex ServersLock;

std::string& ltrim(std::string& str, const std::string& chars = "\t\n\v\f\r ");
std::string& rtrim(std::string& str, const std::string& chars = "\t\n\v\f\r ");
std::string& trim(std::string& str, const std::string& chars = "\t\n\v\f\r ");

void Server::Parse(std::string message)
{
	if (message.length() == 0) return;
	std::vector<std::string>  x;
	Utils::split(message, x, " ");
	std::string cmd = x[0];
	std::transform(cmd.begin(), cmd.end(), cmd.begin(), ::toupper);
	Oper oper;
	bPing = time(0);
	if (cmd == "HUB") {
		if (x.size() < 2) {
			oper.GlobOPs(Utils::make_string("", "HUB is not present, closing connection."));
			return;
		} else if (x[1] != config["hub"].as<std::string>()) {
			oper.GlobOPs(Utils::make_string("", "Closing connection. HUB missmatch. ( %s > %s )", config["hub"].as<std::string>().c_str(), x[1].c_str()));
			return;
		}
	} else if (cmd == "VERSION") {
		if (x.size() < 2) {
			oper.GlobOPs(Utils::make_string("", "Error in DataBases, closing connection."));
			return;
		} else if (DB::GetLastRecord() != x[1] && Server::HUBExiste() == true) {
			oper.GlobOPs(Utils::make_string("", "Sincronyzing DataBases."));
			int syn = DB::Sync(this, x[1]);
			oper.GlobOPs(Utils::make_string("", "DataBases syncronized, %s records updated.", std::to_string(syn).c_str()));
			return;
		}
	} else if (cmd == "SERVER") {
		if (x.size() < 2) {
			oper.GlobOPs(Utils::make_string("", "serverName Error. Closing connection."));
			return;
		} else {
			name = x[1];
			if (Server::IsConected(ip) == false) { DebugServ::say("SERVER", std::string("Servidor") + DebugServ::BLUE + " " + x[1] + DebugServ::C + " entra en la red.");
				std::lock_guard<std::recursive_mutex> guard(ServersLock);
				Servers.insert(this);
			}
			return;
		}
	} else if (cmd == "DB") {
		std::string sql = message.substr(36);
		DB::SQLiteNoReturn(sql);
		DB::AlmacenaDB(message);
	} else if (cmd == "SNICK") {
		if (x.size() < 8) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "SNICK"));
			return;
		}
		User* target = User::GetUser(x[1]);
		if (target) {
			target->Exit(true);
		} else {
			User *user = new NewUser(x[7]);
			user->mNickName = x[1];
			user->mIdent = x[2];
			user->mHost = x[3];
			user->mCloak = x[4];
			user->mvHost = x[5];
			user->bLogin = stoi(x[6]);
			for (unsigned int i = 1; i < x[8].size(); i++) {
				if (x[8][i] == 'x') {
					break;
				} else if (x[8][i] == 'o') {
					user->setMode('o', true);
					miRCOps.insert(x[1]);
				} else if (x[8][i] == 'w') {
					user->setMode('w', true);
				} else if (x[8][i] == 'z') {
					user->setMode('z', true);
				} else if (std::string("iInRDTWHKkqB").find(x[8][i]) != std::string::npos) {
					user->setMode(x[8][i], true);
				} else if (x[8][i] == 'r') {
					user->setMode('r', true);
					user->CheckAccount();
				}
			}
			if (User::AddUser(user, x[1]))
				Watch::Online(user);
		}
	}  else if (cmd == "SUSER") {
		if (x.size() < 3) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "SUSER"));
			return;
		}
		User* target = User::GetUser(x[1]);
		if (target) {
			target->mIdent = x[2];
		}
	} else if (cmd == "SBAN") {
		if (x.size() < 5) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "SBAN"));
			return;
		}
		Channel* chan = Channel::GetChannel(x[1]);
		if (chan) {
			if (chan->IsBan(x[2]) == false)
				chan->SBAN(x[2], x[3], x[4]);
		} else
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "SBAN"));
	} else if (cmd == "SPBAN") {
		if (x.size() < 5) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "SPBAN"));
			return;
		}
		Channel* chan = Channel::GetChannel(x[1]);
		if (chan) {
			if (chan->IsBan(x[2]) == false)
				chan->SPBAN(x[2], x[3], x[4]);
		} else
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "SPBAN"));
	} else if (cmd == "SJOIN") {
		if (x.size() < 4) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "SJOIN"));
			return;
		}
		Channel* chan = Channel::GetChannel(x[2]);
		User* user = User::GetUser(x[1]);
		if (user) {
			if (chan) {
				if (chan->HasUser(user) == false)
				user->SJOIN(chan);
			} else {
				chan = new Channel(x[2]);
				ChanModes::init(chan);
				if (chan) {
					std::transform(x[2].begin(), x[2].end(), x[2].begin(), ::tolower);
					Channels.insert(std::pair<std::string,Channel *>(x[2],chan));
					user->SJOIN(chan);
				}
			}
			if (x[3][1] == 'o') {
				chan->GiveOperator(user);
				chan->broadcast(":" + config["serverName"].as<std::string>() + " MODE " + chan->name + " +o " + user->mNickName);
			} else if (x[3][1] == 'h') {
				chan->GiveHalfOperator(user);
				chan->broadcast(":" + config["serverName"].as<std::string>() + " MODE " + chan->name + " +h " + user->mNickName);
			} else if (x[3][1] == 'v') {
				chan->GiveVoice(user);
				chan->broadcast(":" + config["serverName"].as<std::string>() + " MODE " + chan->name + " +v " + user->mNickName);
			}
			return;
		}
	} else if (cmd == "SPART") {
		if (x.size() < 3) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "SPART"));
			return;
		}
		Channel* chan = Channel::GetChannel(x[2]);
		User* user = User::GetUser(x[1]);
		if (user && chan->HasUser(user) == true)
			user->SPART(chan);
	} else if (cmd == "UMODE") {
		if (x.size() < 3) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "UMODE"));
			return;
		}
		User* user = User::GetUser(x[1]);
		if (!user) {
			return;
		}
		bool add = false;
		if (x[2][0] == '+')
			add = true;
		if (x[2][1] == 'o') {
			user->setMode('o', add);
			if (add) miRCOps.insert(user->mNickName);
			else miRCOps.erase(user->mNickName);
		} else if (x[2][1] == 'w')
			user->setMode('w', add);
		else if (x[2][1] == 'r') {
			user->setMode('r', add);
			user->CheckAccount();
		}
		else if (x[2][1] == 'z')
			user->setMode('z', add);
		else if (std::string("iInRDTWHKkqB").find(x[2][1]) != std::string::npos)
			user->setMode(x[2][1], add);
	} else if (cmd == "CMODE") {
		if (x.size() < 4) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "CMODE"));
			return;
		}
		User* target = nullptr;
		if (x.size() == 5)
			target = User::GetUser(x[4]);
		Channel* chan = Channel::GetChannel(x[2]);
		bool add = false;
		if (x[3][0] == '+')
			add = true;
		if ((!target && x[3][1] != 'b' && x[3][1] != 'r' && !ChanModes::known(x[3][1])) || !chan) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "CMODE"));
			return;
		} if (x[3][1] == 'o' && add == true) {
			chan->GiveOperator(target);
			chan->broadcast(":" + x[1] + " MODE " + chan->name + " +o " + target->mNickName);
		} else if (x[3][1] == 'o' && add == false) {
			chan->RemoveOperator(target);
			chan->broadcast(":" + x[1] + " MODE " + chan->name + " -o " + target->mNickName);
		} else if (x[3][1] == 'h' && add == true) {
			chan->GiveHalfOperator(target);
			chan->broadcast(":" + x[1] + " MODE " + chan->name + " +h " + target->mNickName);
		} else if (x[3][1] == 'h' && add == false) {
			chan->RemoveHalfOperator(target);
			chan->broadcast(":" + x[1] + " MODE " + chan->name + " -h " + target->mNickName);
		} else if (x[3][1] == 'v' && add == true) {
			chan->GiveVoice(target);
			chan->broadcast(":" + x[1] + " MODE " + chan->name + " +v " + target->mNickName);
		} else if (x[3][1] == 'v' && add == false) {
			chan->RemoveVoice(target);
			chan->broadcast(":" + x[1] + " MODE " + chan->name + " -v " + target->mNickName);
		} else if (x[3][1] == 'b' && add == true) {
			chan->setBan(x[4], x[1]);
			chan->broadcast(":" + x[1] + " MODE " + chan->name + " +b " + x[4]);
		} else if (x[3][1] == 'b' && add == false) {
			// copia de la lista: UnBan borra el elemento y el for sobre chan->bans seguia con un iterador invalido (SIGSEGV)
			std::vector<Ban *> coinciden;
			for (auto ban : chan->bans)
				if (ban->mask() == x[4]) coinciden.push_back(ban);
			for (auto ban : coinciden) {
				chan->broadcast(":" + x[1] + " MODE " + chan->name + " -b " + x[4]);
				chan->UnBan(ban);
			}
		} else if (x[3][1] == 'B' && add == true) {
			chan->setpBan(x[4], x[1]);
			chan->broadcast(":" + x[1] + " MODE " + chan->name + " +B " + x[4]);
		} else if (x[3][1] == 'b' && add == false) {
			for (auto ban : chan->pbans) {
				if (ban->mask() == x[4]) {
					chan->broadcast(":" + x[1] + " MODE " + chan->name + " -B " + x[4]);
					chan->UnpBan(ban);
				}
			}
		} else if (x[3][1] == 'r' && add == true) {
			chan->setMode('r', true);
			chan->broadcast(":" + x[1] + " MODE " + chan->name + " +r");
		} else if (x[3][1] == 'r' && add == false) {
			chan->setMode('r', false);
			chan->broadcast(":" + x[1] + " MODE " + chan->name + " -r");
		} else if (ChanModes::known(x[3][1])) {
			std::string p = x.size() >= 5 ? x[4] : "";
			if (ChanModes::apply(chan, x[3][1], add, p))
				chan->broadcast(":" + x[1] + " MODE " + chan->name + " " + x[3] + (p.empty() ? "" : " " + p));
		}
		return;
	} else if (cmd == "QUIT") {
		if (x.size() < 2) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "QUIT"));
			return;
		}
		if (User::FindUser(x[1]) == true)
		{
			User *u = User::GetUser(x[1]);
			if (u->is_local == true) {
				u->Exit(true);
			} else {
				u->QUIT();
			}
		}
	} else if (cmd == "NICK") {
		if (x.size() < 3) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "NICK"));
			return;
		}
		if(User::ChangeNickName(x[1], x[2])) {
			User* user = User::GetUser(x[2]);
			if (!user) {
				oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "NICK"));
				return;
			}
			user->NICK(x[2]);
        } else {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "NICK"));
			return;
		}
	} else if (cmd == "PRIVMSG" || cmd == "NOTICE") {
		if (x.size() < 4) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "PRIVMSG|NOTICE"));
			return;
		}
		std::string mensaje = "";
		for (unsigned int i = 3; i < x.size(); ++i) { mensaje.append(x[i] + " "); }
		trim(mensaje);
		if (x[2][0] == '#') {
			Channel* chan = Channel::GetChannel(x[2]);
			if (chan) {
				chan->broadcast(
					":" + x[1] + " "
					+ x[0] + " "
					+ chan->name + " "
					+ mensaje);
			}
		} else {
			User* target = User::GetUser(x[2]);
			if (target->is_local && Silence::Blocked(target, x[1]) == true)
				return;
			if (target->is_local) {
				target->deliver(":" + x[1] + " "
					+ x[0] + " "
					+ target->mNickName + " "
					+ mensaje);
				return;
			}
		}
	} else if (cmd == "SETNAME") {
		if (x.size() < 3) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "SETNAME"));
			return;
		}
		if (User::FindUser(x[1]) == true) {
			std::string nombre = "";
			for (unsigned int i = 2; i < x.size(); ++i) { nombre += (i > 2 ? " " : "") + x[i]; }
			User *u = User::GetUser(x[1]);
			if (u) u->mRealName = nombre;
		}
	} else if (cmd == "SKICK") {
		if (x.size() < 5) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "SKICK"));
			return;
		}
		std::string reason = "";
		for (unsigned int i = 4; i < x.size(); ++i) { reason.append(x[i] + " "); }
		trim(reason);
		User*  user = User::GetUser(x[1]);
		Channel* chan = Channel::GetChannel(x[2]);
		User*  victim = User::GetUser(x[3]);
		// Un servicio (SpamServ) no es un usuario: su nombre completo llega como "kicker"
		const bool servicio = (user == nullptr && SpamServ::Enabled() && strcasecmp(x[1].c_str(), SpamServ::Svc().c_str()) == 0);
		if (chan && victim && (user || servicio)) {
			victim->kick(user ? user->mNickName : x[1], victim->mNickName, reason, chan);
		}
	} else if (cmd == "SSBAN") {
		// SSBAN <servicio> <#canal> <mascara> <segundos>: ban de SpamServ con duracion propia
		if (x.size() < 5) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "SSBAN"));
			return;
		}
		Channel* chan = Channel::GetChannel(x[2]);
		std::string mask = x[3];
		std::transform(mask.begin(), mask.end(), mask.begin(), ::tolower);
		if (chan && chan->IsBan(mask) == false) {
			chan->setBan(x[3], x[1].substr(0, x[1].find('!')), atoi(x[4].c_str()));
			chan->broadcast(":" + x[1] + " MODE " + chan->name + " +b " + x[3]);
		}
	} else if (cmd == "AWAY") {
		if (x.size() < 2) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "AWAY"));
			return;
		} else if (x.size() == 2) {
			User*  user = User::GetUser(x[1]);
			if (user) {
				user->away("", false);
				return;
			}
		} else {
			User*  user = User::GetUser(x[1]);
			if (user) {
				std::string away = "";
				for (unsigned int i = 2; i < x.size(); ++i) { away.append(x[i] + " "); }
				trim(away);
				user->away(away, true);
			}
		}
	} else if (cmd == "PING") {
		Send("PONG " + config["serverName"].as<std::string>());
		bPing = time(0);
	} else if (cmd == "PONG") {
		bPing = time(0);
	} else if (cmd == "MEMO") {
		if (x.size() < 5) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "MEMO"));
			return;
		}
		std::string mensaje = "";
		for (unsigned int i = 4; i < x.size(); ++i) { mensaje += " " + x[i]; }
		Memo *memo = new Memo();
			memo->sender = x[1];
			memo->receptor = x[2];
			memo->time = (time_t ) stoi(x[3]);
			memo->mensaje = mensaje;
		MemoMsg.insert(memo);
	} else if (cmd == "MEMODEL") {
		if (x.size() < 2) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "MEMODEL"));
			return;
		}
		auto it = MemoMsg.begin();
		while(it != MemoMsg.end())
			if (strcasecmp((*it)->receptor.c_str(), x[1].c_str()) == 0)
				it = MemoMsg.erase(it);
			else
				++it;
	} else if (cmd == "WEBIRC") {
		if (x.size() < 3) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "WEBIRC"));
			return;
		}
		User*  target = User::GetUser(x[1]);
		if (target) {
			target->mCloak = Cloak::Make(x[2]);
			target->mHost = x[2];
		}
	} else if (cmd == "VHOST") {
		if (x.size() < 2) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "VHOST"));
			return;
		}
		User*  target = User::GetUser(x[1]);
		if (target) {
			target->Cycle();
		}
	} else if (cmd == "SQUIT") {
		if (x.size() < 2) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "SQUIT"));
			return;
		} else {
			SQUIT(x[1], true, false);
		}
	} else if (cmd == "SKILL") {
		if (x.size() < 2) {
			oper.GlobOPs(Utils::make_string("", "ERROR: invalid %s.", "SKILL"));
			return;
		} else {
			if (User::FindUser(x[1]) == true)
			{
			  User *u = User::GetUser(x[1]);
			  if (u->is_local == true) {
				u->Exit(true);
			  } else {
				u->QUIT();
			  }
			}
		}
	}
}

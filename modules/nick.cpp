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
#include "clones.h"
#include "base64.h"
#include "chanmodes.h"
#include "module.h"
#include "services.h"
#include "Utils.h"
#include "oper.h"
#include "sha256.h"
#include "cloak.h"
#include "Server.h"
#include "staffrank.h"

extern time_t encendido;
extern OperSet miRCOps;
extern std::map<std::string, unsigned int> bForce;

// Contraseñas falladas en /nick Nick:clave por IP: al 7º fallo dentro de 1 hora, TGLINE de 1 hora a esa IP.
// Se ejecuta bajo el cerrojo global del protocolo (Parse). Devuelve true si el usuario ya no existe.
static std::map<std::string, std::pair<int, time_t> > g_fallosIP;
static const int NICK_FALLOS_GLINE = 7;
static const int NICK_GLINE_SEGUNDOS = 3600;

static void NickFalloOlvidar(User *user) { g_fallosIP.erase(user->mHost); }

static bool NickFalloGline(User *user) {
	const std::string ip = user->mHost;
	if (ip.empty() || ip == "undefined" || ip == "127.0.0.1" || ip == "::1" || DB::EscapeChar(ip) == true || ip.find('\\') != std::string::npos)
		return false;
	const time_t now = time(0);
	auto &f = g_fallosIP[ip];
	if (now - f.second > NICK_GLINE_SEGUNDOS)
		f.first = 0;
	f.first++;
	f.second = now;
	if (f.first < NICK_FALLOS_GLINE)
		return false;
	g_fallosIP.erase(ip);
	const std::string motivo = "Demasiados intentos de contrasena fallidos";
	const std::string nick = user->mNickName;
	ChanServ::ExecDB("DELETE FROM TGLINE WHERE IP='" + ip + "';");
	ChanServ::ExecDB("INSERT INTO TGLINE VALUES ('" + ip + "', '" + motivo + "', '" + config["nickserv"].as<std::string>() + "', " + std::to_string(now) + ", " + std::to_string(NICK_GLINE_SEGUNDOS) + ");");
	Oper oper;
	oper.GlobOPs("Se ha insertado el TGLINE a la IP " + ip + " por " + config["nickserv"].as<std::string>() + ". Motivo: " + motivo);
	DebugServ::say("PASS", DebugServ::RED + "TGLINE de 1 hora" + DebugServ::C + " a la IP " + ip + " por " + std::to_string(NICK_FALLOS_GLINE) + " claves incorrectas");
	user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + (user->bSentNick ? nick : std::string("*")) + " :" + Utils::make_string(user->mLang, "Too much identify attempts for this nick. Try in 1 hour."));
	std::vector<User *> victims;
	for (auto &par : Users)
		if (par.second != nullptr && par.second != user && par.second->mHost == ip)
			victims.push_back(par.second);
	for (User *v : victims) {
		if (v->is_local == true)
			v->Exit(true);
		else {
			const std::string n = v->mNickName;
			v->QUIT();
			Server::Send("SKILL " + n);
		}
	}
	user->Exit(true);
	return true;
}

class CMD_Nick : public Module
{
	public:
	CMD_Nick() : Module("NICK", 50, false) {};
	~CMD_Nick() {};
	virtual void command(User *user, std::string message) override {
		std::vector<std::string> results;
		Utils::split(message, results, " ");
		if (results.size() < 2) {
			user->SendAsServer("431 " + user->mNickName + " :" + Utils::make_string(user->mLang, "No nickname: [ /nick yournick ]"));
			return;
		}
		
		if (results[1][0] == ':')
			results[1] = results[1].substr(1, results[1].length());

		// IRCv3: mientras el cliente negocia capacidades (CAP LS/REQ sin CAP END) el registro queda retenido.
		if (user->bSentNick == false && user->negotiating == true) {
			user->pendingNick = message;
			return;
		}

		if (OperServ::IsSpam(results[1], "N") == true && OperServ::IsSpam(results[1], "E") == false) {
			user->SendAsServer("432 " + results[1] + " :" + Utils::make_string(user->mLang, "Your nick is marked as SPAM."));
			return;
		}

		std::string nickname = results[1];
		std::string password = "";
	
		if (nickname.find("!") != std::string::npos || nickname.find(":") != std::string::npos) {
			std::vector<std::string> nickpass;
			Utils::split(nickname, nickpass, ":!");
			if (nickpass.size() == 1) {
			    	user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + (user->bSentNick ? user->mNickName : std::string("*")) + " :" + Utils::make_string(user->mLang, "The nick is registered, you must give the password to use it: /nick %s:password", nickname.c_str()));
			    	if (user->bSentNick == false) user->SendAsServer("464 * :" + Utils::make_string(user->mLang, "The nick is registered, you must give the password to use it: /nick %s:password", nickname.c_str()));
				return;
			}
			nickname = nickpass[0];
			password = nickpass[1];
		} else if (!user->PassWord.empty()) {
			if (!user->sasl_account.empty() && strcasecmp(user->sasl_account.c_str(), nickname.c_str()) != 0) {
				// La clave de SASL solo vale para su cuenta: no se prueba contra otro nick.
				user->PassWord.clear();
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + (user->bSentNick ? user->mNickName : std::string("*")) + " :" + Utils::make_string(user->mLang, "The SASL account %s does not match the nick %s.", user->sasl_account.c_str(), nickname.c_str()));
			} else
				password = user->PassWord;
		}

		if (Utils::checknick(nickname) == false) {
			user->SendAsServer("432 " + nickname + " :" + Utils::make_string(user->mLang, "The nick contains no-valid characters."));
			return;
		}
		if (user->getMode('o') == false && NickServ::IsForbidden(nickname) == true) {
			std::string mo = DB::SQLiteReturnString("SELECT MOTIVO FROM NICKFORBID WHERE NICK='" + nickname + "';");
			user->SendAsServer("432 " + nickname + " :" + Utils::make_string(user->mLang, "The nick %s is forbidden: %s", nickname.c_str(), mo.empty() ? "" : decode_base64(mo).c_str()));
			return;
		}

		if (strcasecmp(nickname.c_str(), "zeusircd") == 0) {
			user->SendAsServer("432 " + results[1] + " :" + Utils::make_string(user->mLang, "Reserved NickName."));
			return;
		}

		if ((bForce.find(nickname)) != bForce.end()) {
			if (bForce.count(nickname) >= 7) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + (user->bSentNick ? user->mNickName : std::string("*")) + " :" + Utils::make_string(user->mLang, "Too much identify attempts for this nick. Try in 1 hour."));
				return;
			}
		}

		if (user->bSentNick)
		{
			if (user->canchangenick() == false) {
				user->SendAsServer("432 " + user->mNickName + " :" + Utils::make_string(user->mLang, "You cannot change your nick."));
				return;
			} else if (strcmp(nickname.c_str(), user->mNickName.c_str()) == 0) {
				return;
			} else if (strcasecmp(nickname.c_str(), user->mNickName.c_str()) == 0) {
				cmdNick(user, nickname);
				return;
			} else if (NickServ::Login(nickname, password) == true) {
				bForce[nickname] = 0;
				if (User::FindUser(nickname) == true)
				{
				  User *u = User::GetUser(nickname);
				  if (u->is_local == true) {
				    u->Exit(true);
				  } else {
				    u->QUIT();
				    Server::Send("QUIT " + u->mNickName);
				  }
				}
				if (user->getMode('r') == false) {
					user->setMode('r', true);
					user->SendAsServer("MODE " + nickname + " +r");
					Server::Send("UMODE " + nickname + " +r");
					Clones::Follow(nickname, user->mHost);
				}
				std::string lang = NickServ::GetLang(nickname);
				if (lang != "")
					user->mLang = lang;
				cmdNick(user, nickname);
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + (user->bSentNick ? user->mNickName : std::string("*")) + " :" + Utils::make_string(user->mLang, "Welcome home."));
				NickFalloOlvidar(user);
				NickServ::UpdateLogin(user);
				return;
			} else if (NickServ::IsSuspended(nickname) == true) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + (user->bSentNick ? user->mNickName : std::string("*")) + " :" + Utils::make_string(user->mLang, "The nick %s is suspended.", nickname.c_str()));
				return;
			} else if (NickServ::IsRegistered(nickname) == true) {
				if (password == "") {
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + (user->bSentNick ? user->mNickName : std::string("*")) + " :" + Utils::make_string(user->mLang, "The nick is registered, you must give the password to use it: /nick %s:password", nickname.c_str()));
					return;
				}
				else if (bForce.count(nickname) > 0) {
					bForce[nickname]++;
					DebugServ::say("PASS", DebugServ::RED + "Clave incorrecta" + DebugServ::C + " para el nick" + DebugServ::BLUE + " " + nickname);
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + (user->bSentNick ? user->mNickName : std::string("*")) + " :" + Utils::make_string(user->mLang, "Wrong password."));
					if (NickFalloGline(user)) return;
					return;
				} else {
					bForce[nickname] = 1;
					DebugServ::say("PASS", DebugServ::RED + "Clave incorrecta" + DebugServ::C + " para el nick" + DebugServ::BLUE + " " + nickname);
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + (user->bSentNick ? user->mNickName : std::string("*")) + " :" + Utils::make_string(user->mLang, "Wrong password."));
					if (NickFalloGline(user)) return;
					return;
				}
			} else if (User::FindUser(nickname)) {
				user->SendAsServer("433 " + nickname + " " + nickname + " :" + Utils::make_string(user->mLang, "The nick is used by somebody."));
				return;
			} else {
				if (user->getMode('r') == true) {
					user->setMode('r', false);
					user->SendAsServer("MODE " + user->mNickName + " -r");
					Server::Send("UMODE " + user->mNickName + " -r");
				}
				cmdNick(user, nickname);
			}
		}
		else
		{
			if (NickServ::Login(nickname, password) == true) {
				bForce[nickname] = 0;
				if (User::FindUser(nickname) == true)
				{
				  User *u = User::GetUser(nickname);
				  if (u->is_local == true) {
				    u->Exit(true);
				  } else {
				    u->QUIT();
				    Server::Send("QUIT " + u->mNickName);
				  }
				}
				if (user->getMode('r') == false) {
					user->setMode('r', true);
					user->SendAsServer("MODE " + nickname + " +r");
					Server::Send("UMODE " + nickname + " +r");
					Clones::Follow(nickname, user->mHost);
				}
				std::string lang = NickServ::GetLang(nickname);
				if (lang != "")
					user->mLang = lang;
				cmdNick(user, nickname);
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + (user->bSentNick ? user->mNickName : std::string("*")) + " :" + Utils::make_string(user->mLang, "Welcome home."));
				NickFalloOlvidar(user);
				NickServ::UpdateLogin(user);
				if (!user->sasl_account.empty())
					user->PassWord.clear();
				return;
			} else if (NickServ::IsSuspended(nickname) == true) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + (user->bSentNick ? user->mNickName : std::string("*")) + " :" + Utils::make_string(user->mLang, "The nick %s is suspended.", nickname.c_str()));
				return;
			} else if (NickServ::IsRegistered(nickname) == true) {
				if (password == "") {
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + (user->bSentNick ? user->mNickName : std::string("*")) + " :" + Utils::make_string(user->mLang, "The nick is registered, you must give the password to use it: /nick %s:password", nickname.c_str()));
					user->SendAsServer("464 * :" + Utils::make_string(user->mLang, "The nick is registered, you must give the password to use it: /nick %s:password", nickname.c_str()));
					return;
				}
				else if (bForce.count(nickname) > 0) {
					bForce[nickname]++;
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + (user->bSentNick ? user->mNickName : std::string("*")) + " :" + Utils::make_string(user->mLang, "Wrong password."));
					if (NickFalloGline(user)) return;
					return;
				} else {
					bForce[nickname] = 1;
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + (user->bSentNick ? user->mNickName : std::string("*")) + " :" + Utils::make_string(user->mLang, "Wrong password."));
					if (NickFalloGline(user)) return;
					return;
				}
			} else if (User::FindUser(nickname)) {
				user->SendAsServer("433 " + nickname + " " + nickname + " :" + Utils::make_string(user->mLang, "The nick is used by somebody."));
				return;
			} else {
				if (user->getMode('r') == true) {
					user->setMode('r', false);
					user->SendAsServer("MODE " + user->mNickName + " -r");
					Server::Send("UMODE " + user->mNickName + " -r");
				}
				cmdNick(user, nickname);
			}
		}
	}
	
	void cmdNick(User *user, std::string& newnick) {
		if(user->bSentNick) {
			if (strcasecmp(newnick.c_str(), user->mNickName.c_str()) == 0) {
				user->deliver(user->messageHeader() + "NICK " + newnick);
				Server::Send("NICK " + user->mNickName + " " + newnick);
				std::string oldheader = user->messageHeader();
				std::string oldnick = user->mNickName;
				user->mNickName = newnick;
				User::ChangeNickName(oldnick, newnick);
				for (auto channel : user->channels) {
					channel->broadcast_except_me(newnick, oldheader + "NICK " + newnick);
					ChanServ::CheckModes(user, channel->name);
				}
			} else if(User::FindUser(newnick) == false) {
				Whowas::Record(user);
				DebugServ::say("NICK", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "cambia de nick a" + DebugServ::BLUE + " " + newnick);
				user->deliver(user->messageHeader() + "NICK " + newnick);
				Server::Send("NICK " + user->mNickName + " " + newnick);
				std::string oldheader = user->messageHeader();
				std::string oldnick = user->mNickName;
				user->mNickName = newnick;
				User::ChangeNickName(oldnick, newnick);
				for (auto channel : user->channels) {
					channel->broadcast_except_me(newnick, oldheader + "NICK " + newnick);
					ChanServ::CheckModes(user, channel->name);
				}
				user->CheckAccount();
				ChanModes::nickevent(user);
				user->mCloak = Cloak::Make(user->mHost);
				if (user->getMode('r') == true)
					NickServ::checkmemos(user);
				if (OperServ::IsOper(newnick) == true && user->getMode('o') == false) {
					miRCOps.insert(newnick);
					user->setMode('o', true);
					user->SendAsServer("MODE " + newnick + " +o");
					Server::Send("UMODE " + newnick + " +o");
				} else if (user->getMode('o') == true && OperServ::IsOper(newnick) == false) {
					miRCOps.erase(newnick);
					user->setMode('o', false);
					user->SendAsServer("MODE " + newnick + " -o");
					Server::Send("UMODE " + newnick + " -o");
				}
				StaffApplyBotModes(user, StaffIsBot(newnick));
				user->Cycle();
			} else {
				user->SendAsServer("436 "	+ newnick + " "	+ newnick + " :" + Utils::make_string(user->mLang, "Nick is in use."));
			}
		} else {
			if (User::AddUser(user, newnick)) {
				user->is_local = true;
				user->deliver(user->messageHeader() + "NICK :" + newnick);
				user->mNickName = newnick;
				user->mCloak = Cloak::Make(user->mHost);
				std::string vhost = NickServ::GetvHost(newnick);
				if (!vhost.empty())
					user->mvHost = vhost;
				else
					user->mvHost = user->mCloak;
				if (user->bSentUser) DebugServ::say("CONECTA", DebugServ::GREEN + "Conecta" + DebugServ::C + ":" + DebugServ::BLUE + " NICK" + DebugServ::C + ": " + newnick + " " + DebugServ::O + DebugServ::BLUE + "IDENT" + DebugServ::C + ": " + user->mIdent + " " + DebugServ::O + DebugServ::BLUE + "IP/HOST" + DebugServ::C + ": " + user->mHost + " " + DebugServ::O + DebugServ::BLUE + "REALNAME" + DebugServ::C + ": " + user->mRealName + " " + DebugServ::O + DebugServ::BLUE + "SERVIDOR" + DebugServ::C + ": " + config["serverName"].as<std::string>());
				user->bLogin = time(0);
				user->bSentNick = true; if (OperServ::IsShunned(user->mHost) == true && Server::IsExceptMask(user->mHost) == false) { user->bShunned = true; DebugServ::say("SHUN", DebugServ::RED + "Shun" + DebugServ::C + ": conecta silenciado" + DebugServ::BLUE + " " + newnick + " " + DebugServ::C + "desde" + DebugServ::BLUE + " " + user->mHost); }

				if(!user->bSentMotd) {
					user->bSentMotd = true;
					
					struct tm tm;
					localtime_r(&encendido, &tm);
					char date[32];
					strftime(date, sizeof(date), "%r %d-%m-%Y", &tm);
					std::string fecha = date;
					user->SendAsServer("001 " + user->mNickName + " :" + Utils::make_string(user->mLang, "Welcome to \002%s.\002", config["network"].as<std::string>().c_str()));
					user->SendAsServer("002 " + user->mNickName + " :" + Utils::make_string(user->mLang, "Your server is: %s working with: %s", config["serverName"].as<std::string>().c_str(), config["version"].as<std::string>().c_str()));
					user->SendAsServer("003 " + user->mNickName + " :" + Utils::make_string(user->mLang, "This server was created: %s", fecha.c_str()));
					user->SendAsServer("004 " + user->mNickName + " " + config["serverName"].as<std::string>() + " " + config["version"].as<std::string>() + " rzowiInRDTWHKkqB robBvheintspCSTOKumMNRzWQldJjFExyH r");
					user->SendAsServer("005 " + user->mNickName + " NETWORK=" + config["network"].as<std::string>() + " are supported by this server");
					user->SendAsServer("005 " + user->mNickName + " NICKLEN=" + config["nicklen"].as<std::string>() + " MAXCHANNELS=" + config["maxchannels"].as<std::string>() + " CHANNELLEN=" + config["chanlen"].as<std::string>() + " NAMELEN=50 are supported by this server");
					user->SendAsServer("005 " + user->mNickName + " PREFIX=(ohv)@%+ STATUSMSG=@%+ SILENCE=15 WATCH=128 WATCHOPTS=A are supported by this server");
					user->SendAsServer("005 " + user->mNickName + " CHANMODES=beB,,ldJjFExyH,intspCSTOKumMNRzWQr MODES=6 are supported by this server");
					user->SendAsServer("002 " + user->mNickName + " :" + Utils::make_string(user->mLang, "There are \002%s\002 users and \002%s\002 channels.", std::to_string(Users.size()).c_str(), std::to_string(Channels.size()).c_str()));
					user->SendAsServer("002 " + user->mNickName + " :" + Utils::make_string(user->mLang, "There are \002%s\002 registered nicks and \002%s\002 registered channels.", std::to_string(NickServ::GetNicks()).c_str(), std::to_string(ChanServ::GetChans()).c_str()));
					user->SendAsServer("002 " + user->mNickName + " :" + Utils::make_string(user->mLang, "There are \002%s\002 connected iRCops.", std::to_string(Oper::Count()).c_str()));
					user->SendAsServer("002 " + user->mNickName + " :" + Utils::make_string(user->mLang, "There are \002%s\002 connected servers.", std::to_string(Server::count()).c_str()));
					user->Parse("MOTD");
					if (user->getMode('z') == true) {
						user->SendAsServer("MODE " + user->mNickName + " +z");
					} if (user->getMode('w') == true) {
						user->SendAsServer("MODE " + user->mNickName + " +w");
					} if (OperServ::IsOper(user->mNickName) == true) {
						miRCOps.insert(user->mNickName);
						user->setMode('o', true);
						user->SendAsServer("MODE " + user->mNickName + " +o");
					}
					StaffApplyBotModes(user, StaffIsBot(user->mNickName));
					user->SendAsServer("396 " + user->mNickName + " " + user->mvHost + " :is now your hidden host");
					// +T por defecto (cada usuario puede quitarlo con /mode nick -T). Se activa con default_umode_T en zeus.yaml
					if (config["default_umode_T"] && config["default_umode_T"].as<bool>() == true && user->getMode('T') == false) {
						user->setMode('T', true);
						user->SendAsServer("MODE " + user->mNickName + " +T");
					}
					std::string modos = "+";
					if (user->getMode('r') == true)
						modos.append("r");
					if (user->getMode('z') == true)
						modos.append("z");
					if (user->getMode('w') == true)
						modos.append("w");
					if (user->getMode('o') == true)
						modos.append("o");
					if (user->getMode('T') == true)
						modos.append("T");
					std::string identi = "ZeusiRCd";
					if (!user->mIdent.empty())
						identi = user->mIdent;
					else
						user->mIdent = identi;
					Server::Send("SNICK " + user->mNickName + " " + identi + " " + user->mHost + " " + user->mCloak + " " + user->mvHost + " " + std::to_string(user->bLogin) + " " + user->mServer + " " + modos);
					if (user->getMode('r') == true)
						NickServ::checkmemos(user);
					user->CheckAccount();
					user->AutoJoin();
				}
			}
		}
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_Nick);
}

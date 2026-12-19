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
#include "chanmodes.h"
#include "module.h"
#include "db.h"
#include "Server.h"
#include "oper.h"
#include "Utils.h"
#include "services.h"
#include "Config.h"
#include "sha256.h"
#include "passhash.h"
#include "base64.h"
#include <vector>
#include <algorithm>
#include "staffrank.h"
#include <mutex>
#include <map>

using namespace std;

Memos MemoMsg;

void ChanServ::DoRegister(User *user, Channel *chan) {
	string sql = "SELECT TOPIC FROM CANALES WHERE NOMBRE='" + chan->name + "';";
	string topic = DB::SQLiteReturnString(sql);
	sql = "SELECT REGISTERED FROM CANALES WHERE NOMBRE='" + chan->name + "';";
	int creado = DB::SQLiteReturnInt(sql);
	if (topic != "") {
		topic = decode_base64(topic);
		chan->mTopic = topic;
		user->SendAsServer("332 " + user->mNickName + " " + chan->name + " :" + topic);
		user->SendAsServer("333 " + user->mNickName + " " + chan->name + " " + config["chanserv"].as<std::string>() + " " + std::to_string(creado));
	}
	if (chan->getMode('r') == false) {
		chan->setMode('r', true);
		user->deliver(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " +r");
		Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " +r");
	}
	user->SendAsServer("324 " + user->mNickName + " " + chan->name + " " + ChanModes::modestring(chan));
	user->SendAsServer("329 " + user->mNickName + " " + chan->name + " " + std::to_string(creado));
	if (chan->getMode('r') == true) {
		std::string em = ChanServ::GetInfo(chan->name, "ENTRYMSG");
		if (em.empty() == false) {
			std::string texto = decode_base64(em);
			size_t pos;
			while ((pos = texto.find("<nick>")) != std::string::npos)
				texto.replace(pos, 6, user->mNickName);
			user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + texto);
		}
		ChanServ::AutoLimit(chan);
	}
}

int ChanServ::HasMode(const string &canal, string mode) {
	std::transform(mode.begin(), mode.end(), mode.begin(), ::toupper);
	string sql;
	if (mode == "COUNTRY") {
		sql = "SELECT " + mode + " FROM CMODES WHERE CANAL='" + canal + "';";
		return (DB::SQLiteReturnString(sql) != "");
	} else {
		sql = "SELECT " + mode + " FROM CMODES WHERE CANAL='" + canal + "';";
		return (DB::SQLiteReturnInt(sql));
	}
}

int ChanServ::Level (const string &channel, const string &option, int def) {
	if (DB::EscapeChar(channel) == true)
		return def;
	string r = DB::SQLiteReturnString("SELECT NIVEL FROM CHANLEVELS WHERE CANAL='" + channel + "' AND OPCION='" + option + "';");
	if (r.empty())
		return def;
	int n = atoi(r.c_str());
	return (n >= 1 && n <= 5) ? n : def;
}

bool ChanServ::IsSuspended (const string &channel) {
	if (DB::EscapeChar(channel) == true)
		return false;
	return DB::SQLiteReturnString("SELECT VALOR FROM CHANINFO WHERE CANAL='" + channel + "' AND CAMPO='SUSPEND';").empty() == false;
}

bool ChanServ::IsForbidden (const string &channel) {
	if (DB::EscapeChar(channel) == true)
		return false;
	return DB::SQLiteReturnString("SELECT CANAL FROM CHANFORBID WHERE CANAL='" + channel + "';").empty() == false;
}

int ChanServ::UserAccess (User *user, const string &channel) {
	int acc = ChanServ::Access(user->mNickName, channel);
	if (acc > 0 && user->getMode('o') == false && user->getMode('r') == false && ChanServ::HasMode(channel, "SECURE"))
		return 0;
	return acc;
}

bool ChanServ::SecureBlocks (Channel *chan, User *target, char mode) {
	if (chan == nullptr || target == nullptr || chan->getMode('r') == false)
		return false;
	if (mode == 'o')
		return ChanServ::HasMode(chan->name, "SECUREOPS") && ChanServ::UserAccess(target, chan->name) < 1;
	if (mode == 'h')
		return ChanServ::HasMode(chan->name, "SECUREHALFOPS") && ChanServ::UserAccess(target, chan->name) < 1;
	int acc = ChanServ::UserAccess(target, chan->name);
	if (ChanServ::HasMode(chan->name, "AUTOVOICE") && acc < 1)
		acc = 1;
	return ChanServ::HasMode(chan->name, "SECUREVOICES") && acc < 1;
}

bool ChanServ::ExecDB (std::string sql) {
	if (DB::SQLiteNoReturn(sql) == false)
		return false;
	if (config["database"]["cluster"].as<bool>() == false) {
		sql = "DB " + DB::GenerateID() + " " + sql;
		DB::AlmacenaDB(sql);
		Server::Send(sql);
	}
	return true;
}

std::string ChanServ::GetInfo (const std::string &channel, const std::string &field) {
	if (DB::EscapeChar(channel) == true)
		return "";
	return DB::SQLiteReturnString("SELECT VALOR FROM CHANINFO WHERE CANAL='" + channel + "' AND CAMPO='" + field + "';");
}

void ChanServ::DebugNotice (Channel *chan, const std::string &text) {
	if (chan == nullptr || chan->getMode('r') == false || ChanServ::HasMode(chan->name, "DEBUG") == 0)
		return;
	chan->broadcast(":" + config["chanserv"].as<std::string>() + " NOTICE " + chan->name + " :" + text);
}

void ChanServ::AutoLimit (Channel *chan) {
	if (chan == nullptr || chan->getMode('r') == false || chan->users.empty() || ChanServ::HasMode(chan->name, "AUTOLIMIT") == 0)
		return;
	const std::string svc = config["chanserv"].as<std::string>();
	const std::string deseado = std::to_string(chan->users.size() + 3);
	auto it = chan->cparam.find('l');
	if (it != chan->cparam.end() && it->second == deseado)
		return;
	if (ChanModes::apply(chan, 'l', true, deseado)) {
		chan->broadcast(":" + svc + " MODE " + chan->name + " +l " + deseado);
		Server::Send("CMODE " + svc + " " + chan->name + " +l " + deseado);
	}
}

void ChanServ::AutoLimitTick () {
	std::vector<std::string> nombres;
	for (auto &par : Channels)
		nombres.push_back(par.first);
	for (const std::string &nombre : nombres) {
		auto it = Channels.find(nombre);
		if (it != Channels.end() && it->second != nullptr)
			ChanServ::AutoLimit(it->second);
	}
}

void ChanServ::EnforceSecure (Channel *chan) {
	if (chan == nullptr || chan->getMode('r') == false)
		return;
	const std::string svc = config["chanserv"].as<std::string>();
	std::vector<User *> ops(chan->operators.begin(), chan->operators.end());
	for (User *u : ops)
		if (ChanServ::SecureBlocks(chan, u, 'o')) {
			chan->broadcast(":" + svc + " MODE " + chan->name + " -o " + u->mNickName);
			chan->RemoveOperator(u);
			Server::Send("CMODE " + svc + " " + chan->name + " -o " + u->mNickName);
		}
	std::vector<User *> hs(chan->halfoperators.begin(), chan->halfoperators.end());
	for (User *u : hs)
		if (ChanServ::SecureBlocks(chan, u, 'h')) {
			chan->broadcast(":" + svc + " MODE " + chan->name + " -h " + u->mNickName);
			chan->RemoveHalfOperator(u);
			Server::Send("CMODE " + svc + " " + chan->name + " -h " + u->mNickName);
		}
	std::vector<User *> vs(chan->voices.begin(), chan->voices.end());
	for (User *u : vs)
		if (ChanServ::SecureBlocks(chan, u, 'v')) {
			chan->broadcast(":" + svc + " MODE " + chan->name + " -v " + u->mNickName);
			chan->RemoveVoice(u);
			Server::Send("CMODE " + svc + " " + chan->name + " -v " + u->mNickName);
		}
}

void ChanServ::CheckModes(User *user, const string &channel) {
	if (NickServ::GetOption("NOOP", user->mNickName) == true)
		return;
	Channel* chan = Channel::GetChannel(channel);
	if (!chan)
		return;
	if (!chan->HasUser(user))
		return;
	if (ChanServ::IsRegistered(chan->name) == false)
		return;
	const std::string svc = config["chanserv"].as<std::string>();
	const int access = ChanServ::UserAccess(user, chan->name);
	const int nivO = ChanServ::Level(chan->name, "AUTOOP", 3), nivH = ChanServ::Level(chan->name, "AUTOHALFOP", 2), nivV = ChanServ::Level(chan->name, "AUTOVOICE", 1);
	// modo que le corresponde segun su acceso: o, h, v o ninguno
	char d = access >= nivO ? 'o' : access >= nivH ? 'h' : access >= nivV ? 'v' : 0;
	if (d == 0 && HasMode(channel, "AUTOVOICE"))
		d = 'v';
	auto quita = [&](char m) {
		chan->broadcast(":" + svc + " MODE " + chan->name + " -" + m + " " + user->mNickName);
		if (m == 'o') chan->RemoveOperator(user); else if (m == 'h') chan->RemoveHalfOperator(user); else chan->RemoveVoice(user);
		Server::Send("CMODE " + svc + " " + chan->name + " -" + std::string(1, m) + " " + user->mNickName);
	};
	auto da = [&](char m) {
		chan->broadcast(":" + svc + " MODE " + chan->name + " +" + m + " " + user->mNickName);
		if (m == 'o') chan->GiveOperator(user); else if (m == 'h') chan->GiveHalfOperator(user); else chan->GiveVoice(user);
		Server::Send("CMODE " + svc + " " + chan->name + " +" + std::string(1, m) + " " + user->mNickName);
	};
	const char cur = chan->IsOperator(user) ? 'o' : chan->IsHalfOperator(user) ? 'h' : chan->IsVoice(user) ? 'v' : 0;
	if (cur == 'o') {
		if (d != 'o') quita('o');
	} else if (cur == 'h') {
		if (d == 'o') { quita('h'); da('o'); }
		else if (d != 'h') quita('h');
	} else if (cur == 'v') {
		if (d == 0) quita('v');
		else if (d == 'h' || d == 'o') { quita('v'); da(d); }
	} else if (d != 0)
		da(d);
}

bool ChanServ::IsRegistered(string channel) {
	string sql = "SELECT NOMBRE from CANALES WHERE NOMBRE='" + channel + "';";
	string retorno = DB::SQLiteReturnString(sql);
	if (strcasecmp(retorno.c_str(), channel.c_str()) == 0)
		return true;
	else
		return false;
}

bool ChanServ::IsFounder(string nickname, string channel) {
	string sql = "SELECT OWNER from CANALES WHERE NOMBRE='" + channel + "';";
	string retorno = DB::SQLiteReturnString(sql);
	if (strcasecmp(retorno.c_str(), nickname.c_str()) == 0)
		return true;
	else
		return false;
}

int ChanServ::Access (string nickname, string channel) {
	string sql = "SELECT ACCESO from ACCESS WHERE USUARIO='" + nickname + "'  AND CANAL='" + channel + "';";
	string retorno = DB::SQLiteReturnString(sql);
	User* user = User::GetUser(nickname);
	if (retorno.empty() == false || IsFounder(nickname, channel) == true)
		if ((user == nullptr || user->getMode('o') == false) && ChanServ::IsSuspended(channel) == true)
			return 0;
	if (strcasecmp(retorno.c_str(), "VOP") == 0)
		return 1;
	else if (strcasecmp(retorno.c_str(), "HOP") == 0)
		return 2;
	else if (strcasecmp(retorno.c_str(), "AOP") == 0)
		return 3;
	else if (strcasecmp(retorno.c_str(), "SOP") == 0)
		return 4;
	else if (ChanServ::IsFounder(nickname, channel) == true)
		return 5;
	else if (user)
		if (user->getMode('o') == true)
			return 5;
	return 0;
}

bool ChanServ::IsAKICK(string mascara, const string &canal) {
	vector <string> akicks;
	std::transform(mascara.begin(), mascara.end(), mascara.begin(), ::tolower);
	string sql = "SELECT MASCARA from AKICK WHERE CANAL='" + canal + "';";
	akicks = DB::SQLiteReturnVector(sql);
	for (unsigned int i = 0; i < akicks.size(); i++) {
		std::transform(akicks[i].begin(), akicks[i].end(), akicks[i].begin(), ::tolower);
		if (Utils::Match(akicks[i].c_str(), mascara.c_str()) == 1)
			return true;
	}
	return false;
}

bool ChanServ::CheckKEY(const string &canal, string key) {
	string sql = "SELECT CLAVE from CANALES WHERE NOMBRE='" + canal + "';";
	string retorno = DB::SQLiteReturnString(sql);
	if (retorno.length() == 0 || key.length() == 0)
		return true;
	if (retorno == key)
		return true;
	else
		return false;
}

bool ChanServ::IsKEY(const string &canal) {
	string sql = "SELECT CLAVE from CANALES WHERE NOMBRE='" + canal + "';";
	string retorno = DB::SQLiteReturnString(sql);
	return (retorno.length() > 0);
}

int ChanServ::GetChans () {
	string sql = "SELECT COUNT(*) FROM CANALES;";
	return DB::SQLiteReturnInt(sql);
}

bool ChanServ::CanRegister(User *user, string channel) {
	string sql = "SELECT COUNT(*) FROM CANALES WHERE FOUNDER='" + user->mNickName + "';";
	int channels = DB::SQLiteReturnInt(sql);
	if (channels >= config["maxchannels"].as<int>())
		return false;

	Channel* chan = Channel::GetChannel(channel);
	if (chan)
		return (chan->HasUser(user) && chan->IsOperator(user));

	return false;
}

bool ChanServ::CanGeoIP(User *user, string channel) {
	std::string country = Utils::GetGeoIP(user->mHost);
	std::string sql = "SELECT COUNTRY FROM CMODES WHERE CANAL = '" + channel + "';";
	std::string dbcountry = DB::SQLiteReturnString(sql);
	if (dbcountry == "")
		return true;
	return (strcasecmp(dbcountry.c_str(), country.c_str()));
}


void NickServ::UpdateLogin (User *user) {
	if (Server::HUBExiste() == false) return;

	string sql = "UPDATE NICKS SET LASTUSED=" + std::to_string(time(0)) + " WHERE NICKNAME='" + user->mNickName + "';";
	if (DB::SQLiteNoReturn(sql) == false) return;
	if (config["database"]["cluster"].as<bool>() == false) {
		sql = "DB " + DB::GenerateID() + " " + sql;
		DB::AlmacenaDB(sql);
		Server::Send(sql);
	}
	return;
}

bool NickServ::IsRegistered(string nickname) {
	if (nickname.empty())
		return false;
	string sql = "SELECT NICKNAME from NICKS WHERE NICKNAME='" + nickname + "';";
	string retorno = DB::SQLiteReturnString(sql);
	return (strcasecmp(retorno.c_str(), nickname.c_str()) == 0);
} 

bool NickServ::IsSuspended (const string &nickname) {
	if (nickname.empty() || DB::EscapeChar(nickname) == true)
		return false;
	std::string retorno = DB::SQLiteReturnString("SELECT NICK FROM SUSPEND WHERE NICK='" + nickname + "';");
	return strcasecmp(retorno.c_str(), nickname.c_str()) == 0;
}

std::string NickServ::GetInfo (const std::string &nick, const std::string &field) {
	if (nick.empty() || DB::EscapeChar(nick) == true || DB::EscapeChar(field) == true)
		return "";
	return DB::SQLiteReturnString("SELECT VALOR FROM NICKINFO WHERE NICK='" + nick + "' AND CAMPO='" + field + "';");
}

bool NickServ::SetInfo (const std::string &nick, const std::string &field, const std::string &value) {
	if (Server::HUBExiste() == false || nick.empty() || DB::EscapeChar(nick) == true || DB::EscapeChar(field) == true || DB::EscapeChar(value) == true)
		return false;
	if (value.empty())
		return ChanServ::ExecDB("DELETE FROM NICKINFO WHERE NICK='" + nick + "' AND CAMPO='" + field + "';");
	return ChanServ::ExecDB("REPLACE INTO NICKINFO (NICK, CAMPO, VALOR) VALUES ('" + nick + "', '" + field + "', '" + value + "');");
}

void NickServ::DropInfo (const std::string &nick) {
	if (Server::HUBExiste() == false || nick.empty() || DB::EscapeChar(nick) == true)
		return;
	ChanServ::ExecDB("DELETE FROM NICKINFO WHERE NICK='" + nick + "';");
	ChanServ::ExecDB("DELETE FROM NICKMARCAS WHERE NICK='" + nick + "';");
	ChanServ::ExecDB("DELETE FROM MEMOS WHERE DEST='" + nick + "';");
	ChanServ::ExecDB("DELETE FROM MEMOIGNORE WHERE NICK='" + nick + "';");
}

bool NickServ::IsForbidden (const std::string &nick) {
	if (nick.empty() || DB::EscapeChar(nick) == true)
		return false;
	return DB::SQLiteReturnString("SELECT NICK FROM NICKFORBID WHERE NICK='" + nick + "';").empty() == false;
}

void NickServ::SaveQuit (const std::string &nick, const std::string &msg) {
	std::string m;
	for (unsigned char c : msg)
		if (c >= 32 && c != 127 && m.length() < 100)
			m.push_back((char) c);
	if (m.empty())
		return;
	SetInfo(nick, "LASTQUIT", encode_base64((const unsigned char*) m.c_str(), m.length()));
}

bool NickServ::Login (const string &nickname, const string &pass) {
	if (IsSuspended(nickname) == true)
		return false;
	if (nickname.empty() || DB::EscapeChar(nickname) == true)
		return false;
	string sql = "SELECT PASS from NICKS WHERE NICKNAME='" + nickname + "';";
	string retorno = DB::SQLiteReturnString(sql);
	if (PassHash::Verify(retorno, pass) == false)
		return false;
	// Migración: si el hash es el antiguo (SHA-256), se sustituye por Argon2id en el primer login correcto.
	if (PassHash::NeedsRehash(retorno) && Server::HUBExiste()) {
		try {
			string upd = "UPDATE NICKS SET PASS='" + PassHash::Hash(pass) + "' WHERE NICKNAME='" + nickname + "';";
			if (DB::SQLiteNoReturn(upd) && config["database"]["cluster"].as<bool>() == false) {
				upd = "DB " + DB::GenerateID() + " " + upd;
				DB::AlmacenaDB(upd);
				Server::Send(upd);
			}
		} catch (...) {}
	}
	return true;
}

int NickServ::GetNicks () {
	string sql = "SELECT COUNT(*) FROM NICKS;";
	return DB::SQLiteReturnInt(sql);
}

bool NickServ::GetOption(const string &option, string nickname) {
	if (IsRegistered(nickname) == false)
		return false;
	string sql = "SELECT " + option + " FROM OPTIONS WHERE NICKNAME='" + nickname + "';";
	return DB::SQLiteReturnInt(sql);
}

std::string NickServ::GetLang(string nickname) {
	if (IsRegistered(nickname) == false)
		return "";
	string sql = "SELECT LANG FROM OPTIONS WHERE NICKNAME='" + nickname + "';";
	return DB::SQLiteReturnString(sql);
}

string NickServ::GetvHost (string nickname) {
	if (IsRegistered(nickname) == false)
		return "";
	string sql = "SELECT VHOST FROM NICKS WHERE NICKNAME='" + nickname + "';";
	return DB::SQLiteReturnString(sql);
}

int NickServ::MemoNumber(const std::string& nick) {
	return MemoServ::Count(nick);
}

void NickServ::checkmemos(User* user) {
	MemoServ::NotifyLogin(user);
}

// ---------------- SILENCE ----------------
static std::mutex silence_mtx;
static std::map<User *, std::vector<std::string> > silence_lists;

std::string Silence::Normalize (const std::string &mask) {
	std::string m = mask;
	std::transform(m.begin(), m.end(), m.begin(), ::tolower);
	if (m.find('!') == std::string::npos && m.find('@') == std::string::npos)
		return m + "!*@*";
	if (m.find('!') == std::string::npos)
		return "*!" + m;
	if (m.find('@') == std::string::npos)
		return m + "@*";
	return m;
}

bool Silence::Blocked (User *target, const std::string &prefix) {
	std::lock_guard<std::mutex> g(silence_mtx);
	auto it = silence_lists.find(target);
	if (it == silence_lists.end())
		return false;
	std::string p = prefix;
	std::transform(p.begin(), p.end(), p.begin(), ::tolower);
	for (auto &m : it->second)
		if (Utils::Match(m.c_str(), p.c_str()) == 1)
			return true;
	return false;
}

bool Silence::Add (User *user, const std::string &mask) {
	std::lock_guard<std::mutex> g(silence_mtx);
	auto &l = silence_lists[user];
	if (std::find(l.begin(), l.end(), mask) != l.end())
		return true;
	if (l.size() >= MAX)
		return false;
	l.push_back(mask);
	return true;
}

bool Silence::Remove (User *user, const std::string &mask) {
	std::lock_guard<std::mutex> g(silence_mtx);
	auto it = silence_lists.find(user);
	if (it == silence_lists.end())
		return false;
	auto p = std::find(it->second.begin(), it->second.end(), mask);
	if (p == it->second.end())
		return false;
	it->second.erase(p);
	if (it->second.empty())
		silence_lists.erase(it);
	return true;
}

std::vector<std::string> Silence::List (User *user) {
	std::lock_guard<std::mutex> g(silence_mtx);
	auto it = silence_lists.find(user);
	return it == silence_lists.end() ? std::vector<std::string>() : it->second;
}

void Silence::Clear (User *user) {
	std::lock_guard<std::mutex> g(silence_mtx);
	silence_lists.erase(user);
}

// ---------------- WATCH ----------------
// Un solo cerrojo recursivo. Los avisos se mandan con el cerrojo suelto: si un envio acaba en User::Exit() (que
// llama a Watch::Drop y Watch::Offline) no puede quedar un hilo esperando al otro.
static std::recursive_mutex watch_mtx;
struct WatchEntry { std::string nick; bool away; };
static std::map<User *, std::map<std::string, WatchEntry> > watch_lists;        // vigilante -> (nick en minusculas -> nick como lo puso y si quiere avisos de away)
static std::map<std::string, std::set<User *> > watch_by_nick;                  // nick en minusculas -> vigilantes
static std::set<User *> watch_online;                                           // usuarios ya anunciados con 600

static std::string WatchKey (const std::string &nick) {
	std::string k = nick;
	std::transform(k.begin(), k.end(), k.begin(), ::tolower);
	return k;
}

bool Watch::Add (User *user, const std::string &nick, bool away) {
	std::lock_guard<std::recursive_mutex> g(watch_mtx);
	const std::string k = WatchKey(nick);
	auto &l = watch_lists[user];
	if (l.find(k) != l.end()) {
		if (away)
			l[k].away = true;
		return true;
	}
	if (l.size() >= MAX) {
		if (l.empty())
			watch_lists.erase(user);
		return false;
	}
	l[k] = WatchEntry{nick, away};
	watch_by_nick[k].insert(user);
	return true;
}

bool Watch::Remove (User *user, const std::string &nick) {
	std::lock_guard<std::recursive_mutex> g(watch_mtx);
	const std::string k = WatchKey(nick);
	auto it = watch_lists.find(user);
	if (it == watch_lists.end() || it->second.erase(k) == 0)
		return false;
	if (it->second.empty())
		watch_lists.erase(it);
	auto b = watch_by_nick.find(k);
	if (b != watch_by_nick.end()) {
		b->second.erase(user);
		if (b->second.empty())
			watch_by_nick.erase(b);
	}
	return true;
}

void Watch::Clear (User *user) {
	std::lock_guard<std::recursive_mutex> g(watch_mtx);
	auto it = watch_lists.find(user);
	if (it == watch_lists.end())
		return;
	for (auto &e : it->second) {
		auto b = watch_by_nick.find(e.first);
		if (b != watch_by_nick.end()) {
			b->second.erase(user);
			if (b->second.empty())
				watch_by_nick.erase(b);
		}
	}
	watch_lists.erase(it);
}

std::vector<std::string> Watch::List (User *user) {
	std::lock_guard<std::recursive_mutex> g(watch_mtx);
	std::vector<std::string> r;
	auto it = watch_lists.find(user);
	if (it != watch_lists.end())
		for (auto &e : it->second)
			r.push_back(e.second.nick);
	return r;
}

unsigned int Watch::WatchedBy (const std::string &nick) {
	std::lock_guard<std::recursive_mutex> g(watch_mtx);
	auto b = watch_by_nick.find(WatchKey(nick));
	return b == watch_by_nick.end() ? 0 : (unsigned int) b->second.size();
}

std::string Watch::Host (User *user) {
	return (!user->mvHost.empty() && user->mvHost != "undefined") ? user->mvHost : user->mCloak;
}

bool Watch::Service (const std::string &nick, std::string &ident, std::string &host) {
	static const char *names[] = {"nickserv", "chanserv", "hostserv", "operserv", "cregserv", "chanfixserv", "memoserv", "clonesserv", "debugserv"};
	for (const char *n : names) {
		if (!config[n]) continue;
		const std::string mask = config[n].as<std::string>();
		if (strcasecmp(mask.substr(0, mask.find('!')).c_str(), nick.c_str()) != 0) continue;
		ident = "services";
		host = config["serverName"].as<std::string>();
		const size_t b = mask.find('!'), a = mask.find('@');
		if (b != std::string::npos && a != std::string::npos && a > b) {
			ident = mask.substr(b + 1, a - b - 1);
			host = mask.substr(a + 1);
		}
		return true;
	}
	return false;
}

// Manda el numerico a cada vigilante del nick, con el cerrojo suelto. texto: msgid a traducir, o texto literal (traducir=false).
// soloAway: solo a quien puso la opcion A en WATCH.
static void WatchNotify (const std::string &nick, const std::string &numeric, const std::string &ident, const std::string &host, long long hora, const std::string &texto, bool traducir = true, bool soloAway = false) {
	std::vector<User *> destino;
	{
		std::lock_guard<std::recursive_mutex> g(watch_mtx);
		auto b = watch_by_nick.find(WatchKey(nick));
		if (b == watch_by_nick.end())
			return;
		for (User *w : b->second) {
			auto l = watch_lists.find(w);
			if (l == watch_lists.end())
				continue;
			auto e = l->second.find(WatchKey(nick));
			if (e != l->second.end() && (soloAway == false || e->second.away == true))
				destino.push_back(w);
		}
	}
	for (User *w : destino) {
		{
			std::lock_guard<std::recursive_mutex> g(watch_mtx);
			if (watch_lists.find(w) == watch_lists.end())
				continue;
		}
		w->SendAsServer(numeric + " " + w->mNickName + " " + nick + " " + ident + " " + host + " " + std::to_string(hora) + " :" + (traducir ? Utils::make_string(w->mLang, texto.c_str()) : texto));
	}
}

bool Watch::Present (User *user) {
	std::lock_guard<std::recursive_mutex> g(watch_mtx);
	return user != nullptr && watch_online.count(user) > 0;
}

void Watch::Online (User *user) {
	if (user == nullptr || user->mNickName.empty())
		return;
	{
		std::lock_guard<std::recursive_mutex> g(watch_mtx);
		if (watch_online.insert(user).second == false)
			return;
	}
	WatchNotify(user->mNickName, "600", user->mIdent, Host(user), (long long) user->bLogin, "logged online");
	if (user->bAway == true)
		WatchNotify(user->mNickName, "598", user->mIdent, Host(user), (long long) user->bAwaySince, user->mAway, false, true);
}

void Watch::Away (User *user, bool on, bool antes) {
	if (Present(user) == false)
		return;
	if (on)
		WatchNotify(user->mNickName, antes ? "597" : "598", user->mIdent, Host(user), (long long) user->bAwaySince, user->mAway, false, true);
	else if (antes)
		WatchNotify(user->mNickName, "599", user->mIdent, Host(user), (long long) time(0), "is no longer away", true, true);
}

bool Watch::Offline (User *user, const std::string &nick) {
	if (user == nullptr)
		return false;
	{
		std::lock_guard<std::recursive_mutex> g(watch_mtx);
		if (watch_online.erase(user) == 0)
			return false;
	}
	WatchNotify(nick, "601", user->mIdent, Host(user), (long long) time(0), "logged offline");
	return true;
}

void Watch::Drop (User *user) {
	Clear(user);
	std::lock_guard<std::recursive_mutex> g(watch_mtx);
	watch_online.erase(user);
}

// ---------------- WHOWAS ----------------
static std::string WhowasSafe (const std::string &s) {
	return (s.empty() || DB::EscapeChar(s) == true) ? std::string("-") : s;
}

void Whowas::Record (User *user) {
	if (user == nullptr || user->bSentNick == false || user->mNickName.empty() || DB::EscapeChar(user->mNickName) == true)
		return;
	const std::string rn = encode_base64((const unsigned char*) user->mRealName.c_str(), user->mRealName.length());
	const std::string srv = user->mServer.empty() ? config["serverName"].as<std::string>() : user->mServer;
	const long long ahora = (long long) time(0);
	DB::SQLiteNoReturn("DELETE FROM WHOWAS WHERE NICK='" + user->mNickName + "' AND TIEMPO < " + std::to_string(ahora - (long long) DAYS * 86400) + ";");
	DB::SQLiteNoReturn("INSERT INTO WHOWAS (NICK, IDENT, HOST, REALIP, REALNAME, SERVER, TIEMPO) VALUES ('" + user->mNickName + "', '" + WhowasSafe(user->mIdent) + "', '" + WhowasSafe(user->mvHost) + "', '" + WhowasSafe(user->mHost) + "', '" + rn + "', '" + WhowasSafe(srv) + "', " + std::to_string(ahora) + ");");
}

void Whowas::Prune () {
	static time_t proximo = 0;
	const time_t ahora = time(0);
	if (ahora < proximo)
		return;
	proximo = ahora + 3600;
	DB::SQLiteNoReturn("DELETE FROM WHOWAS WHERE TIEMPO < " + std::to_string((long long) ahora - (long long) DAYS * 86400) + ";");
}

// ---------------- MemoServ ----------------
static std::mutex memo_mtx;
static std::map<std::string, time_t> memo_last;

static std::string MemoSvc() {
	return config["memoserv"] ? config["memoserv"].as<std::string>() : std::string("MeMo");
}

static int MemoCfg(const char *key, int def, bool allowZero) {
	YAML::Node n = config["memo"];
	if (n && n[key]) {
		int v = n[key].as<int>(def);
		return (v > 0 || (allowZero && v == 0)) ? v : def;
	}
	return def;
}

int MemoServ::MaxPerNick() { return MemoCfg("max_per_nick", 50, false); }
int MemoServ::MaxLength() { return MemoCfg("max_length", 255, false); }
int MemoServ::Interval() { return MemoCfg("interval", 30, true); }
int MemoServ::IgnoreLimit() { return MemoCfg("ignore_limit", 50, false); }

int MemoServ::Count (const std::string &dest) {
	if (dest.empty() || DB::EscapeChar(dest) == true)
		return 0;
	return DB::SQLiteReturnInt("SELECT COUNT(*) FROM MEMOS WHERE DEST='" + dest + "';");
}

int MemoServ::CountNew (const std::string &dest) {
	if (dest.empty() || DB::EscapeChar(dest) == true)
		return 0;
	return DB::SQLiteReturnInt("SELECT COUNT(*) FROM MEMOS WHERE DEST='" + dest + "' AND LEIDO=0;");
}

std::string MemoServ::Notify (const std::string &nick) {
	std::string v = NickServ::GetInfo(nick, "MEMONOTIFY");
	return v.empty() ? std::string("ON") : v;
}

std::string MemoServ::Send (User *from, const std::string &dest, const std::string &text) {
	auto T = [&](const char *m) { return Utils::make_string(from->mLang, m); };
	if (from->getMode('r') == false)
		return T("To make this action, you need identify first.");
	if (dest.empty() || text.empty())
		return T("Syntax: SEND <nick|#channel> <text>");
	const bool canal = dest[0] == '#';
	if (DB::EscapeChar(dest) == true || (canal ? Utils::checkchan(dest) == false : Utils::checknick(dest) == false))
		return Utils::make_string(from->mLang, canal ? "The channel %s is not registered." : "The nick %s is not registered.", dest.c_str());
	if (Server::HUBExiste() == false)
		return T("The HUB doesnt exists, DBs are in read-only mode.");
	if ((int) text.length() > MaxLength())
		return Utils::make_string(from->mLang, "The memo is too long (maximum %d characters).", MaxLength());
	for (unsigned char c : text)
		if (c < 32 || c == 127)
			return T("The memo contains no valid characters.");
	const int staff = StaffRankOf(from);
	std::string key = from->mNickName;
	std::transform(key.begin(), key.end(), key.begin(), ::tolower);
	const time_t now = time(0);
	if (staff < 2 && Interval() > 0) {
		std::lock_guard<std::mutex> g(memo_mtx);
		auto it = memo_last.find(key);
		if (it != memo_last.end() && now - it->second < Interval())
			return Utils::make_string(from->mLang, "Please wait %d seconds before using SEND again.", (int) (Interval() - (now - it->second)));
	}
	if (canal) {
		if (ChanServ::IsRegistered(dest) == false)
			return Utils::make_string(from->mLang, "The channel %s is not registered.", dest.c_str());
		if (ChanServ::IsSuspended(dest) == true && staff < 2)
			return Utils::make_string(from->mLang, "The channel %s is suspended.", dest.c_str());
		if (Count(dest) >= MaxPerNick())
			return Utils::make_string(from->mLang, "The channel %s cannot receive more memos.", dest.c_str());
	} else {
		if (NickServ::IsRegistered(dest) == false)
			return Utils::make_string(from->mLang, "The nick %s is not registered.", dest.c_str());
		if (NickServ::GetOption("NOMEMO", dest) == true)
			return Utils::make_string(from->mLang, "The nick %s does not accept memos.", dest.c_str());
		if (DB::SQLiteReturnString("SELECT IGNORADO FROM MEMOIGNORE WHERE NICK='" + dest + "' AND IGNORADO='" + from->mNickName + "';").empty() == false)
			return Utils::make_string(from->mLang, "The nick %s does not want to receive memos from you.", dest.c_str());
		if (Count(dest) >= MaxPerNick())
			return Utils::make_string(from->mLang, "The nick %s cannot receive more memos.", dest.c_str());
	}
	const std::string t64 = encode_base64((const unsigned char*) text.c_str(), text.length());
	if (ChanServ::ExecDB("INSERT INTO MEMOS (DEST, SENDER, TIEMPO, LEIDO, TEXTO) VALUES ('" + dest + "', '" + from->mNickName + "', " + std::to_string((long long) now) + ", 0, '" + t64 + "');") == false)
		return T("The change cannot be made. Contact with an iRCop.");
	{
		std::lock_guard<std::mutex> g(memo_mtx);
		memo_last[key] = now;
	}
	// Aviso al momento a quien este conectado
	const std::string svc = MemoSvc();
	if (canal) {
		if (Channel::FindChannel(dest) == true) {
			Channel *chan = Channel::GetChannel(dest);
			std::vector<User *> us(chan->users.begin(), chan->users.end());
			for (User *u : us)
				if (u->getMode('r') == true && ChanServ::UserAccess(u, dest) >= ChanServ::Level(dest, "MEMO", 4) && Notify(u->mNickName) != "OFF" && Notify(u->mNickName) != "LOGON")
					u->deliver(":" + svc + " NOTICE " + u->mNickName + " :" + Utils::make_string(u->mLang, "There is a new memo for the channel %s from %s.", dest.c_str(), from->mNickName.c_str()));
		}
	} else if (User::FindUser(dest) == true) {
		User *u = User::GetUser(dest);
		if (u && u->getMode('r') == true && Notify(dest) != "OFF" && Notify(dest) != "LOGON")
			u->deliver(":" + svc + " NOTICE " + u->mNickName + " :" + Utils::make_string(u->mLang, "You have a new memo from %s. Number %d.", from->mNickName.c_str(), Count(dest)));
	}
	return "";
}

void MemoServ::NotifyLogin (User *user) {
	if (user->getMode('r') == false)
		return;
	const std::string modo = Notify(user->mNickName);
	if (modo == "OFF" || modo == "NEW")
		return;
	const int n = CountNew(user->mNickName);
	if (n <= 0)
		return;
	const std::string svc = MemoSvc();
	user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "You have %d new memos.", n));
	user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "Type /msg %s LIST NEW to see them.", svc.c_str()));
}

void MemoServ::NotifyChannelJoin (User *user, const std::string &channel) {
	if (user->getMode('r') == false || ChanServ::IsRegistered(channel) == false)
		return;
	const std::string modo = Notify(user->mNickName);
	if (modo == "OFF" || modo == "NEW")
		return;
	const int n = CountNew(channel);
	if (n <= 0 || ChanServ::UserAccess(user, channel) < ChanServ::Level(channel, "MEMO", 4))
		return;
	const std::string svc = MemoSvc();
	user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The channel %s has %d new memos.", channel.c_str(), n));
	user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "Type /msg %s LIST %s NEW to see them.", svc.c_str(), channel.c_str()));
}

void MemoServ::DropChannel (const std::string &channel) {
	if (channel.empty() || DB::EscapeChar(channel) == true)
		return;
	ChanServ::ExecDB("DELETE FROM MEMOS WHERE DEST='" + channel + "';");
}

int HostServ::HowManyPaths(const string &nickname) {
	string sql = "SELECT COUNT(*) from PATHS WHERE OWNER='" + nickname + "';";
	return DB::SQLiteReturnInt(sql);
}

bool HostServ::CheckPath(string path) {
	std::vector<std::string> subpaths;
	Utils::split(path, subpaths, "/");
	if (subpaths.size() < 1 || subpaths.size() > 10)
		return false;
	for (unsigned int i = 0; i < subpaths.size(); i++) {
		if (subpaths[i].length() == 0 || subpaths[i].length() > 32)
			return false;
		else if (Utils::checkstring(subpaths[i]) == false)
			return false;
	}
	return true;
}

bool HostServ::IsReqRegistered(string path) {
	std::vector<std::string> subpaths;
	Utils::split(path, subpaths, "/");
	string pp = "";
	if (subpaths.size() < 2) return false;
	for (unsigned int i = 0; i < subpaths.size() - 1; i++) {
		pp.append(subpaths[i]);
		string sql = "SELECT PATH from PATHS WHERE PATH='" + pp + "';";
		string retorno = DB::SQLiteReturnString(sql);
		if (retorno.empty())
			return false;
		pp.append("/");
	}
	return true;
}

bool HostServ::Owns(User *user, string path) {
	std::vector<std::string> subpaths;
	Utils::split(path, subpaths, "/");
	string pp = "";
	for (unsigned int i = 0; i < subpaths.size(); i++) {
		pp.append(subpaths[i]);
		string sql = "SELECT OWNER from PATHS WHERE PATH='" + pp + "';";
		string retorno = DB::SQLiteReturnString(sql);
		if (strcasecmp(retorno.c_str(), user->mNickName.c_str()) == 0)
			return true;
		else if (user->getMode('o') == true)
			return true;
		pp.append("/");
	}
	return false;
}

bool HostServ::DeletePath(string &path) {
	if (path.back() != '/')
		path.append("/");
	string sql = "SELECT PATH from PATHS WHERE PATH LIKE '" + path + "%';";
	std::vector<std::string> retorno = DB::SQLiteReturnVector(sql);
	for (unsigned int i = 0; i < retorno.size(); i++) {
		string sql = "DELETE FROM PATHS WHERE PATH='" + retorno[i] + "';";
		if (DB::SQLiteNoReturn(sql) == false) {
			return false;
		}
		if (config["database"]["cluster"].as<bool>() == false) {
			sql = "DB " + DB::GenerateID() + " " + sql;
			DB::AlmacenaDB(sql);
			Server::Send(sql);
		}
	}
	path.erase( path.end()-1 );
	sql = "DELETE FROM PATHS WHERE PATH='" + path + "';";
	if (DB::SQLiteNoReturn(sql) == false) {
		return false;
	}
	if (config["database"]["cluster"].as<bool>() == false) {
		sql = "DB " + DB::GenerateID() + " " + sql;
		DB::AlmacenaDB(sql);
		Server::Send(sql);
	}
	sql = "SELECT NICKNAME from NICKS WHERE VHOST LIKE '" + path + "/%';";
	retorno = DB::SQLiteReturnVector(sql);
	for (unsigned int i = 0; i < retorno.size(); i++) {
		string sql = "UPDATE NICKS SET VHOST='' WHERE NICKNAME='" + retorno[i] + "';";
		if (DB::SQLiteNoReturn(sql) == false) {
			return false;
		}
		if (config["database"]["cluster"].as<bool>() == false) {
			sql = "DB " + DB::GenerateID() + " " + sql;
			DB::AlmacenaDB(sql);
			Server::Send(sql);
		}
		User *target = User::GetUser(retorno[i]);
		if (target) {
			target->Cycle();
		} else {
			Server::Send("VHOST " + retorno[i]);
		}
	}
	return true;
}

bool HostServ::GotRequest (string user) {
	string sql = "SELECT OWNER from REQUEST WHERE OWNER='" + user + "';";
	string retorno = DB::SQLiteReturnString(sql);
	if (strcasecmp(retorno.c_str(), user.c_str()) == 0)
		return true;
	else
		return false;
}

bool HostServ::PathIsInvalid (string path) {
	std::string sql = "SELECT VHOST from NICKS WHERE VHOST='" + path + "';";
	std::string retorno = DB::SQLiteReturnString(sql);
	if (strcasecmp(retorno.c_str(), path.c_str()) == 0)
		return true;
	else
		return false;
}

bool OperServ::IsGlined(string ip) {
	std::string sql = "SELECT IP from GLINE WHERE IP='" + ip + "';";
	std::string retorno = DB::SQLiteReturnString(sql);
	if (strcasecmp(retorno.c_str(), ip.c_str()) == 0)
		return true;
	else
		return false;
}

std::string OperServ::ReasonGlined(const string &ip) {
	std::string sql = "SELECT MOTIVO from GLINE WHERE IP='" + ip + "';";
	return DB::SQLiteReturnString(sql);
}

bool OperServ::IsShunned(string ip) {
	if (ip.empty() || DB::EscapeChar(ip) == true)
		return false;
	std::string retorno = DB::SQLiteReturnString("SELECT IP from SHUN WHERE IP='" + ip + "';");
	return strcasecmp(retorno.c_str(), ip.c_str()) == 0;
}

bool OperServ::IsTGlined(string ip) {
	std::string sql = "SELECT IP from TGLINE WHERE IP='" + ip + "';";
	std::string retorno = DB::SQLiteReturnString(sql);
	if (strcasecmp(retorno.c_str(), ip.c_str()) == 0)
		return true;
	else
		return false;
}

void OperServ::ExpireTGline () {
	std::string sql = "SELECT IP from TGLINE WHERE (TIME + EXPIRE) < " + std::to_string(time(0)) + ";";
	std::vector<std::string> ips = DB::SQLiteReturnVector(sql);

	for (unsigned int i = 0; i < ips.size(); i++) {
		Oper oper;
		std::string sql = "DELETE FROM TGLINE WHERE IP='" + ips[i] + "';";
		if (DB::SQLiteNoReturn(sql) == true)
			oper.GlobOPs("The TGLINE for ip: " + ips[i] + " has expired now.");
		else
			oper.GlobOPs("Error expiring TGLINE for ip: " + ips[i] + ".");
		if (config["database"]["cluster"].as<bool>() == false) {
			sql = "DB " + DB::GenerateID() + " " + sql;
			DB::AlmacenaDB(sql);
			Server::Send(sql);
		}
	}
}

std::string OperServ::ReasonTGlined(const string &ip) {
	std::string sql = "SELECT MOTIVO from TGLINE WHERE IP='" + ip + "';";
	return DB::SQLiteReturnString(sql);
}

bool OperServ::IsOper(string nick) {
	// Un PREOPER figura en OPERS pero no recibe el modo +o.
	std::string sql = "SELECT NICK from OPERS WHERE NICK='" + nick + "' AND COALESCE(RANK,'OPER') NOT IN ('PREOPER','BOT');";
	std::string retorno = DB::SQLiteReturnString(sql);
	if (strcasecmp(retorno.c_str(), nick.c_str()) == 0)
		return true;
	else
		return false;
}

bool OperServ::IsSpammed(string mask) {
	std::vector<std::string> vect;
	std::string sql = "SELECT MASK from SPAM;";
	vect = DB::SQLiteReturnVector(sql);
	std::transform(mask.begin(), mask.end(), mask.begin(), ::tolower);
	for (unsigned int i = 0; i < vect.size(); i++) {
		std::transform(vect[i].begin(), vect[i].end(), vect[i].begin(), ::tolower);
		if (Utils::Match(vect[i].c_str(), mask.c_str()) == true)
			return true;
	}
	return false;
}

bool OperServ::IsSpam(string mask, string flags) {
	std::vector<std::string> vect;
	std::transform(flags.begin(), flags.end(), flags.begin(), ::tolower);
	std::string sql = "SELECT MASK from SPAM WHERE TARGET LIKE '%" + flags + "%';";
	vect = DB::SQLiteReturnVector(sql);
	std::transform(mask.begin(), mask.end(), mask.begin(), ::tolower);
	for (unsigned int i = 0; i < vect.size(); i++) {
		std::transform(vect[i].begin(), vect[i].end(), vect[i].begin(), ::tolower);
		if (Utils::Match(vect[i].c_str(), mask.c_str()) == true)
			return true;
	}
	return false;
}

int OperServ::IsException(std::string ip, std::string option) {
	std::transform(option.begin(), option.end(), option.begin(), ::tolower);
	std::string sql = "SELECT VALUE from EXCEPTIONS WHERE IP='" + ip + "' AND OPTION='" + option + "';";
	return DB::SQLiteReturnInt(sql);
}

bool OperServ::CanGeoIP(std::string ip) {
	std::vector<std::string> vect;
	if (IsException(ip, "geoip") == 1)
		return true;
	if (config["GeoIP-ALLOWED"]) {
		std::string allowed = config["GeoIP-ALLOWED"].as<std::string>();
		std::string country = Utils::GetGeoIP(ip);
		if (allowed.length() > 0) {
			Utils::split(allowed, vect, ",");
			for (unsigned int i = 0; i < vect.size(); i++)
				if (strcasecmp(country.c_str(), vect[i].c_str()) == 0)
					return true;
			return false;
		}
	}
	if (config["GeoIP-DENIED"]) {
		std::string denied = config["GeoIP-DENIED"].as<std::string>();
		std::string country = Utils::GetGeoIP(ip);
		if (denied.length() > 0) {
			Utils::split(denied, vect, ",");
			for (unsigned int i = 0; i < vect.size(); i++)
				if (strcasecmp(country.c_str(), vect[i].c_str()) == 0)
					return false;
			return true;
		}
	}
	return true;
}

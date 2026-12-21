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

#include <strings.h>
#include "ZeusiRCd.h"
#include "debugserv.h"
#include "services.h"

std::mutex channel_mtx;

static std::mutex retired_mtx;
static std::vector<std::pair<Channel *, time_t>> retired_channels;

void Channel::Retire(Channel *c)
{
  if (c == nullptr)
    return;
  std::lock_guard<std::mutex> guard(retired_mtx);
  retired_channels.emplace_back(c, time(0));
}

void Channel::ReapRetired()
{
  std::lock_guard<std::mutex> guard(retired_mtx);
  time_t now = time(0);
  for (auto it = retired_channels.begin(); it != retired_channels.end();) {
    if (now - it->second >= 60) {
      delete it->first;
      it = retired_channels.erase(it);
    } else
      ++it;
  }
}

void Channel::part(User *user)
{
  broadcast(user->messageHeader() + "PART " + name);
  std::string username = user->mNickName;
  std::transform(username.begin(), username.end(), username.begin(), ::tolower);
  user_mtx.lock();
  auto usr = (*(Users.find(username)));
  channel_mtx.lock();
  auto it = usr.second->channels.find (this);
  *(usr.second->channels).erase(it);
  channel_mtx.unlock();
  user_mtx.unlock();
  RemoveUser(user);
  DebugServ::say("PART", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "sale del canal" + DebugServ::BLUE + " " + name);
  if (users.size() == 0) {
	std::string nombre = name;
	std::transform(nombre.begin(), nombre.end(), nombre.begin(), ::tolower);
	Channel::Retire(Channel::GetChannel(nombre));
	channel_mtx.lock();
    Channels.erase(nombre);
    channel_mtx.unlock();
  }
}

void Channel::join(User *user)
{
  std::string username = user->mNickName;
  std::transform(username.begin(), username.end(), username.begin(), ::tolower);
  user_mtx.lock();
  auto usr = (*(Users.find(username)));
  channel_mtx.lock();
  usr.second->channels.insert(this);
  channel_mtx.unlock();
  user_mtx.unlock();
  InsertUser(user);
  broadcast_join(user);
  send_userlist(user);
  DebugServ::say("JOIN", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "entra al canal" + DebugServ::BLUE + " " + name);
}

void Channel::quit(User *user)
{
  RemoveUser(user);
  if (users.size() == 0) {
	std::string nombre = name;
	std::transform(nombre.begin(), nombre.end(), nombre.begin(), ::tolower);
	channel_mtx.lock();
	Channel::Retire(Channel::GetChannel(nombre));
    Channels.erase(nombre);
    channel_mtx.unlock();
  }
}

void Channel::broadcast(const std::string message) {
	for (auto *user : Snapshot()) {
		if (user->is_local == true)
			user->deliver(message);
	}
}

void Channel::broadcast_except_me(const std::string &nickname, const std::string &message) {
	for (auto *user : Snapshot()) {
		if (user->mNickName != nickname && user->is_local == true)
			user->deliver(message);
	}
}

// JOIN con extended-join (cuenta y nombre real) para quien lo ha pedido.
void Channel::broadcast_join(User *user) {
	const std::string normal = user->messageHeader() + "JOIN " + name;
	const std::string cuenta = user->getMode('r') ? user->mNickName : std::string("*");
	const std::string extendido = user->messageHeader() + "JOIN " + name + " " + cuenta + " :" + (user->mRealName.empty() ? user->mNickName : user->mRealName);
	for (auto *u : Snapshot()) {
		if (u->is_local == true)
			u->deliver(u->cap_extended_join ? extendido : normal);
	}
}

void Channel::broadcast_away(User *user, std::string away, bool on) {
	for (auto *usr : Snapshot()) {
		if (usr->away_notify == true && on) {
			usr->deliver(user->messageHeader() + "AWAY " + away);
		} else if (usr->away_notify == true && !on) {
			usr->deliver(user->messageHeader() + "AWAY");
		} if (on) {
			usr->deliver(user->messageHeader() + "NOTICE " + name + " :AWAY ON " + away);
		} else {
			usr->deliver(user->messageHeader() + "NOTICE " + name + " :AWAY OFF");
		}
	}
}

bool Channel::FindChannel(std::string nombre)
{
  std::transform(nombre.begin(), nombre.end(), nombre.begin(), ::tolower);
  return (Channels.find(nombre) != Channels.end());
}

Channel *Channel::GetChannel(std::string chan)
{
  if (FindChannel(chan) == false)
	return nullptr;
  std::transform(chan.begin(), chan.end(), chan.begin(), ::tolower);
  auto channel = (*(Channels.find(chan)));
  return channel.second;
}

std::vector<User *> Channel::Snapshot()
{
  std::lock_guard<std::mutex> guard(channel_mtx);
  return std::vector<User *>(users.begin(), users.end());
}

bool Channel::HasUser(User *user)
{
  std::lock_guard<std::mutex> guard(channel_mtx);
  return (users.find(user) != users.end());
}

void Channel::InsertUser(User *user)
{
  if (HasUser(user) == false) {
    channel_mtx.lock();
    users.insert(user);
    channel_mtx.unlock();
  }
}

void Channel::RemoveUser(User *user)
{
  channel_mtx.lock();
  joined.erase(user);
  repeat.erase(user);
  channel_mtx.unlock();
  if (HasUser(user) == true)
  {
    channel_mtx.lock();
    auto it = users.find(user);
    users.erase(it);
    channel_mtx.unlock();
  }
  if (IsOperator(user) == true)
  {
    channel_mtx.lock();
    auto it = operators.find(user);
    operators.erase(it);
    channel_mtx.unlock();
  }
  if (IsHalfOperator(user) == true)
  {
    channel_mtx.lock();
    auto it = halfoperators.find(user);
    halfoperators.erase(it);
    channel_mtx.unlock();
  }
  if (IsVoice(user) == true)
  {
    channel_mtx.lock();
    auto it = voices.find(user);
    voices.erase(it);
    channel_mtx.unlock();
  }
}

void Channel::GiveOperator(User *user)
{
  if (IsOperator(user) == false) {
  	channel_mtx.lock();
  	operators.insert(user);
  	channel_mtx.unlock();
  }
}

bool Channel::IsOperator(User *user)
{
  return (operators.find(user) != operators.end());
}

void Channel::RemoveOperator(User *user)
{
  if (IsOperator(user) == true)
  {
    channel_mtx.lock();
	auto it = operators.find(user);
    operators.erase(it);
    channel_mtx.unlock();
  }
}

void Channel::GiveHalfOperator(User *user)
{
  if (IsHalfOperator(user) == false) {
	channel_mtx.lock();
    halfoperators.insert(user);
    channel_mtx.unlock();
  }
}

bool Channel::IsHalfOperator(User *user)
{
  return (halfoperators.find(user) != halfoperators.end());
}

void Channel::RemoveHalfOperator(User *user)
{
  if (IsHalfOperator(user) == true)
  {
    channel_mtx.lock();
	auto it = halfoperators.find(user);
    halfoperators.erase(it);
    channel_mtx.unlock();
  }
}

void Channel::GiveVoice(User *user)
{
  if (IsVoice(user) == false)
    voices.insert(user);
}

bool Channel::IsVoice(User *user)
{
  return (voices.find(user) != voices.end());
}

void Channel::RemoveVoice(User *user)
{
  if (IsVoice(user) == true)
  {
    channel_mtx.lock();
	auto it = voices.find(user);
    voices.erase(it);
    channel_mtx.unlock();
  }
}

bool Channel::getMode(char mode) {
	switch (mode) {
		case 'r': return mode_r;
		default: return false;
	}
	return false;
}

void Channel::setMode(char mode, bool option) {
    channel_mtx.lock();
	switch (mode) {
		case 'r': mode_r = option; break;
		default: break;
	}
    channel_mtx.unlock();
	return;
}

void Ban::ExpireBan(const boost::system::error_code &e) {
	if (!e)
	{
		PROTO_GUARD;   // temporizador en un hilo de E/S: sin el cerrojo global borraba bans mientras Server::Parse los recorria (SIGSEGV)
		Channel* chan = Channel::GetChannel(canal);
		if (chan) {
			// el que quita el ban caducado es el propio servidor (como en ChatHispano), no un servicio
			const std::string sn = config["serverName"].as<std::string>();
			chan->broadcast(":" + sn + " MODE " + chan->name + " -b " + this->mask());
			Server::Send("CMODE " + sn + " " + chan->name + " -b " + this->mask());
			chan->UnBan(this);
		}
	}
}

std::string Ban::mask() {
	return mascara;
}

std::string Ban::whois() {
	return who;
}

time_t Ban::time() {
	return fecha;
}

void Channel::UnBan(Ban *ban) {
    channel_mtx.lock();
	bans.erase(ban);
	delete ban;
    channel_mtx.unlock();
}

std::string pBan::mask() {
	return mascara;
}

std::string pBan::whois() {
	return who;
}

time_t pBan::time() {
	return fecha;
}

void Channel::UnpBan(pBan *ban) {
    channel_mtx.lock();
	pbans.erase(ban);
	delete ban;
    channel_mtx.unlock();
}

bool Channel::IsBan(std::string mask) {
	if (users.size() == 0)
		return false;
	std::transform(mask.begin(), mask.end(), mask.begin(), ::tolower);
	for (auto ban : bans) {
		std::string bans = ban->mask();
		std::transform(bans.begin(), bans.end(), bans.begin(), ::tolower);
		if (Utils::Match(bans.c_str(), mask.c_str()) == true)
			return true;
	} for (auto ban : pbans) {
		std::string bans = ban->mask();
		std::transform(bans.begin(), bans.end(), bans.begin(), ::tolower);
		if (Utils::Match(bans.c_str(), mask.c_str()) == true)
			return true;
	}
	return false;
}

void Channel::resetflood() {
	flood = 0;
	is_flood = false;
	broadcast(":" + config["chanserv"].as<std::string>()
		+ " NOTICE "
		+ name + " :" + Utils::make_string("", "The channel has leaved the flood mode."));
	Server::Send("NOTICE " + config["chanserv"].as<std::string>() + " " + name + " :" + Utils::make_string("", "The channel has leaved the flood mode."));
}

void Channel::increaseflood() {
	if (ChanServ::IsRegistered(name) == true && ChanServ::HasMode(name, "FLOOD"))
		flood++;
	else
		return;
	if (flood >= ChanServ::HasMode(name, "FLOOD") && flood != 0 && is_flood == false) {
		broadcast(":" + config["chanserv"].as<std::string>()
			+ " NOTICE "
			+ name + " :" + Utils::make_string("", "The channel has entered into flood mode. The actions are restricted."));
		Server::Send("NOTICE " + config["chanserv"].as<std::string>() + " " + name + " :" + Utils::make_string("", "The channel has entered into flood mode. The actions are restricted."));
		is_flood = true;
	}
}

bool Channel::isonflood() {
	return is_flood;
}

void Channel::ExpireFlood() {
	if (is_flood == true)
		resetflood();
	else
		flood = 0;
}

void Channel::send_userlist(User* user) {
	std::string names = "";
	if (strcasecmp(name.c_str(), "#debug") == 0) {
		// Los servicios son virtuales (no son usuarios): se anuncian como operadores de #debug.
		for (const char *k : {"nickserv", "chanserv", "hostserv", "operserv", "cregserv", "chanfixserv", "memoserv", "clonesserv", "spamserv", "debugserv"}) {
			if (!config[k]) continue;
			std::string sn = config[k].as<std::string>();
			sn = sn.substr(0, sn.find('!'));
			if (sn.empty()) continue;
			if (user->userhost_in_names) sn += "!services@" + config["serverName"].as<std::string>();
			if (!names.empty()) names.append(" ");
			names.append("@" + sn);
		}
	}

	for (auto *usr : Snapshot()) {
		std::string nickname = usr->mNickName;
		if (user->userhost_in_names)
			nickname = usr->mNickName + "!" + usr->mIdent + "@" + usr->mvHost;
		std::string pref;
		if (user->cap_multi_prefix) {
			if (IsOperator(usr) == true) pref.append("@");
			if (IsHalfOperator(usr) == true) pref.append("%");
			if (IsVoice(usr) == true) pref.append("+");
		} else if (IsOperator(usr) == true)
			pref = "@";
		else if (IsHalfOperator(usr) == true)
			pref = "%";
		else if (IsVoice(usr) == true)
			pref = "+";
		if (!names.empty())
			names.append(" ");
		names.append(pref + nickname);
		if (names.length() > 500) {
			user->SendAsServer("353 " + user->mNickName + " = "  + name + " :" + names);
			names.clear();
		}
	}
	if (!names.empty())
		user->SendAsServer("353 " + user->mNickName + " = "  + name + " :" + names);

	user->SendAsServer("366 " + user->mNickName + " "  + name + " :" + Utils::make_string(user->mLang, "End of /NAMES list."));
}

void Channel::setBan(std::string mask, std::string whois, int secs) {
	Ban *ban = new Ban(name, mask, whois, time(0), secs);
    channel_mtx.lock();
	bans.insert(ban);
    channel_mtx.unlock();
}

void Channel::setpBan(std::string mask, std::string whois) {
	pBan *ban = new pBan(name, mask, whois, time(0));
    channel_mtx.lock();
	pbans.insert(ban);
	channel_mtx.unlock();
}

void Channel::SBAN(std::string mask, std::string whois, std::string time) {
	time_t tiempo = (time_t ) stoi(time);
	Ban *ban = new Ban(name, mask, whois, tiempo);
    channel_mtx.lock();
	bans.insert(ban);
    channel_mtx.unlock();
}

void Channel::SPBAN(std::string mask, std::string whois, std::string time) {
	time_t tiempo = (time_t ) stoi(time);
	pBan *ban = new pBan(name, mask, whois, tiempo);
    channel_mtx.lock();
	pbans.insert(ban);
    channel_mtx.unlock();
}

void Channel::send_who_list(User* user) {
	for (auto *usr : Snapshot()) {
		std::string oper = "";
		std::string away = "H";
		if (usr->getMode('o') == true && (usr->getMode('H') == false || user->getMode('o') == true || usr == user))
			oper = "*";
		if (usr->getMode('K') == true)
			oper.append("K");
		if (usr->bAway == true)
			away = "G";
		// multi-prefix: todos los prefijos; sin la capacidad, solo el mas alto
		std::string pref;
		if (IsOperator(usr) == true) pref.append("@");
		if (IsHalfOperator(usr) == true && (user->cap_multi_prefix || pref.empty())) pref.append("%");
		if (IsVoice(usr) == true && (user->cap_multi_prefix || pref.empty())) pref.append("+");
		user->SendAsServer("352 "
			+ usr->mNickName + " "
			+ name + " "
			+ usr->mNickName + " "
			+ usr->mvHost + " "
			+ "*.* "
			+ usr->mNickName + " " + away + oper + pref + " :0 "
			+ "ZeusiRCd");
	}
	user->SendAsServer("315 " 
		+ user->mNickName + " " 
		+ name + " :" + "End of /WHO list.");
}

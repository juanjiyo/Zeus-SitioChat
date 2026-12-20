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
#include "Utils.h"
#include "Server.h"
#include "services.h"
#include "oper.h"

extern OperSet miRCOps;

std::mutex quit_mtx;
std::mutex user_mtx;
std::map<std::string, User *> Users;
std::map<std::string, Channel *> Channels;

bool User::getMode(char mode) {
	switch (mode) {
		case 'o': return mode_o;
		case 'r': return mode_r;
		case 'z': return mode_z;
		case 'w': return mode_w;
		case 'i': return mode_i;
		case 'I': return mode_I;
		case 'W': return mode_W;
		case 'n': return mode_n;
		case 'R': return mode_R;
		case 'D': return mode_D;
		case 'T': return mode_T;
		case 'H': return mode_H;
		case 'K': return mode_K;
		case 'k': return mode_k;
		case 'q': return mode_q;
		case 'B': return mode_B;
		default: return false;
	}
	return false;
}

void User::setMode(char mode, bool option) {
	user_mtx.lock();
	switch (mode) {
		case 'o': mode_o = option; if (option == false) { mode_H = false; mode_k = false; mode_q = false; } break;
		case 'r': mode_r = option; break;
		case 'z': mode_z = option; break;
		case 'w': mode_w = option; break;
		case 'i': mode_i = option; break;
		case 'I': mode_I = option; break;
		case 'W': mode_W = option; break;
		case 'n': mode_n = option; break;
		case 'R': mode_R = option; break;
		case 'D': mode_D = option; break;
		case 'T': mode_T = option; break;
		case 'H': mode_H = option; break;
		case 'K': mode_K = option; break;
		case 'k': mode_k = option; break;
		case 'q': mode_q = option; break;
		case 'B': mode_B = option; break;
		default: break;
	}
	user_mtx.unlock();
	return;
}

std::string User::messageHeader()
{
	return ":" + mNickName + "!" + mIdent + "@" + mvHost + " ";
}

void User::Exit(bool close) {
	PROTO_GUARD;   // antes de quit_mtx (orden en ProtoLock.h)
	const std::scoped_lock<std::mutex> lock(quit_mtx);
	if (quit == false)
	{
		quit = true;
		if (getMode('o') == true)
			miRCOps.erase(mNickName);
		if (getMode('r') == true) {
			if (QuitMsg.empty() == false)
				NickServ::SaveQuit(mNickName, QuitMsg);
			NickServ::UpdateLogin(this);
		}
		if (bSentNick) {
		  Whowas::Record(this);
		  Silence::Clear(this);
		  MakeQuit();
		  Watch::Drop(this);
		  Server::Send("QUIT " + mNickName);
		  DebugServ::say("QUIT", DebugServ::RED + "Desconecta" + DebugServ::C + ":" + DebugServ::BLUE + " NICK" + DebugServ::C + ": " + mNickName + " " + DebugServ::BLUE + "(" + DebugServ::O + " QUIT " + DebugServ::BLUE + ")");
		}
		if (close)
			Close();
	}
}

void User::MakeQuit()
{
    auto it = channels.begin();
    while (it != channels.end()) {
		Channel *chan = Channel::GetChannel((*it)->name);
		if (chan != nullptr) {
			// Avisar ANTES de salir: quit() retira el canal si se queda vacio.
			chan->broadcast_except_me(mNickName, messageHeader() + "QUIT :QUIT");
			chan->quit(this);
		}
		it = channels.erase(it);
    }
    Watch::Offline(this, mNickName);
    std::string username = mNickName;
    std::transform(username.begin(), username.end(), username.begin(), ::tolower);
    user_mtx.lock();
    Users.erase(username);
    user_mtx.unlock();
}

void User::SendAsServer(const std::string message)
{
	deliver(":"+config["serverName"].as<std::string>()+" "+message);
}

// IRCv3 server-time: marca de hora UTC con milisegundos en los mensajes con prefijo.
std::string User::tagged(const std::string &msg)
{
	// El mensaje puede traer sus propias etiquetas ("@a=b;+c ..."). Cada destinatario recibe
	// solo las que ha pedido: las del cliente (+...) con message-tags y la hora con server-time.
	std::string tags, rest = msg;
	if (!msg.empty() && msg[0] == '@') {
		size_t sp = msg.find(' ');
		if (sp != std::string::npos) {
			tags = msg.substr(1, sp - 1);
			rest = msg.substr(sp + 1);
		}
	}
	if (cap_message_tags == false)
		tags.clear();
	if (cap_server_time == true && !rest.empty() && rest[0] == ':') {
		struct timespec ts;
		clock_gettime(CLOCK_REALTIME, &ts);
		struct tm tmv;
		gmtime_r(&ts.tv_sec, &tmv);
		char buf[48];
		size_t n = strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", &tmv);
		snprintf(buf + n, sizeof(buf) - n, ".%03ldZ", ts.tv_nsec / 1000000);
		tags = "time=" + std::string(buf) + (tags.empty() ? "" : ";" + tags);
	}
	// IRCv3 account-tag: los mensajes de un usuario identificado llevan su cuenta (el nick, como en account-notify)
	if (cap_account_tag == true && !rest.empty() && rest[0] == ':') {
		const size_t b = rest.find('!'), sp = rest.find(' ');
		if (b != std::string::npos && (sp == std::string::npos || b < sp)) {
			User *origen = User::GetUser(rest.substr(1, b - 1));
			if (origen != nullptr && origen->getMode('r') == true)
				tags = "account=" + origen->mNickName + (tags.empty() ? "" : ";" + tags);
		}
	}
	if (tags.empty())
		return rest;
	return "@" + tags + " " + rest;
}

// IRCv3 account-notify: la cuenta es el nick cuando el usuario esta identificado (+r).
void User::CheckAccount()
{
	std::string acct = getMode('r') ? mNickName : std::string("*");
	if (acct == accountAnnounced)
		return;
	accountAnnounced = acct;
	std::string line = messageHeader() + "ACCOUNT " + acct;
	std::set<User*> hechos;
	for (auto channel : channels) {
		for (auto *u : channel->Snapshot()) {
			if (u != this && u->is_local == true && u->cap_account_notify == true && hechos.insert(u).second)
				u->deliver(line);
		}
	}
}

void User::QUIT() {
	MakeQuit();
	if (getMode('o') == true)
		miRCOps.erase(mNickName);
	std::string username = mNickName;
    std::transform(username.begin(), username.end(), username.begin(), ::tolower);
    user_mtx.lock();
    Users.erase(username);
    user_mtx.unlock();
}

void User::Cycle() {
	if (channels.size() == 0)
		return;
	std::string vhost = NickServ::GetvHost(mNickName);
	std::string oldvhost = mvHost;
	if (!vhost.empty())
		mvHost = vhost;
	else if (NickServ::IsRegistered(mNickName) == false)
		mvHost = mCloak;
	if (mvHost == oldvhost)
		return; DebugServ::say("SETHOST", std::string("Cambio de ") + DebugServ::BLUE + "VHOST" + DebugServ::C + " sobre" + DebugServ::BLUE + " " + mNickName + DebugServ::C + ": " + mvHost);
	// chghost: quien lo pide recibe un unico CHGHOST; el resto ve la salida y entrada de siempre.
	{
		const std::string chg = ":" + mNickName + "!" + mIdent + "@" + oldvhost + " CHGHOST " + mIdent + " " + mvHost;
		std::set<User*> hechos;
		if (cap_chghost == true && is_local == true) {
			deliver(chg);
			hechos.insert(this);
		}
		for (auto channel : channels)
			for (auto *u : channel->Snapshot())
				if (u->is_local == true && u->cap_chghost == true && hechos.insert(u).second)
					u->deliver(chg);
	}
	auto sinChghost = [this](Channel *channel, const std::string &line) {
		for (auto *u : channel->Snapshot())
			if (u != this && u->is_local == true && u->cap_chghost == false)
				u->deliver(line);
	};
	for (auto channel : channels) {
		sinChghost(channel, ":" + mNickName + "!" + mIdent + "@" + oldvhost + " PART " + channel->name + " :vHost");
		Server::Send("SPART " + mNickName + " " + channel->name);
		std::string mode = "+";
		if (channel->IsOperator(this) == true)
			mode.append("o");
		else if (channel->IsHalfOperator(this) == true)
			mode.append("h");
		else if (channel->IsVoice(this) == true)
			mode.append("v");
		else
			mode.append("x");
		sinChghost(channel, ":" + mNickName + "!" + mIdent + "@" + mvHost + " JOIN :" + channel->name);
		ChanServ::CheckModes(this, channel->name);
		if (mode != "+x")
			sinChghost(channel, ":" + config["chanserv"].as<std::string>() + " MODE " + channel->name + " " + mode + " " + mNickName);
		Server::Send("SJOIN " + mNickName + " " + channel->name + " " + mode);
	}
	SendAsServer("396 " + mNickName + " " + mvHost + " :is now your hidden host");
}

User *User::GetUser(std::string user)
{
  if (FindUser(user) == false)
	return nullptr;
  std::transform(user.begin(), user.end(), user.begin(), ::tolower);
  auto usr = (*(Users.find(user)));
  return usr.second;
}

bool User::AddUser(User *user, std::string newnick)
{
  if (User::FindUser(newnick))
	return false;
  else
  {
	std::transform(newnick.begin(), newnick.end(), newnick.begin(), ::tolower);
	user_mtx.lock();
    Users.insert(std::pair<std::string,User *>(newnick,user));
    user_mtx.unlock();
    return true;
  }
}

bool User::ChangeNickName(std::string oldnick, std::string newnick)
{
  if (User::FindUser(newnick))
    return false;
  else if (!User::FindUser(oldnick))
	return false;
  else
  {
    User *tmp = User::GetUser(oldnick);
    tmp->mNickName = newnick;
    std::transform(newnick.begin(), newnick.end(), newnick.begin(), ::tolower);
    AddUser(tmp, newnick);
	std::transform(oldnick.begin(), oldnick.end(), oldnick.begin(), ::tolower);
    user_mtx.lock();
    Users.erase(oldnick);
    user_mtx.unlock();
    if (Watch::Offline(tmp, oldnick))
      Watch::Online(tmp);
    return true;
  }
}

bool User::FindUser(std::string nick)
{
  std::transform(nick.begin(), nick.end(), nick.begin(), ::tolower);
  return (Users.find(nick) != Users.end());
}

void User::SJOIN(Channel* channel) {
	channel_mtx.lock();
	channels.insert(channel);
	channel_mtx.unlock();
	channel->InsertUser(this);
	channel->broadcast_join(this);
}

void User::SPART(Channel* channel) {
	channel->broadcast(messageHeader() + "PART " + channel->name);
	channel->RemoveUser(this);
	channel_mtx.lock();
	channels.erase(channel);
	channel_mtx.unlock();
	if (channel->users.size() == 0) {
		std::string nombre = channel->name;
		std::transform(nombre.begin(), nombre.end(), nombre.begin(), ::tolower);
		Channel::Retire(Channel::GetChannel(nombre));
		Channels.erase(nombre);
	}
}

void User::kick(std::string kicker, std::string victim, const std::string& reason, Channel* channel) {
    channel->broadcast(":" + kicker + " KICK " + channel->name + " " + victim + " :" + reason);
    channel->RemoveUser(this);
    channel_mtx.lock();
    channels.erase(channel);
    channel_mtx.unlock();
}

void User::away(const std::string away, bool on) {
	const bool antes = bAway;
	bAway = on;
	mAway = away;
	if (on)
		bAwaySince = time(0);
	Watch::Away(this, on, antes);
	for (auto channel : channels) {
		if (channel->isonflood() == true && ChanServ::Access(mNickName, channel->name) == 0) {
			SendAsServer("461 " + mNickName + " :" + Utils::make_string(mLang, "The channel is on flood, you cannot speak."));
			continue;
		}
		channel->increaseflood();
		channel->broadcast_away(this, away, on);
	}
}

void User::NICK(const std::string nickname) {
	std::string oldheader = messageHeader();
	mNickName = nickname;
	for (auto channel : channels) {
		channel->broadcast(oldheader + "NICK " + nickname);
	}
	CheckAccount();
}

bool User::canchangenick() {
	if (channels.size() == 0)
		return true;
	for (auto channel : channels) {
		if (getMode('o') == true)
			return true;
		if (ChanServ::IsRegistered(channel->name) == true && ChanServ::HasMode(channel->name, "NONICKCHANGE") == 1)
			return false;
		if (channel->isonflood() == true && getMode('o') == false)
			return false;
		if (channel->hasflag('N') == true)
			return false;
		if (ChanModes::nickblocked(channel) == true)
			return false;
	}
	return true;
}

// Entra al usuario en los canales de config["autojoin"] cuando ya tiene NICK y USER (una sola vez).
void User::AutoJoin()
{
	if (bAutoJoined || !bSentNick || !bSentUser) return;
	bAutoJoined = true;
	Watch::Online(this);
	const YAML::Node aj = config["autojoin"];
	if (!aj || !aj.IsSequence()) return;
	for (unsigned int i = 0; i < aj.size(); i++)
		Parse("JOIN " + aj[i].as<std::string>());
}

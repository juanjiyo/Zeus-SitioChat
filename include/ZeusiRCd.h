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

#pragma once

#include "asio.h"
#include "Config.h"
#include "amqp.h"
#include "pool.h"
#include "ProtoLock.h"
#include <string>
#include <set>
#include <thread>
#include <iostream>
#include <mutex>
#include <vector>
#include <deque>
#include <map>
#include <tuple>

extern std::mutex user_mtx;
extern std::mutex channel_mtx;

using boost::asio::ip::tcp;
class Channel;
class SSLUser;
class WebUser;

class ListenWSS : public std::enable_shared_from_this<ListenWSS> {
public:
    ListenWSS(std::string ip, int port, bool use_ipv6)
        : io_context_pool_(std::thread::hardware_concurrency()),
          acceptor_(io_context_pool_.get_io_context().get_executor()),
          context_(boost::asio::ssl::context::sslv23)
    {
        boost::asio::ip::tcp::endpoint endpoint;
        boost::system::error_code ec;
        if (use_ipv6) {
            endpoint = boost::asio::ip::tcp::endpoint(boost::asio::ip::make_address_v6(ip), port);
			acceptor_.open(endpoint.protocol());
			acceptor_.set_option(boost::asio::ip::v6_only(true), ec);
			if (ec) {
				std::cerr << "Error al establecer la opción v6_only: " << ec.message() << std::endl;
			}
			acceptor_.set_option(boost::asio::ip::tcp::acceptor::reuse_address(true), ec);
			if (ec) {
				std::cerr << "Error al establecer la opción reuse_address: " << ec.message() << std::endl;
			}
        } else {
            endpoint = boost::asio::ip::tcp::endpoint(boost::asio::ip::make_address_v4(ip), port);
			acceptor_.open(endpoint.protocol());
			acceptor_.set_option(boost::asio::ip::tcp::acceptor::reuse_address(true), ec);
			if (ec) {
				std::cerr << "Error al establecer la opción reuse_address: " << ec.message() << std::endl;
			}
		}
       acceptor_.bind(endpoint);
        acceptor_.listen();

        io_context_pool_.run();
    }

    ~ListenWSS() {
        // Cierra el acceptor y libera recursos
        acceptor_.close();
        io_context_pool_.stop();
    }

    void do_accept();
    void handle_accept(std::shared_ptr<WebUser> new_session, const boost::system::error_code& error);
    void handle_handshake(std::shared_ptr<WebUser> new_session, const boost::system::error_code& error);
    
    io_context_pool io_context_pool_;
    boost::asio::ip::tcp::acceptor acceptor_;
    boost::asio::ssl::context context_;
};

class ListenSSL : public std::enable_shared_from_this<ListenSSL> {
public:
    ListenSSL(std::string ip, int port, bool use_ipv6)
        : io_context_pool_(std::thread::hardware_concurrency()),
          acceptor_(io_context_pool_.get_io_context().get_executor()),
          context_(boost::asio::ssl::context::sslv23)
    {
        boost::asio::ip::tcp::endpoint endpoint;
        boost::system::error_code ec;
        if (use_ipv6) {
            endpoint = boost::asio::ip::tcp::endpoint(boost::asio::ip::make_address_v6(ip), port);
			acceptor_.open(endpoint.protocol());
			acceptor_.set_option(boost::asio::ip::v6_only(true), ec);
			if (ec) {
				std::cerr << "Error al establecer la opción v6_only: " << ec.message() << std::endl;
			}
			acceptor_.set_option(boost::asio::ip::tcp::acceptor::reuse_address(true), ec);
			if (ec) {
				std::cerr << "Error al establecer la opción reuse_address: " << ec.message() << std::endl;
			}
        } else {
            endpoint = boost::asio::ip::tcp::endpoint(boost::asio::ip::make_address_v4(ip), port);
			acceptor_.open(endpoint.protocol());
			acceptor_.set_option(boost::asio::ip::tcp::acceptor::reuse_address(true), ec);
			if (ec) {
				std::cerr << "Error al establecer la opción reuse_address: " << ec.message() << std::endl;
			}
		}
        acceptor_.bind(endpoint);
        acceptor_.listen();

        io_context_pool_.run();
    }

    ~ListenSSL() {
        // Cierra el acceptor y libera recursos
        acceptor_.close();
        io_context_pool_.stop();
    }

    void start_accept();
    void handle_accept(std::shared_ptr<SSLUser> new_session, const boost::system::error_code& error);
    void handle_handshake(std::shared_ptr<SSLUser> new_session, const boost::system::error_code& error);
    
    io_context_pool io_context_pool_;
    boost::asio::ip::tcp::acceptor acceptor_;
    boost::asio::ssl::context context_;
};

class Listen : public std::enable_shared_from_this<Listen> {
public:
    Listen(std::string ip, int port, bool use_ipv6)
        : io_context_pool_(std::thread::hardware_concurrency()),
          acceptor_(io_context_pool_.get_io_context().get_executor())
    {
        boost::asio::ip::tcp::endpoint endpoint;
		boost::system::error_code ec;
        if (use_ipv6) {
            endpoint = boost::asio::ip::tcp::endpoint(boost::asio::ip::make_address_v6(ip), port);
			acceptor_.open(endpoint.protocol());
			acceptor_.set_option(boost::asio::ip::v6_only(true), ec);
			if (ec) {
				std::cerr << "Error al establecer la opción v6_only: " << ec.message() << std::endl;
			}
			acceptor_.set_option(boost::asio::ip::tcp::acceptor::reuse_address(true), ec);
			if (ec) {
				std::cerr << "Error al establecer la opción reuse_address: " << ec.message() << std::endl;
			}
        } else {
            endpoint = boost::asio::ip::tcp::endpoint(boost::asio::ip::make_address_v4(ip), port);
			acceptor_.open(endpoint.protocol());
			acceptor_.set_option(boost::asio::ip::tcp::acceptor::reuse_address(true), ec);
			if (ec) {
				std::cerr << "Error al establecer la opción reuse_address: " << ec.message() << std::endl;
			}
		}
		acceptor_.bind(endpoint);
        acceptor_.listen();

        io_context_pool_.run();
    }

	~Listen() {
        // Cierra el acceptor y libera recursos
        acceptor_.close();
        io_context_pool_.stop();
    }

	void do_accept();
	
    io_context_pool io_context_pool_;
    boost::asio::ip::tcp::acceptor acceptor_;
};

class PublicSock
{
  public:
	static void Server(std::string ip, std::string port);
	static void SSListen(std::string ip, std::string port);
	static void WebListen(std::string ip, std::string port);
	static void ServerListen(std::string ip, std::string port);
};

#include <cstdio>
#include <cstdlib>
#include <cstring>

class User {
  public:
	User(const std::string server) : mNickName("ZeusiRCd"), mIdent("ZeusiRCd"), mHost("undefined"), mCloak("undefined"), mvHost("undefined"), mServer(server), is_local(false), mLang(config["language"].as<std::string>()) {};
	User() : mNickName("ZeusiRCd"), mIdent("ZeusiRCd"), mHost("undefined"), mCloak("undefined"), mvHost("undefined"), mServer(config["serverName"].as<std::string>()), is_local(true), mLang(config["language"].as<std::string>()) {};
	virtual ~User() {};
	static bool FindUser(std::string nick);
	static User *GetUser(std::string user);
	bool getMode(char mode);
	bool canchangenick();
	void setMode(char mode, bool option);
	std::string messageHeader();
	void Exit(bool close);
	void MakeQuit();
	void QUIT();
	void Cycle();
	virtual void Close() = 0;
	virtual void deliver(const std::string &msg) = 0;
	// Como los services Hispano: las respuestas de un servicio (NickServ, ChanServ...) a un usuario
	// salen por PRIVMSG y no por NOTICE, para que lleguen al query. Los NOTICE del servidor,
	// de usuarios y a canales no se tocan.
	std::string svcFix(const std::string &msg) const {
		if (msg.size() < 2 || msg[0] != ':') return msg;
		const size_t sp = msg.find(' ');
		if (sp == std::string::npos) return msg;
		const std::string pre = " NOTICE " + mNickName + " :";
		if (msg.compare(sp, pre.size(), pre) != 0) return msg;
		std::string src = msg.substr(1, sp - 1);
		src = src.substr(0, src.find('!'));
		static const char *names[] = {"nickserv", "chanserv", "hostserv", "operserv", "cregserv", "chanfixserv", "memoserv", "clonesserv", "spamserv"};
		for (const char *n : names) {
			if (!config[n]) continue;
			std::string sn = config[n].as<std::string>();
			sn = sn.substr(0, sn.find('!'));
			if (strcasecmp(sn.c_str(), src.c_str()) == 0)
				return msg.substr(0, sp) + " PRIVMSG" + msg.substr(sp + 7);
		}
		return msg;
	}
	virtual void prior(const std::string &msg) = 0;
	void SendAsServer(const std::string message);
	std::string tagged(const std::string &msg);
	static bool AddUser(User *user, std::string newnick);
	static bool ChangeNickName(std::string oldnick, std::string newnick);
	void SJOIN(Channel* channel);
	void SPART(Channel* channel);
	void NICK(const std::string nickname);
	void kick(std::string kicker, std::string victim, const std::string& reason, Channel* channel);
	void away(const std::string away, bool on);
	
	void Parse(std::string message);
	void AutoJoin();
	
	std::string mNickName;
	std::string mIdent;
	std::string mHost;
	std::string mCloak;
	std::string mvHost;
	std::string mServer;
	std::string mAway; std::string mRealName;
	time_t bLogin;
	time_t bPing;
	time_t bSendQ;
	int SendQ = 0;
	std::mutex mtx;
	
	bool bAway = false; time_t bAwaySince = 0; 
	bool mode_r = false;
	bool mode_z = false;
	bool mode_o = false;
	bool mode_w = false;
	bool mode_i = false;
	bool mode_I = false;
	bool mode_W = false;
	bool mode_n = false;
	bool mode_R = false;
	bool mode_D = false;
	bool mode_T = false;
	bool mode_H = false;
	bool mode_K = false;
	bool mode_k = false;
	bool mode_q = false;
	bool mode_B = false;
	time_t bIdle = 0;

	bool bSentPass = false;
	bool bSentUser = false;
	bool bSentNick = false; bool bShunned = false;
	bool bSentMotd = false;
	bool bAutoJoined = false;
	bool bSentQuit = false;
	bool quit = false;
	bool away_notify = false;
	bool userhost_in_names = false;
	bool negotiating = false;      // CAP LS/REQ recibido y aun sin CAP END: el registro queda retenido
	bool cap302 = false;           // el cliente pidio CAP LS 302 (valores en las capacidades)
	bool cap_multi_prefix = false;
	bool cap_server_time = false;
	bool cap_setname = false;
	bool cap_sasl = false;
	bool cap_account_notify = false;
	bool cap_extended_join = false;
	bool cap_chghost = false;
	bool cap_invite_notify = false;
	bool cap_echo_message = false;
	bool cap_message_tags = false;
	bool cap_account_tag = false;
	bool cap_notify = false;
	std::string accountAnnounced = "*";   // ultima cuenta anunciada con ACCOUNT
	std::string clientTags;               // etiquetas cliente (+...) del mensaje que se esta procesando
	std::string clientTagPrefix() const { return clientTags.empty() ? std::string() : "@" + clientTags + " "; }
	void CheckAccount();
	int sasl_state = 0;            // 0 sin intercambio, 1 esperando los datos de PLAIN
	std::string sasl_buf;          // datos AUTHENTICATE acumulados (base64)
	std::string sasl_account;      // cuenta autenticada por SASL
	std::string pendingNick;       // NICK retenido hasta el CAP END
	bool is_local = true;

	std::string PassWord;
	std::string QuitMsg;   // motivo del ultimo QUIT del cliente (se guarda en NICKINFO al salir)
	std::string mLang;

	std::set<Channel*> channels;
	std::deque<std::string> queue;
};

class NewUser : public User
{
	public:
	NewUser (const std::string server) : User(server) { is_local = false; };
	void deliver(const std::string &msg) override {};
	void prior(const std::string &msg) override {};
	void Close() override {};
};

class Ban
{
  public:
	Ban (std::string &channel, std::string &mask, std::string &whois, time_t tim, int secs = 0) : canal(channel), mascara(mask), who(whois), fecha(tim), deadline(boost::asio::system_executor()) {
		// secs > 0: duracion propia (SpamServ); si no, banexpire (minutos) de zeus.yaml
		time_t expire = secs > 0 ? (time_t) secs : (time_t) config["banexpire"].as<int>() * 60;
		deadline.expires_from_now(boost::posix_time::seconds(expire)); 
		deadline.async_wait(boost::bind(&Ban::ExpireBan, this, boost::asio::placeholders::error));
	};
	~Ban () { };
	std::string mask();
	std::string whois();
	time_t 		time();
	void ExpireBan(const boost::system::error_code &e);
	std::string canal;
	std::string mascara;
	std::string who;
	time_t fecha;
	boost::asio::deadline_timer deadline;
};

class pBan
{
  public:
	pBan (std::string &channel, std::string &mask, std::string &whois, time_t tim) : canal(channel), mascara(mask), who(whois), fecha(tim) {};
	~pBan () { };
	std::string mask();
	std::string whois();
	time_t	time();

	std::string canal;
	std::string mascara;
	std::string who;
	time_t fecha;
};

class Channel
{
  public:
    Channel (std::string chan) : name(chan), mTopic("") {};
	std::string name;
	std::string mTopic;
	
	bool mode_r = false;
	// modos de canal estilo ChatHispano (ver chanmodes.h)
	std::string cflags;
	std::map<char, std::string> cparam;
	std::set<std::string> excepts;
	std::set<std::string> invited;
	std::map<User *, time_t> joined;
	std::map<std::string, time_t> kicked;
	std::deque<time_t> ev_join, ev_nick, ev_text, ev_jpn;
	std::string x_text;
	std::map<User *, std::pair<std::string, std::deque<time_t> > > repeat;
	std::deque<std::tuple<time_t, std::string, std::string> > history;
	bool hasflag(char c) const { return cflags.find(c) != std::string::npos; }
	bool is_flood = false;
	int flood = 0;
	
	std::set <User *> users;
	std::set <User *> operators;
	std::set <User *> halfoperators;
	std::set <User *> voices;
	std::set <Ban *> bans;
	std::set <pBan *> pbans;
	
	bool getMode(char mode);
    void setMode(char mode, bool option);
    
	void join(User *user);
	void part(User *user);
	void quit(User *user);
	void broadcast(const std::string message);
	void broadcast_except_me(const std::string &nickname, const std::string &message);
	void broadcast_away(User *user, std::string away, bool on);
	void broadcast_join(User *user);
	static bool FindChannel(std::string nombre);
	static Channel *GetChannel(std::string chan);
	// Un canal vacio no se borra al instante: otro hilo puede tener ya su puntero. Se libera pasados 60 s.
	// Copia de los usuarios tomada bajo cerrojo: recorrer 'users' directamente mientras otro hilo
	// entra o sale del canal invalida el iterador.
	std::vector<User *> Snapshot();
	static void Retire(Channel *c);
	static void ReapRetired();
	void send_userlist(User* user);
	void send_who_list(User* user);

	bool HasUser(User *user);
	void InsertUser(User *user);
	void RemoveUser(User *user);
	void GiveOperator(User *user);
	bool IsOperator(User *user);
	void RemoveOperator(User *user);
	void GiveHalfOperator(User *user);
	bool IsHalfOperator(User *user);
	void RemoveHalfOperator(User *user);
	void GiveVoice(User *user);
	bool IsVoice(User *user);
	void RemoveVoice(User *user);
	
	void UnBan(Ban *ban);
	void UnpBan(pBan *ban);
	void SBAN(std::string mask, std::string whois, std::string time);
	void SPBAN(std::string mask, std::string whois, std::string time);
	bool IsBan(std::string mask);
	void setBan(std::string mask, std::string whois, int secs = 0);
	void setpBan(std::string mask, std::string whois);
	void resetflood();
	void increaseflood();
	bool isonflood();
	void ExpireFlood();
};

extern std::map<std::string, User *> Users;
extern std::map<std::string, Channel *> Channels;
